package qfast

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestIssue21_OpenTCPStreamLimitDoesNotCloseSharedConn(t *testing.T) {
	srvRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srvRaw.Close()

	psk := "issue21-stream-limit-psk"
	srvTr := &quic.Transport{Conn: srvRaw}
	defer srvTr.Close()
	ln, err := srvTr.ListenPSK(&quic.PSKConfig{Key: []byte(psk)}, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Accept connection on server without closing streams so MAX_STREAMS stays at initial 1024.
	var srvMu sync.Mutex
	var heldSrv []*quic.Stream
	go func() {
		c, aerr := ln.Accept(context.Background())
		if aerr != nil {
			return
		}
		for {
			st, serr := c.AcceptStream(c.Context())
			if serr != nil {
				return
			}
			srvMu.Lock()
			heldSrv = append(heldSrv, st)
			srvMu.Unlock()
			go func(s *quic.Stream) {
				buf := make([]byte, 4)
				if _, rerr := io.ReadFull(s, buf); rerr == nil {
					_, _ = s.Write(buf)
				}
			}(st)
		}
	}()

	srvAddr := srvRaw.LocalAddr().(*net.UDPAddr)
	cli := &client{
		dest:   xnet.UDPDestination(xnet.IPAddress(srvAddr.IP.To4()), xnet.Port(srvAddr.Port)),
		psk:    psk,
		config: &Config{Fec: &FECConfig{Mode: "off"}},
	}
	defer cli.clean(true)

	// Open all 1024 bidirectional streams.
	streams := make([]stat.Connection, 0, 1024)
	for i := 0; i < 1024; i++ {
		sc, oerr := cli.openTCP(context.Background())
		if oerr != nil {
			t.Fatalf("openTCP #%d failed: %v", i, oerr)
		}
		streams = append(streams, sc)
	}
	cli.mu.Lock()
	origConn := cli.conn
	cli.mu.Unlock()

	// Open stream #1025 with a short ctx: MUST block & return DeadlineExceeded WITHOUT closing origConn!
	waitCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, oerr := cli.openTCP(waitCtx); !errors.Is(oerr, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on 1025th stream, got %v", oerr)
	}

	cli.mu.Lock()
	afterConn := cli.conn
	cli.mu.Unlock()
	if afterConn != origConn || origConn.Context().Err() != nil {
		t.Fatal("shared QUIC connection was closed on StreamLimitReachedError (#21)")
	}

	// Verify existing stream #0 still communicates over the preserved connection.
	if _, werr := streams[0].Write([]byte("live")); werr != nil {
		t.Fatalf("existing stream write failed: %v", werr)
	}
	reply := make([]byte, 4)
	_ = streams[0].SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, rerr := io.ReadFull(streams[0], reply); rerr != nil || string(reply) != "live" {
		t.Fatalf("existing stream echo failed: reply=%q err=%v", reply, rerr)
	}
	for _, s := range streams {
		_ = s.Close()
	}
	srvMu.Lock()
	for _, s := range heldSrv {
		_ = s.Close()
	}
	srvMu.Unlock()
}

func TestIssue24_DatagramConnDynamicDeadlineAndCloseNoGoroutineLeak(t *testing.T) {
	cliUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer cliUDP.Close()
	tr := &quic.Transport{Conn: cliUDP}
	defer tr.Close()
	// Dial unreachable local discard port; handshake completes instantaneously in PSK 0-RTT,
	// so datagramQueue quickly fills to 32 under backpressure without blocking forever.
	c, err := tr.DialPSK(context.Background(), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9},
		&quic.PSKConfig{Key: []byte("dgram-cancel-v5")}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWithError(0, "")

	dc := newDatagramConn(1, c, nil)
	// Use 1100-byte datagrams with a per-write 25ms deadline so 200 writes (>220 KiB) deterministically
	// saturate both the 32-packet initial CWND (~40 KiB) and the 32-slot datagramQueue instead of
	// timing out mid-pacing while CWND still has room to drain.
	payload := make([]byte, 1100)
	hitTimeout := false
	for i := 0; i < 200; i++ {
		_ = dc.SetWriteDeadline(time.Now().Add(25 * time.Millisecond))
		_, werr := dc.Write(payload)
		if werr != nil {
			hitTimeout = true
			break
		}
	}
	if !hitTimeout {
		t.Fatal("expected CWND + datagramQueue to saturate against discard port")
	}

	baseG := runtime.NumGoroutine()
	// 1. Start Write with ZERO deadline, then dynamically cancel via SetWriteDeadline(now).
	_ = dc.SetWriteDeadline(time.Time{})
	errCh := make(chan error, 1)
	go func() {
		_, werr := dc.Write(payload)
		errCh <- werr
	}()
	time.Sleep(15 * time.Millisecond)
	_ = dc.SetWriteDeadline(time.Now())
	select {
	case werr := <-errCh:
		var ne net.Error
		if !errors.As(werr, &ne) || !ne.Timeout() {
			t.Fatalf("expected timeout from dynamic SetWriteDeadline, got %v", werr)
		}
	case <-time.After(time.Second):
		t.Fatal("Write with zero initial deadline did not wake on dynamic SetWriteDeadline (#24)")
	}

	// 2. Start Write with zero deadline, cancel via dc.Close() without closing shared QUIC conn.
	_ = dc.SetWriteDeadline(time.Time{})
	go func() {
		_, werr := dc.Write(payload)
		errCh <- werr
	}()
	time.Sleep(15 * time.Millisecond)
	_ = dc.Close()
	select {
	case werr := <-errCh:
		if !errors.Is(werr, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed after dc.Close(), got %v", werr)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked Write did not wake on dc.Close() (#24)")
	}
	if c.Context().Err() != nil {
		t.Fatal("closing DatagramConn must not close shared QUIC connection")
	}
	time.Sleep(20 * time.Millisecond)
	if afterG := runtime.NumGoroutine(); afterG > baseG+2 {
		t.Fatalf("goroutine leak after canceled DatagramConn writes: base=%d after=%d", baseG, afterG)
	}
}

func TestIssue35_ListenerCloseRetiresActiveConnStatsAtomically(t *testing.T) {
	statsPath := filepath.Join(t.TempDir(), "stats_v5.json")
	t.Setenv(statsEnvVar, statsPath)

	lnRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	psk := "issue35-stats-psk"
	cfg := &Config{Fec: &FECConfig{Mode: "off"}}
	tr := &quic.Transport{Conn: lnRaw}
	qln, err := tr.ListenPSK(&quic.PSKConfig{Key: []byte(psk), CipherSuite: tls.TLS_AES_128_GCM_SHA256}, cfg.BuildQUICConfig(true))
	if err != nil {
		t.Fatal(err)
	}
	l := &Listener{
		config:    cfg,
		addConn:   func(context.Context, stat.Connection) {},
		rawConn:   lnRaw,
		tr:        tr,
		listener:  qln,
		conns:     make(map[*quic.Conn]struct{}),
		stopStats: make(chan struct{}),
	}
	l.statsDone = startStatsExporter("server", "server:test35", l.stopStats, l.snapshotStats, nil)
	accepted := make(chan struct{})
	go func() {
		c, aerr := qln.Accept(context.Background())
		if aerr != nil {
			return
		}
		l.trackConn(c)
		close(accepted)
		st, serr := c.AcceptStream(c.Context())
		if serr == nil {
			_, _ = st.Write([]byte("server-reply-bytes"))
		}
		<-c.Context().Done()
		l.untrackConn(c)
	}()

	cliUDP, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer cliUDP.Close()
	cliTr := &quic.Transport{Conn: cliUDP}
	defer cliTr.Close()
	cc, err := cliTr.DialPSK(context.Background(), lnRaw.LocalAddr(), &quic.PSKConfig{Key: []byte(psk), CipherSuite: tls.TLS_AES_128_GCM_SHA256}, cfg.BuildQUICConfig(false))
	if err != nil {
		t.Fatal(err)
	}
	defer cc.CloseWithError(0, "")
	st, _ := cc.OpenStream()
	_, _ = st.Write([]byte("hello"))
	<-accepted
	buf := make([]byte, len("server-reply-bytes"))
	_, _ = io.ReadFull(st, buf)

	// Close listener while connection is STILL active: final retired snapshot MUST preserve PacketsSent > 0!
	_ = l.Close()

	raw, err := os.ReadFile(statsPath)
	if err != nil {
		t.Fatalf("read stats file: %v", err)
	}
	var snap runtimeStatsSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("unmarshal stats: %v", err)
	}
	if snap.QUICPacketsSent == 0 || snap.QUICBytesSent == 0 {
		t.Fatalf("Listener.Close dropped active connection QUIC stats (#35): %+v", snap)
	}
}
