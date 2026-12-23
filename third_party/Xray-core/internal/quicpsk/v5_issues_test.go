package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/internal/protocol"
	"github.com/xtls/xray-core/internal/quicpsk/internal/utils"
	"github.com/xtls/xray-core/internal/quicpsk/internal/wire"
)

func TestV5_ServerRestartStatelessResetAtLowPN(t *testing.T) {
	key := []byte("restart-reset-psk-v5")
	pskConf := &PSKConfig{Key: key, CipherSuite: tls.TLS_AES_128_GCM_SHA256}
	rk := DerivePSKStatelessResetKey(key)

	srvUDP := listenLocalUDP(t)
	srvAddr := srvUDP.LocalAddr().(*net.UDPAddr)
	srvTr := &Transport{Conn: srvUDP, StatelessResetKey: &rk}
	ln, err := srvTr.ListenPSK(pskConf, &Config{})
	if err != nil {
		t.Fatal(err)
	}

	echoSrv := func(l *PSKListener) {
		for {
			c, aerr := l.Accept(context.Background())
			if aerr != nil {
				return
			}
			go func(conn *Conn) {
				for {
					st, serr := conn.AcceptStream(conn.Context())
					if serr != nil {
						return
					}
					go func(s *Stream) {
						defer s.Close()
						_, _ = io.Copy(s, s)
					}(st)
				}
			}(c)
		}
	}
	go echoSrv(ln)

	cliUDP := listenLocalUDP(t)
	defer cliUDP.Close()
	cliTr := &Transport{Conn: cliUDP, StatelessResetKey: &rk}
	defer cliTr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cc, err := cliTr.DialPSK(ctx, srvAddr, pskConf, &Config{})
	if err != nil {
		t.Fatal(err)
	}
	// Single tiny RPC (PN << 256, even PN < 10!) so client receives >=1 server packet and rolls KeyPhaseOne.
	st, err := cc.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("initial RPC failed: %v", err)
	}

	// Restart server on the exact same UDP port (wiping seenCIDCache & active connections).
	_ = ln.Close()
	_ = srvTr.Close()
	_ = srvUDP.Close()

	srvUDP2, err := net.ListenUDP("udp4", srvAddr)
	if err != nil {
		t.Fatalf("rebind server UDP: %v", err)
	}
	defer srvUDP2.Close()
	rk2 := DerivePSKStatelessResetKey(key)
	srvTr2 := &Transport{Conn: srvUDP2, StatelessResetKey: &rk2}
	defer srvTr2.Close()
	ln2, err := srvTr2.ListenPSK(pskConf, &Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	go echoSrv(ln2)

	// Send on the stale connection: client should be at KeyPhaseOne, so restarted server
	// must reject probePSKPacket (KeyPhaseZero only) and send a Stateless Reset immediately!
	st2, err := cc.OpenStream()
	if err == nil {
		_, _ = st2.Write([]byte("after-restart-stale-payload-must-exceed-min-reset-size-0123456789"))
	}
	select {
	case <-cc.Context().Done():
		var resetErr *StatelessResetError
		cause := context.Cause(cc.Context())
		if !errors.As(cause, &resetErr) {
			t.Fatalf("expected StatelessResetError after server restart, got %T: %v", cause, cause)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stale client connection was NOT reset after server restart (zombie 0-RTT regression)")
	}
}

func TestIssue33_IdleTimeoutAbove30sNotTruncated(t *testing.T) {
	cid, _ := GeneratePSKConnID(time.Now())
	tp := staticPSKPeerParams(cid, &Config{MaxIdleTimeout: 300 * time.Second}, nil)
	if tp.MaxIdleTimeout != 0 {
		t.Fatalf("expected peer MaxIdleTimeout=0 (no truncation), got %v", tp.MaxIdleTimeout)
	}
	if err := validatePSKTransportConfig(&Config{MaxIdleTimeout: -1 * time.Second}); err == nil {
		t.Fatal("expected error for negative MaxIdleTimeout")
	}
	if err := validatePSKTransportConfig(&Config{MaxIncomingStreams: -1}); err == nil {
		t.Fatal("expected error for negative MaxIncomingStreams")
	}
	if err := validatePSKTransportConfig(&Config{MaxIncomingUniStreams: -1}); err == nil {
		t.Fatal("expected error for negative MaxIncomingUniStreams")
	}

	// Verify live PSK connection honors 300s local MaxIdleTimeout instead of truncating to 30s.
	cliUDP := listenLocalUDP(t)
	defer cliUDP.Close()
	tr := &Transport{Conn: cliUDP}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := tr.DialPSK(ctx, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, &PSKConfig{Key: []byte("idle-test")}, &Config{
		MaxIdleTimeout: 300 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWithError(0, "")
	if c.idleTimeout != 300*time.Second {
		t.Fatalf("expected effective idleTimeout=300s, got %v", c.idleTimeout)
	}
	// Default (0) still resolves to 30s.
	c2, err := tr.DialPSK(ctx, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, &PSKConfig{Key: []byte("idle-test")}, &Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.CloseWithError(0, "")
	if c2.idleTimeout != pskStaticIdleTimeout {
		t.Fatalf("expected default idleTimeout=%v, got %v", pskStaticIdleTimeout, c2.idleTimeout)
	}
	_ = protocol.Version1
}

func TestIssue24_DatagramQueueAddContextCancelsWithoutEnqueue(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger)
	for i := 0; i < maxDatagramSendQueueLen; i++ {
		ok, err := q.TryAdd(&wire.DatagramFrame{Data: []byte{byte(i)}})
		if err != nil || !ok {
			t.Fatalf("TryAdd #%d failed: ok=%v err=%v", i, ok, err)
		}
	}
	if ok, err := q.TryAdd(&wire.DatagramFrame{Data: []byte("full")}); err != nil || ok {
		t.Fatalf("expected TryAdd full -> (false, nil), got (%v, %v)", ok, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	stale := &wire.DatagramFrame{Data: []byte("STALE")}
	if err := q.AddContext(ctx, stale); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}

	// Drain all 32 items and verify the canceled "STALE" frame was NEVER enqueued.
	count := 0
	for {
		f := q.Peek()
		if f == nil {
			break
		}
		if string(f.Data) == "STALE" {
			t.Fatal("canceled datagram was unexpectedly enqueued")
		}
		q.Pop()
		count++
	}
	if count != maxDatagramSendQueueLen {
		t.Fatalf("expected %d drained frames, got %d", maxDatagramSendQueueLen, count)
	}
}

func TestDatagramQueueCascadingWakeupAcrossAddContextAndWaitSpace(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger)
	for i := range maxDatagramSendQueueLen {
		ok, err := q.TryAddBytes([]byte{byte(i)})
		if err != nil || !ok {
			t.Fatalf("TryAddBytes #%d failed: ok=%v err=%v", i, ok, err)
		}
	}
	if ok, err := q.TryAddBytes([]byte("full")); err != nil || ok {
		t.Fatalf("expected full queue, got ok=%v err=%v", ok, err)
	}

	// Park two concurrent senders (one in AddContext, one in WaitSpace) on the full queue.
	errCh := make(chan error, 1)
	waitCh := make(chan int, 1)
	ready := make(chan struct{}, 2)
	go func() {
		ready <- struct{}{}
		errCh <- q.AddContext(context.Background(), &wire.DatagramFrame{Data: []byte("A")})
	}()
	go func() {
		ready <- struct{}{}
		waitCh <- q.WaitSpace(nil, nil, nil, nil)
	}()
	<-ready
	<-ready
	time.Sleep(15 * time.Millisecond)

	// Pop 2 slots at once (buffering only 1 token in q.sent): AddContext must cascade-signal WaitSpace!
	q.Pop()
	q.Pop()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("AddContext failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("AddContext hung waiting for space")
	}
	select {
	case reason := <-waitCh:
		if reason != 0 {
			t.Fatalf("expected WaitSpace reason=0, got %d", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("WaitSpace hung due to missing cascading wakeup after AddContext")
	}
}
