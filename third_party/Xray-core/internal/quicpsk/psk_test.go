package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type spyPacketConn struct {
	net.PacketConn
	mu          sync.Mutex
	onWrite     func(p []byte, addr net.Addr) (drop bool, dup bool, delay time.Duration)
	longHeaders atomic.Int64
	shortCount  atomic.Int64
	firstPkt    []byte
}

func (s *spyPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	cp := append([]byte(nil), p...)
	if len(cp) > 0 {
		if cp[0]&0x80 != 0 {
			s.longHeaders.Add(1)
		} else {
			if s.shortCount.Add(1) == 1 {
				s.mu.Lock()
				s.firstPkt = append([]byte(nil), cp...)
				s.mu.Unlock()
			}
		}
	}
	s.mu.Lock()
	fn := s.onWrite
	s.mu.Unlock()
	if fn != nil {
		drop, dup, delay := fn(cp, addr)
		if drop {
			return len(p), nil
		}
		if delay > 0 {
			go func() {
				time.Sleep(delay)
				_, _ = s.PacketConn.WriteTo(cp, addr)
			}()
			return len(p), nil
		}
		if dup {
			_, _ = s.PacketConn.WriteTo(cp, addr)
		}
	}
	return s.PacketConn.WriteTo(cp, addr)
}

func listenLocalUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	return c
}

func TestPSKZeroRTTAllCiphers(t *testing.T) {
	ciphers := []struct {
		name string
		id   uint16
	}{
		{"aes-128-gcm", tls.TLS_AES_128_GCM_SHA256},
		{"aes-256-gcm", tls.TLS_AES_256_GCM_SHA384},
		{"chacha20-poly1305", tls.TLS_CHACHA20_POLY1305_SHA256},
		{"aegis-128l", TLS_AEGIS_128L_SHA256},
	}

	for _, tc := range ciphers {
		t.Run(tc.name, func(t *testing.T) {
			srvUDP := listenLocalUDP(t)
			defer srvUDP.Close()
			cliRaw := listenLocalUDP(t)
			defer cliRaw.Close()
			cliSpy := &spyPacketConn{PacketConn: cliRaw}

			psk := &PSKConfig{
				Key:         []byte("super-secret-qfast-password"),
				CipherSuite: tc.id,
			}
			qconf := &Config{
				InitialPacketSize: 1200,
				MaxIdleTimeout:    10 * time.Second,
			}

			srvTr := &Transport{Conn: srvUDP}
			defer srvTr.Close()
			ln, err := srvTr.ListenPSK(psk, qconf)
			if err != nil {
				t.Fatalf("ListenPSK: %v", err)
			}
			defer ln.Close()

			cliTr := &Transport{Conn: cliSpy}
			defer cliTr.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			// DialPSK must return immediately without any network roundtrip.
			start := time.Now()
			cc, err := cliTr.DialPSK(ctx, ln.Addr(), psk, qconf)
			if err != nil {
				t.Fatalf("DialPSK: %v", err)
			}
			defer cc.CloseWithError(0, "done")
			if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
				t.Fatalf("DialPSK took too long (%v), expected instant 0-RTT", elapsed)
			}

			st, err := cc.OpenStream()
			if err != nil {
				t.Fatalf("OpenStream: %v", err)
			}
			payload := []byte("hello-cold-start-0rtt-" + tc.name)
			if _, err := st.Write(payload); err != nil {
				t.Fatalf("Write: %v", err)
			}
			if err := st.Close(); err != nil {
				t.Fatalf("Close stream: %v", err)
			}

			// Accept on server and echo stream + datagram.
			sc, err := ln.Accept(ctx)
			if err != nil {
				t.Fatalf("Accept: %v", err)
			}
			defer sc.CloseWithError(0, "done")

			sst, err := sc.AcceptStream(ctx)
			if err != nil {
				t.Fatalf("AcceptStream: %v", err)
			}
			got, err := io.ReadAll(sst)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("got %q, want %q", got, payload)
			}
			if _, err := sst.Write([]byte("pong")); err != nil {
				t.Fatalf("server write: %v", err)
			}
			_ = sst.Close()

			reply, err := io.ReadAll(st)
			if err != nil {
				t.Fatalf("client read reply: %v", err)
			}
			if string(reply) != "pong" {
				t.Fatalf("reply %q, want pong", reply)
			}

			// Verify datagrams work over the same 0-RTT PSK connection.
			dgram := []byte("udp-fast-payload")
			if err := cc.SendDatagram(dgram); err != nil {
				t.Fatalf("SendDatagram: %v", err)
			}
			gotDG, err := sc.ReceiveDatagram(ctx)
			if err != nil {
				t.Fatalf("ReceiveDatagram: %v", err)
			}
			if !bytes.Equal(gotDG, dgram) {
				t.Fatalf("dgram got %q, want %q", gotDG, dgram)
			}

			// Zero long-header packets should ever be emitted.
			if lh := cliSpy.longHeaders.Load(); lh != 0 {
				t.Fatalf("expected 0 long-header packets, got %d", lh)
			}

			// Verify dynamic reorder threshold and RTTStats helpers.
			cc.SetReorderThreshold(12, 8*time.Millisecond)
			srtt, minRTT, _ := cc.RTTStats()
			if srtt <= 0 || minRTT <= 0 {
				t.Fatalf("expected positive RTT stats after exchange, got srtt=%v min=%v", srtt, minRTT)
			}
		})
	}
}

func TestPSKWrongKeyDuplicateAndReplay(t *testing.T) {
	srvUDP := listenLocalUDP(t)
	defer srvUDP.Close()
	srvTr := &Transport{Conn: srvUDP}
	defer srvTr.Close()

	srvPSK := &PSKConfig{Key: []byte("correct-horse")}
	ln, err := srvTr.ListenPSK(srvPSK, &Config{InitialPacketSize: 900, MaxIdleTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("ListenPSK: %v", err)
	}
	defer ln.Close()

	var accepted atomic.Int64
	go func() {
		for {
			sc, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			accepted.Add(1)
			go func(c *Conn) {
				st, err := c.AcceptStream(context.Background())
				if err != nil {
					return
				}
				data, _ := io.ReadAll(st)
				_, _ = st.Write(data)
				_ = st.Close()
			}(sc)
		}
	}()

	// 1. Wrong PSK must not be accepted.
	badUDP := listenLocalUDP(t)
	defer badUDP.Close()
	badTr := &Transport{Conn: badUDP}
	defer badTr.Close()
	badConn, err := badTr.DialPSK(context.Background(), ln.Addr(), &PSKConfig{Key: []byte("wrong-key")}, &Config{InitialPacketSize: 900})
	if err != nil {
		t.Fatalf("DialPSK bad: %v", err)
	}
	bst, _ := badConn.OpenStream()
	_, _ = bst.Write([]byte("should-drop"))
	time.Sleep(120 * time.Millisecond)
	_ = badConn.CloseWithError(0, "")
	if got := accepted.Load(); got != 0 {
		t.Fatalf("wrong PSK accepted %d times", got)
	}

	// 2. Duplicate first packet must open strictly 1 connection.
	dupRaw := listenLocalUDP(t)
	defer dupRaw.Close()
	dupSpy := &spyPacketConn{
		PacketConn: dupRaw,
		onWrite: func(p []byte, addr net.Addr) (bool, bool, time.Duration) {
			return false, true, 0
		},
	}
	dupTr := &Transport{Conn: dupSpy}
	defer dupTr.Close()
	cc, err := dupTr.DialPSK(context.Background(), ln.Addr(), srvPSK, &Config{InitialPacketSize: 900})
	if err != nil {
		t.Fatalf("DialPSK dup: %v", err)
	}
	st, err := cc.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	_, _ = st.Write([]byte("once"))
	_ = st.Close()
	echo, err := io.ReadAll(st)
	if err != nil || string(echo) != "once" {
		t.Fatalf("echo=%q err=%v", echo, err)
	}
	_ = cc.CloseWithError(0, "bye")
	time.Sleep(80 * time.Millisecond)
	if got := accepted.Load(); got != 1 {
		t.Fatalf("expected strictly 1 accepted conn for duplicated packets, got %d", got)
	}

	// 3. Replaying captured first packet after close must be blocked by seenCID cache.
	dupSpy.mu.Lock()
	captured := append([]byte(nil), dupSpy.firstPkt...)
	dupSpy.mu.Unlock()
	if len(captured) == 0 {
		t.Fatal("failed to capture first packet")
	}
	_, _ = dupRaw.WriteTo(captured, ln.Addr())
	time.Sleep(100 * time.Millisecond)
	if got := accepted.Load(); got != 1 {
		t.Fatalf("replayed first packet created extra conn: accepted=%d", got)
	}
}

func TestPSKServerRestartStatelessReset(t *testing.T) {
	srvUDP := listenLocalUDP(t)
	srvAddr := srvUDP.LocalAddr().(*net.UDPAddr)
	psk := &PSKConfig{Key: []byte("restart-test-psk")}

	srvTr1 := &Transport{Conn: srvUDP}
	ln1, err := srvTr1.ListenPSK(psk, &Config{InitialPacketSize: 1200})
	if err != nil {
		t.Fatalf("ListenPSK 1: %v", err)
	}

	cliUDP := listenLocalUDP(t)
	defer cliUDP.Close()
	cliTr := &Transport{Conn: cliUDP}
	defer cliTr.Close()

	cc, err := cliTr.DialPSK(context.Background(), srvAddr, psk, &Config{InitialPacketSize: 1200, MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("DialPSK: %v", err)
	}
	defer cc.CloseWithError(0, "")

	st, _ := cc.OpenStream()
	_, _ = st.Write([]byte("before-restart"))
	_ = st.Close()

	sc1, err := ln1.Accept(context.Background())
	if err != nil {
		t.Fatalf("Accept 1: %v", err)
	}
	sst1, _ := sc1.AcceptStream(context.Background())
	_, _ = io.ReadAll(sst1)
	_, _ = sst1.Write([]byte("ok"))
	_ = sst1.Close()
	_, _ = io.ReadAll(st)

	// Simulate abrupt server restart on the exact same port (no CONNECTION_CLOSE sent).
	_ = ln1.Close()
	_ = srvTr1.Close()
	_ = srvUDP.Close()

	srvUDP2, err := net.ListenUDP("udp4", srvAddr)
	if err != nil {
		t.Fatalf("re-listen same port: %v", err)
	}
	defer srvUDP2.Close()
	srvTr2 := &Transport{Conn: srvUDP2}
	defer srvTr2.Close()
	// Use a narrow InitPNWindow=1 so client's subsequent PN>=1 cannot auto-open a zombie conn.
	psk2 := &PSKConfig{Key: []byte("restart-test-psk"), InitPNWindow: 1}
	ln2, err := srvTr2.ListenPSK(psk2, &Config{InitialPacketSize: 1200})
	if err != nil {
		t.Fatalf("ListenPSK 2: %v", err)
	}
	defer ln2.Close()

	// Send enough datagrams on the old conn so PN>=1 hits restarted server and triggers stateless reset.
	for i := 0; i < 5; i++ {
		_ = cc.SendDatagram([]byte("stale-packet-after-restart-padding-to-exceed-min-reset"))
		time.Sleep(20 * time.Millisecond)
	}

	select {
	case <-cc.Context().Done():
		// Expected fast closure via deterministic stateless reset!
	case <-time.After(2 * time.Second):
		t.Fatal("client connection did not close promptly via stateless reset after server restart")
	}
}

func TestPSKTimestampSkew(t *testing.T) {
	cid, err := GeneratePSKConnID(time.Now().Add(-10 * time.Minute))
	if err != nil {
		t.Fatalf("GeneratePSKConnID: %v", err)
	}
	if cid.Len() != PSKConnIDLen {
		t.Fatalf("cid len=%d want %d", cid.Len(), PSKConnIDLen)
	}
	ts := binary.BigEndian.Uint32(cid.Bytes()[:4])
	if diff := time.Now().Unix() - int64(ts); diff < 590 || diff > 610 {
		t.Fatalf("unexpected embedded timestamp diff=%d", diff)
	}
}

func TestPSKLargeReceiveWindowNeverDeadlocks(t *testing.T) {
	// Client configures 48 MiB stream / 128 MiB conn receive windows — strictly larger than
	// pskStaticStreamWindow (8 MiB) / pskStaticConnWindow (20 MiB) such that
	// WindowUpdateThreshold (25% = 12 MiB / 32 MiB) EXCEEDS the static peer defaults.
	// Without initial MAX_DATA + DATA_BLOCKED/STREAM_DATA_BLOCKED re-advertisement,
	// streaming 24 MiB over one stream deadlocks permanently even at 0% loss.
	srvUDP := listenLocalUDP(t)
	defer srvUDP.Close()
	cliUDP := listenLocalUDP(t)
	defer cliUDP.Close()
	psk := &PSKConfig{Key: []byte("large-win-psk-2026"), CipherSuite: TLS_AEGIS_128L_SHA256}

	srvTr := &Transport{Conn: srvUDP}
	defer srvTr.Close()
	ln, err := srvTr.ListenPSK(psk, &Config{InitialPacketSize: 1200})
	if err != nil {
		t.Fatalf("ListenPSK: %v", err)
	}
	defer ln.Close()

	const totalBytes = 24 * 1024 * 1024
	srvDone := make(chan error, 1)
	cliDone := make(chan struct{})
	defer close(cliDone)
	go func() {
		sc, err := ln.Accept(context.Background())
		if err != nil {
			srvDone <- err
			return
		}
		defer sc.CloseWithError(0, "")
		st, err := sc.AcceptStream(context.Background())
		if err != nil {
			srvDone <- err
			return
		}
		var req [1]byte
		if _, err := io.ReadFull(st, req[:]); err != nil {
			srvDone <- err
			return
		}
		chunk := make([]byte, 64*1024)
		rem := totalBytes
		for rem > 0 {
			n := min(len(chunk), rem)
			if _, err := st.Write(chunk[:n]); err != nil {
				srvDone <- err
				return
			}
			rem -= n
		}
		srvDone <- st.Close()
		<-cliDone
	}()

	cliTr := &Transport{Conn: cliUDP}
	defer cliTr.Close()
	cc, err := cliTr.DialPSK(context.Background(), srvUDP.LocalAddr(), psk, &Config{
		InitialPacketSize:              1200,
		InitialStreamReceiveWindow:     48 * 1024 * 1024,
		MaxStreamReceiveWindow:         48 * 1024 * 1024,
		InitialConnectionReceiveWindow: 128 * 1024 * 1024,
		MaxConnectionReceiveWindow:     128 * 1024 * 1024,
	})
	if err != nil {
		t.Fatalf("DialPSK: %v", err)
	}
	defer cc.CloseWithError(0, "")

	st, err := cc.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	_ = st.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := st.Write([]byte{'G'}); err != nil {
		t.Fatalf("write req: %v", err)
	}
	n, err := io.Copy(io.Discard, st)
	if err != nil || n != totalBytes {
		t.Fatalf("stream read got %d bytes (want %d), err=%v", n, totalBytes, err)
	}
	if serr := <-srvDone; serr != nil {
		t.Fatalf("server write err: %v", serr)
	}
}
