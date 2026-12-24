package quic

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/internal/protocol"
)

// TestPSKMultiUserIdleTimeoutKeyPhaseOneAndKeepAlivePingReset verifies that:
//  1. Client keepalive PING short-header packets are padded to >= MinStatelessResetSize+1 (43 bytes)
//     so they can trigger RFC 9000 §10.3.3 Stateless Resets.
//  2. On a multi-user KeyRing server whose session timed out while the client slept/paused
//     after rolling to KeyPhaseOne, the server immediately sends the user's Stateless Reset
//     in response to the keepalive PING (and the client tears down with StatelessResetError
//     instead of stalling for its full 30s MaxIdleTimeout).
func TestPSKMultiUserIdleTimeoutKeyPhaseOneAndKeepAlivePingReset(t *testing.T) {
	srvUDP := listenLocalUDP(t)
	defer srvUDP.Close()

	aliceKey := []byte("alice-doze-reset-key-001")
	bobKey := []byte("bob-doze-reset-key-002")
	keyRing := func() []PSKIdentity {
		return []PSKIdentity{
			{ID: "alice", Key: aliceKey},
			{ID: "bob", Key: bobKey},
		}
	}

	srvTr := &Transport{Conn: srvUDP}
	defer srvTr.Close()
	ln, err := srvTr.ListenPSK(&PSKConfig{
		KeyRing:     keyRing,
		CipherSuite: TLS_AEGIS_128L_SHA256,
	}, &Config{
		InitialPacketSize: 1200,
		MaxIdleTimeout:    350 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ListenPSK: %v", err)
	}
	defer ln.Close()

	srvConnClosed := make(chan struct{}, 1)
	go func() {
		sc, aerr := ln.Accept(context.Background())
		if aerr != nil {
			return
		}
		go func() {
			<-sc.Context().Done()
			select {
			case srvConnClosed <- struct{}{}:
			default:
			}
		}()
		st, serr := sc.AcceptStream(sc.Context())
		if serr != nil {
			return
		}
		buf := make([]byte, 16)
		n, _ := st.Read(buf)
		if n > 0 {
			_, _ = st.Write(buf[:n])
		}
		_ = st.Close()
	}()

	cliRaw := listenLocalUDP(t)
	defer cliRaw.Close()
	var dropClientWrites atomic.Bool
	var sizeMu sync.Mutex
	var postWakeSizes []int
	var recordPostWake atomic.Bool
	cliSpy := &spyPacketConn{
		PacketConn: cliRaw,
		onWrite: func(p []byte, _ net.Addr) (bool, bool, time.Duration) {
			if dropClientWrites.Load() {
				return true, false, 0
			}
			if recordPostWake.Load() {
				sizeMu.Lock()
				postWakeSizes = append(postWakeSizes, len(p))
				sizeMu.Unlock()
			}
			return false, false, 0
		},
	}
	cliTr := &Transport{Conn: cliSpy}
	defer cliTr.Close()

	cc, err := cliTr.DialPSK(context.Background(), srvUDP.LocalAddr(), &PSKConfig{
		Key:         aliceKey,
		CipherSuite: TLS_AEGIS_128L_SHA256,
	}, &Config{
		InitialPacketSize: 1200,
		MaxIdleTimeout:    30 * time.Second,
		KeepAlivePeriod:   150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("DialPSK: %v", err)
	}
	defer cc.CloseWithError(0, "")

	// Step 1: Exchange a stream echo so client receives >=1 server packet and rolls to KeyPhaseOne.
	st, err := cc.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if _, err := st.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_ = st.Close()
	reply, err := io.ReadAll(st)
	if err != nil || string(reply) != "hello" {
		t.Fatalf("echo failed: reply=%q err=%v", reply, err)
	}

	// Step 2: Simulate Android Doze / network blackhole while server hits MaxIdleTimeout (350ms).
	dropClientWrites.Store(true)
	select {
	case <-srvConnClosed:
	case <-time.After(3 * time.Second):
		t.Fatal("server connection did not idle-timeout in time")
	}
	// Give the closed server connection a brief moment to retire from packetHandlerMap.
	time.Sleep(50 * time.Millisecond)

	// Step 3: Wake up. Only the client's keepalive PING (under KeyPhaseOne!) is needed to
	// trigger the server's O(1) per-user Stateless Reset — no new stream required!
	recordPostWake.Store(true)
	dropClientWrites.Store(false)

	select {
	case <-cc.Context().Done():
		cause := context.Cause(cc.Context())
		var resetErr *StatelessResetError
		if !errors.As(cause, &resetErr) {
			t.Fatalf("expected StatelessResetError after idle timeout + KeyPhaseOne PING, got %T: %v", cause, cause)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client did not close promptly via Stateless Reset on keepalive PING after KeyPhaseOne")
	}

	sizeMu.Lock()
	sizes := append([]int(nil), postWakeSizes...)
	sizeMu.Unlock()
	if len(sizes) == 0 {
		t.Fatal("expected at least one post-wake client packet")
	}
	for _, sz := range sizes {
		if sz <= protocol.MinStatelessResetSize {
			t.Fatalf("post-wake keepalive/ack-eliciting packet too short for Stateless Reset: got %d bytes, want > %d", sz, protocol.MinStatelessResetSize)
		}
	}
}

// TestPSKMultiUserServerRestartKeyPhaseOneStatelessReset verifies that after a full
// multi-user server restart (empty in-memory resetTokens cache), a stale client that has
// already rotated to KeyPhaseOne still receives an authenticated per-user Stateless Reset
// via Phase-1 AEAD probing, while unauthenticated packets receive zero reflection.
func TestPSKMultiUserServerRestartKeyPhaseOneStatelessReset(t *testing.T) {
	srvUDP := listenLocalUDP(t)
	srvAddr := srvUDP.LocalAddr().(*net.UDPAddr)

	aliceKey := []byte("alice-restart-phase1-key")
	bobKey := []byte("bob-restart-phase1-key")
	keyRing := func() []PSKIdentity {
		return []PSKIdentity{
			{ID: "alice", Key: aliceKey},
			{ID: "bob", Key: bobKey},
		}
	}

	srvTr1 := &Transport{Conn: srvUDP}
	ln1, err := srvTr1.ListenPSK(&PSKConfig{
		KeyRing:     keyRing,
		CipherSuite: TLS_AEGIS_128L_SHA256,
	}, &Config{InitialPacketSize: 1200, MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("ListenPSK 1: %v", err)
	}

	cliUDP := listenLocalUDP(t)
	defer cliUDP.Close()
	cliTr := &Transport{Conn: cliUDP}
	defer cliTr.Close()

	cc, err := cliTr.DialPSK(context.Background(), srvAddr, &PSKConfig{
		Key:         aliceKey,
		CipherSuite: TLS_AEGIS_128L_SHA256,
	}, &Config{InitialPacketSize: 1200, MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("DialPSK: %v", err)
	}
	defer cc.CloseWithError(0, "")

	st1, err := cc.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	_, _ = st1.Write([]byte("before-restart"))
	_ = st1.Close()

	sc1, err := ln1.Accept(context.Background())
	if err != nil {
		t.Fatalf("Accept 1: %v", err)
	}
	sst1, err := sc1.AcceptStream(context.Background())
	if err != nil {
		t.Fatalf("AcceptStream 1: %v", err)
	}
	_, _ = io.ReadAll(sst1)
	_, _ = sst1.Write([]byte("pong"))
	_ = sst1.Close()
	if got, rerr := io.ReadAll(st1); rerr != nil || string(got) != "pong" {
		t.Fatalf("initial echo failed: got=%q err=%v", got, rerr)
	}

	// Abruptly restart the multi-user server on the exact same UDP port (no CONNECTION_CLOSE, empty resetTokens).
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
	ln2, err := srvTr2.ListenPSK(&PSKConfig{
		KeyRing:     keyRing,
		CipherSuite: TLS_AEGIS_128L_SHA256,
	}, &Config{InitialPacketSize: 1200, MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("ListenPSK 2: %v", err)
	}
	defer ln2.Close()

	// Ensure restarted server never accepts a zombie connection from KeyPhaseOne packets.
	var acceptedZombie atomic.Bool
	go func() {
		if sc2, aerr := ln2.Accept(context.Background()); aerr == nil {
			acceptedZombie.Store(true)
			_ = sc2.CloseWithError(0, "")
		}
	}()

	// Send a KeyPhaseOne stream request on the stale client connection.
	st2, err := cc.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream 2: %v", err)
	}
	_, _ = st2.Write([]byte("after-restart-phase1-payload"))

	select {
	case <-cc.Context().Done():
		cause := context.Cause(cc.Context())
		var resetErr *StatelessResetError
		if !errors.As(cause, &resetErr) {
			t.Fatalf("expected StatelessResetError after multi-user server restart, got %T: %v", cause, cause)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stale KeyPhaseOne client did not receive per-user Stateless Reset after server restart")
	}

	if acceptedZombie.Load() {
		t.Fatal("restarted multi-user server unexpectedly accepted a zombie KeyPhaseOne connection")
	}

	// Verify unauthenticated attacker packet gets zero reflection on the restarted server.
	attacker := listenLocalUDP(t)
	defer attacker.Close()
	fake := make([]byte, 80)
	fake[0] = 0x44 // short header with KeyPhaseOne bit set
	if _, err := attacker.WriteTo(fake, srvAddr); err != nil {
		t.Fatalf("attacker write: %v", err)
	}
	_ = attacker.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var resp [128]byte
	if n, _, rerr := attacker.ReadFrom(resp[:]); rerr == nil || n > 0 {
		t.Fatalf("unauthenticated packet received reflection: n=%d err=%v", n, rerr)
	}
}

// TestPSKClientWallClockStaleIdleTimeout verifies that when CLOCK_MONOTONIC freezes
// during OS suspend / Android Doze while wall-clock time advances past MaxIdleTimeout,
// the PSK client tears down the stale connection immediately on wake with IdleTimeoutError
// rather than resetting idleTimeoutStartTime for another full idle window. Also verifies
// that a backwards wall-clock (NTP) jump does not kill a healthy connection.
func TestPSKClientWallClockStaleIdleTimeout(t *testing.T) {
	srvUDP := listenLocalUDP(t)
	defer srvUDP.Close()
	psk := &PSKConfig{
		Key:         []byte("wall-clock-doze-psk"),
		CipherSuite: TLS_AEGIS_128L_SHA256,
	}

	srvTr := &Transport{Conn: srvUDP}
	defer srvTr.Close()
	ln, err := srvTr.ListenPSK(psk, &Config{InitialPacketSize: 1200, MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("ListenPSK: %v", err)
	}
	defer ln.Close()

	go func() {
		sc, aerr := ln.Accept(context.Background())
		if aerr != nil {
			return
		}
		for {
			st, serr := sc.AcceptStream(sc.Context())
			if serr != nil {
				return
			}
			go func(s *Stream) {
				data, _ := io.ReadAll(s)
				_, _ = s.Write(data)
				_ = s.Close()
			}(st)
		}
	}()

	cliRaw := listenLocalUDP(t)
	defer cliRaw.Close()
	var dropWrites atomic.Bool
	cliSpy := &spyPacketConn{
		PacketConn: cliRaw,
		onWrite: func(_ []byte, _ net.Addr) (bool, bool, time.Duration) {
			return dropWrites.Load(), false, 0
		},
	}
	cliTr := &Transport{Conn: cliSpy}
	defer cliTr.Close()

	cc, err := cliTr.DialPSK(context.Background(), srvUDP.LocalAddr(), psk, &Config{
		InitialPacketSize: 1200,
		MaxIdleTimeout:    5 * time.Second,
		KeepAlivePeriod:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialPSK: %v", err)
	}
	defer cc.CloseWithError(0, "")

	// Warm up with an echo so lastRecvWallUnixNano is populated.
	st1, err := cc.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream 1: %v", err)
	}
	_, _ = st1.Write([]byte("warm"))
	_ = st1.Close()
	if got, rerr := io.ReadAll(st1); rerr != nil || string(got) != "warm" {
		t.Fatalf("warm echo failed: got=%q err=%v", got, rerr)
	}

	// Simulate an NTP backwards clock step (lastRecv appears in the future): must stay alive!
	cc.lastRecvWallUnixNano.Store(time.Now().Add(15 * time.Second).UnixNano())
	st2, err := cc.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream 2 after backwards clock step: %v", err)
	}
	_, _ = st2.Write([]byte("ntp-back"))
	_ = st2.Close()
	if got, rerr := io.ReadAll(st2); rerr != nil || string(got) != "ntp-back" {
		t.Fatalf("echo after backwards clock step failed: got=%q err=%v", got, rerr)
	}

	// Now simulate Android Doze: monotonic clock barely moved, no server packets arrive,
	// while wall clock jumped +6s (> MaxIdleTimeout=5s).
	dropWrites.Store(true)
	cc.lastRecvWallUnixNano.Store(time.Now().Add(-6 * time.Second).UnixNano())

	// Waking the client by opening a stream and writing must destroy cc immediately (< 500ms),
	// NOT stall for another 5s idle window.
	st3, err := cc.OpenStream()
	if err == nil {
		_, _ = st3.Write([]byte("wake-probe"))
	}
	select {
	case <-cc.Context().Done():
		cause := context.Cause(cc.Context())
		var idleErr *IdleTimeoutError
		if !errors.As(cause, &idleErr) {
			t.Fatalf("expected IdleTimeoutError on wall-clock stale wake, got %T: %v", cause, cause)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("stale PSK client conn did not tear down immediately when wall clock exceeded MaxIdleTimeout")
	}
}
