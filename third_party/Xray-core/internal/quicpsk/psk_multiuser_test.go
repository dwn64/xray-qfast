package quic

import (
	"bytes"
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/internal/protocol"
)

func TestPSKMultiUserKeyRingAndIdentity(t *testing.T) {
	srvUDP := listenLocalUDP(t)
	defer srvUDP.Close()

	var mu sync.RWMutex
	ring := []PSKIdentity{
		{ID: "alice", Key: []byte("alice-secret-psk-001")},
		{ID: "bob", Key: []byte("bob-secret-psk-002")},
	}
	qconf := &Config{
		InitialPacketSize: 1200,
		MaxIdleTimeout:    5 * time.Second,
	}

	srvTr := &Transport{Conn: srvUDP}
	defer srvTr.Close()
	ln, err := srvTr.ListenPSK(&PSKConfig{
		KeyRing: func() []PSKIdentity {
			mu.RLock()
			defer mu.RUnlock()
			return append([]PSKIdentity(nil), ring...)
		},
		CipherSuite: TLS_AEGIS_128L_SHA256,
	}, qconf)
	if err != nil {
		t.Fatalf("ListenPSK: %v", err)
	}
	defer ln.Close()

	// Echo server that prefixes every stream response with conn.PSKIdentity() + ":".
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func(c *Conn) {
				st, err := c.AcceptStream(context.Background())
				if err != nil {
					return
				}
				data, _ := io.ReadAll(st)
				_, _ = st.Write(append([]byte(c.PSKIdentity()+":"), data...))
				_ = st.Close()
			}(conn)
		}
	}()

	dialAndEcho := func(psk string, msg string) (string, error) {
		cliUDP := listenLocalUDP(t)
		defer cliUDP.Close()
		tr := &Transport{Conn: cliUDP}
		defer tr.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, err := tr.DialPSK(ctx, srvUDP.LocalAddr(), &PSKConfig{
			Key:         []byte(psk),
			CipherSuite: TLS_AEGIS_128L_SHA256,
		}, qconf)
		if err != nil {
			return "", err
		}
		defer conn.CloseWithError(0, "")

		st, err := conn.OpenStream()
		if err != nil {
			return "", err
		}
		if _, err := st.Write([]byte(msg)); err != nil {
			return "", err
		}
		if err := st.Close(); err != nil {
			return "", err
		}
		_ = st.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		got, err := io.ReadAll(st)
		return string(got), err
	}

	gotAlice, err := dialAndEcho("alice-secret-psk-001", "hello")
	if err != nil || gotAlice != "alice:hello" {
		t.Fatalf("alice echo: got %q err=%v", gotAlice, err)
	}
	gotBob, err := dialAndEcho("bob-secret-psk-002", "world")
	if err != nil || gotBob != "bob:world" {
		t.Fatalf("bob echo: got %q err=%v", gotBob, err)
	}

	// Wrong PSK must never be accepted and must NOT receive any reflected packet (stateless reset or otherwise).
	badUDP := listenLocalUDP(t)
	defer badUDP.Close()
	badSpy := &spyPacketConn{PacketConn: badUDP}
	badTr := &Transport{Conn: badSpy}
	defer badTr.Close()
	badConn, err := badTr.DialPSK(context.Background(), srvUDP.LocalAddr(), &PSKConfig{
		Key:         []byte("wrong-attacker-key"),
		CipherSuite: TLS_AEGIS_128L_SHA256,
	}, &Config{InitialPacketSize: 1200, MaxIdleTimeout: 500 * time.Millisecond})
	if err != nil {
		t.Fatalf("DialPSK bad: %v", err)
	}
	defer badConn.CloseWithError(0, "")
	if st, err := badConn.OpenStream(); err == nil {
		_, _ = st.Write([]byte("probe"))
		_ = st.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 32)
		if n, rerr := st.Read(buf); rerr == nil || n > 0 {
			t.Fatalf("wrong PSK unexpectedly received data: n=%d err=%v", n, rerr)
		}
	}
}

func TestPSKMultiUserPerUserStatelessReset(t *testing.T) {
	srvUDP := listenLocalUDP(t)
	defer srvUDP.Close()
	qconf := &Config{
		InitialPacketSize: 1200,
		MaxIdleTimeout:    5 * time.Second,
	}

	userKey := []byte("restart-user-key-999")
	srvTr := &Transport{Conn: srvUDP}
	defer srvTr.Close()
	ln, err := srvTr.ListenPSK(&PSKConfig{
		KeyRing: func() []PSKIdentity {
			return []PSKIdentity{{ID: "u1", Key: userKey}}
		},
		CipherSuite: TLS_AEGIS_128L_SHA256,
	}, qconf)
	if err != nil {
		t.Fatalf("ListenPSK: %v", err)
	}
	defer ln.Close()

	// Capture an authentic cold-start packet from u1, let it establish and close,
	// then replay the same CID packet from a raw socket: server recognizes u1's already-seen CID
	// and sends a stateless reset with u1's deterministic DerivePSKStatelessResetKey(userKey).
	cliRaw := listenLocalUDP(t)
	defer cliRaw.Close()
	cliSpy := &spyPacketConn{PacketConn: cliRaw}
	cliTr := &Transport{Conn: cliSpy}
	defer cliTr.Close()

	conn, err := cliTr.DialPSK(context.Background(), srvUDP.LocalAddr(), &PSKConfig{
		Key:         userKey,
		CipherSuite: TLS_AEGIS_128L_SHA256,
	}, qconf)
	if err != nil {
		t.Fatalf("DialPSK: %v", err)
	}
	st, err := conn.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	_, _ = st.Write([]byte("hi"))

	srvConn, err := ln.Accept(context.Background())
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if srvConn.PSKIdentity() != "u1" {
		t.Fatalf("expected identity u1, got %q", srvConn.PSKIdentity())
	}
	_ = srvConn.CloseWithError(0, "")
	_ = conn.CloseWithError(0, "")

	// Wait until the CID is removed from the handler map (closed connection retired),
	// or replay directly to a fresh server instance with stale timestamp?
	// Simpler: test with a fresh raw UDP socket sending a valid authenticated packet whose CID
	// has a stale timestamp (beyond ReplayWindow) — server decrypts with u1's key, sees staleTS,
	// and emits u1's per-user stateless reset token!
	cliSpy.mu.Lock()
	firstPkt := append([]byte(nil), cliSpy.firstPkt...)
	cliSpy.mu.Unlock()
	if len(firstPkt) < 1+PSKConnIDLen+20 {
		t.Fatalf("expected captured first packet, got %d bytes", len(firstPkt))
	}

	// Open a second server with DisableReplayTimestamp=false and ReplayWindow=5s, then mark CID as already seen
	// by replaying firstPkt to a server that already saw it after closing.
	// Wait a tiny moment and remove the closed handler from srvTr by deleting directly from packetHandlerMap:
	cid := protocol.ParseConnectionID(firstPkt[1 : 1+PSKConnIDLen])
	(*packetHandlerMap)(srvTr).Remove(cid)

	probeSock := listenLocalUDP(t)
	defer probeSock.Close()
	if _, err := probeSock.WriteTo(firstPkt, srvUDP.LocalAddr()); err != nil {
		t.Fatalf("replay write: %v", err)
	}
	_ = probeSock.SetReadDeadline(time.Now().Add(1 * time.Second))
	resp := make([]byte, 1500)
	n, _, err := probeSock.ReadFrom(resp)
	if err != nil {
		t.Fatalf("expected per-user stateless reset response, got err: %v", err)
	}
	if n < 21 {
		t.Fatalf("stateless reset too short: %d", n)
	}
	rk := DerivePSKStatelessResetKey(userKey)
	wantToken := newStatelessResetter(&rk).GetStatelessResetToken(cid)
	if !bytes.Equal(resp[n-16:n], wantToken[:]) {
		t.Fatalf("stateless reset token mismatch: got %x want %x", resp[n-16:n], wantToken[:])
	}
}
