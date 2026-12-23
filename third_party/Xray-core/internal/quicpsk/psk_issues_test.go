package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/internal/handshake"
	"github.com/xtls/xray-core/internal/quicpsk/internal/protocol"
	"github.com/xtls/xray-core/internal/quicpsk/internal/utils"
	"github.com/xtls/xray-core/internal/quicpsk/internal/wire"
)

func TestIssue1_PSKSetHandshakeConfirmedForwardsToAEAD(t *testing.T) {
	cid, err := GeneratePSKConnID(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	peerParams := staticPSKPeerParams(cid, &Config{}, nil)
	cs := handshake.NewPSKCryptoSetup(
		[]byte("key-update-test"),
		cid,
		tls.TLS_AES_128_GCM_SHA256,
		protocol.PerspectiveClient,
		peerParams,
		utils.NewRTTStats(),
		utils.DefaultLogger,
		protocol.Version1,
	)
	sealer, err := cs.Get1RTTSealer()
	if err != nil {
		t.Fatal(err)
	}
	initPhase := sealer.KeyPhase()
	if initPhase != protocol.KeyPhaseZero {
		t.Fatalf("expected initial key phase KeyPhaseZero, got %v", initPhase)
	}
	// Confirm handshake and advance past the first-update threshold (100 packets).
	cs.SetHandshakeConfirmed()
	if err := cs.SetLargest1RTTAcked(0); err != nil {
		t.Fatal(err)
	}
	for pn := protocol.PacketNumber(0); pn < 150; pn++ {
		_ = sealer.Seal(nil, []byte("hello"), pn, []byte("ad"))
		_ = cs.SetLargest1RTTAcked(pn)
	}
	if sealer.KeyPhase() == initPhase {
		t.Fatalf("expected key phase to roll after SetHandshakeConfirmed + >100 packets (Issue #1)")
	}
}

func TestIssue2_StrictAntiAmplificationUnlocksOn1RTTAck(t *testing.T) {
	srvUDP := listenLocalUDP(t)
	cliUDP := listenLocalUDP(t)
	defer srvUDP.Close()
	defer cliUDP.Close()

	srvTr := &Transport{Conn: srvUDP}
	defer srvTr.Close()
	cliTr := &Transport{Conn: cliUDP}
	defer cliTr.Close()

	psk := []byte("strict-amp-test")
	ln, err := srvTr.ListenPSK(&PSKConfig{Key: psk, StrictAntiAmplification: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	const payloadSize = 1024 * 1024 // 1 MiB response to tiny 4-byte request
	want := bytes.Repeat([]byte{0x5A}, payloadSize)

	srvErr := make(chan error, 1)
	cliDone := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c, err := ln.Accept(ctx)
		if err != nil {
			srvErr <- err
			return
		}
		defer c.CloseWithError(0, "")
		st, err := c.AcceptStream(ctx)
		if err != nil {
			srvErr <- err
			return
		}
		var req [4]byte
		if _, err := io.ReadFull(st, req[:]); err != nil {
			srvErr <- err
			return
		}
		if _, err := st.Write(want); err != nil {
			srvErr <- err
			return
		}
		err = st.Close()
		srvErr <- err
		select {
		case <-cliDone:
		case <-ctx.Done():
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cc, err := cliTr.DialPSK(ctx, srvUDP.LocalAddr(), &PSKConfig{Key: psk}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.CloseWithError(0, "")
	st, err := cc.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("GET!")); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(st)
	close(cliDone)
	if err != nil {
		t.Fatalf("failed reading 1 MiB under strictAntiAmplification (Issue #2): %v", err)
	}
	if len(got) != payloadSize {
		t.Fatalf("got %d bytes, want %d", len(got), payloadSize)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server err: %v", err)
	}
}

func TestIssue3_SeenCIDCacheNoPrematureEviction(t *testing.T) {
	const win = 300 * time.Second
	cache := newSeenCIDCache(win, 1024)

	// Counterexample 1: future clock skew +300s (t=299 accepts cidSec=599 -> valid until 900).
	t299 := time.Unix(299, 0)
	cid599 := [PSKConnIDLen]byte{1: 0xAA}
	binary.BigEndian.PutUint32(cid599[:4], 599)
	dl599 := time.Unix(599, 0).Add(win + time.Second)
	if !cache.MarkIfAbsentUntil(cid599, t299, dl599) {
		t.Fatal("expected first insert to succeed")
	}
	// At t=600, old double-buffered cache evicted cid599 even though |600-599|=1s <= 300s!
	if !cache.Contains(cid599, time.Unix(600, 0)) {
		t.Fatal("cid599 evicted prematurely at t=600 (Issue #3 time counterexample)")
	}
	if !cache.Contains(cid599, time.Unix(899, 0)) {
		t.Fatal("cid599 evicted prematurely at t=899")
	}
	// At t=901, past acceptance deadline -> may now expire.
	if cache.Contains(cid599, time.Unix(901, 0)) {
		t.Fatal("cid599 should be expired at t=901")
	}

	// Counterexample 2: capacity full with unexpired entries must fail closed, NOT forget earliest!
	c2 := newSeenCIDCache(win, 1024)
	now := time.Unix(1000, 0)
	dl := now.Add(win)
	var first [PSKConnIDLen]byte
	for i := 0; i < 1024; i++ {
		var k [PSKConnIDLen]byte
		binary.BigEndian.PutUint32(k[4:8], uint32(i+1))
		if i == 0 {
			first = k
		}
		if !c2.MarkIfAbsentUntil(k, now, dl) {
			t.Fatalf("insert %d failed unexpectedly", i)
		}
	}
	if !c2.Contains(first, now) {
		t.Fatal("earliest unexpired CID forgotten on capacity boundary (Issue #3)")
	}
	var overflow [PSKConnIDLen]byte
	overflow[19] = 0xFF
	if c2.MarkIfAbsentUntil(overflow, now, dl) {
		t.Fatal("expected cache at max capacity of unexpired CIDs to fail closed")
	}
}

func TestIssue4_ValidatePSKTransportConfigRejectsSmallLimits(t *testing.T) {
	srvUDP := listenLocalUDP(t)
	defer srvUDP.Close()
	tr := &Transport{Conn: srvUDP}
	defer tr.Close()

	badConfigs := []*Config{
		{InitialStreamReceiveWindow: 65536},
		{MaxStreamReceiveWindow: 65536},
		{InitialConnectionReceiveWindow: 65536},
		{MaxConnectionReceiveWindow: 65536},
		{MaxIncomingStreams: 1},
		{MaxIncomingUniStreams: 1},
	}
	for i, bc := range badConfigs {
		if _, err := tr.ListenPSK(&PSKConfig{Key: []byte("k")}, bc); err == nil {
			t.Fatalf("case %d: expected ListenPSK to reject incompatible smaller limit", i)
		}
	}

	// Verify staticPSKPeerParams uses fixed constants even when local conf is larger.
	cid, _ := GeneratePSKConnID(time.Now())
	large := &Config{
		InitialStreamReceiveWindow:     32 * 1024 * 1024,
		InitialConnectionReceiveWindow: 64 * 1024 * 1024,
		MaxIncomingStreams:             4096,
		MaxDatagramFrameSize:           1120,
	}
	tp := staticPSKPeerParams(cid, large, nil)
	if tp.InitialMaxStreamDataBidiLocal != pskStaticStreamWindow ||
		tp.InitialMaxData != pskStaticConnWindow ||
		tp.MaxBidiStreamNum != pskStaticMaxBidi ||
		tp.MaxIdleTimeout != 0 ||
		tp.MaxDatagramFrameSize != protocol.ByteCount(wire.MaxDatagramSize) {
		t.Fatalf("staticPSKPeerParams leaked local config: %+v", tp)
	}
}

func TestIssue9_InitPNWindowCoversDroppedFirst32Packets(t *testing.T) {
	srvUDP := listenLocalUDP(t)
	rawCliUDP := listenLocalUDP(t)
	defer srvUDP.Close()
	defer rawCliUDP.Close()

	var sent atomic.Int64
	spy := &spyPacketConn{
		PacketConn: rawCliUDP,
		onWrite: func(p []byte, addr net.Addr) (bool, bool, time.Duration) {
			if sent.Add(1) <= 32 {
				return true, false, 0 // drop initial 32 QUIC packets!
			}
			return false, false, 0
		},
	}

	srvTr := &Transport{Conn: srvUDP}
	defer srvTr.Close()
	cliTr := &Transport{Conn: spy}
	defer cliTr.Close()

	psk := []byte("init-pn-window-256")
	ln, err := srvTr.ListenPSK(&PSKConfig{Key: psk}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan struct{}, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		defer c.CloseWithError(0, "")
		accepted <- struct{}{}
		<-ctx.Done()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cc, err := cliTr.DialPSK(ctx, srvUDP.LocalAddr(), &PSKConfig{Key: psk}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.CloseWithError(0, "")

	st, err := cc.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	// Blast >60 KiB (>50 packets) so PN >= 32 reaches server immediately after first 32 drop.
	_, _ = st.Write(bytes.Repeat([]byte("X"), 64*1024))

	select {
	case <-accepted:
	case <-time.After(4 * time.Second):
		t.Fatalf("server failed to accept connection after first 32 packets dropped (sent=%d, Issue #9)", sent.Load())
	}
}
