package fec

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestIssue5_UnauthRXMemoryBounded(t *testing.T) {
	srvRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	cliRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		srvRaw.Close()
		t.Fatal(err)
	}
	defer cliRaw.Close()

	const unauthCap = 64 * 1024
	srv := Wrap(srvRaw, Config{
		Mode:               ModeAuto,
		IsServer:           true,
		UnauthRXShardBytes: unauthCap,
	})
	defer srv.Close()

	// Blast forged FEC frameData across 200 distinct random sessionIDs & groupIDs.
	pkt := make([]byte, HeaderSize+1000)
	for sid := uint32(1); sid <= 200; sid++ {
		for gid := uint32(1); gid <= 4; gid++ {
			encodeHeader(pkt, frameData, 0, 0, 0, 0, sid, gid)
			_, _ = cliRaw.WriteTo(pkt, srvRaw.LocalAddr())
		}
	}
	_ = srv.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 2048)
	for i := 0; i < 800; i++ {
		if _, _, rerr := srv.ReadFrom(buf); rerr != nil {
			break
		}
	}
	_, unauthUsed := srv.RXShardBytesUsed()
	if unauthUsed > unauthCap {
		t.Fatalf("unauthenticated RX shard memory exceeded cap (Issue #5): used=%d cap=%d", unauthUsed, unauthCap)
	}
}

func TestIssue6_UnrecoveredNotSwallowedAfter45msFeedback(t *testing.T) {
	t0 := time.Unix(1000, 0)
	var unrec atomic.Uint64
	budget := &rxShardBudget{authMax: DefaultMaxRXShardBytes, unauthMax: UnauthMaxRXShardBytes}
	rp := newRXPeer(42, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}, true, t0)

	// D=4, P=1 group: only data[0] and parity[4] arrive (3 missing data shards, unrecoverable).
	g := rp.getOrCreateGroup(1, t0, &unrec, budget)
	g.actualD = 4
	g.actualP = 1
	g.receivedMask = (1 << 0) | (1 << 4)
	g.deliveredMask = 1 << 0
	g.receivedCount = 2

	fb := rp.maybeBuildFeedback(t0.Add(100*time.Millisecond), false, &unrec)
	if fb == nil {
		t.Fatal("expected feedback at 100ms")
	}
	if fb.lostTotal != 3 || fb.unrecovered != 3 {
		t.Fatalf("expected lost=3 unrecovered=3 (Issue #6), got lost=%d unrecovered=%d", fb.lostTotal, fb.unrecovered)
	}
	if unrec.Load() != 3 {
		t.Fatalf("expected global unrec counter=3, got %d", unrec.Load())
	}
	// Evicting the group afterwards must NOT double-count unrecovered!
	rp.finalizeGroupLoss(g, &unrec)
	if unrec.Load() != 3 {
		t.Fatalf("double-counted unrecovered on finalize: got %d, want 3", unrec.Load())
	}
}

func TestIssue7_ClientWrapUsesDynamicRTTStatsProvider(t *testing.T) {
	raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	pc := Wrap(raw, Config{Mode: ModeAuto, Profile: ProfileZeroRetx})
	defer pc.Close()

	var called atomic.Int32
	pc.SetRTTStatsProvider(func() (time.Duration, time.Duration, time.Duration) {
		called.Add(1)
		return 200 * time.Millisecond, 50 * time.Millisecond, 1 * time.Millisecond
	})
	pc.handleFeedback(feedbackMsg{
		sessionID:   pc.localSessionID,
		rawLossBps:  1000, // 10%
		rxTotal:     90,
		lostTotal:   10,
		unrecovered: 4,
	}, time.Now().Add(time.Second))

	if called.Load() == 0 {
		t.Fatal("client SetRTTStatsProvider was never called (Issue #7: ncfg passed instead of pc.cfg)")
	}
}

func TestIssue8_ServerPerPeerIsolation(t *testing.T) {
	raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	pc := Wrap(raw, Config{Mode: ModeAuto, Profile: ProfileBalanced, IsServer: true})
	defer pc.Close()

	addrA := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20001}
	addrB := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20002}

	var lastPA, lastPB atomic.Int32
	lastPA.Store(-1)
	lastPB.Store(-1)
	pc.BindPeerHooks(addrA,
		func() (time.Duration, time.Duration, time.Duration) { return 20 * time.Millisecond, 20 * time.Millisecond, time.Millisecond },
		func(d, p int, _ time.Duration, _ uint64) { lastPA.Store(int32(p)) },
	)
	pc.BindPeerHooks(addrB,
		func() (time.Duration, time.Duration, time.Duration) { return 200 * time.Millisecond, 200 * time.Millisecond, time.Millisecond },
		func(d, p int, _ time.Duration, _ uint64) { lastPB.Store(int32(p)) },
	)

	tpA := pc.lookupOrCreateTXPeer(addrA)
	tpB := pc.lookupOrCreateTXPeer(addrB)
	t0 := time.Now().Add(3 * time.Second)
	// Peer B sees 10% real loss; Peer A stays 0%. Peer A's 20ms minRTT must NOT trigger congestion on Peer B!
	pc.handleFeedback(feedbackMsg{sessionID: tpB.sessionID, rawLossBps: 1000, rxTotal: 900, lostTotal: 100}, t0)
	pc.handleFeedback(feedbackMsg{sessionID: tpA.sessionID, rawLossBps: 0, rxTotal: 1000, lostTotal: 0}, t0)

	if lastPB.Load() <= 0 {
		t.Fatalf("Peer B parity suppressed by Peer A's 20ms minRTT or broadcast (Issue #8): P_B=%d", lastPB.Load())
	}
	if lastPA.Load() != 0 {
		t.Fatalf("Peer A parity polluted by Peer B (Issue #8): P_A=%d", lastPA.Load())
	}
	lbA, okA := pc.ConsumeFreshRawLossBpsFor(addrA)
	lbB, okB := pc.ConsumeFreshRawLossBpsFor(addrB)
	if !okA || !okB || lbA != 0 || lbB != 1000 {
		t.Fatalf("per-peer ConsumeFreshRawLossBpsFor cross-talk (Issue #8): A=(%d,%v) B=(%d,%v)", lbA, okA, lbB, okB)
	}
}

func TestIssue10_WholeGroupAndTailDropDetectedViaDataSeq(t *testing.T) {
	t0 := time.Unix(2000, 0)
	var unrec atomic.Uint64
	rp := newRXPeer(7, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5555}, true, t0)
	// Group 1 (D=6): seq 0,1,2 arrive; tail 3,4,5 + both parity vanish! Then group 2 seq 6,7,8 arrive.
	for _, seq := range []uint16{0, 1, 2, 6, 7, 8} {
		rp.loss.recordDataSeq(seq)
	}
	fb := rp.maybeBuildFeedback(t0.Add(150*time.Millisecond), false, &unrec)
	if fb == nil {
		t.Fatal("expected feedback")
	}
	if fb.lostTotal != 3 {
		t.Fatalf("expected 3 lost tail packets via dataSeq (Issue #10), got %d", fb.lostTotal)
	}
}

func TestIssue11_MaxOverheadStrictFloorAndEarlyFlushBudget(t *testing.T) {
	for d := 1; d <= MaxDataShards; d++ {
		for capPct := 1; capPct <= 100; capPct++ {
			mp := maxParityFor(d, capPct)
			if mp*100 > d*capPct {
				t.Fatalf("maxParityFor(%d, %d) = %d exceeds hard cap (Issue #11)", d, capPct, mp)
			}
		}
	}
	// Continuous actualD=1 early flushes under 50% cap must emit <= 50% parity overall.
	b := txBucket{groupID: 1}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}
	totalData, totalPar := 0, 0
	for i := 0; i < 40; i++ {
		b.plannedD = 4
		b.plannedP = 2
		b.addRS([]byte("hello-world-packet"))
		totalData++
		if dg, ok := b.detachLocked(1, addr, 0, true, 50, 0, false); ok {
			totalPar += dg.actualP
			dg.releaseShards()
		}
	}
	if totalPar*100 > totalData*50 {
		t.Fatalf("early-flush parity exceeded 50%% cap (Issue #11): parity=%d data=%d", totalPar, totalData)
	}
}

func TestIssue12_ActualWireRatioTracksShortFlushes(t *testing.T) {
	tp := newTXPeer(1, nil, Config{Mode: ModeFixed, DataShards: 8, ParityShards: 2, FirstPktDup: false}.normalized())
	t0 := time.Now()
	// Simulate 10 sparse 1200B packets each early-flushing 1x 1202B parity shard (2.02x actual vs 1.25x planned).
	for i := 0; i < 10; i++ {
		ts := t0.Add(time.Duration(i) * 20 * time.Millisecond)
		tp.mu.Lock()
		tp.recordWireBytesLocked(1200, uint64(HeaderSize+1200+HeaderSize+1202), ts)
		tp.mu.Unlock()
	}
	if got := tp.effectiveRatioMilli(); got < 1950 {
		t.Fatalf("expected actual ratio >= 1950 for sparse 1+1 flushes (Issue #12), got %d", got)
	}
}

func TestIssue19_PendingThrottledFeedbackDeliveredByTimer(t *testing.T) {
	srvRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	cliRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		srvRaw.Close()
		t.Fatal(err)
	}
	defer cliRaw.Close()

	srv := Wrap(srvRaw, Config{Mode: ModeAuto, IsServer: true})
	defer srv.Close()

	// Send D=4, P=1 group missing shard 0 so recovery triggers urgent feedback right at t~0 (throttled <20ms!).
	const sid uint32 = 0x12345678
	payload := bytes.Repeat([]byte("A"), 300)
	var par [2 + 300]byte
	binary.BigEndian.PutUint16(par[:2], uint16(len(payload)))
	copy(par[2:], payload)
	// XOR of 4 identical packets = 0; missing 1 -> XOR of 3 identical = payload, parity = 0.
	var zeroPar [2 + 300]byte

	pkt := make([]byte, HeaderSize+len(payload))
	for idx := uint8(1); idx < 4; idx++ {
		encodeHeader(pkt, frameData, 0, 0, 0, idx, sid, 1)
		copy(pkt[HeaderSize:], payload)
		_, _ = cliRaw.WriteTo(pkt, srvRaw.LocalAddr())
	}
	ppkt := make([]byte, HeaderSize+len(zeroPar))
	encodeHeader(ppkt, frameParity, 0, 4, 1, 4, sid, 1)
	copy(ppkt[HeaderSize:], zeroPar[:])
	_, _ = cliRaw.WriteTo(ppkt, srvRaw.LocalAddr())

	// Drain 3 originals + 1 recovered; then stop sending completely!
	buf := make([]byte, 2048)
	_ = srv.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	for i := 0; i < 4; i++ {
		if _, _, rerr := srv.ReadFrom(buf); rerr != nil {
			t.Fatalf("read %d failed: %v", i, rerr)
		}
	}
	// Timer in flushLoop MUST deliver the throttled urgent feedback without any new inbound packet!
	_ = cliRaw.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	n, _, rerr := cliRaw.ReadFrom(buf)
	if rerr != nil {
		t.Fatalf("expected timed feedback delivery after throttle window (Issue #19), got err=%v", rerr)
	}
	fb, ok := decodeFeedback(buf[:n])
	if !ok || fb.sessionID != sid || fb.recovered != 1 {
		t.Fatalf("unexpected feedback: ok=%v fb=%+v", ok, fb)
	}
}

func TestRunningXORModeAndGroupIDWrapAndRatchetRelease(t *testing.T) {
	// 1. 31-bit groupID wrap preserves smallBucketBit cleanly.
	if got := advanceGroupID(0x7FFFFFFF); got != 1 {
		t.Fatalf("large bucket wrap leaked into smallBucketBit: got %#x", got)
	}
	if got := advanceGroupID(smallBucketBit | 0x7FFFFFFF); got != (smallBucketBit | 1) {
		t.Fatalf("small bucket wrap lost smallBucketBit: got %#x", got)
	}

	// 2. Running XOR TX + RX recovery even when parity arrives BEFORE missing neighbor shard!
	var b txBucket
	b.groupID = 1
	b.plannedD = 8
	b.plannedP = 1
	b.xorMode = true
	inputs := make([][]byte, 8)
	for i := 0; i < 8; i++ {
		inputs[i] = bytes.Repeat([]byte{byte('a' + i)}, 100+i*13)
		b.addXOR(inputs[i])
	}
	dg, ok := b.detachLocked(9, nil, 0, false, 100, 0, false)
	if !ok || !dg.xorMode || dg.actualP != 1 {
		t.Fatalf("expected xorMode detached group, got ok=%v xor=%v p=%d", ok, dg.xorMode, dg.actualP)
	}
	parityBytes := append([]byte(nil), (*dg.xorBuf)[:dg.shardSize]...)
	dg.releaseShards()

	raw, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	rxConn := Wrap(raw, Config{Mode: ModeOff})
	defer rxConn.Close()
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7777}
	now := time.Now()
	// Deliver parity FIRST, drop inputs[3], deliver remaining 7 data shards!
	rxConn.handleRXParity(9, 1, 8, 1, 8, true, parityBytes, peer, now, nil)
	for i := 0; i < 8; i++ {
		if i == 3 {
			continue
		}
		rxConn.handleRXData(9, 1, i, true, false, 0, inputs[i], peer, now)
	}
	out := make([]byte, 2048)
	n, _, ok := rxConn.popQueuedPacket(out)
	if !ok || !bytes.Equal(out[:n], inputs[3]) {
		t.Fatalf("running XOR failed to recover shard 3 (ok=%v len=%d want=%d)", ok, n, len(inputs[3]))
	}

	// 3. One-way ratchet broken: zero-retx steps down from 12% spike under persistent 0.5% loss!
	ac := newAdaptiveController(Config{Mode: ModeAuto, Profile: ProfileZeroRetx}.normalized())
	t0 := time.Unix(5000, 0)
	ac.ewmaPPS = 4000
	ac.txBytesSinceIdle.Store(10 * 1024 * 1024)
	ac.ppsWindowStart = t0
	for i := 0; i < 4; i++ {
		ts := t0.Add(time.Duration(i) * 100 * time.Millisecond)
		ac.ppsWindowStart = ts
		ac.onFeedback(feedbackMsg{rawLossBps: 1200, rxTotal: 880, lostTotal: 120}, ts)
	}
	_, pSpike, _, _ := ac.current()
	if pSpike < 5 {
		t.Fatalf("expected spike parity >= 5, got %d", pSpike)
	}
	// Now sustain 0.5% loss (every window has lostTotal=1!) for 18s -> P MUST step down!
	for i := 1; i <= 90; i++ {
		ts := t0.Add(time.Duration(i) * 200 * time.Millisecond)
		ac.ppsWindowStart = ts
		ac.onFeedback(feedbackMsg{rawLossBps: 50, rxTotal: 199, lostTotal: 1, recovered: 1}, ts)
	}
	_, pAfter, _, _ := ac.current()
	if pAfter >= pSpike {
		t.Fatalf("one-way ratchet stayed stuck under 0.5%% persistent loss: spike=%d after=%d", pSpike, pAfter)
	}
}
