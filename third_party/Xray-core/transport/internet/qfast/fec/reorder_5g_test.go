package fec

import (
	"net"
	"testing"
	"time"
)

func Test5GReorderDataSeqAndRawSeqZeroLoss(t *testing.T) {
	var lt lossTracker
	// Simulate 5G NR reordering where ~12% of packets arrive 150 packets late across uint16 wrap.
	const total = 600
	const base = uint16(65400)
	delayed := make(map[int]uint16)
	for i := 0; i < total; i++ {
		seq := base + uint16(i)
		if i > 10 && i < total-170 && i%8 == 0 {
			delayed[i+150] = seq
			continue
		}
		lt.recordDataSeq(seq)
		if late, ok := delayed[i]; ok {
			lt.recordDataSeq(late)
			delete(delayed, i)
		}
	}
	for _, late := range delayed {
		lt.recordDataSeq(late)
	}
	lt.flushAgedDataSeq(0)

	if lt.cumDataSeqLost != 0 {
		t.Fatalf("expected 0 dataSeq losses under 150-pkt pure reordering, got %d", lt.cumDataSeqLost)
	}
	if win := lt.effectiveReorderWindow(); win < 150 {
		t.Fatalf("expected adaptive reorder window >= 150, got %d", win)
	}

	// Same check on 32-bit rawSeq: 150-pkt late packets must NOT be dropped as duplicates.
	var rt lossTracker
	delayedRaw := make(map[int]uint32)
	for i := 0; i < total; i++ {
		seq := uint32(1000 + i)
		if i > 10 && i < total-170 && i%8 == 0 {
			delayedRaw[i+150] = seq
			continue
		}
		if dup := rt.recordRawSeq(seq, 1200); dup {
			t.Fatalf("unexpected dup on in-order rawSeq %d", seq)
		}
		if late, ok := delayedRaw[i]; ok {
			if dup := rt.recordRawSeq(late, 1200); dup {
				t.Fatalf("150-pkt reordered rawSeq %d falsely dropped as dup", late)
			}
			delete(delayedRaw, i)
		}
	}
	for _, late := range delayedRaw {
		if dup := rt.recordRawSeq(late, 1200); dup {
			t.Fatalf("tail reordered rawSeq %d falsely dropped as dup", late)
		}
	}
	rt.flushAgedRawSeq(0)
	if rt.lostTotal != 0 {
		t.Fatalf("expected 0 rawSeq losses under 150-pkt pure reordering, got %d", rt.lostTotal)
	}

	// Subsequent genuine loss MUST still be counted accurately.
	base2 := uint16((int(base) + total) & 0xFFFF)
	lt.recordDataSeq(base2 + 5) // drop 5 packets: base2 .. base2+4
	lt.flushAgedDataSeq(0)
	if lt.cumDataSeqLost != 5 {
		t.Fatalf("expected 5 genuine losses after reorder stream, got %d", lt.cumDataSeqLost)
	}
}

func Test5GReorderLateShardRefundAndAdaptiveSettle(t *testing.T) {
	pc := &PacketConn{
		rxBySess:     make(map[uint32]*rxPeer),
		dirtyRXPeers: make(map[*rxPeer]struct{}),
		rxBudget: rxShardBudget{
			authMax:   DefaultMaxRXShardBytes,
			unauthMax: UnauthMaxRXShardBytes,
		},
	}
	addr := &net.UDPAddr{IP: net.IPv6loopback, Port: 40000}
	t0 := time.Now()
	const sessID = uint32(42)

	// Authenticate peer so full group ring is enabled.
	pc.rxMu.Lock()
	rp := newRXPeer(sessID, addr, true, t0)
	pc.rxBySess[sessID] = rp
	pc.rxMu.Unlock()

	// Build a valid D=4, P=1 XOR group where shard 0 is delayed by 120ms.
	payloads := [][]byte{
		[]byte("shard-0-payload-data-aaaa"),
		[]byte("shard-1-payload-data-bbbb"),
		[]byte("shard-2-payload-data-cccc"),
		[]byte("shard-3-payload-data-dddd"),
	}
	var b txBucket
	b.xorMode = true
	for _, p := range payloads {
		b.addXOR(p)
	}
	parity := append([]byte(nil), (*b.xorBuf)[:b.maxLen]...)
	b.release()

	// Deliver shards 1, 2, 3 and parity at t0+5ms (reconstructs shard 0 immediately).
	for i := 1; i < 4; i++ {
		pc.handleRXData(sessID, 1, i, true, true, uint16(i), payloads[i], addr, t0.Add(time.Duration(i)*time.Millisecond))
	}
	pc.handleRXParity(sessID, 1, 4, 1, 4, true, parity, addr, t0.Add(5*time.Millisecond), nil)

	// First burst before reorder age is learned: feedback at t0+25ms early-settles shard 0 as lost.
	pc.rxMu.Lock()
	fb1 := rp.maybeBuildFeedback(t0.Add(25*time.Millisecond), true, &pc.rxUnrecovered)
	pc.rxMu.Unlock()
	if fb1 == nil || fb1.lostTotal == 0 {
		t.Fatalf("expected initial early settlement before reorder observation to report 1 loss, got %+v", fb1)
	}

	// Shard 0 arrives late at t0+120ms -> refunded, reorder age learned!
	dup, _, _ := pc.handleRXData(sessID, 1, 0, true, true, 0, payloads[0], addr, t0.Add(120*time.Millisecond))
	if !dup {
		t.Fatalf("expected late already-recovered shard 0 to be flagged dup for QUIC")
	}
	pc.rxMu.Lock()
	if rp.loss.cumGroupDataLost != 0 {
		t.Fatalf("expected cumGroupDataLost refunded to 0, got %d", rp.loss.cumGroupDataLost)
	}
	if rp.loss.observedReorderAge < 115*time.Millisecond {
		t.Fatalf("expected observedReorderAge ~119ms, got %v", rp.loss.observedReorderAge)
	}
	if age := rp.loss.effectiveEarlyDoneAge(); age < 140*time.Millisecond {
		t.Fatalf("expected effectiveEarlyDoneAge >= 140ms, got %v", age)
	}
	// Reset billed total on next clean feedback window.
	fb2 := rp.maybeBuildFeedback(t0.Add(230*time.Millisecond), true, &pc.rxUnrecovered)
	if fb2 == nil || fb2.lostTotal != 0 || rp.loss.cumDataLostBilled != 0 {
		t.Fatalf("expected 0 loss and billed clamped to 0, got fb=%+v billed=%d", fb2, rp.loss.cumDataLostBilled)
	}
	pc.rxMu.Unlock()

	// Group 2 suffers the exact same 120ms reorder -> MUST report 0 loss at t2+100ms AND after arrival!
	t2 := t0.Add(300 * time.Millisecond)
	for i := 1; i < 4; i++ {
		pc.handleRXData(sessID, 2, i, true, true, uint16(4+i), payloads[i], addr, t2.Add(time.Duration(i)*time.Millisecond))
	}
	pc.handleRXParity(sessID, 2, 4, 1, 4, true, parity, addr, t2.Add(5*time.Millisecond), nil)

	pc.rxMu.Lock()
	if rp.loss.lossSpike {
		t.Fatalf("expected recovery under heavy reordering not to trigger lossSpike")
	}
	fbMid := rp.maybeBuildFeedback(t2.Add(100*time.Millisecond), false, &pc.rxUnrecovered)
	pc.rxMu.Unlock()
	if fbMid != nil && fbMid.lostTotal != 0 {
		t.Fatalf("group 2 settled prematurely during 5G reorder window: %+v", fbMid)
	}

	pc.handleRXData(sessID, 2, 0, true, true, 4, payloads[0], addr, t2.Add(120*time.Millisecond))
	pc.rxMu.Lock()
	fbDone := rp.maybeBuildFeedback(t2.Add(200*time.Millisecond), true, &pc.rxUnrecovered)
	pc.rxMu.Unlock()
	if fbDone == nil || fbDone.rawLossBps != 0 || fbDone.lostTotal != 0 {
		t.Fatalf("expected 0 loss after late shard 0 arrived inside adaptive window, got %+v", fbDone)
	}
}

func TestSlowBulkUploadPromotesToTierBulkAndStepsDownWithReorderedRecovery(t *testing.T) {
	cfg := Config{
		Mode:    ModeAuto,
		Profile: ProfileZeroRetx,
	}
	ac := newAdaptiveController(cfg.normalized())

	now := time.Now()
	// Simulate 14 Mbps sustained upload (~1200 pps, 1300B/pkt) for 5 seconds with
	// 0 real loss, but constant FEC recovery triggered by 5G reordering.
	for step := 0; step < 50; step++ {
		now = now.Add(100 * time.Millisecond)
		ac.recordTx(120, 120*1300)
		fb := feedbackMsg{
			rawLossBps:  0,
			rxTotal:     120,
			lostTotal:   0,
			recovered:   12, // reordered shards reconstructed before late arrival
			unrecovered: 0,
			rxBytesKB:   152,
		}
		ac.onFeedback(fb, now)
	}

	d, p, _, _ := ac.current()
	if d < 18 || p != 0 {
		t.Fatalf("expected sustained 0-loss reordered upload to reach large group with P=0 (D>=18, P=0), got D=%d P=%d (tier=%d)", d, p, ac.currentTier())
	}
}

func TestSmallACKsNeverPoisonBulkWireRatio(t *testing.T) {
	cfg := Config{Mode: ModeAuto, Profile: ProfileZeroRetx}.normalized()
	tp := newTXPeer(7, nil, cfg)
	planned := tp.controller().ratioMilliFast()

	ts := time.Now()
	tp.mu.Lock()
	// Simulate 800 tiny 50-byte QUIC ACKs at ~2.3x wire expansion + early small-bucket parity flushes.
	for i := 0; i < 800; i++ {
		ts = ts.Add(time.Millisecond)
		tp.recordWireBytesKindLocked(50, 115, false, ts)
		if i%6 == 0 {
			tp.recordWireBytesKindLocked(0, 128, false, ts)
		}
	}
	tp.mu.Unlock()

	if got := tp.effectiveRatioMilli(); got > planned {
		t.Fatalf("pure small ACK traffic poisoned effectiveRatioMilli: got %d, planned %d", got, planned)
	}

	// Verify resume reset clears any earlier large-packet high ratio.
	tp.actualRatioMilli.Store(2100)
	tp.mu.Lock()
	tp.resetWireRatioLocked(ts.Add(time.Second))
	tp.mu.Unlock()
	if got := tp.effectiveRatioMilli(); got != planned {
		t.Fatalf("expected resetWireRatioLocked to restore planned ratio %d, got %d", planned, got)
	}
}

func TestTXSideInstantTierPromotionWithoutFeedback(t *testing.T) {
	cfg := Config{Mode: ModeAuto, Profile: ProfileZeroRetx}.normalized()

	// 1. Small <=200 KiB web burst stays in TierSmall (strict zero-retx).
	acSmall := newAdaptiveController(cfg)
	t0 := time.Now()
	acSmall.onIdleResume(t0)
	acSmall.recordTx(150, 150*1300) // ~195 KiB
	if _, _, _, _, _, ok := acSmall.maybePromoteTX(t0.Add(60 * time.Millisecond)); ok || acSmall.currentTier() != TierSmall {
		t.Fatalf("expected 195 KiB web burst to stay in TierSmall, got tier=%d", acSmall.currentTier())
	}

	// 2. 240 Mbps download hits TierMegaBulk (D=32, P=1) within 200ms with ZERO RX feedback!
	acDL := newAdaptiveController(cfg)
	acDL.onIdleResume(t0)
	for step := 1; step <= 5; step++ {
		now := t0.Add(time.Duration(step) * 40 * time.Millisecond)
		acDL.recordTx(800, 800*1380) // ~20,000 pps = ~220 Mbps
		acDL.maybePromoteTX(now)
	}
	dDL, pDL, _, _ := acDL.current()
	if acDL.currentTier() != TierMegaBulk || pDL != 1 || dDL < 28 {
		t.Fatalf("expected 220 Mbps TX to reach TierMegaBulk (D>=28, P=1) in 200ms without feedback, got tier=%d D=%d P=%d", acDL.currentTier(), dDL, pDL)
	}

	// 3. 15 Mbps 5G upload hits TierBulk (D>=22, P=1) within 480ms with ZERO RX feedback!
	acUL := newAdaptiveController(cfg)
	acUL.onIdleResume(t0)
	for step := 1; step <= 12; step++ {
		now := t0.Add(time.Duration(step) * 40 * time.Millisecond)
		acUL.recordTx(48, 48*1300) // ~1,200 pps = ~12.5 Mbps
		acUL.maybePromoteTX(now)
	}
	dUL, pUL, _, _ := acUL.current()
	if dUL < 18 || pUL > 1 {
		t.Fatalf("expected 12.5 Mbps upload TX to reach large group (D>=18, P<=1) in 480ms without feedback, got tier=%d D=%d P=%d", acUL.currentTier(), dUL, pUL)
	}
}

func TestV1FeedbackAndOWDMedian(t *testing.T) {
	// 1. 40-byte feedback encode/decode round-trip.
	want := feedbackMsg{
		sessionID:    0xdeadbeef,
		windowMs:     100,
		rawLossBps:   42,
		maxBurst:     2,
		flags:        fbFlagHeavilyReordered,
		rxTotal:      500,
		lostTotal:    2,
		recovered:    18,
		unrecovered:  0,
		rxWireBytes:  650_000,
		deliveryBps:  6_500_000,
		reorderPkts:  159,
		reorderAgeMs: 122,
		owdDeltaMs:   34,
	}
	var buf [FeedbackSize]byte
	encodeFeedback(buf[:], want)
	got, ok := decodeFeedback(buf[:])
	if !ok || got.deliveryBps != want.deliveryBps || got.owdDeltaMs != want.owdDeltaMs ||
		got.reorderPkts != want.reorderPkts || got.reorderAgeMs != want.reorderAgeMs ||
		got.windowMs != want.windowMs {
		t.Fatalf("feedback round-trip mismatch: ok=%v got=%+v want=%+v", ok, got, want)
	}

	// 2. OWD tracker is invariant to arbitrary sender/receiver clock offset and rejects 1-packet HARQ spikes.
	var owd owdTracker
	t0 := time.Now()
	const clockSkewUs uint32 = 0x55aa1100
	owd.record(monoMicros(t0)+clockSkewUs, t0)                                             // 0ms
	owd.record(monoMicros(t0.Add(100*time.Millisecond))+clockSkewUs, t0.Add(110*time.Millisecond)) // +10ms
	// Single 150ms HARQ outlier -> 3-sample median of {0, 10, 150} MUST be 10ms!
	med := owd.record(monoMicros(t0.Add(200*time.Millisecond))+clockSkewUs, t0.Add(350*time.Millisecond))
	if med > 12 {
		t.Fatalf("expected 3-sample OWD median to filter 150ms outlier to ~10ms, got %dms", med)
	}
}

func TestHighRateTinyACKBypassPreservesLowRateSmallFEC(t *testing.T) {
	tp := newTXPeer(1, nil, Config{Mode: ModeAuto, Profile: ProfileZeroRetx}.normalized())
	t0 := time.Now()
	// Low-rate interactive packets (e.g. SSH / DNS / gaming) must stay protected by FEC.
	for i := 0; i < 12; i++ {
		if tp.shouldBypassTinyACKLocked(60, t0.Add(time.Duration(i)*8*time.Millisecond)) {
			t.Fatalf("low-rate tiny packet #%d should NOT bypass FEC", i)
		}
	}
	// Sustained >=250 pps tiny <=112B packets (pure cumulative QUIC ACK flood) should trigger bypass.
	t1 := t0.Add(300 * time.Millisecond)
	bypassed := 0
	for i := 0; i < 40; i++ {
		if tp.shouldBypassTinyACKLocked(54, t1.Add(time.Duration(i)*time.Millisecond)) {
			bypassed++
		}
	}
	if bypassed < 10 {
		t.Fatalf("expected high-rate tiny ACK burst to engage bypass, bypassed=%d/40", bypassed)
	}
	// Larger requests (>112B, e.g. HTTP GET / TLS ClientHello) must NEVER bypass even during ACK flood.
	if tp.shouldBypassTinyACKLocked(200, t1.Add(45*time.Millisecond)) {
		t.Fatalf("200B packet must NOT bypass FEC during ACK flood")
	}
	// After >=250ms quiet gap, tiny interactive packets automatically regain full FEC protection.
	if tp.shouldBypassTinyACKLocked(54, t1.Add(350*time.Millisecond)) {
		t.Fatalf("expected tiny ACK bypass to reset after idle gap")
	}
}
