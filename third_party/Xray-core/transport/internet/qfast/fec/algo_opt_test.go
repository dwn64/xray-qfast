package fec

import (
	"bytes"
	"encoding/binary"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFeedbackOrderUpdatesCCBeforeFECSolve(t *testing.T) {
	raw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	pc := Wrap(raw, Config{Mode: ModeAuto, Profile: ProfileZeroRetx})
	defer func() { _ = pc.Close() }()

	var ccExcess atomic.Uint32 // float32 bits, starts at 0.0 (uncongested)
	pc.SetPeerQueueExcessFn(nil, func() float64 {
		return float64(math.Float32frombits(ccExcess.Load()))
	})
	pc.SetOnLinkFeedback(func(fb LinkFeedback) {
		if fb.OWDDeltaMs >= 200 {
			ccExcess.Store(math.Float32bits(0.95))
		}
	})

	// Sudden first congestion burst (220ms OWD + 18% tail drop): CC must update
	// QueueExcessFrac() to 0.95 BEFORE FEC solves, so ewmaPhysLoss is NOT poisoned.
	pc.handleFeedback(feedbackMsg{
		sessionID:  pc.localSessionID,
		rawLossBps: 1800,
		rxTotal:    820,
		lostTotal:  180,
		owdDeltaMs: 220,
	}, time.Now().Add(time.Second))

	snap := pc.clientTX.controller().snapshotState()
	if snap.PhysLossBps > 50 {
		t.Fatalf("stale CC queue excess poisoned ewmaPhysLoss on sudden congestion: got %d bps want <= 50", snap.PhysLossBps)
	}
}

func TestExternalQueueFloorNotBypassedByRaw180msOWD(t *testing.T) {
	ac := newAdaptiveController(Config{Mode: ModeAuto, Profile: ProfileZeroRetx}.normalized())
	// CC has already deducted a standing external shared queue so QueueExcessFrac() == 0.12
	// despite raw OWD = 210ms. FEC must trust CC and continue learning 6% physical loss!
	ac.setQueueExcessFn(func() float64 { return 0.12 })
	now := time.Now()
	for i := range 6 {
		ac.onFeedback(feedbackMsg{
			rawLossBps: 600,
			rxTotal:    940,
			lostTotal:  60,
			lossRuns:   30,
			owdDeltaMs: 210,
		}, now.Add(time.Duration(i+1)*100*time.Millisecond))
	}
	snap := ac.snapshotState()
	if snap.PhysLossBps < 450 {
		t.Fatalf("raw 180ms OWD cutoff bypassed CC external queue floor: physLossBps=%d want >= 450", snap.PhysLossBps)
	}
}

func TestMarkovMLELossRunsUnbiasedAcrossHighPPS(t *testing.T) {
	// 1. Feedback v2 wire round-trip preserves lossRuns in bytes [34:36].
	want := feedbackMsg{
		sessionID: 0x12345678, windowMs: 100, rawLossBps: 400, maxBurst: 7,
		rxTotal: 960, lostTotal: 40, lossRuns: 20, owdDeltaMs: 12,
	}
	var wire [FeedbackSize]byte
	encodeFeedback(wire[:], want)
	got, ok := decodeFeedback(wire[:])
	if !ok || got.lossRuns != want.lossRuns {
		t.Fatalf("feedback lossRuns round-trip mismatch: ok=%v got=%d want=%d", ok, got.lossRuns, want.lossRuns)
	}

	// 2. High-PPS stream (1000 pkts/100ms, 4% loss, true meanBurst = 40/20 = 2.0, extreme maxBurst = 7):
	//    Exact Markov MLE must converge near 2.0 instead of inflating to 4.5+ via extreme maxBurst.
	acMLE := newAdaptiveController(Config{Mode: ModeAuto, Profile: ProfileZeroRetx}.normalized())
	acLegacy := newAdaptiveController(Config{Mode: ModeAuto, Profile: ProfileZeroRetx}.normalized())
	now := time.Now()
	for i := range 25 {
		ts := now.Add(time.Duration(i+1) * 100 * time.Millisecond)
		acMLE.onFeedback(feedbackMsg{rawLossBps: 400, maxBurst: 7, rxTotal: 960, lostTotal: 40, lossRuns: 20}, ts)
		acLegacy.onFeedback(feedbackMsg{rawLossBps: 400, maxBurst: 7, rxTotal: 960, lostTotal: 40, lossRuns: 0}, ts)
	}
	mleBurst := acMLE.snapshotState().BurstLenX100
	legBurst := acLegacy.snapshotState().BurstLenX100
	if mleBurst < 185 || mleBurst > 215 {
		t.Fatalf("expected MLE meanBurst near 200 (2.00x), got %d", mleBurst)
	}
	if legBurst <= mleBurst+150 {
		t.Fatalf("expected legacy maxBurst estimator to overestimate relative to MLE: legacy=%d mle=%d", legBurst, mleBurst)
	}

	// 3. Receiver lossTracker counts exact lossRuns across countMissingMask & seqWindow.
	lost, maxRun, runs := countMissingMask(0b1111_0001_1001, 12) // missing bits: 1,2 (run=2) and 5,6,7 (run=3)
	if lost != 5 || maxRun != 3 || runs != 2 {
		t.Fatalf("countMissingMask mismatch: lost=%d maxRun=%d runs=%d want (5,3,2)", lost, maxRun, runs)
	}
}

func TestSolveDynamicDP2DJointZeroAllocAndQuality(t *testing.T) {
	in := dynamicFECInput{
		bias:             TendencyBiasZeroRetx,
		ewmaPPS:          600,
		txBytesSinceIdle: 2 << 20,
		srtt:             120 * time.Millisecond,
		ewmaPhysLoss:     0.03,
		meanBurst:        1.2,
	}
	dJoint, pJoint, erJoint := solveDynamicDP(in)
	if dJoint < 4 || dJoint > MaxDataShards || pJoint < 1 || erJoint >= 0.03 {
		t.Fatalf("invalid 2D joint DP solution: D=%d P=%d er=%v", dJoint, pJoint, erJoint)
	}
	// Joint 2D solver must still do 0 heap allocations per call.
	allocs := testing.AllocsPerRun(50, func() {
		solveDynamicDP(in)
	})
	if allocs != 0 {
		t.Fatalf("solveDynamicDP allocated %.2f allocs/op, want 0", allocs)
	}
}

func TestBlockInterleavingSpreadsBurstLossAndRecovers(t *testing.T) {
	if il := computeInterleaveDepth(ModeAuto, 16, 2, 2.2, 4000, 120*time.Millisecond); il != 2 {
		t.Fatalf("expected interleave=2 for burst=2.2 @ 4000pps, got %d", il)
	}
	if il := computeInterleaveDepth(ModeAuto, 16, 2, 3.2, 8000, 120*time.Millisecond); il != 4 {
		t.Fatalf("expected interleave=4 for burst=3.2 @ 8000pps, got %d", il)
	}
	if il := computeInterleaveDepth(ModeFixed, 16, 2, 3.2, 8000, 120*time.Millisecond); il != 1 {
		t.Fatalf("ModeFixed must stay non-interleaved (1), got %d", il)
	}

	// End-to-end: D=8, P=2 with interleave=2 -> dropping a 4-packet contiguous burst (seq 3..6)
	// drops only 2 packets from group A and 2 packets from group B, recovering 100%!
	a, b := udpPair(t)
	defer func() { _ = a.Close(); _ = b.Close() }()

	lossy := &lossyPacketConn{
		PacketConn: a,
		dropFn: func(_ []byte, seq int) bool {
			return seq >= 3 && seq <= 6 // 4-packet burst > P=2!
		},
	}
	tx := Wrap(lossy, Config{Mode: ModeAuto, Profile: ProfileZeroRetx, FlushInterval: 10 * time.Millisecond, FirstPktDup: false})
	defer func() { _ = tx.Close() }()
	rx := Wrap(b, Config{Mode: ModeAuto, IsServer: true})
	defer func() { _ = rx.Close() }()

	// Mark large bucket already active so packet 0 does not trigger onIdleResume() reset,
	// and pin controller state to D=8, P=2, interleave=2.
	tx.clientTX.mu.Lock()
	tx.clientTX.lastLargeActive = time.Now()
	tx.clientTX.mu.Unlock()
	ctrl := tx.clientTX.controller()
	ctrl.mu.Lock()
	ctrl.d, ctrl.p, ctrl.smallP = 8, 2, 2
	ctrl.interleaveAtom.Store(2)
	ctrl.storePackedLocked()
	ctrl.mu.Unlock()

	const total = 16 // fills two interleaved D=8 groups
	const segSz = 900
	expected := make(map[int][]byte, total)
	for i := range total {
		pkt := makeQUICLike(i+1, segSz)
		expected[i+1] = pkt
		if _, err := tx.WriteTo(pkt, b.LocalAddr()); err != nil {
			t.Fatalf("WriteTo %d: %v", i, err)
		}
	}

	_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	got := make(map[int][]byte, total)
	for len(got) < total {
		n, _, err := rx.ReadFrom(buf)
		if err != nil {
			t.Fatalf("interleaved burst recovery failed (%d/%d): %v", len(got), total, err)
		}
		id := int(binary.BigEndian.Uint32(buf[1:5]))
		got[id] = append([]byte(nil), buf[:n]...)
	}
	for id, want := range expected {
		if !bytes.Equal(got[id], want) {
			t.Fatalf("pkt %d mismatch after interleaved burst recovery", id)
		}
	}
	if rec := rx.Stats().RxRecovered; rec != 4 {
		t.Fatalf("expected 4 burst-lost packets recovered via interleaving, got %d", rec)
	}
}

func TestThreeTierSizeBucketingPreventsPaddingBloat(t *testing.T) {
	a, b := udpPair(t)
	defer func() { _ = a.Close(); _ = b.Close() }()

	lossy := &lossyPacketConn{PacketConn: a}
	tx := Wrap(lossy, Config{Mode: ModeAuto, Profile: ProfileZeroRetx, FlushInterval: 8 * time.Millisecond, FirstPktDup: false})
	defer func() { _ = tx.Close() }()

	// Send 3 medium packets (320B) and 1 large packet (1200B); medium bucket parity must be
	// compact (~HeaderSize+2+320 = 334B) instead of inflated to 1214B!
	for i := range 3 {
		if _, err := tx.WriteTo(makeQUICLike(i+1, 320), b.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.WriteTo(makeQUICLike(99, 1200), b.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)

	lossy.mu.Lock()
	sizes := append([]int(nil), lossy.sizes...)
	lossy.mu.Unlock()
	foundCompactMediumParity := false
	for _, sz := range sizes {
		if sz == HeaderSize+2+320 {
			foundCompactMediumParity = true
		}
	}
	if !foundCompactMediumParity {
		t.Fatalf("expected compact medium-bucket parity (%d bytes), saw sizes %v", HeaderSize+2+320, sizes)
	}
}

func TestUnsettledRingOffAndConcurrentRXPeers(t *testing.T) {
	now := time.Now()
	rp := newRXPeer(55, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5500}, true, now)
	// Populate 100 old settled groups and 3 active unsettled tail groups.
	for i := range 100 {
		g := rp.getOrCreateGroup(uint32(i+1), now.Add(time.Duration(i)*time.Millisecond), nil, nil)
		g.actualD, g.actualP, g.done, g.lossAccounted = 4, 1, true, true
	}
	for i := range 3 {
		g := rp.getOrCreateGroup(uint32(101+i), now.Add(200*time.Millisecond), nil, nil)
		g.actualD, g.actualP = 4, 1
	}
	_ = rp.nextUnsettledDue(now.Add(210 * time.Millisecond))
	if rp.unsettledOff != 100 {
		t.Fatalf("expected unsettledOff to advance past 100 settled groups, got %d", rp.unsettledOff)
	}

	// Concurrent RS parity handling, auth promotion, and dirty feedback flush under -race.
	srvRaw := listenUDP(t)
	defer func() { _ = srvRaw.Close() }()
	pc := Wrap(srvRaw, Config{Mode: ModeAuto, IsServer: true})
	defer func() { _ = pc.Close() }()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 50 {
			addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 42000 + i%10}
			pc.handleRXData(uint32(100+i%10), uint32(1+i/10), 0, false, true, uint16(i), bytes.Repeat([]byte("D"), 300), addr, time.Now())
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 50 {
			addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 42000 + i%10}
			pc.MarkPeerAuthenticated(addr)
			pc.signalFlush()
		}
	}()
	wg.Wait()
}
