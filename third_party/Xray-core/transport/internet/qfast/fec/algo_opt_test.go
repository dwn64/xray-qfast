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

func TestUrgent20msFeedbackPreservesRollingDeliveryBps(t *testing.T) {
	now := time.Now()
	rp := newRXPeer(77, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7700}, true, now)
	// Simulate 10 MB/s arrival stream punctured by unrecovered loss every 22ms (triggering
	// urgent feedbacks whose individual 22ms window is shorter than the 35ms single-window floor).
	var lastDeliv uint64
	for step := 1; step <= 6; step++ {
		for p := range 10 {
			ts := now.Add(time.Duration((step-1)*22+p*2) * time.Millisecond)
			rp.loss.recordWireArrival(1200, ts)
			rp.loss.rxTotal++
		}
		rp.loss.unrecovered = 1
		rp.loss.lostTotal = 1
		fbAt := now.Add(time.Duration(step*22) * time.Millisecond)
		fb := rp.maybeBuildFeedback(fbAt, false, nil)
		if fb == nil {
			t.Fatalf("step %d: expected urgent feedback at 22ms interval", step)
		}
		lastDeliv = fb.deliveryBps
	}
	if lastDeliv < 400_000 || lastDeliv > 750_000 {
		t.Fatalf("expected rolling urgent deliveryBps near ~545 KB/s (12KB/22ms), got %d", lastDeliv)
	}
}

func TestInterleavedBurstPreservesWireOrderLossRuns(t *testing.T) {
	now := time.Now()
	rp := newRXPeer(88, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8800}, true, now)
	// Simulate 4-way block interleaving: wire dataSeq 0..9 transmitted, with a single contiguous
	// 4-packet wire burst (dataSeq 4..7) lost, followed by arrivals up to dataSeq 60 to flush window.
	for seq := uint16(0); seq < 60; seq++ {
		if seq >= 4 && seq <= 7 {
			continue
		}
		rp.loss.recordDataSeq(seq)
		rp.loss.recordWireArrival(1200, now.Add(time.Duration(seq)*time.Millisecond))
	}
	// Meanwhile, 4 separate interleaved groups each report 1 missing shard (4 per-group runs).
	for gid := uint32(1); gid <= 4; gid++ {
		g := rp.getOrCreateGroup(gid, now, nil, nil)
		g.actualD, g.actualP = 8, 2
		g.receivedMask = 0b11_1111_1110 // shard 0 missing -> 1 group run each -> rp.loss.lossRuns = 4
		g.deliveredMask = 0b1111_1111
		g.receivedCount = 9
		g.done = true
	}
	fb := rp.maybeBuildFeedback(now.Add(120*time.Millisecond), true, nil)
	if fb == nil {
		t.Fatal("expected feedback")
	}
	if fb.lostTotal != 4 || fb.lossRuns != 1 {
		t.Fatalf("interleaved 4-pkt wire burst corrupted lossRuns: lost=%d runs=%d (want 4, 1)", fb.lostTotal, fb.lossRuns)
	}
}

func TestJointInterleavingDPReducesBurstParityOverheadZeroAlloc(t *testing.T) {
	base := dynamicFECInput{
		bias:             TendencyBiasZeroRetx,
		ewmaPPS:          6000,
		txBytesSinceIdle: 4 << 20,
		srtt:             120 * time.Millisecond,
		ewmaPhysLoss:     0.025,
		meanBurst:        3.8,
	}
	dNoIL, pNoIL, ilNo, erNo := solveDynamicDPJoint(base)
	withIL := base
	withIL.allowInterleave = true
	dIL, pIL, ilYes, erYes := solveDynamicDPJoint(withIL)
	if ilNo != 1 || ilYes < 2 {
		t.Fatalf("expected ilNo=1 and ilYes>=2, got ilNo=%d ilYes=%d", ilNo, ilYes)
	}
	// Sub-sampled Markov decay rho^I allows strictly lower parity ratio P/D under burst loss!
	ratioNo := float64(pNoIL) / float64(dNoIL)
	ratioYes := float64(pIL) / float64(dIL)
	if ratioYes >= ratioNo {
		t.Fatalf("expected joint interleaving DP to reduce parity ratio: noIL=%d/%d (%.3f, er=%.5f) vs withIL=%d/%d@I=%d (%.3f, er=%.5f)",
			pNoIL, dNoIL, ratioNo, erNo, pIL, dIL, ilYes, ratioYes, erYes)
	}
	if allocs := testing.AllocsPerRun(50, func() { solveDynamicDPJoint(withIL) }); allocs != 0 {
		t.Fatalf("solveDynamicDPJoint allocated %.2f allocs/op, want 0", allocs)
	}
}

func TestOWDLinearClockSkewCompensationAndCongestionImmunity(t *testing.T) {
	var trk owdTracker
	t0 := time.Now()
	baseSendUs := monoMicros(t0)
	// 1. Feed +300 ppm crystal clock skew (+300 us/sec = +6ms raw drift over 20s) with 0 real queue.
	var lastDelta uint16
	for step := 0; step <= 220; step++ {
		dt := time.Duration(step*100) * time.Millisecond
		now := t0.Add(dt)
		trueElapsedUs := uint32(dt.Microseconds())
		skewUs := uint32(300.0 * dt.Seconds()) // receiver clock appears +300 ppm faster -> sendUs lags by skewUs
		lastDelta = trk.record(baseSendUs+trueElapsedUs-skewUs, now)
	}
	if !trk.hasSkew || math.Abs(trk.skewPpm-300.0) > 40.0 {
		t.Fatalf("expected skewPpm near +300 ppm, got has=%v skew=%.2f", trk.hasSkew, trk.skewPpm)
	}
	if lastDelta > 1 {
		t.Fatalf("expected skew-compensated OWD delta <= 1ms after 22s @ +300ppm, got %dms", lastDelta)
	}

	// 2. Sudden +45ms real congestion spike must NOT be absorbed by skew filter.
	now := t0.Add(23 * time.Second)
	dt := 23 * time.Second
	spikeUs := uint32(300.0*dt.Seconds()) + 45_000
	for range 3 {
		lastDelta = trk.record(baseSendUs+uint32(dt.Microseconds())-spikeUs, now)
	}
	if lastDelta < 42 || lastDelta > 48 {
		t.Fatalf("expected real +45ms congestion spike preserved, got %dms", lastDelta)
	}
}

func TestRSClosedForm1And2ErasureBitExactZeroAlloc(t *testing.T) {
	dims := [][2]int{{6, 2}, {8, 2}, {12, 3}, {16, 4}}
	const shardSize = 512
	for _, dm := range dims {
		d, p := dm[0], dm[1]
		ent, err := getRSEntry(d, p)
		if err != nil {
			t.Fatal(err)
		}
		orig := make([][]byte, d+p)
		dg := detachedParityGroup{actualD: d, actualP: p, shardSize: shardSize, hasDeferred: true}
		for i := range d {
			raw := make([]byte, shardSize-2)
			for k := range raw {
				raw[k] = byte((i+1)*37 + k*13 + d*7)
			}
			dg.rawSegs[i] = raw
			orig[i] = make([]byte, shardSize)
			encodeDataShard(orig[i], raw)
		}
		for j := range p {
			orig[d+j] = make([]byte, shardSize)
		}
		if err := ent.enc.Encode(orig); err != nil {
			t.Fatal(err)
		}
		if p <= 3 {
			incPar := make([]byte, p*shardSize)
			if err := encodeParityIncremental(&dg, incPar); err != nil {
				t.Fatal(err)
			}
			for j := range p {
				if !bytes.Equal(incPar[j*shardSize:(j+1)*shardSize], orig[d+j]) {
					t.Fatalf("encodeParityIncremental mismatch for (%d,%d) row %d", d, p, j)
				}
			}
		}

		// Single-erasure recovery using non-zero parity row (e.g. last parity row p-1).
		for m0 := range d {
			work := make([][]byte, d+p)
			for i := range d {
				if i != m0 {
					work[i] = orig[i]
				}
			}
			work[d+p-1] = orig[d+p-1]
			var out [MaxDataShards]*[]byte
			n, rerr := reconstructDataPooled(work, d, p, shardSize, &out)
			if rerr != nil || !bytes.Equal(work[m0], orig[m0]) {
				t.Fatalf("1-erasure (%d,%d) missing=%d failed: err=%v", d, p, m0, rerr)
			}
			for k := range n {
				shardPool.put(out[k])
			}
		}

		// Double-erasure recovery across all missing pairs (m0, m1) using last two parity rows.
		for m0 := 0; m0 < d; m0++ {
			for m1 := m0 + 1; m1 < d; m1++ {
				work := make([][]byte, d+p)
				for i := range d {
					if i != m0 && i != m1 {
						work[i] = orig[i]
					}
				}
				work[d] = orig[d]
				work[d+p-1] = orig[d+p-1]
				var out [MaxDataShards]*[]byte
				n, rerr := reconstructDataPooled(work, d, p, shardSize, &out)
				if rerr != nil || !bytes.Equal(work[m0], orig[m0]) || !bytes.Equal(work[m1], orig[m1]) {
					t.Fatalf("2-erasure (%d,%d) missing=(%d,%d) failed: err=%v", d, p, m0, m1, rerr)
				}
				for k := range n {
					shardPool.put(out[k])
				}
			}
		}
	}

	// Verify 0 heap allocations in steady-state 2-erasure Cramer recovery.
	const d, p, sz = 12, 2, 512
	ent, _ := getRSEntry(d, p)
	orig := make([][]byte, d+p)
	for i := range d + p {
		orig[i] = make([]byte, sz)
		if i < d {
			orig[i][0] = byte(i + 1)
		}
	}
	_ = ent.enc.Encode(orig)
	var work [d + p][]byte
	allocs := testing.AllocsPerRun(50, func() {
		for i := range d + p {
			work[i] = orig[i]
		}
		work[2], work[9] = nil, nil
		var out [MaxDataShards]*[]byte
		n, err := reconstructDataPooled(work[:], d, p, sz, &out)
		if err != nil {
			t.Fatal(err)
		}
		for k := range n {
			shardPool.put(out[k])
		}
	})
	// Note: under -race, Go's sync.Pool randomly drops 25% of Pool.Put calls (4 pools -> <=2 avg drops);
	// without -race, allocs is strictly 0.00.
	if allocs > 2.5 {
		t.Fatalf("2-erasure Cramer solver allocated %.2f allocs/op, want 0 (<=2.5 under -race sync.Pool drop)", allocs)
	}
}

func TestFeedbackV2ReservedBytesZeroAndUint32Saturation(t *testing.T) {
	// 1. Normal rates (1 Gbps, 10 Gbps) round-trip accurately while keeping reserved bytes [36:40] zero.
	for _, bps := range []uint64{125_000_000, 1_250_000_000} {
		var wire [FeedbackSize]byte
		encodeFeedback(wire[:], feedbackMsg{sessionID: 0x11223344, windowMs: 100, deliveryBps: bps})
		if !bytes.Equal(wire[36:40], []byte{0, 0, 0, 0}) {
			t.Fatalf("reserved bytes [36:40] must remain zero, got %x", wire[36:40])
		}
		got, ok := decodeFeedback(wire[:])
		if !ok || got.deliveryBps != bps {
			t.Fatalf("feedback round-trip failed: ok=%v got=%d want=%d", ok, got.deliveryBps, bps)
		}
	}

	// 2. Rates above uint32 ceiling (>34.36 Gbps) saturate cleanly to MaxUint32 without consuming [36:40].
	var wireSat [FeedbackSize]byte
	encodeFeedback(wireSat[:], feedbackMsg{sessionID: 0x55667788, windowMs: 100, deliveryBps: 10_000_000_000})
	if !bytes.Equal(wireSat[36:40], []byte{0, 0, 0, 0}) {
		t.Fatalf("saturated deliveryBps must still keep reserved bytes [36:40] zero, got %x", wireSat[36:40])
	}
	gotSat, ok := decodeFeedback(wireSat[:])
	if !ok || gotSat.deliveryBps != uint64(^uint32(0)) {
		t.Fatalf("expected uint32 saturation %d, got ok=%v val=%d", uint64(^uint32(0)), ok, gotSat.deliveryBps)
	}
}

func TestDeliveryBpsHandles256KbpsAndIgnoresSparseAppPauses(t *testing.T) {
	// 1. Continuous 256 Kbps (~32 KB/s, one 1220B packet every 38ms) is measured accurately.
	now := time.Now()
	rp := newRXPeer(99, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9900}, true, now)
	var lastDeliv uint64
	for step := range 10 {
		ts := now.Add(time.Duration(step) * 38 * time.Millisecond)
		rp.loss.recordWireArrival(1220, ts)
		rp.loss.rxTotal++
		if fb := rp.maybeBuildFeedback(ts, true, nil); fb != nil && fb.deliveryBps > 0 {
			lastDeliv = fb.deliveryBps
		}
	}
	if lastDeliv < 26_000 || lastDeliv > 38_000 {
		t.Fatalf("expected 256 Kbps link (~32100 B/s) deliveryBps in [26000..38000], got %d", lastDeliv)
	}

	// 2. Sparse web/chat traffic (2 packets, 400ms app pause, 2 packets) MUST reset at >=250ms
	//    and return DeliveryBps == 0 instead of synthesizing a bogus ~40-60 Kbps rate.
	rpSparse := newRXPeer(100, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9901}, true, now)
	rpSparse.loss.recordWireArrival(1220, now)
	rpSparse.loss.recordWireArrival(1220, now.Add(10*time.Millisecond))
	rpSparse.loss.rxTotal += 2
	// 400ms natural app pause between bursts:
	rpSparse.loss.recordWireArrival(1220, now.Add(410*time.Millisecond))
	rpSparse.loss.recordWireArrival(1220, now.Add(420*time.Millisecond))
	rpSparse.loss.rxTotal += 2
	if got := rpSparse.loss.computeDeliveryBps(420 * time.Millisecond); got != 0 {
		t.Fatalf("sparse traffic across 400ms pause synthesized bogus DeliveryBps=%d (want 0)", got)
	}
}

func TestMTUScaledMediumThresholdAndPracticalBulkOverheadCaps(t *testing.T) {
	c860 := Config{MaxPayload: 800, SmallThreshold: 256}.normalized()
	c1280 := Config{MaxPayload: 1220, SmallThreshold: 256}.normalized()
	c1500 := Config{MaxPayload: 1440, SmallThreshold: 256}.normalized()
	if !(c860.mediumThreshold() < c1280.mediumThreshold() && c1280.mediumThreshold() < c1500.mediumThreshold()) {
		t.Fatalf("expected mediumThreshold to scale with MTU: 800->%d 1220->%d 1440->%d",
			c860.mediumThreshold(), c1280.mediumThreshold(), c1500.mediumThreshold())
	}

	// Auto bulk flows have practical safety caps (zero-retx 50%, bandwidth 30%) instead of 100% blowup,
	// while small packets retain full protection and explicit user MaxOverhead overrides are honored.
	acZR := newAdaptiveController(Config{Mode: ModeAuto, Profile: ProfileZeroRetx}.normalized())
	if got := acZR.effectiveMaxOHPct(false); got != DefaultZeroRetxBulkMaxOH {
		t.Fatalf("zero-retx bulk cap = %d%%, want %d%%", got, DefaultZeroRetxBulkMaxOH)
	}
	if got := acZR.effectiveMaxOHPct(true); got != DefaultZeroRetxMaxOH {
		t.Fatalf("zero-retx small cap = %d%%, want %d%%", got, DefaultZeroRetxMaxOH)
	}

	acBW := newAdaptiveController(Config{Mode: ModeAuto, Profile: ProfileBandwidth}.normalized())
	if got := acBW.effectiveMaxOHPct(false); got != DefaultBandwidthBulkMaxOH {
		t.Fatalf("bandwidth bulk cap = %d%%, want %d%%", got, DefaultBandwidthBulkMaxOH)
	}

	acExplicit := newAdaptiveController(Config{Mode: ModeAuto, Profile: ProfileBandwidth, MaxOverhead: 40}.normalized())
	if got := acExplicit.effectiveMaxOHPct(false); got != 40 {
		t.Fatalf("explicit MaxOverhead override = %d%%, want 40%%", got)
	}
}
