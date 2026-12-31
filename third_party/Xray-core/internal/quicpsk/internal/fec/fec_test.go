package fec

import (
	"bytes"
	"math/rand/v2"
	"testing"
	"time"
)

func TestExtendedCauchyMDSProperty(t *testing.T) {
	// Verify every random k x k submatrix (k=1..12) from seeds 0..127 and symbols 0..127 is invertible.
	rng := rand.New(rand.NewPCG(42, 99))
	for k := 1; k <= 12; k++ {
		for trial := range 200 {
			// Pick k distinct symbols in [0..127] and k distinct seeds in [0..127].
			syms := rng.Perm(128)[:k]
			var seeds []int
			if trial%2 == 0 {
				// Force seed 0 (Extended-Cauchy all-ones row) plus k-1 distinct seeds from 1..127.
				p := rng.Perm(127)[:k-1]
				seeds = make([]int, k)
				seeds[0] = 0
				for i, v := range p {
					seeds[i+1] = v + 1
				}
			} else {
				seeds = rng.Perm(128)[:k]
			}
			mat := make([][]byte, k)
			for r := range k {
				mat[r] = make([]byte, k)
				for c := range k {
					mat[r][c] = coeffFor(uint16(seeds[r]), uint64(syms[c]))
				}
			}
			if !isInvertibleGF256(mat) {
				t.Fatalf("k=%d trial=%d singular submatrix! seeds=%v syms=%v", k, trial, seeds, syms)
			}
		}
	}
}

func isInvertibleGF256(m [][]byte) bool {
	n := len(m)
	for col := range n {
		piv := -1
		for r := col; r < n; r++ {
			if m[r][col] != 0 {
				piv = r
				break
			}
		}
		if piv < 0 {
			return false
		}
		m[col], m[piv] = m[piv], m[col]
		inv := gfInv[m[col][col]]
		for c := col; c < n; c++ {
			m[col][c] = gfMul(m[col][c], inv)
		}
		for r := col + 1; r < n; r++ {
			f := m[r][col]
			if f == 0 {
				continue
			}
			for c := col; c < n; c++ {
				m[r][c] ^= gfMul(f, m[col][c])
			}
		}
	}
	return true
}

func TestSlidingWindowEncodeDecodeSingleAndMultiBurst(t *testing.T) {
	enc := NewTrackEncoder(TrackDatagram)
	dec := NewTrackDecoder(TrackDatagram)
	now := time.Now()
	rng := rand.New(rand.NewPCG(7, 13))

	const totalPkts = 120
	originals := make([][]byte, totalPkts)
	received := make([]bool, totalPkts)
	var repairBuf [MaxSymbolSize]byte

	// Drop a 4-packet consecutive burst (20..23), a 3-packet burst (60..62), and isolated losses.
	dropSet := map[int]bool{
		1: true, 20: true, 21: true, 22: true, 23: true,
		45: true, 60: true, 61: true, 62: true, 119: true,
	}

	for i := range totalPkts {
		sz := 60 + rng.IntN(1100)
		p := make([]byte, sz)
		for j := range p {
			p[j] = byte(rng.Uint32())
		}
		originals[i] = p

		symID, repairsDue := enc.AddSource(uint64(i+1), p, now, 0.30, true)
		if !dropSet[i] {
			dup, recs := dec.OnSourceReceived(symID, p)
			if dup {
				t.Fatalf("unexpected duplicate for sym %d", symID)
			}
			received[symID] = true
			for _, rec := range recs {
				if !bytes.Equal(rec.Payload, originals[rec.SymID]) {
					t.Fatalf("payload mismatch on recovered sym %d", rec.SymID)
				}
				received[rec.SymID] = true
			}
		}
		for range repairsDue {
			if rp, ok := enc.BuildRepair(repairBuf[:], now, DefaultWindowSize, MaxSymbolSize); ok {
				recs := dec.OnRepairReceived(rp.FirstSym, rp.Count, rp.Seed, rp.Data)
				for _, rec := range recs {
					if !bytes.Equal(rec.Payload, originals[rec.SymID]) {
						t.Fatalf("payload mismatch on repair-recovered sym %d", rec.SymID)
					}
					received[rec.SymID] = true
				}
			}
		}
		now = now.Add(time.Millisecond)
	}
	// Emit 2 tail repairs to protect final packet 119.
	enc.ArmTailRepair(now, 2*time.Millisecond, 2)
	now = now.Add(3 * time.Millisecond)
	for range enc.ConsumeTailDue(now) {
		if rp, ok := enc.BuildRepair(repairBuf[:], now, DefaultWindowSize, MaxSymbolSize); ok {
			recs := dec.OnRepairReceived(rp.FirstSym, rp.Count, rp.Seed, rp.Data)
			for _, rec := range recs {
				if !bytes.Equal(rec.Payload, originals[rec.SymID]) {
					t.Fatalf("payload mismatch on tail-recovered sym %d", rec.SymID)
				}
				received[rec.SymID] = true
			}
		}
	}

	for i := range totalPkts {
		if !received[i] {
			t.Fatalf("symbol %d was NOT recovered!", i)
		}
	}
	// Verify late arrival of an already FEC-recovered packet is deduplicated.
	if dup, _ := dec.OnSourceReceived(20, originals[20]); !dup {
		t.Fatal("expected late original of recovered symbol 20 to be marked duplicate")
	}
	// Verify pending recovered feedback reports recovered symbols.
	base, mask, ok := dec.DrainRecovered()
	if !ok || mask == 0 {
		t.Fatalf("expected non-empty recovered feedback mask, got base=%d mask=%x ok=%v", base, mask, ok)
	}
}

func TestControllerMonotonicityAndZeroCollapse(t *testing.T) {
	// Verify V2 closed-form redundancy is strictly non-decreasing in loss & burst (never collapses to 0 like V1!).
	for _, k := range []float64{1.2, 2.2, 3.0} {
		for _, p := range []float64{0.005, 0.01, 0.02, 0.05, 0.10, 0.20} {
			prev := 0.0
			for _, B := range []float64{1.0, 1.5, 2.0, 3.0, 5.0, 8.0} {
				r := solveClosedFormRedundancy(p, B, DefaultWindowSize, k, 0.80)
				if r <= 0 {
					t.Fatalf("redundancy collapsed to 0 at p=%.3f B=%.1f k=%.1f", p, B, k)
				}
				if r+1e-9 < prev {
					t.Fatalf("non-monotonic redundancy at p=%.3f B=%.1f: %.4f < %.4f", p, B, r, prev)
				}
				prev = r
			}
		}
	}
}

func TestControllerCongestionDoesNotStripBaselineAndDatagramFloor(t *testing.T) {
	ctrl := NewController(ControllerConfig{Enabled: true, Priority: PriorityZeroRetx})
	now := time.Now()
	// Establish 2% physical loss baseline.
	for range 10 {
		ctrl.OnWireOutcomes(now, 98, 2, 2, false, 100*time.Millisecond)
		now = now.Add(50 * time.Millisecond)
	}
	rBefore, _, _, _ := ctrl.Redundancy(TrackStream, now, 100)
	if rBefore < 0.08 {
		t.Fatalf("expected >=8%% redundancy at 2%% loss, got %.3f", rBefore)
	}
	// Congestion tail-drop period: must NOT freeze to 0 or strip baseline protection!
	for range 6 {
		ctrl.OnWireOutcomes(now, 80, 20, 4, true, 100*time.Millisecond)
		now = now.Add(50 * time.Millisecond)
	}
	rDuring, _, _, _ := ctrl.Redundancy(TrackStream, now, 200)
	if rDuring < rBefore*0.75 {
		t.Fatalf("congestion stripped baseline FEC: before=%.3f during=%.3f", rBefore, rDuring)
	}
	// Clean link: STREAM decays to 0%, but DATAGRAM keeps proactive floor >= 10% in zero-retx!
	now = now.Add(3 * time.Second)
	for range 20 {
		ctrl.OnWireOutcomes(now, 100, 0, 0, false, 100*time.Millisecond)
		now = now.Add(120 * time.Millisecond)
	}
	rStreamClean, _, _, _ := ctrl.Redundancy(TrackStream, now, 500)
	rDgramClean, _, _, _ := ctrl.Redundancy(TrackDatagram, now, 500)
	if rStreamClean != 0 {
		t.Fatalf("expected clean STREAM redundancy 0, got %.3f", rStreamClean)
	}
	if rDgramClean < 0.10 {
		t.Fatalf("expected zero-retx DATAGRAM floor >= 0.10, got %.3f", rDgramClean)
	}
}

func TestCloudflare1000PacketUDPStatisticalLoss(t *testing.T) {
	// Monte Carlo simulation of 1000-pkt bidirectional UDP test at 2% per-way bursty loss (B=2):
	// raw bidirectional loss is ~3.96%; V2 sliding-window FEC must push it <= 0.2%.
	rng := rand.New(rand.NewPCG(2026, 1230))
	simOneWay := func(pRaw, meanB float64) int {
		enc := NewTrackEncoder(TrackDatagram)
		dec := NewTrackDecoder(TrackDatagram)
		ctrl := NewController(ControllerConfig{Enabled: true, Priority: PriorityZeroRetx})
		now := time.Now()
		var rBuf [MaxSymbolSize]byte
		delivered := make([]bool, 1000)

		p10 := 1.0 / meanB
		p01 := p10 * pRaw / (1.0 - pRaw)
		inBad := false
		nextDrop := func() bool {
			if inBad {
				if rng.Float64() < p10 {
					inBad = false
				}
			} else {
				if rng.Float64() < p01 {
					inBad = true
				}
			}
			return inBad
		}

		var ackWin, lossWin, runWin int
		prevLost := false
		recordWire := func(dropped bool) {
			if dropped {
				lossWin++
				if !prevLost {
					runWin++
				}
				prevLost = true
			} else {
				ackWin++
				prevLost = false
			}
			if ackWin+lossWin >= 10 {
				ctrl.OnWireOutcomes(now, ackWin, lossWin, runWin, false, 120*time.Millisecond)
				ackWin, lossWin, runWin = 0, 0, 0
			}
		}

		payload := make([]byte, 90)
		for i := range 1000 {
			payload[0], payload[1] = byte(i>>8), byte(i)
			r, W, tailCnt, cold := ctrl.Redundancy(TrackDatagram, now, enc.sinceIdleSources)
			symID, due := enc.AddSource(uint64(i+1), payload, now, r, cold)
			dropped := nextDrop()
			recordWire(dropped)
			if !dropped {
				_, recs := dec.OnSourceReceived(symID, payload)
				delivered[symID] = true
				for _, rec := range recs {
					delivered[rec.SymID] = true
				}
			}
			for range due {
				if rp, ok := enc.BuildRepair(rBuf[:], now, W, MaxSymbolSize); ok {
					rDrop := nextDrop()
					recordWire(rDrop)
					if !rDrop {
						for _, rec := range dec.OnRepairReceived(rp.FirstSym, rp.Count, rp.Seed, rp.Data) {
							delivered[rec.SymID] = true
						}
					}
				}
			}
			// Simulate 10-packet batches every 10ms (Cloudflare speedtest pattern) with tail repair on batch edge.
			if (i+1)%10 == 0 {
				enc.ArmTailRepair(now, 2*time.Millisecond, tailCnt)
				now = now.Add(3 * time.Millisecond)
				for range enc.ConsumeTailDue(now) {
					if rp, ok := enc.BuildRepair(rBuf[:], now, W, MaxSymbolSize); ok {
						rDrop := nextDrop()
						recordWire(rDrop)
						if !rDrop {
							for _, rec := range dec.OnRepairReceived(rp.FirstSym, rp.Count, rp.Seed, rp.Data) {
								delivered[rec.SymID] = true
							}
						}
					}
				}
				now = now.Add(7 * time.Millisecond)
			}
		}
		lost := 0
		for _, ok := range delivered {
			if !ok {
				lost++
			}
		}
		return lost
	}

	lostUp := simOneWay(0.02, 2.0)
	lostDown := simOneWay(0.02, 2.0)
	totalLost := lostUp + lostDown
	t.Logf("2%% per-way burst=2 (~4%% raw RTT loss): up=%d/1000 down=%d/1000 total=%d/1000 (%.2f%%)",
		lostUp, lostDown, totalLost, float64(totalLost)/10.0)
	if totalLost > 2 {
		t.Fatalf("UDP loss too high: %d/1000 (> 0.2%%)", totalLost)
	}
}

func TestCanStillRecoverConnectedComponentAndDynamicRings(t *testing.T) {
	now := time.Now()
	enc := NewTrackEncoder(TrackStream)
	payload := make([]byte, 200)

	// Send 60 symbols (PNs 100..159), confirming all except missing set below.
	for i := range 60 {
		enc.AddSource(uint64(100+i), payload, now, 0, false)
	}

	// Case 1: Unrelated repair R2 covering [20, 44) (0 missing) MUST NOT hold sym 10
	// when R1 covers [10, 34) and BOTH sym 10 and sym 15 are missing (1 repair < 2 missing).
	enc.RecordRepairSent(200, 10, 24, now) // R1: [10, 34)
	enc.RecordRepairSent(201, 20, 24, now) // R2: [20, 44) (no missing symbols)
	missing := map[uint64]bool{110: true, 115: true}
	isMissing := func(pn uint64) bool { return missing[pn] }
	if hold, _ := enc.CanStillRecover(10, now.Add(5*time.Millisecond), 100*time.Millisecond, isMissing); hold {
		t.Fatal("unrelated repair R2 with zero missing symbols must not hold unsolvable {10, 15}")
	}

	// Case 2: R3 covers [15, 39) and sym 35 is ALSO missing:
	// - While R2=[20, 44) is alive, R2 solves 35 -> R3 solves 15 -> R1 solves 10 (3 repairs == 3 missing -> solvable!).
	// - Once R2 is lost, only {R1, R3} remain for {10, 15, 35} (2 repairs < 3 missing -> unsolvable!).
	enc.RecordRepairSent(202, 15, 24, now) // R3: [15, 39)
	missing[135] = true
	if hold, _ := enc.CanStillRecover(10, now.Add(5*time.Millisecond), 100*time.Millisecond, isMissing); !hold {
		t.Fatal("chained component {10, 15, 35} covered by 3 repairs {R1, R2, R3} must hold retransmission")
	}
	enc.MarkRepairOutcome(201, false) // lose R2
	if hold, _ := enc.CanStillRecover(10, now.Add(5*time.Millisecond), 100*time.Millisecond, isMissing); hold {
		t.Fatal("chained component {10, 15, 35} with only 2 surviving repairs {R1, R3} must not hold retransmission")
	}

	// Case 3: Chained solvable — confirm sym 35 so component is {10, 15} (2 missing) vs {R1, R3} (2 repairs)!
	delete(missing, 135)
	enc.MarkConfirmed(35)
	if hold, dl := enc.CanStillRecover(10, now.Add(5*time.Millisecond), 100*time.Millisecond, isMissing); !hold || dl.IsZero() {
		t.Fatal("solvable chained component {10, 15} covered by {R1, R3} must hold retransmission")
	}

	// Case 4: Dynamic growth of both meta (>512) and repairs (>256) rings on high-BDP flight.
	encBig := NewTrackEncoder(TrackStream)
	base := time.Now()
	for i := range 900 {
		encBig.AddSource(uint64(1000+i), payload, base.Add(time.Duration(i)*100*time.Microsecond), 0, false)
	}
	if len(encBig.meta) < 1024 {
		t.Fatalf("expected meta ring to grow dynamically to >=1024 on 900 in-flight symbols, got %d", len(encBig.meta))
	}
	for r := range 400 {
		first := uint64(r * 2)
		encBig.RecordRepairSent(uint64(5000+r), first, 4, base.Add(time.Duration(r)*200*time.Microsecond))
	}
	if len(encBig.repairs) < 512 {
		t.Fatalf("expected repairs ring to grow dynamically to >=512 on 400 in-flight repairs, got %d", len(encBig.repairs))
	}
	// Mark an old repair lost and verify MarkRepairOutcome finds it accurately after growth.
	encBig.MarkRepairOutcome(5010, false)
	// Sym 20 is covered by repairs at first=18 (pn=5009) and first=20 (pn=5010, lost).
	// Only 1 non-lost repair (pn=5009) remains; if only sym 20 is missing, it is still recoverable.
	if hold, _ := encBig.CanStillRecover(20, base.Add(100*time.Millisecond), 300*time.Millisecond, func(pn uint64) bool { return pn == 1020 }); !hold {
		t.Fatal("expected sym 20 to remain recoverable via surviving repair pn=5009 after dynamic ring growth")
	}
	// If pn=5009 is also lost, sym 20 must immediately become unrecoverable.
	encBig.MarkRepairOutcome(5009, false)
	if hold, _ := encBig.CanStillRecover(20, base.Add(100*time.Millisecond), 300*time.Millisecond, func(pn uint64) bool { return pn == 1020 }); hold {
		t.Fatal("expected sym 20 to be unrecoverable after all covering repairs marked lost")
	}

	// Case 5: Suspect-missing repair in same ACK (isMissingFn(repairPN) == true before MarkRepairOutcome)
	// MUST immediately release hold instead of waiting 1 RTT.
	encBurst := NewTrackEncoder(TrackStream)
	for i := range 20 {
		encBurst.AddSource(uint64(100+i), payload, base, 0, false)
	}
	encBurst.RecordRepairSent(300, 5, 6, base)
	// Both source PN=105 (sym 5) and its only repair PN=300 are missing in the same ACK.
	if hold, _ := encBurst.CanStillRecover(5, base.Add(5*time.Millisecond), 100*time.Millisecond, func(pn uint64) bool {
		return pn == 105 || pn == 300
	}); hold {
		t.Fatal("CanStillRecover must not hold sym 5 when its covering repair PN=300 is already suspect-missing")
	}

	// Case 6: High-redundancy newer repairs (>256 in band) MUST NOT crowd out direct covering repair.
	encDense := NewTrackEncoder(TrackDatagram)
	for i := range 200 {
		encDense.AddSource(uint64(1000+i), payload, base, 0, false)
	}
	// Direct repair covering sym 50, followed by 300 newer repairs in [55, 110).
	encDense.RecordRepairSent(2000, 48, 8, base)
	for r := range 300 {
		encDense.RecordRepairSent(uint64(2001+r), uint64(55+(r%40)), 8, base.Add(time.Millisecond))
	}
	if hold, _ := encDense.CanStillRecover(50, base.Add(5*time.Millisecond), 100*time.Millisecond, func(pn uint64) bool { return pn == 1050 }); !hold {
		t.Fatal("newer repairs in band must not crowd out direct covering repair PN=2000 for sym 50")
	}

	// Case 7: ACKed repairs must not bloat repairs ring past initTrackedRepairs on fast LAN.
	encLAN := NewTrackEncoder(TrackStream)
	for r := range 600 {
		pn := uint64(9000 + r)
		encLAN.RecordRepairSent(pn, uint64(r), 4, base.Add(time.Duration(r)*100*time.Microsecond))
		encLAN.MarkRepairOutcome(pn, true)
	}
	if len(encLAN.repairs) != initTrackedRepairs {
		t.Fatalf("already-acked repairs bloated repairs ring to %d (expected %d)", len(encLAN.repairs), initTrackedRepairs)
	}
}

func TestOnSourceReceivedOldReorderedPacketNotDroppedAsDuplicate(t *testing.T) {
	dec := NewTrackDecoder(TrackStream)
	// Deliver symbols 0..200 except symID=10 (reordered by > RxSymbolRingSize=128 packets).
	for i := range uint64(201) {
		if i == 10 {
			continue
		}
		dup, _ := dec.OnSourceReceived(i, []byte{byte(i), byte(i >> 8), 'x', 'y'})
		if dup {
			t.Fatalf("unexpected duplicate for symID=%d", i)
		}
	}
	// Late arrival of undelivered symID=10 (10 <= 200-128=72) MUST return isDuplicate=false
	// so QUIC delivers its STREAM frames instead of ACKing-and-dropping (stream deadlock!),
	// AND MUST NOT overwrite the newer slot symID=138 in the 128-slot ring.
	if dup, _ := dec.OnSourceReceived(10, []byte("delayed-stream-frame")); dup {
		t.Fatal("undelivered >128-pkt reordered source packet was falsely dropped as duplicate!")
	}
	if _, ok := dec.getKnown(138); !ok {
		t.Fatal("late out-of-ring source packet overwrote newer symbol 138 in RxSymbolRing")
	}
	// Delivering an actually-known symbol inside the ring (e.g. 138) must still report duplicate.
	if dup, _ := dec.OnSourceReceived(138, []byte("dup")); !dup {
		t.Fatal("expected already-known symbol 138 to report duplicate")
	}
}

func TestTrackEncoderDynamicRingsShrinkAfterHighBDPSpike(t *testing.T) {
	enc := NewTrackEncoder(TrackStream)
	base := time.Now()
	payload := make([]byte, 200)

	// Grow both meta (>=1024) and repairs (>=512) during a high-BDP spike.
	for i := range 900 {
		enc.AddSource(uint64(1000+i), payload, base.Add(time.Duration(i)*100*time.Microsecond), 0, false)
	}
	for r := range 400 {
		enc.RecordRepairSent(uint64(5000+r), uint64(r*2), 4, base.Add(time.Duration(r)*200*time.Microsecond))
	}
	if len(enc.meta) < 1024 || len(enc.repairs) < 512 {
		t.Fatalf("expected spike growth meta>=1024 repairs>=512, got meta=%d repairs=%d", len(enc.meta), len(enc.repairs))
	}

	// Confirm the spike and advance past ringShrinkInterval; add 3 fresh symbols + 2 fresh repairs
	// before TouchTraffic triggers shrink, verifying live entries survive shrink intact.
	for i := range 900 {
		enc.MarkConfirmed(uint64(i))
	}
	later := base.Add(ringShrinkInterval + time.Second)
	s0, _ := enc.AddSource(9000, payload, later.Add(-100*time.Millisecond), 0, false)
	s1, _ := enc.AddSource(9001, payload, later.Add(-50*time.Millisecond), 0, false)
	enc.RecordRepairSent(9500, s0, 2, later.Add(-40*time.Millisecond))
	enc.RecordRepairSent(9501, s0, 2, later.Add(-20*time.Millisecond))

	// TouchTraffic simulates clean link after FEC redundancy decayed to 0%.
	enc.TouchTraffic(later)
	if len(enc.meta) != initTxMetaRingSize {
		t.Fatalf("expected meta ring to shrink to %d, got %d", initTxMetaRingSize, len(enc.meta))
	}
	if len(enc.repairs) != initTrackedRepairs {
		t.Fatalf("expected repairs ring to shrink to %d, got %d", initTrackedRepairs, len(enc.repairs))
	}
	// Verify live symbol s1 and its covering repairs still allow CanStillRecover & MarkRepairOutcome.
	if hold, _ := enc.CanStillRecover(s1, later, 200*time.Millisecond, func(pn uint64) bool { return pn == 9001 }); !hold {
		t.Fatal("shrink lost live covering repairs or symbol metadata for s1")
	}
	enc.MarkRepairOutcome(9500, false)
	enc.MarkRepairOutcome(9501, false)
	if hold, _ := enc.CanStillRecover(s1, later, 200*time.Millisecond, func(pn uint64) bool { return pn == 9001 }); hold {
		t.Fatal("MarkRepairOutcome failed to locate preserved repairs after shrink")
	}
}

func TestController2PctLossDoesNotCollapseAndPolicerZeroLossDecays(t *testing.T) {
	ctrl := NewController(ControllerConfig{Enabled: true, Priority: PriorityZeroRetx})
	now := time.Now()
	// Establish 2% random loss over 1s (~500 pkts, e.g. 5M/100ms/2%).
	for range 10 {
		ctrl.OnWireOutcomes(now, 49, 1, 1, false, 100*time.Millisecond)
		now = now.Add(100 * time.Millisecond)
	}
	// A stochastic 80-packet clean run (20% probability at 2% loss!) MUST NOT collapse redundancy to ~4%!
	rBefore, _, _, _ := ctrl.Redundancy(TrackStream, now, 500)
	now = now.Add(250 * time.Millisecond)
	ctrl.OnWireOutcomes(now, 80, 0, 0, false, 100*time.Millisecond)
	rAfterShortClean, _, _, _ := ctrl.Redundancy(TrackStream, now, 500)
	if rAfterShortClean < rBefore*0.70 || rAfterShortClean < 0.09 {
		t.Fatalf("2%% loss link collapsed redundancy after 80 clean packets: before=%.3f after=%.3f", rBefore, rAfterShortClean)
	}

	// Simulate Startup policer drops contaminating baselinePhysLoss, followed by locked policer
	// (inCongestionTailDrop == true) delivering clean zero-loss packets: baseline & redundancy must decay!
	polCtrl := NewController(ControllerConfig{Enabled: true, Priority: PriorityZeroRetx})
	t0 := time.Now()
	for range 4 {
		polCtrl.OnWireOutcomes(t0, 80, 20, 4, false, 20*time.Millisecond)
		t0 = t0.Add(20 * time.Millisecond)
	}
	// Now policer locks cleanly (inCongestionTailDrop=true, lost=0) for 600ms (>384 clean pkts).
	for range 30 {
		t0 = t0.Add(20 * time.Millisecond)
		polCtrl.OnWireOutcomes(t0, 50, 0, 0, true, 20*time.Millisecond)
	}
	rPol, _, _, _ := polCtrl.Redundancy(TrackStream, t0, 1000)
	if rPol >= 0.05 {
		t.Fatalf("locked zero-loss policer kept stale Startup FEC redundancy %.3f (want < 0.05)", rPol)
	}
}

func TestControllerPreservesRealPhysicalLossUnderCongestionTailDropSmallACKs(t *testing.T) {
	ctrl := NewController(ControllerConfig{Enabled: true, Priority: PriorityZeroRetx})
	now := time.Now()
	// Establish 2% baseline physical loss under uncongested traffic.
	for range 20 {
		ctrl.OnWireOutcomes(now, 49, 1, 1, false, 20*time.Millisecond)
		now = now.Add(20 * time.Millisecond)
	}
	// Now enter inCongestionTailDrop=true (e.g. policer probe / congested queue) and deliver
	// realistic small per-ACK batches (~17 pkts/ACK, 1 physical drop every 3rd ACK = 2% real loss).
	// Fractional carry MUST preserve ~2% physical loss instead of rounding allowed=0 and collapsing FEC!
	for i := range 90 {
		now = now.Add(15 * time.Millisecond)
		if i%3 == 2 {
			ctrl.OnWireOutcomes(now, 16, 1, 1, true, 20*time.Millisecond)
		} else {
			ctrl.OnWireOutcomes(now, 17, 0, 0, true, 20*time.Millisecond)
		}
	}
	rSmall, _, _, _ := ctrl.Redundancy(TrackStream, now, 2000)
	if rSmall < 0.08 {
		t.Fatalf("2%% real physical loss collapsed to %.3f under small-ACK inCongestionTailDrop", rSmall)
	}

	// Excess congestion tail-drop spike (15 lost in 25 pkts) must still be clamped without blowing up FEC.
	now = now.Add(15 * time.Millisecond)
	ctrl.OnWireOutcomes(now, 10, 15, 1, true, 20*time.Millisecond)
	rAfterSpike, _, _, _ := ctrl.Redundancy(TrackStream, now, 2000)
	if rAfterSpike > 0.35 {
		t.Fatalf("excess congestion spike inflated FEC redundancy to %.3f (want <= 0.35)", rAfterSpike)
	}
}

func TestTrackDecoderRecoveryQueuePreservesHighRateMaskOverflow(t *testing.T) {
	dec := NewTrackDecoder(TrackStream)
	// Recover symbols >64 IDs apart before QFAST_FEEDBACK is drained even once (simulates 500M-2G burst).
	dec.noteRecovered(100)
	dec.noteRecovered(102)
	dec.noteRecovered(200) // > 100+63 -> must push {100, mask=0b101} to recQueue instead of dropping!
	dec.noteRecovered(300) // > 200+63 -> must push {200, mask=0b1} to recQueue!

	seen := map[uint64]bool{}
	for range 12 {
		base, mask, ok := dec.DrainRecovered()
		if !ok {
			break
		}
		for i := range uint64(64) {
			if mask&(uint64(1)<<i) != 0 {
				seen[base+i] = true
			}
		}
	}
	for _, want := range []uint64{100, 102, 200, 300} {
		if !seen[want] {
			t.Fatalf("recovered symbol %d was silently dropped from recMask queue (seen=%v)", want, seen)
		}
	}

	// Regression: after DrainRecovered sends sym 500, recovering unsent sym 510 and then
	// jumping to sym 620 (diff=120 >= 64) must preserve sym 510 in recQueue, AND a delayed
	// out-of-order recovery of sym 540 (< recBase=620, back=80 >= 64) must also be preserved!
	dec2 := NewTrackDecoder(TrackStream)
	dec2.noteRecovered(500)
	if _, _, ok := dec2.DrainRecovered(); !ok {
		t.Fatal("expected initial DrainRecovered to succeed")
	}
	dec2.noteRecovered(510) // unsent bit added to partially drained window
	dec2.noteRecovered(620) // diff=120 >= 64 -> must queue window containing 510
	dec2.noteRecovered(540) // delayed symID < recBase (back=80 >= 64) -> must also queue

	seen2 := map[uint64]bool{}
	for range 16 {
		base, mask, ok := dec2.DrainRecovered()
		if !ok {
			break
		}
		for i := range uint64(64) {
			if mask&(uint64(1)<<i) != 0 {
				seen2[base+i] = true
			}
		}
	}
	for _, want := range []uint64{510, 540, 620} {
		if !seen2[want] {
			t.Fatalf("unsent/out-of-order recovered symbol %d was dropped (seen=%v)", want, seen2)
		}
	}
}

func TestControllerSplitACKBurstAndCleanShortWinDecay(t *testing.T) {
	ctrl := NewController(ControllerConfig{Enabled: true, Priority: PriorityZeroRetx})
	now := time.Now()
	// Simulate 4-packet contiguous bursts split across 4 consecutive ACKs: (1,1),(1,0),(1,0),(1,0).
	for b := range 4 {
		ctrl.OnWireOutcomes(now, 40, 1, 1, false, 100*time.Millisecond)
		now = now.Add(5 * time.Millisecond)
		for range 3 {
			ctrl.OnWireOutcomes(now, 2, 1, 0, false, 100*time.Millisecond)
			now = now.Add(2 * time.Millisecond)
		}
		_ = b
	}
	_, burst := ctrl.EstimatedLoss(now)
	if burst < 2.5 {
		t.Fatalf("split-ACK 4-packet burst underreported meanBurst=%.2f (want >= 2.5)", burst)
	}
	// Following an overwhelmingly clean high-rate short window (<0.25% loss over >=768 packets)
	// once the old burst has aged past shortWin (240ms) while still inside medWin (2000ms),
	// stale burst memory must not keep redundancy inflated.
	now = now.Add(350 * time.Millisecond)
	ctrl.OnWireOutcomes(now, 900, 1, 1, false, 20*time.Millisecond)
	pAfter, burstAfter := ctrl.EstimatedLoss(now)
	if burstAfter > 1.5 || pAfter > 0.05 {
		t.Fatalf("clean high-rate short window failed to decay stale spike: pEst=%.4f burst=%.2f", pAfter, burstAfter)
	}
}

func TestControllerHighRateIsolatedBlipFastDecayToZero(t *testing.T) {
	// Isolated <0.1% blip on a 2 Gbps link (9 lost out of 13865 = 0.065%) followed by
	// >=2048 consecutive clean packets must decay to 0% immediately (even within 20ms < 400ms)
	// so full UDP_SEGMENT GSO resumes without stalling throughput for 400ms.
	ctrl := NewController(ControllerConfig{Enabled: true, Priority: PriorityZeroRetx})
	now := time.Now()
	ctrl.OnWireOutcomes(now, 13856, 9, 2, false, 80*time.Millisecond)
	now = now.Add(15 * time.Millisecond)
	ctrl.OnWireOutcomes(now, 2500, 0, 0, false, 80*time.Millisecond)
	rBlip, _, _, _ := ctrl.Redundancy(TrackStream, now, 20000)
	if rBlip != 0 {
		t.Fatalf("isolated 0.065%% blip followed by 2500 clean packets failed fast decay: r=%.4f", rBlip)
	}

	// Genuine 0.3% persistent physical loss (42 / 14000) must stay protected!
	ctrl03 := NewController(ControllerConfig{Enabled: true, Priority: PriorityZeroRetx})
	t0 := time.Now()
	for range 10 {
		ctrl03.OnWireOutcomes(t0, 1396, 4, 4, false, 80*time.Millisecond)
		t0 = t0.Add(20 * time.Millisecond)
	}
	r03, _, _, _ := ctrl03.Redundancy(TrackStream, t0, 20000)
	if r03 <= 0.01 {
		t.Fatalf("genuine 0.3%% physical loss lost FEC protection: r=%.4f", r03)
	}
}
