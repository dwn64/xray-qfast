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
