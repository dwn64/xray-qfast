package fec

import (
	"bytes"
	"math/rand/v2"
	"testing"
	"time"
)

func TestGF256SIMDBitExactAgainstScalar(t *testing.T) {
	rng := rand.New(rand.NewPCG(2027, 42))
	lengths := []int{0, 1, 2, 7, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 127, 128, 255, 513, 1200, 1452, 1500}
	offsets := []int{0, 1, 3, 7}

	// Test every multiplier c in [0..255] across representative lengths and alignments.
	srcBacking := make([]byte, 1600)
	dstInit := make([]byte, 1600)
	for i := range srcBacking {
		srcBacking[i] = byte(rng.Uint32())
		dstInit[i] = byte(rng.Uint32())
	}

	got := make([]byte, 1600)
	want := make([]byte, 1600)

	for c := range 256 {
		cb := byte(c)
		for _, n := range lengths {
			off := offsets[(c+n)%len(offsets)]
			src := srcBacking[off : off+n]

			// 1. gfMulAdd
			copy(got[off:off+n], dstInit[off:off+n])
			copy(want[off:off+n], dstInit[off:off+n])
			gfMulAdd(got[off:off+n], src, cb)
			if cb != 0 && n > 0 {
				gfMulAddScalar(want[off:off+n], src, cb)
			}
			if !bytes.Equal(got[off:off+n], want[off:off+n]) {
				t.Fatalf("gfMulAdd mismatch at c=%d n=%d off=%d", c, n, off)
			}

			// 2. gfScaleInPlace
			copy(got[off:off+n], dstInit[off:off+n])
			copy(want[off:off+n], dstInit[off:off+n])
			gfScaleInPlace(got[off:off+n], cb)
			switch cb {
			case 0:
				clear(want[off : off+n])
			case 1:
			default:
				gfScaleScalar(want[off:off+n], cb)
			}
			if !bytes.Equal(got[off:off+n], want[off:off+n]) {
				t.Fatalf("gfScaleInPlace mismatch at c=%d n=%d off=%d", c, n, off)
			}
		}
	}
}

func TestDynamicRateAwareFECScalesTo1To2AtLowSpeedAndZeroOnClean(t *testing.T) {
	// 1. Low-speed (~3 Mbps = ~300 pkt/s) harsh 30% bursty loss (B=2.5):
	//    Dynamic FEC must scale aggressively above 100% (up toward 1:2 = 200% / 3x packets).
	ctrl := NewController(ControllerConfig{Enabled: true, Priority: PriorityZeroRetx})
	now := time.Now()
	for range 20 {
		// 15 pkts per 50ms = 300 pkt/s (~3.5 Mbps), 30% loss with B=2.5 (~4-5 lost in 2 runs).
		ctrl.OnWireOutcomes(now, 10, 5, 2, false, 160*time.Millisecond)
		now = now.Add(50 * time.Millisecond)
	}
	rLow, _, tailLow, _ := ctrl.Redundancy(TrackStream, now, 500)
	t.Logf("Low-speed 30%% B=2.5 loss: r=%.2f (%.0f%%), tailCount=%d, ewmaWirePPS=%.0f", rLow, rLow*100, tailLow, ctrl.ewmaWirePPS)
	if rLow < 1.15 || rLow > 2.00 {
		t.Fatalf("expected low-speed 30%% B=2.5 redundancy in [1.15, 2.00], got %.3f", rLow)
	}
	if tailLow < 3 {
		t.Fatalf("expected tailCount >= 3 under heavy 30%% loss, got %d", tailLow)
	}

	// 2. Clean high-speed link must still decay cleanly to 0% overhead for full GSO.
	now = now.Add(3 * time.Second)
	for range 60 {
		ctrl.OnWireOutcomes(now, 200, 0, 0, false, 80*time.Millisecond)
		now = now.Add(50 * time.Millisecond)
	}
	rClean, _, _, _ := ctrl.Redundancy(TrackStream, now, 5000)
	if rClean != 0 {
		t.Fatalf("clean high-speed link failed to decay to 0%% redundancy: got %.4f", rClean)
	}
}

func TestDualLayerFECRecoversSevereBurstsAndWebpageSmallFiles(t *testing.T) {
	runDualLayerSim := func(name string, totalPkts int, pRaw, meanB float64, pps float64, seed uint64) (recoveredPct, avgDelayPkts float64, unrecovered int) {
		rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b9))
		enc := NewTrackEncoder(TrackStream)
		dec := NewTrackDecoder(TrackStream)
		ctrl := NewController(ControllerConfig{Enabled: true, Priority: PriorityZeroRetx})
		now := time.Now()
		step := time.Duration(float64(time.Second) / pps)
		var rBuf [MaxSymbolSize]byte

		originals := make([][]byte, totalPkts)
		delivered := make([]bool, totalPkts)
		recDelaySum := 0
		recDelayCnt := 0

		p10 := 1.0 / meanB
		p01 := p10 * pRaw / (1.0 - pRaw)
		inBad := false
		nextDrop := func() bool {
			if inBad {
				if rng.Float64() < p10 {
					inBad = false
				}
			} else if rng.Float64() < p01 {
				inBad = true
			}
			return inBad
		}

		var ackW, lostW, runW int
		prevLost := false
		recordOutcome := func(dropped bool) {
			if dropped {
				lostW++
				if !prevLost {
					runW++
				}
				prevLost = true
			} else {
				ackW++
				prevLost = false
			}
			if ackW+lostW >= 12 {
				ctrl.OnWireOutcomes(now, ackW, lostW, runW, false, 140*time.Millisecond)
				ackW, lostW, runW = 0, 0, 0
			}
		}

		totalDrops := 0
		totalRepairs := 0
		for i := range totalPkts {
			p := make([]byte, 1180)
			p[0], p[1] = byte(i>>8), byte(i)
			p[len(p)-1] = byte(i * 31)
			originals[i] = p

			r, baseW, tailCnt, cold := ctrl.Redundancy(TrackStream, now, enc.SinceIdleSources(now))
			symID, due := enc.AddSource(uint64(i+1), p, now, r, cold)
			dropped := nextDrop()
			recordOutcome(dropped)
			if dropped {
				totalDrops++
			} else {
				_, recs := dec.OnSourceReceived(symID, p)
				delivered[symID] = true
				for _, rec := range recs {
					if !bytes.Equal(rec.Payload, originals[rec.SymID]) {
						t.Fatalf("%s: payload mismatch on recovered sym %d", name, rec.SymID)
					}
					if !delivered[rec.SymID] {
						delivered[rec.SymID] = true
						recDelaySum += int(symID - rec.SymID)
						recDelayCnt++
					}
				}
			}
			_, meanBurst := ctrl.EstimatedLoss(now)
			for range due {
				layerW := ctrl.RepairWindowForLayer(TrackStream, baseW, r, meanBurst, enc.RepairSeq(), cold)
				if rp, ok := enc.BuildRepair(rBuf[:], now, layerW, MaxSymbolSize); ok {
					totalRepairs++
					rDrop := nextDrop()
					recordOutcome(rDrop)
					if !rDrop {
						for _, rec := range dec.OnRepairReceived(rp.FirstSym, rp.Count, rp.Seed, rp.Data) {
							if !bytes.Equal(rec.Payload, originals[rec.SymID]) {
								t.Fatalf("%s: repair payload mismatch on sym %d", name, rec.SymID)
							}
							if !delivered[rec.SymID] {
								delivered[rec.SymID] = true
								recDelaySum += int(symID - rec.SymID)
								recDelayCnt++
							}
						}
					}
				}
			}
			if i == totalPkts-1 {
				enc.ArmTailRepair(now, 4*time.Millisecond, tailCnt)
				now = now.Add(5 * time.Millisecond)
				for range enc.ConsumeTailDue(now) {
					layerW := ctrl.RepairWindowForLayer(TrackStream, baseW, r, meanBurst, enc.RepairSeq(), cold)
					if rp, ok := enc.BuildRepair(rBuf[:], now, layerW, MaxSymbolSize); ok {
						totalRepairs++
						if !nextDrop() {
							for _, rec := range dec.OnRepairReceived(rp.FirstSym, rp.Count, rp.Seed, rp.Data) {
								if !delivered[rec.SymID] {
									delivered[rec.SymID] = true
									recDelaySum += int(symID - rec.SymID)
									recDelayCnt++
								}
							}
						}
					}
				}
			}
			now = now.Add(step)
		}

		for _, ok := range delivered {
			if !ok {
				unrecovered++
			}
		}
		if totalDrops > 0 {
			recoveredPct = float64(totalDrops-unrecovered) * 100.0 / float64(totalDrops)
		} else {
			recoveredPct = 100
		}
		if recDelayCnt > 0 {
			avgDelayPkts = float64(recDelaySum) / float64(recDelayCnt)
		}
		t.Logf("%s: pkts=%d drops=%d unrecovered=%d (residual=%.2f%%, recovered=%.1f%%) repairs=%d (ratio=%.0f%%) avgRecDelay=%.1f pkts",
			name, totalPkts, totalDrops, unrecovered, float64(unrecovered)*100/float64(totalPkts),
			recoveredPct, totalRepairs, float64(totalRepairs)*100/float64(totalPkts), avgDelayPkts)
		return recoveredPct, avgDelayPkts, unrecovered
	}

	// Scenario A: Extreme weak public link (300 pkt/s ~3.5 Mbps, 25% loss, burst=2.5)
	// Dual-layer + up-to-1:2 dynamic FEC should recover >95% of all dropped packets in 0-RTT!
	recPct, _, unrec := runDualLayerSim("LowSpeed-25%-B2.5", 1000, 0.25, 2.5, 300, 777)
	if recPct < 94.0 || unrec > 18 {
		t.Fatalf("LowSpeed 25%% B=2.5 Dual-Layer FEC recovery too weak: %.1f%% (unrec=%d/1000)", recPct, unrec)
	}

	// Scenario B: Webpage first-screen small-file burst (300KB = 256 pkts, 3% B=2 loss, 2000 pkt/s).
	// 15 pkts at 2000 pkt/s = 7.5ms (20x faster than a 150ms QUIC retransmission RTT!).
	_, avgDelay, unrecWeb := runDualLayerSim("Webpage-300KB-3%-B2", 256, 0.03, 2.0, 2000, 888)
	if unrecWeb > 2 {
		t.Fatalf("Webpage 300KB 3%% B=2 had too many unrecovered drops: %d/256", unrecWeb)
	}
	if avgDelay > 18.0 {
		t.Fatalf("Dual-Layer FEC recovery delay too high for webpage small files: %.1f pkts", avgDelay)
	}

	// Scenario C: Heavy bursty loss (12% loss, meanBurst=3.5, 1000 pkts) averaged across 5
	// independent PRNG seeds to verify genuine mathematical robustness (not single-seed luck).
	var sumRec, sumDelay float64
	for s := range uint64(5) {
		recBurst, avgBurstDelay, _ := runDualLayerSim("HeavyBurst-12%-B3.5", 1000, 0.12, 3.5, 1200, 999+s*17)
		sumRec += recBurst
		sumDelay += avgBurstDelay
	}
	avgRec := sumRec / 5.0
	avgBurstDelay := sumDelay / 5.0
	if avgRec < 94.0 {
		t.Fatalf("HeavyBurst 12%% B=3.5 5-seed average Dual-Layer recovery too weak: %.1f%% (want >= 94%%)", avgRec)
	}
	if avgBurstDelay > 15.0 {
		t.Fatalf("HeavyBurst 12%% B=3.5 5-seed average recovery delay too high: %.1f pkts", avgBurstDelay)
	}
}

func TestFECExplicitMaxOverheadCapAndIdleGapPPSReset(t *testing.T) {
	// 1. Explicit low MaxOverheadPct (20%) must strictly cap redundancy even on a low-speed 30% loss link,
	//    and Dual-Layer RepairWindowForLayer must remain valid.
	ctrlCap := NewController(ControllerConfig{Enabled: true, Priority: PriorityZeroRetx, MaxOverheadPct: 20})
	now := time.Now()
	for range 20 {
		ctrlCap.OnWireOutcomes(now, 10, 5, 2, false, 150*time.Millisecond)
		now = now.Add(50 * time.Millisecond)
	}
	for _, tr := range []uint8{TrackStream, TrackDatagram} {
		r, baseW, _, cold := ctrlCap.Redundancy(tr, now, 10)
		if r > 0.20001 {
			t.Fatalf("track=%d: explicit MaxOverheadPct=20 exceeded: got r=%.4f", tr, r)
		}
		_, mb := ctrlCap.EstimatedLoss(now)
		for seq := range uint64(8) {
			w := ctrlCap.RepairWindowForLayer(tr, baseW, r, mb, seq, cold)
			if w < 1 || w > baseW {
				t.Fatalf("track=%d seq=%d: invalid dual-layer window %d (baseW=%d)", tr, seq, w, baseW)
			}
		}
	}

	// 2. Explicit high MaxOverheadPct (180%) must raise the ceiling consistently for BOTH
	//    TrackStream and TrackDatagram on high-speed bursty-loss links (datagrams must never
	//    be silently stuck at the lower 65% default while streams exceed it).
	ctrlHigh := NewController(ControllerConfig{Enabled: true, Priority: PriorityBandwidth, MaxOverheadPct: 180})
	tHigh := time.Now()
	for range 20 {
		// 100 pkts / 50ms = 2000 pkt/s (high speed, lowSpeedFrac == 0), 14% loss, B=3.0 (14 lost in 5 runs).
		ctrlHigh.OnWireOutcomes(tHigh, 86, 14, 5, false, 120*time.Millisecond)
		tHigh = tHigh.Add(50 * time.Millisecond)
	}
	rStreamHigh, _, _, _ := ctrlHigh.Redundancy(TrackStream, tHigh, 500)
	rDgramHigh, _, _, _ := ctrlHigh.Redundancy(TrackDatagram, tHigh, 500)
	if rDgramHigh <= 0.65 || rDgramHigh > 1.80001 {
		t.Fatalf("explicit MaxOverheadPct=180 on high-speed bursty link: TrackDatagram r=%.4f (want in (0.65, 1.80])", rDgramHigh)
	}
	if rDgramHigh < rStreamHigh {
		t.Fatalf("explicit MaxOverheadPct=180: TrackDatagram r=%.4f must not be below TrackStream r=%.4f", rDgramHigh, rStreamHigh)
	}

	// 3. Idle gap (>2s) after high-speed traffic must reset PPS sampling window instead of
	//    dividing the new burst by the idle silence (which falsely produced <5 pkt/s).
	ctrlIdle := NewController(ControllerConfig{Enabled: true, Priority: PriorityZeroRetx})
	t0 := time.Now()
	for range 10 {
		ctrlIdle.OnWireOutcomes(t0, 500, 0, 0, false, 60*time.Millisecond)
		t0 = t0.Add(50 * time.Millisecond)
	}
	if ctrlIdle.ewmaWirePPS < 5000 {
		t.Fatalf("expected high-speed ewmaWirePPS >= 5000, got %.1f", ctrlIdle.ewmaWirePPS)
	}
	// 10s idle pause followed by a small initial ACK batch:
	t1 := t0.Add(10 * time.Second)
	ctrlIdle.OnWireOutcomes(t1, 20, 0, 0, false, 60*time.Millisecond)
	if ctrlIdle.ewmaWirePPS != 0 {
		t.Fatalf("expected ewmaWirePPS reset to 0 on >2s idle gap, got %.2f (falsely divided by idle gap)", ctrlIdle.ewmaWirePPS)
	}
	// Next 50ms of resumed high-speed traffic must immediately report high PPS:
	ctrlIdle.OnWireOutcomes(t1.Add(50*time.Millisecond), 500, 0, 0, false, 60*time.Millisecond)
	if ctrlIdle.ewmaWirePPS < 5000 {
		t.Fatalf("expected resumed high-speed ewmaWirePPS >= 5000, got %.1f", ctrlIdle.ewmaWirePPS)
	}
}
