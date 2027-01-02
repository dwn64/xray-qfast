package fec

import (
	"math"
	"time"
)

// Priority selects the top-level QFAST V2 optimization tendency.
type Priority uint8

const (
	PriorityZeroRetx  Priority = 0
	PriorityBandwidth Priority = 1
)

// ControllerConfig configures the QFAST V2 sliding-window FEC rate controller.
type ControllerConfig struct {
	Enabled        bool
	Priority       Priority
	MaxOverheadPct int // 0 = priority default (80..200% stream / 100..200% dgram for zero-retx; 45..150% stream / 65..150% dgram for bandwidth)
}

const (
	lossRingBuckets = 8
)

type lossBucket struct {
	started time.Time
	acked   int
	lost    int
	runs    int
}

type lossWindow struct {
	buckets   [lossRingBuckets]lossBucket
	cur       int
	bucketDur time.Duration
	maxAge    time.Duration
}

func newLossWindow(bucketDur time.Duration) lossWindow {
	return lossWindow{
		bucketDur: bucketDur,
		maxAge:    bucketDur * lossRingBuckets,
	}
}

func (w *lossWindow) add(now time.Time, acked, lost, runs int) {
	b := &w.buckets[w.cur]
	if b.started.IsZero() {
		b.started = now
	} else if now.Sub(b.started) >= w.bucketDur {
		w.cur = (w.cur + 1) % lossRingBuckets
		b = &w.buckets[w.cur]
		*b = lossBucket{started: now}
	}
	b.acked += acked
	b.lost += lost
	b.runs += runs
}

func (w *lossWindow) totals(now time.Time) (acked, lost, runs int) {
	for i := range w.buckets {
		b := &w.buckets[i]
		if b.started.IsZero() || now.Sub(b.started) > w.maxAge {
			continue
		}
		acked += b.acked
		lost += b.lost
		runs += b.runs
	}
	if lost > 0 && runs < 1 {
		runs = 1
	}
	return
}

// Controller computes monotonic, closed-form sliding-window FEC redundancy rates for
// TrackStream and TrackDatagram from true wire packet outcomes (including repair packets).
// Supports rate-aware aggressive scaling up to 1:2 (200% redundancy / 3x packets) on low-speed
// or heavy-loss links, while decaying cleanly to 0% on lossless paths for full GSO throughput.
type Controller struct {
	cfg ControllerConfig

	shortWin lossWindow // ~200ms..2*RTT responsive burst window
	medWin   lossWindow // ~2s steady-state window

	ewmaBurst        float64
	baselinePhysLoss float64
	congAllowedCarry float64
	lastLossAt       time.Time
	cleanStreak      uint64
	totalObserved    uint64
	nonCongObserved  uint64

	// Rate-awareness for dynamic low-speed / small-file aggressive FEC compensation.
	ppsWinStart time.Time
	ppsWinPkts  int
	ewmaWirePPS float64
	lastSRTT    time.Duration
}

func NewController(cfg ControllerConfig) *Controller {
	return &Controller{
		cfg:       cfg,
		shortWin:  newLossWindow(30 * time.Millisecond),
		medWin:    newLossWindow(250 * time.Millisecond),
		ewmaBurst: 1.0,
	}
}

func (c *Controller) SetConfig(cfg ControllerConfig) {
	c.cfg = cfg
}

func (c *Controller) Enabled() bool { return c.cfg.Enabled }

// OnWireOutcomes updates wire loss and burst estimators from real QUIC ACK outcomes.
// When inCongestionTailDrop is true (CC detected queue >= targetQ + loss), excess loss
// above the pre-congestion baselinePhysLoss is ignored so congestion drops do not inflate
// physical FEC — while NEVER freezing or stripping the established physical loss floor.
func (c *Controller) OnWireOutcomes(
	now time.Time, acked, lost, lossRuns int, inCongestionTailDrop bool, srtt time.Duration,
) {
	if acked <= 0 && lost <= 0 {
		return
	}
	c.totalObserved += uint64(acked + lost)

	// Track live wire packet rate (pkt/s) over ~50ms aggregation windows so low-speed /
	// weak links and small-file bursts can dynamically unlock up to 1:2 (200%) FEC protection.
	if c.ppsWinStart.IsZero() {
		c.ppsWinStart = now
		c.ppsWinPkts = acked + lost
	} else if dt := now.Sub(c.ppsWinStart); dt > 2*time.Second {
		// Idle gap (>2s): start a fresh PPS sampling window instead of dividing a new burst
		// by the entire idle duration (which would falsely classify a high-speed link as <5 pkt/s).
		c.ppsWinStart = now
		c.ppsWinPkts = acked + lost
		c.ewmaWirePPS = 0
	} else {
		c.ppsWinPkts += acked + lost
		if dt >= 50*time.Millisecond {
			instPPS := float64(c.ppsWinPkts) / dt.Seconds()
			if c.ewmaWirePPS == 0 {
				c.ewmaWirePPS = instPPS
			} else {
				c.ewmaWirePPS = 0.30*instPPS + 0.70*c.ewmaWirePPS
			}
			c.ppsWinStart = now
			c.ppsWinPkts = 0
		}
	}

	// Scale short/medium windows proportionally with RTT (~max(240ms, 2*srtt) & ~max(2s, 8*srtt))
	// without hard upper walls so high-RTT WAN/satellite paths retain multi-RTT loss memory.
	if srtt > 0 {
		c.lastSRTT = srtt
		want := max(30*time.Millisecond, srtt/4)
		c.shortWin.bucketDur = want
		c.shortWin.maxAge = want * lossRingBuckets
		wantMed := max(250*time.Millisecond, srtt)
		c.medWin.bucketDur = wantMed
		c.medWin.maxAge = wantMed * lossRingBuckets
	}

	effLost, effRuns := lost, max(lossRuns, 0)
	if inCongestionTailDrop {
		if c.nonCongObserved >= 32 || c.baselinePhysLoss > 0 {
			tot := acked + lost
			budget := c.congAllowedCarry + float64(tot)*c.baselinePhysLoss
			if lost == 0 {
				// Cap unused fractional carry at 1.0 so small per-ACK batches preserve real
				// physical loss rate without hoarding credit to admit large congestion bursts.
				c.congAllowedCarry = min(budget, 1.0)
			} else {
				allowed := int(math.Floor(budget + 1e-9))
				c.congAllowedCarry = min(budget-float64(allowed), 1.0)
				if effLost > allowed {
					if effRuns > 0 && effLost > 0 {
						effRuns = max(1, (allowed*effRuns+effLost/2)/effLost)
					}
					effLost = allowed
					if effLost == 0 {
						effRuns = 0
					}
				}
			}
		}
	} else {
		c.congAllowedCarry = 0
	}

	c.shortWin.add(now, acked, effLost, effRuns)
	c.medWin.add(now, acked, effLost, effRuns)

	if effLost > 0 {
		c.lastLossAt = now
		c.cleanStreak = 0
		if !inCongestionTailDrop {
			sa, sl, sr := c.shortWin.totals(now)
			_, ml, mr := c.medWin.totals(now)
			var obsB float64
			switch {
			case sr > 0 && sl >= 2 && (sa+sl >= 16 || effRuns == 0):
				obsB = clampFloat(float64(sl)/float64(sr), 1.0, 8.0)
				if mr >= 3 && ml >= 4 {
					medB := clampFloat(float64(ml)/float64(mr), 1.0, 8.0)
					obsB = max(obsB, medB)
				}
			case effRuns > 0:
				obsB = clampFloat(float64(effLost)/float64(effRuns), 1.0, 8.0)
			case mr > 0 && ml > 0:
				obsB = clampFloat(float64(ml)/float64(mr), 1.0, 8.0)
			}
			if obsB > 0 {
				alpha := 0.18
				if obsB > c.ewmaBurst {
					alpha = 0.45
				}
				c.ewmaBurst = alpha*obsB + (1-alpha)*c.ewmaBurst
			}
		}
	} else {
		if lost == 0 {
			c.cleanStreak += uint64(acked)
		}
		burstDecayDur := max(2*time.Second, c.lastSRTT*8)
		if c.ewmaBurst > 1.0 && !c.lastLossAt.IsZero() && now.Sub(c.lastLossAt) >= burstDecayDur {
			// Only decay burst-length memory after 2+ seconds of completely clean traffic;
			// never decay it between normal 1-2% bursts (which have ~50 clean packets between bursts).
			c.ewmaBurst = max(1.0, c.ewmaBurst-0.05)
		}
	}

	if !inCongestionTailDrop {
		c.nonCongObserved += uint64(acked + lost)
		sa, sl, _ := c.shortWin.totals(now)
		ma, ml, _ := c.medWin.totals(now)
		p := 0.0
		if sa+sl >= 16 {
			p = max(p, float64(sl)/float64(sa+sl))
		}
		if ma+ml >= 32 {
			p = max(p, float64(ml)/float64(ma+ml))
		}
		alpha := 0.25
		if p > c.baselinePhysLoss {
			alpha = 0.50
		}
		c.baselinePhysLoss = clampFloat(alpha*p+(1-alpha)*c.baselinePhysLoss, 0, 0.85)
	} else if lost == 0 && c.cleanStreak >= 384 {
		// >=384 consecutive clean wire packets (P<0.05% at 2% physical loss) while draining
		// congestion/policer proves physical loss is below any stale Startup spike; decay cleanly
		// without stripping baseline protection between normal physical loss events.
		c.baselinePhysLoss = clampFloat(0.85*c.baselinePhysLoss, 0, 0.85)
	}
}

// EstimatedLoss returns the conservative Wilson upper-bound physical loss rate and mean burst length.
func (c *Controller) EstimatedLoss(now time.Time) (pEst, meanBurst float64) {
	return c.estimatedLossForTrack(TrackDatagram, now)
}

func (c *Controller) estimatedLossForTrack(track uint8, now time.Time) (pEst, meanBurst float64) {
	z := 1.65
	if c.cfg.Priority == PriorityBandwidth {
		if track == TrackStream {
			z = 0.80
		} else {
			z = 1.0
		}
	} else if track == TrackStream {
		z = 1.40
	}
	sa, sl, _ := c.shortWin.totals(now)
	ma, ml, _ := c.medWin.totals(now)

	wilson := func(acked, lost int) float64 {
		n := acked + lost
		if n <= 0 || lost <= 0 {
			return 0
		}
		p := float64(lost) / float64(n)
		return clampFloat(p+z*math.Sqrt(p*(1.0-p)/float64(n+1)), 0, 0.85)
	}
	pShort := wilson(sa, sl)
	pMed := wilson(ma, ml)
	meanBurst = clampFloat(c.ewmaBurst, 1.0, 8.0)
	if (sl == 0 || (sa >= 4096 && sl*200 < sa)) && c.cleanStreak >= 4096 {
		// >=4096 consecutive clean packets (P<5e-6 even at 0.3% real loss) with <0.5% short-window
		// loss confirms an isolated high-rate scheduling/GC blip rather than active physical loss:
		// decay immediately to 0% so full GSO resumes without a 400ms stall.
		return 0, 1.0
	}
	quietWin := max(400*time.Millisecond, c.lastSRTT*2)
	if sl == 0 && c.cleanStreak >= 768 && (c.lastLossAt.IsZero() || now.Sub(c.lastLossAt) >= quietWin) {
		// >=768 consecutive clean packets over >=max(400ms, 2*srtt) with zero short-window loss
		// confirms zero active physical loss (e.g. post-policer lock): decay cleanly to 0% overhead.
		return 0, 1.0
	}
	if c.cleanStreak >= 2048 && sa >= 4096 && sl*1000 < sa {
		// Isolated <0.1% scheduling blip on a high-rate link followed by >=2048 consecutive
		// clean packets: decay immediately to 0% so full GSO resumes without 400ms stall.
		return 0, 1.0
	}
	if sl == 0 && c.cleanStreak >= 384 && (c.lastLossAt.IsZero() || now.Sub(c.lastLossAt) >= quietWin) {
		// Require >=384 consecutive clean packets (P<0.05% false trigger at 2% i.i.d. loss)
		// and >=max(400ms, 2*srtt) quiet time before decaying past medWin, so low-rate 2% loss links
		// stay protected while clean/post-policer links still decay promptly.
		pEst = min(pMed*0.20, c.baselinePhysLoss*0.5)
		meanBurst = 1.0
	} else if sa >= 768 && sl*400 < sa {
		// Overwhelmingly clean high-rate short window (<0.25% loss across >=768 packets):
		// do not let stale Startup/policer spikes in medWin + ewmaBurst hold high FEC.
		pEst = max(pShort, min(pMed*0.20, c.baselinePhysLoss*0.5))
		meanBurst = 1.0
	} else {
		pEst = max(pShort, pMed)
	}
	recentHold := max(1500*time.Millisecond, c.lastSRTT*6)
	if pEst == 0 && !c.lastLossAt.IsZero() && now.Sub(c.lastLossAt) < recentHold {
		pEst = c.baselinePhysLoss * 0.5
	}
	return pEst, meanBurst
}

// Redundancy computes the target sliding-window redundancy ratio r, target window size W,
// and tail repair count for the given track (TrackStream or TrackDatagram).
// Dynamically scales up to 1:2 (r = 2.0, 3x wire packets) when speed is low or physical/shared
// loss is severe, while staying 0% on clean steady links so full UDP_SEGMENT GSO runs unencumbered.
func (c *Controller) Redundancy(
	track uint8, now time.Time, sinceIdleSources uint64,
) (r float64, windowW int, tailCount int, coldEscort bool) {
	if !c.cfg.Enabled {
		return 0, DefaultWindowSize, 0, false
	}

	windowW = DefaultWindowSize
	if track == TrackStream {
		windowW = MaxWindowSize
	}
	pEst, meanBurst := c.estimatedLossForTrack(track, now)

	// Continuous low-speed factor in [0, 1]:
	//   <= 400 pkt/s (~4.5 Mbps): 1.0 (maximum low-speed redundancy headroom up to 1:2 = 200%)
	//   >= 1600 pkt/s (~19+ Mbps): 0.0 (lean high-speed curve; still expands up to 200% under >=20% loss)
	lowSpeedFrac := 0.0
	if c.ewmaWirePPS > 0 {
		lowSpeedFrac = clampFloat((1600.0-c.ewmaWirePPS)/1200.0, 0, 1.0)
	} else if c.totalObserved > 0 && c.totalObserved < 128 {
		lowSpeedFrac = 0.35
	}

	var k, rMax, dgramFloor, coldFloor float64
	earlyCold := sinceIdleSources < 16
	if c.cfg.Priority == PriorityBandwidth {
		if track == TrackDatagram {
			k, rMax, dgramFloor, coldFloor = 2.2, 0.65, 0.05, 0.12
			if earlyCold {
				coldFloor = 0.20
			}
			rMax = max(rMax, 0.65+0.85*lowSpeedFrac)
			if pEst >= 0.15 {
				rMax = max(rMax, clampFloat(0.65+(pEst-0.15)*4.2, 0.65, 1.50))
			}
		} else {
			k, rMax, dgramFloor, coldFloor = 1.2, 0.45, 0.0, 0.10
			if earlyCold {
				coldFloor = 0.18
			}
			k += 0.50 * lowSpeedFrac
			rMax = max(rMax, 0.45+1.05*lowSpeedFrac)
			if pEst >= 0.20 {
				rMax = max(rMax, clampFloat(0.45+(pEst-0.20)*4.2, 0.45, 1.50))
			}
		}
	} else {
		if track == TrackDatagram {
			k, rMax, dgramFloor, coldFloor = 3.0, 1.00, 0.15, 0.20
			if earlyCold {
				coldFloor = 0.35
			}
			rMax = max(rMax, 1.00+1.00*lowSpeedFrac)
			if pEst >= 0.15 {
				rMax = max(rMax, clampFloat(1.00+(pEst-0.15)*4.5, 1.00, 2.00))
			}
		} else {
			k, rMax, dgramFloor, coldFloor = 2.2, 0.80, 0.0, 0.20
			if earlyCold {
				coldFloor = 0.35
			}
			k += 0.80 * lowSpeedFrac
			rMax = max(rMax, 0.80+1.20*lowSpeedFrac)
			if pEst >= 0.10 && meanBurst >= 2.5 {
				rMax = max(rMax, clampFloat(0.80+(meanBurst-2.0)*0.25, 0.80, 1.35))
			}
			if pEst >= 0.20 {
				rMax = max(rMax, clampFloat(0.80+(pEst-0.20)*4.8, 0.80, 2.00))
			}
		}
	}
	if c.cfg.MaxOverheadPct > 0 {
		rMax = clampFloat(float64(c.cfg.MaxOverheadPct)/100.0, 0, 2.0)
	}

	r = solveClosedFormRedundancy(pEst, meanBurst, windowW, k, rMax)

	// Under severe low-speed loss (e.g. harsh 20-40% loss at low rate), apply an explicit
	// proactive boost floor so small files and weak links recover nearly 100% in 0-RTT.
	if lowSpeedFrac >= 0.4 && pEst >= 0.12 {
		boostFloor := min(rMax, pEst/(max(1.0-pEst, 0.25))*1.85*lowSpeedFrac+0.15)
		if r < boostFloor {
			r = min(boostFloor, rMax)
		}
	}

	// Cold-start proactive escort covers the full 64-packet RTT #1 server flight (webpage
	// HTML/CSS/JS first-screen) before RTT #1 ACK telemetry arrives, with stronger initial
	// protection on the opening 16 packets so 2-packet bursts never stall small web files.
	if sinceIdleSources < 64 {
		coldEscort = true
		if r < coldFloor {
			r = min(coldFloor, rMax)
		}
	}

	// Independent Datagram floor in zero-retx (or when loss detected in bandwidth mode)
	// so unreliable UDP is protected from packet #1 regardless of clean TCP history.
	if track == TrackDatagram && dgramFloor > 0 {
		if c.cfg.Priority == PriorityZeroRetx || pEst > 0 || coldEscort {
			if r < dgramFloor {
				r = min(dgramFloor, rMax)
			}
		}
	}

	// Tail repair count: protect final packets of webpage resources & sparse UDP bursts.
	if r > 0 {
		tailCount = 1
		if pEst >= 0.03 || meanBurst >= 2.0 || (track == TrackDatagram && pEst >= 0.015) ||
			(coldEscort && c.cfg.Priority == PriorityZeroRetx) {
			tailCount = 2
		}
		if pEst >= 0.15 || (lowSpeedFrac >= 0.5 && pEst >= 0.08) || meanBurst >= 3.5 {
			tailCount = 3
		}
	}
	return r, windowW, tailCount, coldEscort
}

// RepairWindowForLayer implements Dual-Layer Sliding-Window FEC on top of the unified
// GF(2^8) incremental RREF decoder (zero wire-protocol changes):
//   - Layer 1 (Fast Local Layer, W=4..8): minimizes recovery latency for isolated and
//     short-burst losses (especially webpage small files and real-time UDP).
//   - Layer 2 (Deep Macro Layer, W=24..32): bridges heavy consecutive bursts (4-12+ dropped
//     packets) and cascades cleanly with Layer 1 inside the decoder's RREF solver.
func (c *Controller) RepairWindowForLayer(
	track uint8, baseW int, r, meanBurst float64, repairSeq uint64, coldEscort bool,
) int {
	if baseW <= 8 || r <= 0 {
		return baseW
	}
	// Incremental RREF already solves isolated 1-packet drops with zero extra wait using full
	// baseW macro equations. Only split off narrow Layer-1 local repairs when redundancy is
	// abundant (r >= 0.45, e.g. heavy loss / low-speed up to 200%) or during Stream cold-start
	// escort — never thin out modest-redundancy TrackDatagram (e.g. 2% UDP) burst-bridging capacity.
	if !(coldEscort && track == TrackStream) && r < 0.45 {
		return baseW
	}
	b := max(meanBurst, 1.0)
	spacing := int(math.Ceil(1.0 / max(r, 0.05)))
	wFast := max(spacing+int(math.Ceil(b)), int(math.Ceil(b*2.5)))
	wFast = max(wFast, 4)
	if wFast >= (baseW*2)/3 {
		return baseW
	}
	// Adaptive Dual-Layer cadence: dedicate 75-80% of repairs to the wide macro layer (W=24/32)
	// so multi-packet bursts never starve for wide MDS equations, while interleaving 20-25%
	// fast local Layer-1 equations for instant recovery and RREF cascading under heavy bursts.
	fastEvery := uint64(4)
	if b >= 3.0 {
		fastEvery = 5
	}
	if repairSeq%fastEvery == 0 {
		return wFast
	}
	return baseW
}

// solveClosedFormRedundancy computes the monotonic sliding-window repair ratio:
//
//	N = W + R,  mu = N * p,  sigma = sqrt(N * p * (1-p) * VIF)
//	R = max(mu + k * sigma, ceil(B) when p >= 0.2% and B >= 1.5)
//	r = min(R / W, rMax)
//
// Guarantees strict monotonicity in both p and B (never collapses to 0 on heavy bursts).
func solveClosedFormRedundancy(p, meanBurst float64, W int, k, rMax float64) float64 {
	if p <= 0 || W <= 0 || rMax <= 0 {
		return 0
	}
	p = clampFloat(p, 0, 0.85)
	B := clampFloat(meanBurst, 1.0, 12.0)

	// Two-state Gilbert-Elliott asymptotic variance inflation factor (1 + rho) / (1 - rho).
	rho := 0.0
	if B > 1.0/(1.0-p)+1e-6 {
		p10 := clampFloat(1.0/B, 0.05, 1.0-p)
		p01 := clampFloat(p10*p/(1.0-p), 0, 0.95)
		rho = clampFloat(1.0-p01-p10, 0, 0.96)
	}
	vif := (1.0 + rho) / max(1.0-rho, 0.05)

	wf := float64(W)
	R := wf * p / max(1.0-p, 0.15)
	for range 3 {
		N := wf + R
		mu := N * p
		sigma := math.Sqrt(N * p * (1.0 - p) * vif)
		R = mu + k*sigma
		if p >= 0.002 && B >= 1.5 {
			R = max(R, math.Ceil(B))
		}
	}
	return min(R/wf, rMax)
}

func clampFloat(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
