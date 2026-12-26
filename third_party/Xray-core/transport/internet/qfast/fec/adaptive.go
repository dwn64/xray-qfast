package fec

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

const (
	lossAlphaUp            = 0.50
	longWindowMaxPkts      = 6000.0
	longDecayFactor        = 0.72
	congCutCooldown        = 250 * time.Millisecond
	congMinExcessRTT       = 18 * time.Millisecond
	longDecayInterval      = 5 * time.Second
	txPromoteCheckInterval = 40 * time.Millisecond
	tierMediumMinBytes     = 256 * 1024
)

// adaptiveController continuously solves for (D, P, smallP) from physical loss, burstiness,
// PPS, and RTT/OWD congestion signals, packing hot-path parameters into a single atomic uint64.
type adaptiveController struct {
	packed                                        atomic.Uint64
	ppsCounter, lastTXCheckNs                     atomic.Int64
	txBytesSinceIdle, lossObsSeq, consumedLossSeq atomic.Uint64
	linkRateBps, actualRatioHint                  atomic.Uint64
	interleaveAtom                                atomic.Int32
	congestedFlag                                 atomic.Bool
	queueExcessFn                                 atomic.Pointer[func() float64]
	peerRTTStatsFn                                atomic.Pointer[func() (time.Duration, time.Duration, time.Duration)]
	peerParamsFn                                  atomic.Pointer[func(int, int, time.Duration, uint64)]

	mu                            sync.Mutex
	cfg                           Config
	tier, d, p, smallP            int
	lastRawBps                    uint16
	coldStartEscort               bool
	ewmaLoss, ewmaPhysLoss        float64
	longLost, longPhysRx          float64
	longPhysLost, meanBurst       float64
	owdExcessFrac, ewmaPPS        float64
	belowTargetPkts               uint64
	lastLongDecay, lastLossAt     time.Time
	belowTargetSince, lastRaiseAt time.Time
	lastStepDn, lastCongCut       time.Time
	ppsWindowStart                time.Time
}

func newAdaptiveController(cfg Config) *adaptiveController {
	ac := &adaptiveController{cfg: cfg, tier: TierSmall, meanBurst: 1.0, ppsWindowStart: time.Now()}
	ac.interleaveAtom.Store(1)
	switch cfg.Mode {
	case ModeOff:
		ac.d = cfg.DataShards
	case ModeFixed:
		smallD := min(cfg.DataShards, 6)
		ac.d, ac.p = cfg.DataShards, cfg.ParityShards
		ac.smallP = scaledFlushParity(smallD, max(cfg.DataShards, smallD), cfg.ParityShards)
	default:
		d, p, il := ac.solveDPLocked(0, 0)
		_, sp, _ := ac.solveDPLocked(0, min(d, 6))
		if cfg.Profile == ProfileExtreme {
			d, p, il = 6, min(3, maxParityFor(6, cfg.MaxOverhead)), 1
			sp = p
		}
		ac.d, ac.p, ac.smallP, ac.tier, ac.coldStartEscort = d, p, sp, shadowTierForD(d), p > 0
		ac.interleaveAtom.Store(int32(il))
	}
	ac.storePackedLocked()
	return ac
}

func (ac *adaptiveController) capOH() bool {
	return ac.cfg.explicitMaxOverhead || ac.cfg.Profile == ProfileBalanced
}

func (ac *adaptiveController) extremeFloor(d int, congested bool) int {
	if ac.cfg.Profile == ProfileExtreme && !congested {
		return min(2, maxParityFor(d, ac.cfg.MaxOverhead))
	}
	return 0
}

func (ac *adaptiveController) solveDPLocked(srtt time.Duration, fixedD int) (int, int, int) {
	pps := ac.ewmaPPS
	var txB, lrB uint64
	allowIL := false
	var tailFlushRatio float64
	if fixedD > 0 {
		pps = clampVal(ac.ewmaPPS*0.25, 20.0, 120.0)
	} else {
		txB, lrB = ac.txBytesSinceIdle.Load(), ac.linkRateBps.Load()
		allowIL = ac.cfg.Mode == ModeAuto
		if act := ac.actualRatioHint.Load(); act > 1000 && ac.d > 0 && ac.p > 0 {
			if planned := calcRatioMilli(ac.d, ac.p); act > planned+20 {
				tailFlushRatio = float64(act) / float64(planned)
			}
		}
	}
	maxOH := ac.effectiveMaxOHPct(fixedD > 0)
	d, p, il, _ := solveDynamicDPJoint(dynamicFECInput{
		bias: tendencyBiasForProfile(ac.cfg.Profile), ewmaPPS: pps, txBytesSinceIdle: txB, linkRateBps: lrB,
		srtt: srtt, ewmaPhysLoss: ac.ewmaPhysLoss, longPhysRx: ac.longPhysRx, longPhysLost: ac.longPhysLost,
		meanBurst: max(1.0, ac.meanBurst), owdExcessFrac: ac.owdExcessFrac, tailFlushRatio: tailFlushRatio,
		explicitMaxOH: ac.capOH() || fixedD == 0, allowInterleave: allowIL, maxOHPct: maxOH,
		fixedD: fixedD, maxPayload: ac.cfg.MaxPayload,
	})
	return d, p, il
}

func maxParityFor(d, maxOHPct int) int {
	if maxOHPct <= 0 || d <= 0 {
		return 0
	}
	return clampInt((d*maxOHPct)/100, 0, min(MaxParityShards, MaxTotalShards-d))
}

func (ac *adaptiveController) storePackedLocked() {
	ratio := min(calcRatioMilli(ac.d, ac.p), uint64(0x3FFFFF))
	ac.packed.Store(uint64(uint8(ac.d)) | (uint64(uint8(ac.p)) << 8) | (uint64(uint8(ac.smallP)) << 16) |
		(uint64(ac.tier&0x03) << 24) | (uint64(ac.lastRawBps) << 26) | (ratio << 42))
}

func (ac *adaptiveController) current() (int, int, uint64, uint16) {
	v := ac.packed.Load()
	return int(uint8(v)), int(uint8(v >> 8)), max(v>>42, uint64(1000)), uint16(v >> 26)
}

func (ac *adaptiveController) currentTier() int          { return int((ac.packed.Load() >> 24) & 0x03) }
func (ac *adaptiveController) ratioMilliFast() uint64    { return max(ac.packed.Load()>>42, uint64(1000)) }
func (ac *adaptiveController) setLinkRateBps(bps uint64) { ac.linkRateBps.Store(bps) }
func (ac *adaptiveController) isCongested() bool         { return ac.congestedFlag.Load() }
func (ac *adaptiveController) interleaveDepth() int {
	return clampInt(int(ac.interleaveAtom.Load()), 1, maxInterleave)
}

func (ac *adaptiveController) smallParity() (int, int) {
	v := ac.packed.Load()
	return clampInt(int(uint8(v)), 1, 6), int(uint8(v >> 16))
}

func (ac *adaptiveController) setQueueExcessFn(fn func() float64) { storeFn(&ac.queueExcessFn, fn) }

func (ac *adaptiveController) setPeerHooks(
	rttFn func() (time.Duration, time.Duration, time.Duration), paramsFn func(int, int, time.Duration, uint64),
) {
	storeFn(&ac.peerRTTStatsFn, rttFn)
	storeFn(&ac.peerParamsFn, paramsFn)
}

func (ac *adaptiveController) notifyPeerParams(d, p int, flush time.Duration, ratioMilli uint64) bool {
	if fn := ac.peerParamsFn.Load(); fn != nil && *fn != nil {
		(*fn)(d, p, flush, ratioMilli)
		return true
	}
	return false
}

func (ac *adaptiveController) effectiveFlushInterval() time.Duration {
	base := ac.cfg.FlushInterval
	if ac.cfg.Mode != ModeAuto {
		return base
	}
	if !ac.cfg.explicitFlushInterval {
		if srtt, _, _ := ac.sampleRTTStats(); srtt > 0 {
			base = continuousFlushInterval(srtt, tendencyBiasForProfile(ac.cfg.Profile))
		}
	}
	if ac.cfg.Profile == ProfileExtreme {
		return min(base, 5*time.Millisecond)
	}
	return base
}

func calcRatioMilli(d, p int) uint64 {
	if p <= 0 || d <= 0 {
		return 1000
	}
	return uint64(1000*(d+p)+d/2) / uint64(d)
}

func (ac *adaptiveController) recordTx(pkts, bytes int) {
	if ac.cfg.Mode == ModeAuto && pkts > 0 {
		ac.ppsCounter.Add(int64(pkts))
		if bytes > 0 {
			ac.txBytesSinceIdle.Add(uint64(bytes))
		}
	}
}

func (ac *adaptiveController) samplePPSLocked(now time.Time, minWin time.Duration, alpha float64, decayIdle bool) {
	elapsed := now.Sub(ac.ppsWindowStart)
	if elapsed < minWin {
		return
	}
	if cnt := ac.ppsCounter.Swap(0); cnt > 0 {
		inst := float64(cnt) / elapsed.Seconds()
		if ac.ewmaPPS == 0 {
			ac.ewmaPPS = inst
		} else {
			ac.ewmaPPS = ewmaUpdate(ac.ewmaPPS, inst, alpha)
		}
		ac.ppsWindowStart = now
	} else if decayIdle && elapsed >= 150*time.Millisecond && ac.ewmaPPS > 0 {
		if ac.ewmaPPS *= 0.4; ac.ewmaPPS < 10 {
			ac.ewmaPPS = 0
		}
		ac.ppsWindowStart = now
	}
}

func (ac *adaptiveController) maybePromoteTX(now time.Time) (int, int, int, time.Duration, uint64, bool) {
	if ac.cfg.Mode != ModeAuto || ac.currentTier() >= TierMegaBulk {
		return 0, 0, 0, 0, 0, false
	}
	minBytes := uint64(tierMediumMinBytes)
	if rate := ac.linkRateBps.Load(); rate > 0 {
		srtt, _, _ := ac.sampleRTTStats()
		if srtt <= 0 {
			srtt = 120 * time.Millisecond
		}
		floorBytes := uint64(max(ac.cfg.MaxPayload, MaxPayloadSize/2) * 8)
		minBytes = min(max(uint64(float64(rate)*srtt.Seconds())/12, floorBytes), minBytes)
	}
	nowNs, prevNs := now.UnixNano(), ac.lastTXCheckNs.Load()
	if ac.txBytesSinceIdle.Load() < minBytes ||
		(prevNs > 0 && nowNs-prevNs < int64(txPromoteCheckInterval)) ||
		!ac.lastTXCheckNs.CompareAndSwap(prevNs, nowNs) {
		return 0, 0, 0, 0, 0, false
	}
	ac.mu.Lock()
	defer ac.mu.Unlock()
	if ac.tier >= TierMegaBulk {
		return 0, 0, 0, 0, 0, false
	}
	ac.samplePPSLocked(now, txPromoteCheckInterval, 0.6, false)
	srtt, _, _ := ac.sampleRTTStats()
	oldD, oldP := ac.d, ac.p
	d, p, ratioMilli, changed := ac.recomputeContinuousLocked(srtt, now, false, 0, true)
	if changed && (d > oldD || p != oldP) {
		return d, p, ac.tier, ac.effectiveFlushInterval(), ratioMilli, true
	}
	return 0, 0, 0, 0, 0, false
}

func (ac *adaptiveController) snapshotState() AdaptiveSnapshot {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	return AdaptiveSnapshot{
		D: uint8(clampInt(ac.d, 1, MaxDataShards)), P: uint8(clampInt(ac.p, 0, MaxParityShards)),
		FlushMs:      uint8(clampInt(int(math.Round(ac.effectiveFlushInterval().Seconds()*1000)), 1, 100)),
		RawLossBps:   ac.lastRawBps,
		PhysLossBps:  uint16(clampInt(int(math.Round(ac.ewmaPhysLoss*10000)), 0, 10000)),
		BurstLenX100: uint16(clampInt(int(math.Round(max(1.0, ac.meanBurst)*100)), 100, 1200)),
	}
}

func (ac *adaptiveController) seedAdaptiveState(snap AdaptiveSnapshot, now time.Time) (int, int, uint64, bool) {
	if ac.cfg.Mode != ModeAuto {
		d, p, r, _ := ac.current()
		return d, p, r, false
	}
	ac.mu.Lock()
	defer ac.mu.Unlock()
	oldD, oldP, lossBps := ac.d, ac.p, snap.PhysLossBps
	if lossBps == 0 {
		lossBps = snap.RawLossBps
	}
	if lossBps == 0 && snap.BurstLenX100 <= 100 {
		return ac.d, ac.p, calcRatioMilli(ac.d, ac.p), false
	}
	if lossBps > 0 {
		l := clampVal(float64(lossBps)/10000, 0, 0.50)
		ac.ewmaPhysLoss, ac.ewmaLoss = max(ac.ewmaPhysLoss, l), max(ac.ewmaLoss, l)
		ac.lastRawBps, ac.lastLossAt = max(ac.lastRawBps, lossBps), now
	}
	if snap.BurstLenX100 > 100 {
		ac.meanBurst = max(ac.meanBurst, clampVal(float64(snap.BurstLenX100)/100, 1, 12))
	}
	srtt, _, _ := ac.sampleRTTStats()
	d, p, ratioMilli, _ := ac.recomputeContinuousLocked(srtt, now, false, 0, true)
	return d, p, ratioMilli, d != oldD || p != oldP
}

func (ac *adaptiveController) onIdleResume(now time.Time) (int, int, uint64, bool) {
	if ac.cfg.Mode != ModeAuto {
		d, p, r, _ := ac.current()
		return d, p, r, false
	}
	ac.txBytesSinceIdle.Store(0)
	ac.ppsCounter.Store(0)
	ac.lastTXCheckNs.Store(now.UnixNano())
	ac.mu.Lock()
	defer ac.mu.Unlock()
	ac.ppsWindowStart, ac.ewmaPPS = now, 0
	srtt, _, _ := ac.sampleRTTStats()
	return ac.recomputeContinuousLocked(srtt, now, false, 0, true)
}

func (ac *adaptiveController) effectiveMaxOHPct(isSmall bool) int {
	if ac.cfg.Mode == ModeFixed {
		return 100
	}
	if ac.cfg.explicitMaxOverhead || isSmall {
		return ac.cfg.MaxOverhead
	}
	switch ac.cfg.Profile {
	case ProfileExtreme:
		return ac.cfg.MaxOverhead
	case ProfileBandwidth:
		return min(ac.cfg.MaxOverhead, DefaultBandwidthBulkMaxOH)
	case ProfileBalanced:
		return min(ac.cfg.MaxOverhead, DefaultBalancedBulkMaxOH)
	default:
		return min(ac.cfg.MaxOverhead, DefaultZeroRetxBulkMaxOH)
	}
}

func (ac *adaptiveController) sampleRTTStats() (time.Duration, time.Duration, time.Duration) {
	if p := ac.peerRTTStatsFn.Load(); p != nil && *p != nil {
		return (*p)()
	}
	if ac.cfg.RTTStatsProvider != nil {
		return ac.cfg.RTTStatsProvider()
	}
	return 0, 0, 0
}

func (ac *adaptiveController) onFeedback(fb feedbackMsg, now time.Time) (int, int, uint64, bool) {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	ac.lastRawBps = fb.rawLossBps
	if ac.cfg.Mode != ModeAuto {
		ac.storePackedLocked()
		ac.lossObsSeq.Add(1)
		return ac.d, ac.p, calcRatioMilli(ac.d, ac.p), false
	}
	ac.samplePPSLocked(now, 50*time.Millisecond, 0.5, true)
	total := float64(fb.rxTotal) + float64(fb.lostTotal)
	rawLoss := clampVal(float64(fb.rawLossBps)/10000.0, 0, 0.90)
	if ac.lastLongDecay.IsZero() {
		ac.lastLongDecay = now
	} else if steps := int(now.Sub(ac.lastLongDecay) / longDecayInterval); steps > 0 {
		f := 0.0
		if steps <= 6 {
			f = math.Pow(longDecayFactor, float64(steps))
		}
		ac.longPhysRx, ac.longPhysLost, ac.longLost = ac.longPhysRx*f, ac.longPhysLost*f, ac.longLost*f
		ac.lastLongDecay = now
	}
	if fb.lostTotal > 0 || fb.unrecovered > 0 {
		ac.lastLossAt = now
	}
	unrecRatio := 0.0
	if fb.unrecovered > 0 && total > 0 {
		unrecRatio = float64(fb.unrecovered) / total
	}

	srtt, minRTT, meanDev := ac.sampleRTTStats()
	fnPtr := ac.queueExcessFn.Load()
	hasCCQueue := fnPtr != nil && *fnPtr != nil
	var ccQueueExcess float64
	if hasCCQueue {
		ccQueueExcess = clampVal((*fnPtr)(), 0, 1)
	}
	var congested bool
	if hasCCQueue {
		// Trust CC's jitter- and external-queue-adjusted QueueExcessFrac() rather than a
		// hardcoded 180ms raw OWD cutoff that would bypass extQueueFloorMs.
		congested = ccQueueExcess >= 0.72 && (rawLoss >= 0.01 || fb.unrecovered > 0)
	} else {
		owdCut := uint16(180)
		if minRTT > 0 {
			owdCut = uint16(clampVal(int(math.Round(float64(minRTT/time.Millisecond)*1.2)), 40, 240))
		}
		congested = fb.owdDeltaMs != OWDUnavailable && fb.owdDeltaMs >= owdCut && (rawLoss >= 0.01 || fb.unrecovered > 0)
	}
	if !congested && (!hasCCQueue || ccQueueExcess >= 0.35) && minRTT > 0 && srtt > minRTT {
		r := float64(srtt) / float64(minRTT)
		excessOK := srtt-minRTT >= max(congMinExcessRTT, time.Duration(2.5*float64(meanDev)))
		if (fb.unrecovered > 0 && r > 1.70 && unrecRatio >= 0.03) ||
			(excessOK && ((r > 1.35 && unrecRatio >= 0.025) || (r > 1.50 && rawLoss >= 0.08))) {
			congested = true
		}
	}
	ac.congestedFlag.Store(congested)

	bias := tendencyBiasForProfile(ac.cfg.Profile)
	qExcess := ac.sampleQueueExcessLocked(fb, srtt, minRTT, meanDev, hasCCQueue, ccQueueExcess, congested)
	ac.owdExcessFrac = ewmaUpdate(ac.owdExcessFrac, qExcess, 0.45)

	// Separate physical link loss from self-induced congestion tail drops.
	if qExcess <= 0.40 && !congested {
		physSample := rawLoss
		if fb.unrecovered > 0 && total > 0 && (rawLoss == 0 || unrecRatio > rawLoss*0.5) {
			physSample = min(0.90, max(physSample, rawLoss+0.15*unrecRatio))
		}
		a := lerpFloat(0.11, 0.24, bias)
		if physSample > ac.ewmaPhysLoss {
			switch {
			case physSample >= 0.08 && total >= 48:
				a = 0.65
			case total > 0 && total < 64:
				a = max(0.12, lossAlphaUp*(total/64.0))
			default:
				a = lossAlphaUp
			}
		}
		ac.ewmaPhysLoss = ewmaUpdate(ac.ewmaPhysLoss, physSample, a)
		ac.ewmaLoss = ac.ewmaPhysLoss
		ac.longPhysRx += float64(fb.rxTotal)
		ac.longPhysLost += float64(fb.lostTotal)
		if tot := ac.longPhysRx + ac.longPhysLost; tot > longWindowMaxPkts {
			s := longWindowMaxPkts / tot
			ac.longPhysRx, ac.longPhysLost = ac.longPhysRx*s, ac.longPhysLost*s
		}
		obsBurst, ba := 1.0, 0.12
		if fb.lossRuns > 0 && fb.lostTotal > 0 {
			// Exact two-state Gilbert-Elliott MLE: mean burst = lost / lossRuns (PPS-invariant).
			obsBurst = clampVal(float64(fb.lostTotal)/float64(fb.lossRuns), 1.0, 12.0)
			runsWeight := clampVal(float64(fb.lossRuns)/8.0, 0.15, 1.0)
			if obsBurst > ac.meanBurst {
				ba = 0.35 * runsWeight
			} else {
				ba = 0.22 * runsWeight
			}
		} else if rawLoss >= 0.003 && fb.maxBurst >= 2 {
			// Legacy peer fallback when lossRuns is omitted (0).
			expRand := max(1.0, math.Log(max(total, 16.0))/math.Log(1.0/clampVal(rawLoss, 0.005, 0.85)))
			if float64(fb.maxBurst) > expRand+0.5 {
				obsBurst = clampVal(float64(fb.maxBurst)-expRand+1.0, 1.0, 12.0)
			}
			if obsBurst > ac.meanBurst {
				ba = 0.35
			}
		}
		ac.meanBurst = ewmaUpdate(ac.meanBurst, obsBurst, ba)
	} else if rawLoss < ac.ewmaPhysLoss {
		ac.ewmaPhysLoss = ewmaUpdate(ac.ewmaPhysLoss, rawLoss, lerpFloat(0.08, 0.18, bias))
	}

	d, p, ratioMilli, changed := ac.recomputeContinuousLocked(srtt, now, fb.unrecovered > 0, uint64(total), false)
	ac.lossObsSeq.Add(1)
	return d, p, ratioMilli, changed
}

func (ac *adaptiveController) sampleQueueExcessLocked(
	fb feedbackMsg, srtt, minRTT, meanDev time.Duration, hasCCQueue bool, ccQueueExcess float64, congested bool,
) float64 {
	var qExcess float64
	if hasCCQueue {
		qExcess = ccQueueExcess
	} else if fb.owdDeltaMs != OWDUnavailable {
		qExcess = clampVal((float64(fb.owdDeltaMs)-65.0)/165.0, 0, 1)
	} else if minRTT > 0 && srtt > minRTT {
		excessMs := float64(srtt-minRTT) / float64(time.Millisecond)
		baseMs := max(25.0, 2.5*float64(meanDev)/float64(time.Millisecond))
		qExcess = clampVal((excessMs-baseMs)/max(100.0, float64(minRTT/time.Millisecond)), 0, 1)
	}
	if congested {
		qExcess = max(qExcess, 0.75)
	}
	return qExcess
}

func (ac *adaptiveController) recomputeContinuousLocked(
	srtt time.Duration, now time.Time, hadUnrec bool, samplePkts uint64, immediate bool,
) (int, int, uint64, bool) {
	oldD, oldP, oldTier := ac.d, ac.p, ac.tier
	bias, congested := tendencyBiasForProfile(ac.cfg.Profile), ac.congestedFlag.Load()
	targetD, targetP, targetIL := ac.solveDPLocked(srtt, 0)
	targetP = max(targetP, ac.extremeFloor(targetD, congested))
	newD, newP := targetD, ac.p

	switch {
	case immediate || absInt(targetD-oldD) >= 6:
		newP, ac.coldStartEscort = targetP, false
		ac.belowTargetSince, ac.belowTargetPkts = time.Time{}, 0
		if newP > oldP {
			ac.lastRaiseAt = now
		} else if newP < oldP {
			ac.lastStepDn = now
		}
	case (congested || ac.owdExcessFrac >= 0.65) && targetP < ac.p:
		if now.Sub(ac.lastCongCut) >= congCutCooldown {
			newP = max(targetP, ac.p-max(1, (ac.p-targetP+1)/2))
			ac.lastCongCut, ac.lastStepDn = now, now
		}
	case targetP > ac.p && !congested:
		newP, ac.lastRaiseAt, ac.coldStartEscort = targetP, now, false
		ac.belowTargetSince, ac.belowTargetPkts = time.Time{}, 0
	case targetP < ac.p && !hadUnrec:
		if ac.belowTargetSince.IsZero() {
			ac.belowTargetSince, ac.belowTargetPkts = now, samplePkts
		} else {
			ac.belowTargetPkts += samplePkts
		}
		cool := time.Duration(lerpFloat(1500, 600, bias)) * time.Millisecond
		if ac.coldStartEscort && ac.belowTargetPkts >= 48 && ac.ewmaPhysLoss < 0.002 {
			cool = 300 * time.Millisecond
		}
		if now.Sub(ac.belowTargetSince) >= cool && now.Sub(ac.lastRaiseAt) >= cool && now.Sub(ac.lastStepDn) >= cool {
			newP = max(targetP, ac.p-max(1, (ac.p-targetP)/2))
			ac.lastStepDn, ac.coldStartEscort = now, false
			if newP <= targetP {
				ac.belowTargetSince, ac.belowTargetPkts = time.Time{}, 0
			}
		}
	default:
		ac.belowTargetSince, ac.belowTargetPkts = time.Time{}, 0
	}

	if !immediate && absInt(newD-oldD) <= 1 && newP == oldP {
		newD = oldD
	}
	maxP := min(MaxParityShards, MaxTotalShards-newD, newD)
	if capOH := ac.effectiveMaxOHPct(false); capOH < 100 || ac.capOH() {
		maxP = min(maxP, maxParityFor(newD, capOH))
	}
	sd := clampInt(min(newD, 6), 1, 6)
	_, newSmallP, _ := ac.solveDPLocked(srtt, sd)
	ac.d, ac.p = newD, min(newP, maxP)
	ac.smallP, ac.tier = max(newSmallP, ac.extremeFloor(sd, congested)), shadowTierForD(newD)
	finalIL := targetIL
	if ac.cfg.Mode != ModeAuto || ac.p <= 0 || ac.d < 8 {
		finalIL = 1
	} else if finalIL <= 1 {
		finalIL = computeInterleaveDepth(ac.cfg.Mode, ac.d, ac.p, ac.meanBurst, ac.ewmaPPS, srtt)
	}
	ac.interleaveAtom.Store(int32(finalIL))
	ac.storePackedLocked()
	return ac.d, ac.p, calcRatioMilli(ac.d, ac.p), ac.d != oldD || ac.p != oldP || ac.tier != oldTier
}

func (ac *adaptiveController) consumeFreshRawLossBps() (uint16, bool) {
	for {
		seq, prev := ac.lossObsSeq.Load(), ac.consumedLossSeq.Load()
		if seq == 0 || seq == prev {
			return 0, false
		}
		if ac.consumedLossSeq.CompareAndSwap(prev, seq) {
			_, _, _, bps := ac.current()
			return bps, true
		}
	}
}

func scaledFlushParity(actualD, plannedD, plannedP int) int {
	if plannedP <= 0 || actualD <= 0 {
		return 0
	}
	if plannedD <= 0 {
		return min(plannedP, MaxParityShards)
	}
	return clampInt((actualD*plannedP+plannedD-1)/plannedD, 1, min(plannedP, MaxTotalShards-actualD))
}

func ewmaUpdate(cur, v, a float64) float64               { return a*v + (1-a)*cur }
func clampVal[T ~int | ~int64 | ~float64](v, lo, hi T) T { return min(max(v, lo), hi) }
func clampInt(v, lo, hi int) int                         { return min(max(v, lo), hi) }
func absInt(v int) int                                   { return max(v, -v) }
