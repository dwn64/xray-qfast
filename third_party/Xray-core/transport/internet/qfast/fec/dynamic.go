package fec

import (
	"math"
	"time"
)

const (
	TendencyBiasZeroRetx  = 0.25
	TendencyBiasBandwidth = 0.85
)

// AdaptiveSnapshot captures measured link loss and burst state for warm seeding.
type AdaptiveSnapshot struct {
	D, P, FlushMs                         uint8
	RawLossBps, PhysLossBps, BurstLenX100 uint16
}

type dynamicFECInput struct {
	bias, ewmaPPS, ewmaPhysLoss    float64
	longPhysRx, longPhysLost       float64
	meanBurst, owdExcessFrac       float64
	tailFlushRatio                 float64
	txBytesSinceIdle, linkRateBps  uint64
	srtt                           time.Duration
	explicitMaxOH, allowInterleave bool
	maxOHPct, fixedD, maxPayload   int
}

var profileBias = map[string]float64{
	ProfileBandwidth: TendencyBiasBandwidth,
	ProfileBalanced:  0.55,
	ProfileExtreme:   0.0,
}

func tendencyBiasForProfile(profile string) float64 {
	if b, ok := profileBias[profile]; ok {
		return b
	}
	return TendencyBiasZeroRetx
}

func lerpFloat(a, b, t float64) float64 { return a + (b-a)*t }

// solveDynamicDP jointly selects optimal (d, p) by maximizing
// log(efficiency) - lambda*E[unrecovered] - delayPenalty over a single-pass
// two-state Gilbert-Elliott Markov burst-loss DP (zero heap allocations).
func solveDynamicDP(in dynamicFECInput) (d, p int, expRetx float64) {
	d, p, _, expRetx = solveDynamicDPJoint(in)
	return d, p, expRetx
}

// solveDynamicDPJoint jointly selects optimal (d, p, interleave) across feasible block-interleaving
// strides I in {1, 2, 4}, modeling the I-step sub-sampled Markov eigenvalue decay rho^I so burst
// channels do not double-pay for both block interleaving and un-interleaved burst parity.
func solveDynamicDPJoint(in dynamicFECInput) (d, p, interleave int, expRetx float64) {
	bias, srtt := clampVal(in.bias, 0, 1), in.srtt
	if srtt <= 0 {
		srtt = 120 * time.Millisecond
	}
	srttSec, pps, longN := srtt.Seconds(), max(0.0, in.ewmaPPS), in.longPhysRx+in.longPhysLost
	bdpPkts := pps * srttSec
	maxPay := in.maxPayload
	if maxPay <= 0 {
		maxPay = MaxPayloadSize
	}
	pHat := clampVal(in.ewmaPhysLoss, 0, 0.90)
	if longN > 0 {
		pHat = max(pHat, clampVal(in.longPhysLost/longN, 0, 0.90)*lerpFloat(0.95, 0.55, bias))
	}
	if bias < 0.5 {
		pHat = min(max(pHat, (0.008*(1.0-2.0*bias)*60.0+in.longPhysLost)/(60.0+longN)), 0.90)
	}

	var dTarget, dLo, dHi int
	if in.fixedD > 0 {
		dTarget = clampInt(in.fixedD, 1, MaxDataShards)
		dLo, dHi = dTarget, dTarget
	} else {
		gDelay := clampVal(srttSec*lerpFloat(0.05, 0.08, bias)*(1.0+2.1*(1.0-math.Exp(-bdpPkts/84.0))), 0.004, 0.022)
		dRate := pps * gDelay
		if pHat >= 0.015 && bdpPkts >= 48 {
			dRate = max(dRate, min(pps*0.022, 32))
		}
		dCap := MaxDataShards
		dTarget = clampInt(int(math.Round(dRate)), 4, MaxDataShards)
		coldEscort := false
		if in.txBytesSinceIdle > 0 {
			bdpMin := float64(16 * maxPay)
			bdp := max(bdpMin, float64(256*1024))
			if in.linkRateBps > 0 {
				bdp = clampVal(float64(in.linkRateBps)*srttSec*0.25, bdpMin, 64*1024*1024)
			}
			rampD := clampInt(int(math.Round(6.0+26.0*(1.0-math.Exp(-float64(in.txBytesSinceIdle)/bdp)))), 6, MaxDataShards)
			dCap = rampD
			dTarget = min(dTarget, rampD)
		} else if longN < 16 && bdpPkts < 24 {
			dTarget = max(dTarget, 6)
			coldEscort = true
		}
		if coldEscort {
			dLo, dHi = dTarget, dTarget
		} else {
			dLo = max(4, dTarget-max(2, dTarget/4))
			dHi = min(dCap, dTarget+max(4, dTarget/2))
			if pps > 0 {
				maxDelayD := max(dTarget, int(math.Round(pps*0.024)))
				dHi = min(dHi, maxDelayD)
			}
			if dTarget >= 28 {
				dLo = max(dLo, 28)
			}
			dLo = min(dLo, dTarget)
			dHi = max(dHi, dTarget)
		}
	}

	burst := clampVal(in.meanBurst, 1.0, 12.0)
	baseLam := 1.0 + math.Exp(lerpFloat(math.Log(55.0), math.Log(0.95), bias))
	holScale := 1.0 + clampVal((burst-1.0)*0.82, 0, lerpFloat(1.90, 1.65, bias))*clampVal(bdpPkts/400.0, 0, 1.0)
	congDamp := clampVal(1.0-0.82*clampVal(in.owdExcessFrac, 0, 1), 0.15, 1.0)
	lambda := baseLam * clampVal(srttSec/0.14, 0.65, 1.85) * (1.0 + 3.2*math.Exp(-bdpPkts/42.0)) * holScale * congDamp
	gsoCost := 0.0
	if in.fixedD == 0 {
		gsoCost = 0.010 * (1.0 - math.Exp(-pps/600.0))
	}
	tailInflate := clampVal(in.tailFlushRatio-1.0, 0, 0.25)

	maxPForD := func(cd int) int {
		mp := min(MaxParityShards, MaxTotalShards-cd, cd)
		if in.explicitMaxOH {
			mp = min(mp, maxParityFor(cd, in.maxOHPct))
		}
		return mp
	}
	nMax := 0
	for cd := dLo; cd <= dHi; cd++ {
		if mp := maxPForD(cd); mp > 0 {
			nMax = max(nMax, cd+mp)
		}
	}
	nMax = min(nMax, MaxTotalShards)
	if nMax <= 0 || pHat <= 0 {
		return dTarget, 0, 1, pHat
	}

	baseP01, baseP10 := pHat, 1.0-pHat
	if burst > 1.0/(1.0-pHat)+1e-6 {
		baseP10 = clampVal(1.0/burst, 0.05, 1.0-pHat)
		baseP01 = clampVal(baseP10*pHat/(1.0-pHat), 0, 0.95)
	}
	rho := clampVal(1.0-baseP01-baseP10, 0, 0.98)

	var strides [3]int
	strideCnt := 1
	strides[0] = 1
	maxILDelay := clampVal(srttSec*0.12, 0.006, 0.015)
	if in.allowInterleave && in.fixedD == 0 && dHi >= 8 && burst >= 1.6 && rho > 0.05 {
		minFeasibleD := max(dLo, 8)
		if pps >= float64(2*minFeasibleD)/maxILDelay {
			strides[strideCnt] = 2
			strideCnt++
		}
		if burst >= 2.8 && pps >= float64(4*minFeasibleD)/maxILDelay {
			strides[strideCnt] = 4
			strideCnt++
		}
	}

	var dp0, dp1 [MaxTotalShards + 1]float64
	var suffixExp [MaxTotalShards + 2]float64

	// Baseline P=0 utility at dTarget.
	bestD, bestP, bestIL, bestU, bestER := dTarget, 0, 1, -lambda*pHat, pHat
	delayWeight := lerpFloat(0.28, 0.12, bias)
	flushCapSec := continuousFlushInterval(srtt, bias).Seconds()

	for si := range strideCnt {
		il := strides[si]
		p01, p10 := baseP01, baseP10
		if il > 1 {
			rhoI := rho * rho
			if il == 4 {
				rhoI = rhoI * rhoI
			}
			p10 = clampVal((1.0-pHat)*(1.0-rhoI), 0.05, 1.0-pHat)
			p01 = clampVal(pHat*(1.0-rhoI), 0, 0.95)
		}
		stay0, stay1 := 1.0-p01, 1.0-p10
		clear(dp0[:nMax+1])
		clear(dp1[:nMax+1])
		dp0[0], dp1[1] = 1.0-pHat, pHat

		ilDLo := dLo
		if il > 1 {
			ilDLo = max(dLo, 8)
		}
		for n := 1; n <= nMax; n++ {
			if n > 1 {
				for k := n - 1; k >= 0; k-- {
					v0, v1 := dp0[k], dp1[k]
					dp0[k] = v0*stay0 + v1*p10
					dp1[k+1] = v0*p01 + v1*stay1
				}
				dp1[0] = 0
			}
			if n < ilDLo {
				continue
			}
			acc := 0.0
			suffixExp[n+1] = 0
			for k := n; k >= 1; k-- {
				acc += float64(k) * (dp0[k] + dp1[k])
				suffixExp[k] = acc
			}
			cdHi := min(dHi, n)
			for cd := ilDLo; cd <= cdHi; cd++ {
				if il > 1 && pps < float64(il*cd)/maxILDelay {
					break
				}
				candP := n - cd
				if candP == 0 || candP > maxPForD(cd) {
					continue
				}
				er := suffixExp[candP+1] / float64(n)
				tailScale := 1.0
				if tailInflate > 0 && cd > 6 {
					tailScale = 1.0 - tailInflate*clampVal(float64(cd-6)/26.0, 0, 1.0)*0.35
				}
				eff := (float64(cd) / float64(n)) * (1.0 - gsoCost) * tailScale
				var delayPen float64
				if in.fixedD == 0 {
					// Account for expected FEC block/interleave recovery HoL wait on repaired packets,
					// naturally bounded by the active flush timer rather than a fixed PPS floor.
					var recWaitSec float64
					if pps > 0 {
						recWaitSec = min(float64(il*cd)*0.5/pps, flushCapSec*float64(il))
					}
					delayPen = delayWeight * pHat * (recWaitSec / srttSec)
					if cd > dTarget && pps > 0 {
						extraSec := min(float64(cd-dTarget)/pps, flushCapSec)
						delayPen += delayWeight * (extraSec / srttSec)
					}
					delayPen += 0.0005 * math.Abs(float64(cd-dTarget)) / float64(max(dTarget, 4))
				}
				if u := math.Log(eff) - lambda*er - delayPen; u > bestU {
					bestD, bestP, bestIL, bestU, bestER = cd, candP, il, u, er
				}
			}
		}
	}
	return bestD, bestP, bestIL, bestER
}

// computeInterleaveDepth picks sender block-interleaving depth (1, 2, or 4)
// to spread correlated burst losses across independent FEC groups when PPS is high
// enough to keep interleaving formation delay negligible relative to RTT.
func computeInterleaveDepth(mode string, d, p int, meanBurst, pps float64, srtt time.Duration) int {
	if mode != ModeAuto || p <= 0 || d < 8 || meanBurst < 1.6 {
		return 1
	}
	srttSec := 0.12
	if srtt > 0 {
		srttSec = srtt.Seconds()
	}
	maxDelay := clampVal(srttSec*0.12, 0.006, 0.015)
	if meanBurst >= 2.8 && pps >= float64(4*d)/maxDelay {
		return 4
	}
	if pps >= float64(2*d)/maxDelay {
		return 2
	}
	return 1
}

func shadowTierForD(d int) int {
	switch {
	case d >= 27:
		return TierMegaBulk
	case d >= 17:
		return TierBulk
	case d >= 9:
		return TierMedium
	default:
		return TierSmall
	}
}

func continuousFlushInterval(srtt time.Duration, bias float64) time.Duration {
	if srtt <= 0 {
		return DefaultFlushInterval
	}
	raw := time.Duration(float64(srtt) * lerpFloat(0.045, 0.065, clampVal(bias, 0, 1)))
	return clampVal(raw, 3*time.Millisecond, 12*time.Millisecond)
}
