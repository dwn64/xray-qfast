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
	bias, ewmaPPS, ewmaPhysLoss   float64
	longPhysRx, longPhysLost      float64
	meanBurst, owdExcessFrac      float64
	txBytesSinceIdle, linkRateBps uint64
	srtt                          time.Duration
	explicitMaxOH                 bool
	maxOHPct, fixedD              int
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

// solveDynamicDP selects optimal (d, p) by maximizing log(efficiency) - lambda*E[unrecovered]
// over an exact two-state Gilbert-Elliott Markov burst-loss DP (zero heap allocations).
func solveDynamicDP(in dynamicFECInput) (d, p int, expRetx float64) {
	bias, srtt := clampVal(in.bias, 0, 1), in.srtt
	if srtt <= 0 {
		srtt = 120 * time.Millisecond
	}
	srttSec, pps, longN := srtt.Seconds(), max(0.0, in.ewmaPPS), in.longPhysRx+in.longPhysLost
	pHat := clampVal(in.ewmaPhysLoss, 0, 0.90)
	if longN > 0 {
		pHat = max(pHat, clampVal(in.longPhysLost/longN, 0, 0.90)*lerpFloat(0.95, 0.55, bias))
	}
	if bias < 0.5 {
		pHat = min(max(pHat, (0.008*(1.0-2.0*bias)*60.0+in.longPhysLost)/(60.0+longN)), 0.90)
	}

	if in.fixedD > 0 {
		d = clampInt(in.fixedD, 1, MaxDataShards)
	} else {
		gDelay := clampVal(srttSec*lerpFloat(0.05, 0.08, bias)*(1.0+2.1*(1.0-math.Exp(-pps/700.0))), 0.004, 0.022)
		dRate := pps * gDelay
		if pHat >= 0.015 && pps >= 400 {
			dRate = max(dRate, min(pps*0.022, 32))
		}
		d = clampInt(int(math.Round(dRate)), 4, MaxDataShards)
		if in.txBytesSinceIdle > 0 {
			bdp := float64(256 * 1024)
			if in.linkRateBps > 0 {
				bdp = clampVal(float64(in.linkRateBps)*srttSec*0.25, 128*1024, 1536*1024)
			}
			rampD := int(math.Round(6.0 + 26.0*(1.0-math.Exp(-float64(in.txBytesSinceIdle)/bdp))))
			d = min(d, clampInt(rampD, 6, MaxDataShards))
		} else if longN < 16 && pps < 200 {
			d = max(d, 6)
		}
	}

	burst := clampVal(in.meanBurst, 1.0, 12.0)
	baseLam := 1.0 + math.Exp(lerpFloat(math.Log(55.0), math.Log(0.95), bias))
	holScale := 1.0 + clampVal((burst-1.0)*0.82, 0, lerpFloat(1.90, 1.65, bias))*clampVal((pps*srttSec)/400.0, 0, 1.0)
	congDamp := clampVal(1.0-0.82*clampVal(in.owdExcessFrac, 0, 1), 0.15, 1.0)
	lambda := baseLam * clampVal(srttSec/0.14, 0.65, 1.85) * (1.0 + 3.2*math.Exp(-pps/350.0)) * holScale * congDamp
	gsoCost := 0.0
	if in.fixedD == 0 {
		gsoCost = 0.010 * (1.0 - math.Exp(-pps/600.0))
	}
	maxP := min(MaxParityShards, MaxTotalShards-d, d)
	if in.explicitMaxOH {
		maxP = min(maxP, maxParityFor(d, in.maxOHPct))
	}
	if maxP <= 0 || pHat <= 0 {
		return d, 0, pHat
	}

	p01, p10 := pHat, 1.0-pHat
	if burst > 1.0/(1.0-pHat)+1e-6 {
		p10 = clampVal(1.0/burst, 0.05, 1.0-pHat)
		p01 = clampVal(p10*pHat/(1.0-pHat), 0, 0.95)
	}
	stay0, stay1 := 1.0-p01, 1.0-p10
	var dp0, dp1 [MaxTotalShards + 1]float64
	dp0[0], dp1[1] = 1.0-pHat, pHat
	advance := func(step int) {
		for k := step; k >= 0; k-- {
			v0, v1 := dp0[k], dp1[k]
			dp0[k] = v0*stay0 + v1*p10
			dp1[k+1] = v0*p01 + v1*stay1
		}
		dp1[0] = 0
	}
	for step := 1; step < d; step++ {
		advance(step)
	}
	bestP, bestU, bestER := 0, math.Inf(-1), 0.0
	for candP := 0; candP <= maxP; candP++ {
		n, expLost := d+candP, 0.0
		for k := candP + 1; k <= n; k++ {
			expLost += float64(k) * (dp0[k] + dp1[k])
		}
		er, eff := expLost/float64(n), 1.0
		if candP > 0 {
			eff = (float64(d) / float64(n)) * (1.0 - gsoCost)
		}
		if u := math.Log(eff) - lambda*er; u > bestU {
			bestU, bestP, bestER = u, candP, er
		}
		if candP < maxP {
			advance(n)
		}
	}
	return d, bestP, bestER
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
