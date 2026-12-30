package common

import (
	"math"
	"math/bits"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
)

const (
	minBurstPackets               = 2
	maxBurstPackets               = 10
	maxBurstPacingDelayMultiplier = 2
	lowRateBurstTargetDelay       = 6 * time.Millisecond
	maxObservedWakeup             = 3 * time.Millisecond
	maxWakeupOvershoot            = 3 * time.Millisecond
	minTrackedWakeup              = 100 * time.Microsecond
	nsPerSecond                   = 1_000_000_000
)

// Pacer implements a token-bucket packet pacer driven by a dynamic bandwidth callback.
type Pacer struct {
	budgetAtLastSent, maxDatagramSize congestion.ByteCount
	maxBurstCap, maxBurstDurNs        atomic.Int64
	minPacingDelayNs                  atomic.Int64
	tightBurstCap                     atomic.Bool
	lastSentTime, lastScheduledWake   monotime.Time
	wakeupEWMA                        time.Duration
	getBandwidth                      func() congestion.ByteCount
}

// NewPacer returns a Pacer starting with an initial burst allowance.
func NewPacer(getBandwidth func() congestion.ByteCount) *Pacer {
	p := &Pacer{
		budgetAtLastSent: maxBurstPackets * congestion.InitialPacketSize,
		maxDatagramSize:  congestion.InitialPacketSize,
		getBandwidth:     getBandwidth,
	}
	p.minPacingDelayNs.Store(int64(congestion.MinPacingDelay))
	return p
}

// SetMinPacingDelay configures the minimum inter-burst pacing granularity (defaults to MinPacingDelay).
func (p *Pacer) SetMinPacingDelay(d time.Duration) {
	if d > 0 {
		p.minPacingDelayNs.Store(int64(d))
	}
}

// SetMaxBurstBytes caps the token-bucket burst size (0 disables the fixed byte cap).
func (p *Pacer) SetMaxBurstBytes(capBytes congestion.ByteCount) {
	if capBytes >= 0 {
		p.maxBurstCap.Store(int64(capBytes))
		p.tightBurstCap.Store(false)
	}
}

// SetDynamicBurstCap atomically updates maxBurstCap and optionally lowers the packet-floor to 2*MDS.
func (p *Pacer) SetDynamicBurstCap(capBytes congestion.ByteCount, tightFloor bool) {
	if capBytes >= 0 {
		p.maxBurstCap.Store(int64(capBytes))
		p.tightBurstCap.Store(tightFloor)
	}
}

// SetBurstDuration configures a rate-proportional burst window (bw * d) without imposing a
// fixed byte ceiling, scaling smoothly across 64 Kbps to 100 Gbps+ links. When tightFloor is
// true, the minimum packet floor drops to 2*MDS to smooth shallow token-bucket policers.
func (p *Pacer) SetBurstDuration(d time.Duration, tightFloor bool) {
	if d >= 0 {
		p.maxBurstDurNs.Store(int64(d))
		p.maxBurstCap.Store(0)
		p.tightBurstCap.Store(tightFloor)
	}
}

func scaleTimeBandwidth(bw congestion.ByteCount, ns uint64) congestion.ByteCount {
	if bw <= 0 || ns == 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(bw), ns)
	if hi >= nsPerSecond {
		return math.MaxInt64
	}
	q, _ := bits.Div64(hi, lo, nsPerSecond)
	if q > math.MaxInt64 {
		return math.MaxInt64
	}
	return congestion.ByteCount(q)
}

func (p *Pacer) pacingDelay() time.Duration {
	if ns := p.minPacingDelayNs.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return congestion.MinPacingDelay
}

func (p *Pacer) effectiveBurstDuration() time.Duration {
	dur := maxBurstPacingDelayMultiplier * p.pacingDelay()
	if dNs := p.maxBurstDurNs.Load(); dNs > 0 {
		dur = time.Duration(dNs)
	}
	if p.wakeupEWMA > 0 {
		// Smoothly absorb sustained OS timer coarseness (e.g. 1-2ms Windows/Android wakeups)
		// without letting isolated app pauses inflate policer bursts.
		wakeDur := min(p.wakeupEWMA+p.wakeupEWMA/8, maxObservedWakeup)
		dur = max(dur, wakeDur)
	}
	return dur
}

func (p *Pacer) maxBurstSize(bw congestion.ByteCount) congestion.ByteCount {
	burstNs := uint64(p.effectiveBurstDuration().Nanoseconds())
	pktCount := congestion.ByteCount(maxBurstPackets)
	if p.tightBurstCap.Load() {
		pktCount = minBurstPackets
	} else if bw > 0 && p.maxDatagramSize > 0 {
		// Time-proportional packet floor (<= 6ms serialization, clamped [2..10] pkts):
		// avoids fixed Mbps cutoffs while preventing long burst delays on weak links.
		targetBytes := scaleTimeBandwidth(bw, uint64(lowRateBurstTargetDelay.Nanoseconds()))
		pktCount = min(max(targetBytes/p.maxDatagramSize, minBurstPackets), maxBurstPackets)
	}
	var pktBurst congestion.ByteCount
	if p.maxDatagramSize > 0 {
		if p.maxDatagramSize > math.MaxInt64/pktCount {
			pktBurst = math.MaxInt64
		} else {
			pktBurst = pktCount * p.maxDatagramSize
		}
	}
	burst := max(scaleTimeBandwidth(bw, burstNs), pktBurst)
	if maxCap := congestion.ByteCount(p.maxBurstCap.Load()); maxCap > 0 {
		floor := pktBurst
		if p.tightBurstCap.Load() && p.maxDatagramSize > 0 {
			floor = min(pktBurst, minBurstPackets*p.maxDatagramSize)
		}
		burst = min(burst, max(maxCap, floor))
	}
	return burst
}

// SentPacket deducts size bytes from the pacing budget at sendTime.
func (p *Pacer) SentPacket(sendTime monotime.Time, size congestion.ByteCount) {
	if !p.lastScheduledWake.IsZero() {
		if !p.lastSentTime.IsZero() {
			overshoot := sendTime.Sub(p.lastScheduledWake)
			if overshoot <= 0 {
				// Timely wakeup: decay any previous coarse-timer estimate back toward zero
				// so policer burst smoothing recovers as soon as timer jitter clears.
				p.wakeupEWMA = (p.wakeupEWMA * 7) / 8
				if p.wakeupEWMA < minTrackedWakeup {
					p.wakeupEWMA = 0
				}
			} else if overshoot <= maxWakeupOvershoot {
				// Small bounded overshoot matches OS timer quantization; ignore larger gaps
				// which represent app-level pauses or CWND stalls rather than timer lag.
				if actual := sendTime.Sub(p.lastSentTime); actual >= p.pacingDelay() {
					sample := min(actual, maxObservedWakeup)
					p.wakeupEWMA = (p.wakeupEWMA*7 + sample) / 8
				}
			}
		}
		p.lastScheduledWake = 0
	}
	budget := p.Budget(sendTime)
	if size <= 0 {
		p.budgetAtLastSent = budget
	} else if size >= budget {
		p.budgetAtLastSent = 0
	} else {
		p.budgetAtLastSent = budget - size
	}
	if p.lastSentTime.IsZero() || sendTime.After(p.lastSentTime) {
		p.lastSentTime = sendTime
	}
}

// Budget returns the currently available burst bytes at now.
func (p *Pacer) Budget(now monotime.Time) congestion.ByteCount {
	bw := p.getBandwidth()
	maxBurst := p.maxBurstSize(bw)
	if p.lastSentTime.IsZero() {
		return maxBurst
	}
	budget := max(congestion.ByteCount(0), p.budgetAtLastSent)
	if !now.After(p.lastSentTime) || bw <= 0 {
		return min(maxBurst, budget)
	}
	added := scaleTimeBandwidth(bw, uint64(now)-uint64(p.lastSentTime))
	if added > math.MaxInt64-budget {
		return maxBurst
	}
	return min(maxBurst, budget+added)
}

// TimeUntilSend returns the earliest time the next packet may be sent (0 if immediately).
func (p *Pacer) TimeUntilSend() monotime.Time {
	if p.lastSentTime.IsZero() || p.maxDatagramSize <= 0 || p.budgetAtLastSent >= p.maxDatagramSize {
		return 0
	}
	deficit := uint64(p.maxDatagramSize - max(0, p.budgetAtLastSent))
	bw := uint64(max(p.getBandwidth(), 1))
	hi, lo := bits.Mul64(deficit, nsPerSecond)
	var d time.Duration
	if hi >= bw {
		d = math.MaxInt64
	} else {
		q, r := bits.Div64(hi, lo, bw)
		if r > 0 && q < math.MaxUint64 {
			q++
		}
		if q > math.MaxInt64 {
			d = math.MaxInt64
		} else {
			d = time.Duration(q)
		}
	}
	delay := max(p.pacingDelay(), d)
	if p.lastSentTime > 0 && int64(delay) > math.MaxInt64-int64(p.lastSentTime) {
		return monotime.Time(math.MaxInt64)
	}
	wake := p.lastSentTime.Add(delay)
	if p.lastScheduledWake.IsZero() {
		p.lastScheduledWake = wake
	}
	return wake
}

// SetMaxDatagramSize updates the maximum datagram size used for burst sizing.
func (p *Pacer) SetMaxDatagramSize(s congestion.ByteCount) {
	if s > 0 {
		p.maxDatagramSize = s
	}
}
