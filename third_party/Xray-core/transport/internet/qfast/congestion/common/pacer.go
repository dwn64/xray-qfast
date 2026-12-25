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
	nsPerSecond                   = 1_000_000_000
	lowRateBurstRampBps           = 3_200_000 // ~25 Mbps: full 10-pkt floor above this rate
)

// Pacer implements a token-bucket packet pacer driven by a dynamic bandwidth callback.
type Pacer struct {
	budgetAtLastSent, maxDatagramSize congestion.ByteCount
	maxBurstCap                       atomic.Int64
	tightBurstCap                     atomic.Bool
	minPacingDelay                    time.Duration
	lastSentTime                      monotime.Time
	getBandwidth                      func() congestion.ByteCount
}

// NewPacer returns a Pacer starting with an initial burst allowance.
func NewPacer(getBandwidth func() congestion.ByteCount) *Pacer {
	return &Pacer{
		budgetAtLastSent: maxBurstPackets * congestion.InitialPacketSize,
		maxDatagramSize:  congestion.InitialPacketSize,
		minPacingDelay:   congestion.MinPacingDelay,
		getBandwidth:     getBandwidth,
	}
}

// SetMinPacingDelay configures the minimum inter-burst pacing granularity (defaults to MinPacingDelay).
func (p *Pacer) SetMinPacingDelay(d time.Duration) {
	if d > 0 {
		p.minPacingDelay = d
	}
}

// SetMaxBurstBytes caps the token-bucket burst size (0 disables the cap) to limit shallow-policer microbursts.
func (p *Pacer) SetMaxBurstBytes(capBytes congestion.ByteCount) {
	if capBytes >= 0 {
		p.maxBurstCap.Store(int64(capBytes))
		p.tightBurstCap.Store(false)
	}
}

// SetDynamicBurstCap atomically updates maxBurstCap and optionally lowers the packet-floor to 2*MDS
// when smoothing microbursts across shallow token-bucket policers.
func (p *Pacer) SetDynamicBurstCap(capBytes congestion.ByteCount, tightFloor bool) {
	if capBytes >= 0 {
		p.maxBurstCap.Store(int64(capBytes))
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
	if p.minPacingDelay > 0 {
		return p.minPacingDelay
	}
	return congestion.MinPacingDelay
}

func (p *Pacer) maxBurstSize(bw congestion.ByteCount) congestion.ByteCount {
	burstNs := uint64((maxBurstPacingDelayMultiplier * p.pacingDelay()).Nanoseconds())
	pktCount := congestion.ByteCount(maxBurstPackets)
	if bw > 0 && bw < lowRateBurstRampBps {
		// Rate-adaptive low-bandwidth burst floor (2..10 pkts) avoids 20ms+ bursts on weak 1-10 Mbps links.
		pktCount = min(max(congestion.ByteCount(bw/400_000)+minBurstPackets, minBurstPackets), maxBurstPackets)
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
	return p.lastSentTime.Add(delay)
}

// SetMaxDatagramSize updates the maximum datagram size used for burst sizing.
func (p *Pacer) SetMaxDatagramSize(s congestion.ByteCount) {
	if s > 0 {
		p.maxDatagramSize = s
	}
}
