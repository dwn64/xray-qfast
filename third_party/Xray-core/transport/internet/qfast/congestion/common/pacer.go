package common

import (
	"math"
	"math/bits"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
)

const (
	maxBurstPackets               = 10
	maxBurstPacingDelayMultiplier = 2
	nsPerSecond                   = 1_000_000_000
)

// Pacer implements a token-bucket packet pacer driven by a dynamic bandwidth callback.
type Pacer struct {
	budgetAtLastSent, maxDatagramSize congestion.ByteCount
	lastSentTime                      monotime.Time
	getBandwidth                      func() congestion.ByteCount
}

// NewPacer returns a Pacer starting with an initial burst allowance.
func NewPacer(getBandwidth func() congestion.ByteCount) *Pacer {
	return &Pacer{
		budgetAtLastSent: maxBurstPackets * congestion.InitialPacketSize,
		maxDatagramSize:  congestion.InitialPacketSize,
		getBandwidth:     getBandwidth,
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

func (p *Pacer) maxBurstSize(bw congestion.ByteCount) congestion.ByteCount {
	burstNs := uint64((maxBurstPacingDelayMultiplier * congestion.MinPacingDelay).Nanoseconds())
	var pktBurst congestion.ByteCount
	if p.maxDatagramSize > 0 {
		if p.maxDatagramSize > math.MaxInt64/maxBurstPackets {
			pktBurst = math.MaxInt64
		} else {
			pktBurst = maxBurstPackets * p.maxDatagramSize
		}
	}
	return max(scaleTimeBandwidth(bw, burstNs), pktBurst)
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
	delay := max(congestion.MinPacingDelay, d)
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
