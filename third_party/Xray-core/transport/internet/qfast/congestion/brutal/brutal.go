package brutal

import (
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/common"
)

const (
	pktInfoSlotCount           = 5
	minSampleCount             = 50
	minAckRate                 = 0.8
	congestionWindowMultiplier = 2
	maxSafeWireBps             = 4_000_000_000 // 32 Gbps single-connection safety cap
)

var _ congestion.CongestionControlEx = (*BrutalSender)(nil)

type pktInfo struct {
	Timestamp           int64
	AckCount, LossCount uint64
}

// BrutalSender paces at a configured wire rate, scaled down by live FEC overhead ratio.
type BrutalSender struct {
	rttStats                congestion.RTTStatsProvider
	hasMeas                 interface{ HasMeasurement() bool }
	bps, maxDatagramSize    congestion.ByteCount
	pacer                   *common.Pacer
	pktInfoSlots            [pktInfoSlotCount]pktInfo
	ackRate                 float64
	disableLossCompensation bool
	ratioFn                 func() uint64
}

// NewBrutalSender creates a BrutalSender without FEC ratio scaling.
func NewBrutalSender(bps uint64, disableLossCompensation bool) *BrutalSender {
	return NewBrutalSenderWithFEC(bps, disableLossCompensation, nil)
}

// NewBrutalSenderWithFEC creates a BrutalSender that divides its wire rate by ratioFn()/1000.
func NewBrutalSenderWithFEC(bps uint64, disableLossCompensation bool, ratioFn func() uint64) *BrutalSender {
	bs := &BrutalSender{
		bps:                     congestion.ByteCount(min(bps, maxSafeWireBps)),
		maxDatagramSize:         congestion.InitialPacketSize,
		ackRate:                 1,
		disableLossCompensation: disableLossCompensation,
		ratioFn:                 ratioFn,
	}
	bs.pacer = common.NewPacer(bs.effectivePayloadBps)
	return bs
}

func (b *BrutalSender) effectivePayloadBps() congestion.ByteCount {
	ratio, ackRate := 1.0, max(b.ackRate, minAckRate)
	if b.ratioFn != nil {
		if r := b.ratioFn(); r > 1000 {
			ratio = float64(r) / 1000.0
		}
	}
	return max(congestion.ByteCount(1200), congestion.ByteCount(float64(b.bps)/(ratio*ackRate)))
}

func (b *BrutalSender) SetRTTStatsProvider(p congestion.RTTStatsProvider) {
	b.rttStats = p
	b.hasMeas, _ = p.(interface{ HasMeasurement() bool })
}

func (b *BrutalSender) TimeUntilSend(congestion.ByteCount) monotime.Time {
	return b.pacer.TimeUntilSend()
}
func (b *BrutalSender) HasPacingBudget(now monotime.Time) bool {
	return b.pacer.Budget(now) >= b.maxDatagramSize
}
func (b *BrutalSender) CanSend(inFlight congestion.ByteCount) bool {
	return inFlight <= b.GetCongestionWindow()
}
func (b *BrutalSender) InSlowStart() bool            { return false }
func (b *BrutalSender) InRecovery() bool             { return false }
func (b *BrutalSender) MaybeExitSlowStart()          {}
func (b *BrutalSender) OnRetransmissionTimeout(bool) {}
func (b *BrutalSender) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
}
func (b *BrutalSender) OnPacketAcked(
	congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime.Time,
) {
}

func (b *BrutalSender) OnPacketSent(
	sentTime monotime.Time, _ congestion.ByteCount, _ congestion.PacketNumber, bytes congestion.ByteCount, _ bool,
) {
	b.pacer.SentPacket(sentTime, bytes)
}

func (b *BrutalSender) SetMaxDatagramSize(size congestion.ByteCount) {
	b.maxDatagramSize = size
	b.pacer.SetMaxDatagramSize(size)
}

func (b *BrutalSender) GetCongestionWindow() congestion.ByteCount {
	var rtt time.Duration
	if b.rttStats != nil && (b.hasMeas == nil || b.hasMeas.HasMeasurement()) {
		rtt = b.rttStats.SmoothedRTT()
	}
	if rtt <= 0 {
		coldFloor := max(congestion.ByteCount(32768), 32*b.maxDatagramSize)
		const preRTTCap = congestion.ByteCount(64 * 1024 * 1024)
		return min(max(congestion.ByteCount(float64(b.effectivePayloadBps())*0.10), coldFloor), preRTTCap)
	}
	cwndRTT := rtt
	if minRTT := b.rttStats.MinRTT(); minRTT > 0 {
		cwndRTT = min(cwndRTT, max(minRTT*3, minRTT+350*time.Millisecond))
	}
	cwnd := congestion.ByteCount(float64(b.effectivePayloadBps()) * cwndRTT.Seconds() * congestionWindowMultiplier)
	return max(b.maxDatagramSize, cwnd)
}

func (b *BrutalSender) OnCongestionEventEx(
	_ congestion.ByteCount, eventTime monotime.Time,
	acked []congestion.AckedPacketInfo, lost []congestion.LostPacketInfo,
) {
	ts := int64(time.Duration(eventTime) / time.Second)
	s := &b.pktInfoSlots[uint64(ts)%pktInfoSlotCount]
	if s.Timestamp == ts {
		s.AckCount += uint64(len(acked))
		s.LossCount += uint64(len(lost))
	} else {
		*s = pktInfo{Timestamp: ts, AckCount: uint64(len(acked)), LossCount: uint64(len(lost))}
	}
	if b.disableLossCompensation {
		b.ackRate = 1
		return
	}
	var acks, losses uint64
	for _, info := range b.pktInfoSlots {
		if info.Timestamp >= ts-pktInfoSlotCount {
			acks += info.AckCount
			losses += info.LossCount
		}
	}
	if acks+losses < minSampleCount {
		b.ackRate = 1
		return
	}
	b.ackRate = max(float64(acks)/float64(acks+losses), minAckRate)
}
