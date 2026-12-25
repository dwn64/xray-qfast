package congestion

import (
	"time"

	"github.com/xtls/xray-core/internal/quicpsk"
	"github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/adaptive"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/brutal"
)

// UseBBRWithFEC installs BBR (optionally wrapped with FEC wire-budget accounting) on conn.
func UseBBRWithFEC(
	conn *quic.Conn, profile bbr.Profile, ratioFn func() uint64,
	seedWireBps uint64, seedMinRTT time.Duration,
) func() uint64 {
	bwFn, _ := UseBBRWithFECReorder(conn, profile, ratioFn, seedWireBps, seedMinRTT)
	return bwFn
}

// UseBBRWithFECReorder installs BBR with FEC wire-budget accounting and returns both the
// bandwidth consumer and a hook to keep BBR's packet ring aligned with dynamic reorder thresholds.
func UseBBRWithFECReorder(
	conn *quic.Conn, profile bbr.Profile, ratioFn func() uint64,
	seedWireBps uint64, seedMinRTT time.Duration,
) (func() uint64, func(int)) {
	sz := bbr.GetInitialPacketSize(conn.RemoteAddr())
	if qsz := conn.InitialPacketSize(); qsz > 0 {
		sz = min(qsz, sz)
	}
	inner := bbr.NewBbrSender(bbr.DefaultClock{}, sz, profile)
	if seedWireBps > 0 && seedMinRTT > 0 {
		inner.SeedBDP(seedWireBps, seedMinRTT)
	}
	var cc congestion.CongestionControl = inner
	if ratioFn != nil {
		cc = &wireBudgetSender{inner: inner, ratioFn: ratioFn}
	}
	conn.SetCongestionControl(cc)
	return inner.ConsumeFreshBandwidthBps, inner.SetReorderWindow
}

func attachCC(conn *quic.Conn, cc congestion.CongestionControl) {
	if initSz := conn.InitialPacketSize(); initSz > 0 {
		cc.SetMaxDatagramSize(initSz)
	}
	conn.SetCongestionControl(cc)
}

// UseAdaptiveWithFECMode installs the FEC-aware adaptive congestion controller on conn.
func UseAdaptiveWithFECMode(
	conn *quic.Conn, seedWireBps, maxWireBps uint64,
	isServer bool, mode adaptive.Mode, ratioFn func() uint64,
) *adaptive.Sender {
	as := adaptive.NewSenderWithMode(seedWireBps, maxWireBps, isServer, mode, ratioFn)
	attachCC(conn, as)
	return as
}

// UseBrutalWithFEC installs the fixed-rate Brutal sender with FEC overhead scaling on conn.
func UseBrutalWithFEC(conn *quic.Conn, wireBps uint64, enableLossComp bool, ratioFn func() uint64) {
	attachCC(conn, brutal.NewBrutalSenderWithFEC(wireBps, !enableLossComp, ratioFn))
}

const (
	sentRatioRingSize = 4096
	maxOverflowPkts   = 65536
)

type sentRatioSlot struct {
	pn               congestion.PacketNumber
	ratio, wireBytes uint32
}

// wireBudgetSender translates QUIC payload bytes into FEC-inflated wire bytes so inner CC
// sees exact wire bytes in flight and never loses conservation across FEC ratio changes.
type wireBudgetSender struct {
	inner        congestion.CongestionControlEx
	ratioFn      func() uint64
	sentRatio    [sentRatioRingSize]sentRatioSlot
	overflow     map[congestion.PacketNumber]sentRatioSlot
	wireInFlight congestion.ByteCount
	trackedCount int
	ackBuf       []congestion.AckedPacketInfo
	lossBuf      []congestion.LostPacketInfo
}

var _ congestion.CongestionControlEx = (*wireBudgetSender)(nil)

func scaleWireBytes(b congestion.ByteCount, r uint64) congestion.ByteCount {
	if b <= 0 || r <= 1000 {
		return b
	}
	return congestion.ByteCount((uint64(b)*r + 500) / 1000)
}

func (w *wireBudgetSender) subTracked(wb congestion.ByteCount, decCount bool) {
	w.wireInFlight = max(0, w.wireInFlight-wb)
	if decCount {
		w.trackedCount = max(0, w.trackedCount-1)
	}
}

func (w *wireBudgetSender) recordSent(pn congestion.PacketNumber, r uint64, wBytes congestion.ByteCount) {
	r32 := uint32(min(max(r, 1000), uint64(^uint32(0))))
	wb32 := uint32(min(uint64(max(wBytes, 0)), uint64(^uint32(0))))
	idx := uint64(pn) & (sentRatioRingSize - 1)
	if prev := w.sentRatio[idx]; prev.ratio != 0 {
		if prev.pn == pn || len(w.overflow) >= maxOverflowPkts {
			w.subTracked(congestion.ByteCount(prev.wireBytes), true)
		} else {
			if w.overflow == nil {
				w.overflow = make(map[congestion.PacketNumber]sentRatioSlot, 64)
			}
			w.overflow[prev.pn] = prev
		}
	}
	w.sentRatio[idx] = sentRatioSlot{pn: pn, ratio: r32, wireBytes: wb32}
	w.wireInFlight += congestion.ByteCount(wb32)
	w.trackedCount++
}

func (w *wireBudgetSender) retirePacket(
	pn congestion.PacketNumber, payloadBytes congestion.ByteCount, fallback uint64,
) congestion.ByteCount {
	var slot sentRatioSlot
	found := false
	if s := &w.sentRatio[uint64(pn)&(sentRatioRingSize-1)]; s.ratio != 0 && s.pn == pn {
		slot, *s, found = *s, sentRatioSlot{}, true
	} else if s, ok := w.overflow[pn]; ok {
		delete(w.overflow, pn)
		slot, found = s, true
	}
	if found {
		wb := congestion.ByteCount(slot.wireBytes)
		w.subTracked(wb, true)
		if wb > 0 {
			return wb
		}
		return scaleWireBytes(payloadBytes, uint64(slot.ratio))
	}
	wb := scaleWireBytes(payloadBytes, fallback)
	w.subTracked(wb, false)
	return wb
}

func (w *wireBudgetSender) resetInFlight() {
	w.wireInFlight = 0
	if w.trackedCount > 0 {
		clear(w.sentRatio[:])
		clear(w.overflow)
		w.trackedCount = 0
	}
}

func (w *wireBudgetSender) ratio() uint64 {
	if w.ratioFn != nil {
		if r := w.ratioFn(); r > 1000 {
			return r
		}
	}
	return 1000
}

func (w *wireBudgetSender) wireFlight(payloadInFlight congestion.ByteCount) congestion.ByteCount {
	if payloadInFlight <= 0 {
		if w.trackedCount > 0 || w.wireInFlight > 0 {
			w.resetInFlight()
		}
		return 0
	}
	if w.trackedCount > 0 {
		return w.wireInFlight
	}
	return scaleWireBytes(payloadInFlight, w.ratio())
}

func (w *wireBudgetSender) SetRTTStatsProvider(p congestion.RTTStatsProvider) {
	w.inner.SetRTTStatsProvider(p)
}
func (w *wireBudgetSender) TimeUntilSend(b congestion.ByteCount) monotime.Time {
	return w.inner.TimeUntilSend(w.wireFlight(b))
}
func (w *wireBudgetSender) HasPacingBudget(now monotime.Time) bool {
	return w.inner.HasPacingBudget(now)
}
func (w *wireBudgetSender) CanSend(b congestion.ByteCount) bool {
	return w.inner.CanSend(w.wireFlight(b))
}
func (w *wireBudgetSender) SetMaxDatagramSize(s congestion.ByteCount) { w.inner.SetMaxDatagramSize(s) }
func (w *wireBudgetSender) SetReorderWindow(pkts int) {
	if rw, ok := w.inner.(interface{ SetReorderWindow(int) }); ok {
		rw.SetReorderWindow(pkts)
	}
}
func (w *wireBudgetSender) InSlowStart() bool                         { return w.inner.InSlowStart() }
func (w *wireBudgetSender) InRecovery() bool                          { return w.inner.InRecovery() }
func (w *wireBudgetSender) MaybeExitSlowStart()                       { w.inner.MaybeExitSlowStart() }
func (w *wireBudgetSender) OnRetransmissionTimeout(b bool)            { w.inner.OnRetransmissionTimeout(b) }

func (w *wireBudgetSender) GetCongestionWindow() congestion.ByteCount {
	if b := w.inner.GetCongestionWindow(); b > 0 {
		return max(min(b, 1200), congestion.ByteCount((uint64(b)*1000)/w.ratio()))
	}
	return 0
}

func (w *wireBudgetSender) OnPacketSent(
	sentTime monotime.Time, inFlight congestion.ByteCount,
	pn congestion.PacketNumber, bytes congestion.ByteCount, retx bool,
) {
	priorWire, r := w.wireFlight(inFlight), w.ratio()
	wBytes := scaleWireBytes(bytes, r)
	if retx && bytes > 0 {
		w.recordSent(pn, r, wBytes)
	}
	w.inner.OnPacketSent(sentTime, priorWire, pn, wBytes, retx)
}

func (w *wireBudgetSender) retireOne(
	pn congestion.PacketNumber, bytes, priorInFlight congestion.ByteCount,
) (congestion.ByteCount, congestion.ByteCount) {
	priorWire := w.wireFlight(priorInFlight)
	wb := w.retirePacket(pn, bytes, w.ratio())
	if priorInFlight <= bytes {
		w.resetInFlight()
	}
	return wb, max(priorWire, wb)
}

func (w *wireBudgetSender) OnPacketAcked(
	pn congestion.PacketNumber, ackedBytes, priorInFlight congestion.ByteCount, eventTime monotime.Time,
) {
	ab, pw := w.retireOne(pn, ackedBytes, priorInFlight)
	w.inner.OnPacketAcked(pn, ab, pw, eventTime)
}

func (w *wireBudgetSender) OnCongestionEvent(
	pn congestion.PacketNumber, lostBytes, priorInFlight congestion.ByteCount,
) {
	lb, pw := w.retireOne(pn, lostBytes, priorInFlight)
	w.inner.OnCongestionEvent(pn, lb, pw)
}

func (w *wireBudgetSender) OnCongestionEventEx(
	priorInFlight congestion.ByteCount, eventTime monotime.Time,
	acked []congestion.AckedPacketInfo, lost []congestion.LostPacketInfo,
) {
	priorWire, curR := w.wireFlight(priorInFlight), w.ratio()
	w.ackBuf, w.lossBuf = w.ackBuf[:0], w.lossBuf[:0]
	var retiredPayload, retiredWire congestion.ByteCount
	for _, a := range acked {
		if a.BytesAcked > 0 {
			retiredPayload += a.BytesAcked
			a.BytesAcked = w.retirePacket(a.PacketNumber, a.BytesAcked, curR)
			retiredWire += a.BytesAcked
		}
		w.ackBuf = append(w.ackBuf, a)
	}
	for _, l := range lost {
		if l.BytesLost > 0 {
			retiredPayload += l.BytesLost
			l.BytesLost = w.retirePacket(l.PacketNumber, l.BytesLost, curR)
			retiredWire += l.BytesLost
		}
		w.lossBuf = append(w.lossBuf, l)
	}
	if priorInFlight > 0 && retiredPayload >= priorInFlight {
		w.resetInFlight()
	}
	w.inner.OnCongestionEventEx(max(priorWire, retiredWire), eventTime, w.ackBuf, w.lossBuf)
}
