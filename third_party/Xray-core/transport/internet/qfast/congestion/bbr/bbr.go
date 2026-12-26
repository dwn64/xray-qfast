package bbr

import (
	"fmt"
	"math"
	"math/bits"
	"math/rand/v2"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/common"
)

const (
	infRTT           = time.Duration(math.MaxInt64)
	minRttExpiry     = 10 * time.Second
	probeRttTime     = 200 * time.Millisecond
	infBandwidth     = Bandwidth(math.MaxUint64)
	BitsPerSecond    = Bandwidth(1)
	BytesPerSecond   = 8 * BitsPerSecond
	minBps           = 4096 // ~32.7 Kbps protocol sanity floor
	minCwndPackets   = 4
	bwWindowSize     = 10
	startupLossCount = 8
	invalidPN        = congestion.PacketNumber(-1)
	startupGrowth    = 1.25
	lossThreshold    = 0.02
	maxTrackedPNSpan = 262144

	ProfileConservative Profile = "conservative"
	ProfileStandard     Profile = "standard"
	ProfileAggressive   Profile = "aggressive"
)

const (
	modeStartup bbrMode = iota
	modeDrain
	modeProbeBw
	modeProbeRtt
)

const (
	recNone recState = iota
	recConservation
	recGrowth
)

var pacingGainCycle = [...]float64{1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0}

// Bandwidth represents throughput in bits per second.
type Bandwidth uint64

// Clock supplies monotonic timestamps for BBR state transitions.
type Clock interface{ Now() monotime.Time }

// DefaultClock uses quicpsk's monotonic clock.
type DefaultClock struct{}

// Profile selects BBR startup and drain aggressiveness.
type Profile string

type (
	bbrMode  uint8
	recState uint8
)

func (DefaultClock) Now() monotime.Time { return monotime.Now() }

// BandwidthFromDelta converts bytes over delta into Bandwidth (bits/s).
func BandwidthFromDelta(bytes congestion.ByteCount, delta time.Duration) Bandwidth {
	if bytes <= 0 || delta <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(bytes), uint64(time.Second)*uint64(BytesPerSecond))
	if hi >= uint64(delta) {
		return infBandwidth
	}
	q, _ := bits.Div64(hi, lo, uint64(delta))
	return Bandwidth(q)
}

func scaleBandwidth(bw Bandwidth, gain float64) Bandwidth {
	if bw == 0 || gain <= 0 {
		return 0
	}
	prod := float64(bw) * gain
	if !(prod < float64(math.MaxUint64)) {
		return infBandwidth
	}
	return Bandwidth(prod)
}

// ParseProfile normalizes a BBR profile string (defaulting empty to ProfileStandard).
func ParseProfile(profile string) (Profile, error) {
	switch p := Profile(strings.ToLower(profile)); p {
	case "", ProfileStandard:
		return ProfileStandard, nil
	case ProfileConservative, ProfileAggressive:
		return p, nil
	default:
		return "", fmt.Errorf("unsupported BBR profile %q", profile)
	}
}

type filterEntry[V any] struct {
	val    V
	key, t uint64
}

// maxFilter is Kathleen Nichols' 3-sample windowed running-maximum filter.
type maxFilter[V any] struct {
	win uint64
	e   [3]filterEntry[V]
}

func (f *maxFilter[V]) reset(val V, key, t uint64) {
	en := filterEntry[V]{val: val, key: key, t: t}
	f.e = [3]filterEntry[V]{en, en, en}
}

func (f *maxFilter[V]) clear()  { f.e = [3]filterEntry[V]{} }
func (f *maxFilter[V]) best() V { return f.e[0].val }

func (f *maxFilter[V]) update(val V, key, t uint64) {
	if f.e[0].key == 0 || key >= f.e[0].key || t-f.e[2].t > f.win {
		f.reset(val, key, t)
		return
	}
	en := filterEntry[V]{val: val, key: key, t: t}
	if key >= f.e[1].key {
		f.e[1], f.e[2] = en, en
	} else if key >= f.e[2].key {
		f.e[2] = en
	}
	switch {
	case t-f.e[0].t > f.win:
		f.e[0], f.e[1], f.e[2] = f.e[1], f.e[2], en
		if t-f.e[0].t > f.win {
			f.e[0], f.e[1] = f.e[1], f.e[2]
		}
	case f.e[1].key == f.e[0].key && t-f.e[1].t > f.win/4:
		f.e[1], f.e[2] = en, en
	case f.e[2].key == f.e[1].key && t-f.e[2].t > f.win/2:
		f.e[2] = en
	}
}

type sentPkt struct {
	appLimited                       bool
	sentTime, lastAckSent, lastAckAt monotime.Time
	size, sentAtLastAck              congestion.ByteCount
	totalSent, totalAcked, inFlight  congestion.ByteCount
}

// pktRing indexes in-flight sent packets by packet number in a power-of-two ring buffer.
type pktRing struct {
	buf         []sentPkt
	head, count int
	firstPN     congestion.PacketNumber
}

func (r *pktRing) push(v sentPkt) {
	if r.count == len(r.buf) {
		nb := make([]sentPkt, max(len(r.buf)*2, 64))
		n := copy(nb, r.buf[r.head:])
		copy(nb[n:], r.buf[:r.head])
		r.buf, r.head = nb, 0
	}
	r.buf[(r.head+r.count)&(len(r.buf)-1)] = v
	r.count++
}

func (r *pktRing) emplace(pn congestion.PacketNumber, sp sentPkt) {
	if pn == invalidPN || pn < 0 || sp.size <= 0 {
		return
	}
	if r.count > 0 && pn > r.firstPN && pn-r.firstPN >= maxTrackedPNSpan {
		r.removeUpTo(pn - maxTrackedPNSpan + 1)
	}
	switch {
	case r.count == 0:
		r.head, r.firstPN = 0, pn
	case pn <= r.firstPN+congestion.PacketNumber(r.count-1):
		return
	default:
		for range int(pn-r.firstPN) - r.count {
			r.push(sentPkt{})
		}
	}
	r.push(sp)
}

func (r *pktRing) get(pn congestion.PacketNumber) *sentPkt {
	if pn == invalidPN || r.count == 0 || pn < r.firstPN {
		return nil
	}
	if diff := pn - r.firstPN; diff < congestion.PacketNumber(r.count) {
		if sp := &r.buf[(r.head+int(diff))&(len(r.buf)-1)]; sp.size > 0 {
			return sp
		}
	}
	return nil
}

func (r *pktRing) removeUpTo(pn congestion.PacketNumber) {
	for r.count > 0 && (r.firstPN < pn || r.buf[r.head].size == 0) {
		r.buf[r.head] = sentPkt{}
		r.head = (r.head + 1) & (len(r.buf) - 1)
		r.count--
		r.firstPN++
	}
	if r.count == 0 {
		r.firstPN = invalidPN
	}
}

type ackPoint struct {
	at    monotime.Time
	acked congestion.ByteCount
}

type ackHeightEvt struct {
	extra, acked congestion.ByteCount
	dt           time.Duration
}

type bbrProfileParams struct {
	initPkts                                         congestion.ByteCount
	highGain, highCwndGain, cwndGainConst            float64
	ackAggThresh                                     float64
	numStartupRtts                                   uint64
	startupAckAgg, drainToTarget, detectOvershooting bool
	overestAvoid, reduceExtraAcked                   bool
	lostMult                                         uint8
}

var profileParamsMap = map[Profile]bbrProfileParams{
	ProfileStandard: {
		initPkts: 48, highGain: 2.885, highCwndGain: 2.0, cwndGainConst: 2.0,
		ackAggThresh: 1.0, numStartupRtts: 3, lostMult: 2,
	},
	ProfileConservative: {
		initPkts: 32, highGain: 2.25, highCwndGain: 1.75, cwndGainConst: 1.75,
		ackAggThresh: 2.0, numStartupRtts: 2, drainToTarget: true,
		detectOvershooting: true, overestAvoid: true, reduceExtraAcked: true, lostMult: 1,
	},
	ProfileAggressive: {
		initPkts: 128, highGain: 3.0, highCwndGain: 2.25, cwndGainConst: 2.5,
		ackAggThresh: 1.0, numStartupRtts: 4, startupAckAgg: true, lostMult: 2,
	},
}

type carefulResumeState struct {
	carefulResume, resumeInflatedRTT, resumeSawLoss bool
	seedPacingCap                                   Bandwidth
	seedMinRTT, resumeLatestRTT                     time.Duration
}

type bbrSender struct {
	bbrProfileParams
	carefulResumeState

	rttStats congestion.RTTStatsProvider
	clock    Clock
	pacer    *common.Pacer
	mode     bbrMode
	recState recState

	totalSent, totalAcked, totalLost       congestion.ByteCount
	sentAtLastAck, aggBytes                congestion.ByteCount
	lastAckSent, lastAckAt, aggStart       monotime.Time
	lastSentPN, roundEndPN                 congestion.PacketNumber
	endRecPN, endAppLimPN                  congestion.PacketNumber
	ring                                   pktRing
	recentAck                              [2]ackPoint
	a0s                                    []ackPoint
	a0Head                                 int
	ackHeight                              maxFilter[ackHeightEvt]
	maxBW, measMaxBW                       maxFilter[Bandwidth]
	appLimited, lastAppLimited             bool
	hasNoAppLimSample, atFullBW            bool
	exitingQuiescence, probePassed         bool
	round, lossEventsInRound, fullBWRounds uint64
	bytesLostInRound, bytesLostOvershoot   congestion.ByteCount
	cwnd, initCWND, maxCWND, minCWND, mds  congestion.ByteCount
	inFlight, recWindow, minPacingCWND     congestion.ByteCount
	pacingRate, bwAtLastRound              Bandwidth
	minRtt                                 time.Duration
	minRttAt, lastCycleAt, exitProbeRttAt  monotime.Time
	drainGain, pacingGain, cwndGain        float64
	cycleOffset                            int
	lastEstBps, freshSeq, consumedSeq      atomic.Uint64
	reorderWinAtom                         atomic.Int64
}

var _ congestion.CongestionControlEx = (*bbrSender)(nil)

// NewBbrSender initializes a BBR sender with the requested profile.
func NewBbrSender(clock Clock, initMDS congestion.ByteCount, profile Profile) *bbrSender {
	cfg, ok := profileParamsMap[profile]
	if !ok {
		cfg = profileParamsMap[ProfileStandard]
	}
	initCWND, maxCWND := cfg.initPkts*initMDS, congestion.MaxCongestionWindowPackets*initMDS
	b := &bbrSender{
		bbrProfileParams: cfg, clock: clock, mode: modeStartup,
		lastSentPN: invalidPN, roundEndPN: invalidPN, endRecPN: invalidPN, endAppLimPN: invalidPN,
		ring:      pktRing{buf: make([]sentPkt, 256), firstPN: invalidPN},
		ackHeight: maxFilter[ackHeightEvt]{win: bwWindowSize},
		maxBW:     maxFilter[Bandwidth]{win: bwWindowSize}, measMaxBW: maxFilter[Bandwidth]{win: bwWindowSize},
		cwnd: initCWND, initCWND: initCWND, maxCWND: maxCWND, minCWND: minCwndPackets * initMDS,
		mds: initMDS, recWindow: maxCWND, minPacingCWND: initCWND,
		drainGain: 1.0 / cfg.highGain, pacingGain: cfg.highGain, cwndGain: cfg.highCwndGain,
	}
	b.pacer = common.NewPacer(func() congestion.ByteCount {
		return max(congestion.ByteCount(minBps), congestion.ByteCount(b.PacingRate()/BytesPerSecond))
	})
	return b
}

// SeedBDP pre-warms BBR under careful-resume guards; synthetic seed values are never exported.
func (b *bbrSender) SeedBDP(wireBps uint64, minRTT time.Duration) {
	if wireBps < minBps || minRTT <= 0 {
		return
	}
	var bwBits Bandwidth
	if wireBps > uint64(infBandwidth/BytesPerSecond) {
		bwBits = infBandwidth
	} else {
		bwBits = Bandwidth(wireBps) * BytesPerSecond
	}
	seedBW := scaleBandwidth(bwBits, 0.80)
	if seedBW == 0 {
		return
	}
	b.maxBW.update(seedBW, uint64(seedBW), 0)
	b.minRtt, b.minRttAt = minRTT, b.clock.Now()
	b.cwnd = max(b.initCWND, min(bdpFromRttAndBW(minRTT, seedBW), b.maxCWND))
	b.pacingRate = scaleBandwidth(bwBits, 0.85)
	b.carefulResumeState = carefulResumeState{carefulResume: true, seedPacingCap: b.pacingRate, seedMinRTT: minRTT}
}

// ConsumeFreshBandwidthBps returns a newly measured bandwidth estimate (bytes/s) once per update.
func (b *bbrSender) ConsumeFreshBandwidthBps() uint64 {
	for {
		seq, prev := b.freshSeq.Load(), b.consumedSeq.Load()
		if seq == 0 || seq == prev {
			return 0
		}
		if b.consumedSeq.CompareAndSwap(prev, seq) {
			return b.lastEstBps.Load()
		}
	}
}

// SetReorderWindow informs BBR of the active link/FEC reordering span so pktRing
// retains in-flight packets long enough to sample heavily reordered ACKs (5G/ECMP).
func (b *bbrSender) SetReorderWindow(pkts int) {
	if pkts < 0 {
		pkts = 0
	}
	b.reorderWinAtom.Store(int64(min(pkts, maxTrackedPNSpan/2)))
}

func (b *bbrSender) SetRTTStatsProvider(p congestion.RTTStatsProvider) { b.rttStats = p }
func (b *bbrSender) TimeUntilSend(congestion.ByteCount) monotime.Time  { return b.pacer.TimeUntilSend() }
func (b *bbrSender) HasPacingBudget(now monotime.Time) bool            { return b.pacer.Budget(now) >= b.mds }
func (b *bbrSender) CanSend(inFlight congestion.ByteCount) bool {
	return inFlight < b.GetCongestionWindow()
}
func (b *bbrSender) InSlowStart() bool            { return b.mode == modeStartup }
func (b *bbrSender) InRecovery() bool             { return b.recState != recNone }
func (b *bbrSender) MaybeExitSlowStart()          {}
func (b *bbrSender) OnRetransmissionTimeout(bool) {}
func (b *bbrSender) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime.Time) {
}
func (b *bbrSender) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
}

func (b *bbrSender) GetCongestionWindow() congestion.ByteCount {
	if b.mode == modeProbeRtt {
		return b.minCWND
	}
	if b.recState != recNone {
		return min(b.cwnd, b.recWindow)
	}
	return b.cwnd
}

func (b *bbrSender) PacingRate() Bandwidth {
	if b.pacingRate == 0 {
		return scaleBandwidth(BandwidthFromDelta(b.initCWND, b.getMinRtt()), b.highGain)
	}
	return b.pacingRate
}

func (b *bbrSender) SetMaxDatagramSize(s congestion.ByteCount) {
	if s < b.mds {
		panic(fmt.Sprintf("congestion BUG: decreased max datagram size from %d to %d", b.mds, s))
	}
	oldMin, oldInit, oldMDS := b.minCWND, b.initCWND, b.mds
	if oldMDS != s {
		scale := func(w congestion.ByteCount) congestion.ByteCount {
			return congestion.ByteCount(uint64(w) * uint64(s) / uint64(oldMDS))
		}
		b.initCWND, b.maxCWND, b.minPacingCWND = scale(b.initCWND), scale(b.maxCWND), scale(b.minPacingCWND)
	}
	b.mds, b.minCWND = s, minCwndPackets*s
	switch b.cwnd {
	case oldMin:
		b.cwnd = b.minCWND
	case oldInit:
		b.cwnd = b.initCWND
	default:
		b.cwnd = min(b.maxCWND, max(b.cwnd, b.minCWND))
	}
	b.recWindow = min(b.maxCWND, max(b.recWindow, b.minCWND))
	b.pacer.SetMaxDatagramSize(s)
}

func (b *bbrSender) OnPacketSent(
	sentTime monotime.Time, inFlight congestion.ByteCount,
	pn congestion.PacketNumber, bytes congestion.ByteCount, retx bool,
) {
	b.pacer.SentPacket(sentTime, bytes)
	b.lastSentPN, b.inFlight = pn, inFlight
	if inFlight == 0 {
		b.exitingQuiescence = true
	}
	if !retx {
		return
	}
	b.totalSent += bytes
	if inFlight == 0 {
		b.lastAckAt, b.lastAckSent, b.sentAtLastAck = sentTime, sentTime, b.totalSent
		if b.overestAvoid {
			b.recentAck = [2]ackPoint{{}, {at: sentTime, acked: b.totalAcked}}
			b.a0s, b.a0Head = append(b.a0s[:0], b.recentAck[1]), 0
		}
	}
	b.ring.emplace(pn, sentPkt{
		appLimited: b.appLimited, sentTime: sentTime, lastAckSent: b.lastAckSent, lastAckAt: b.lastAckAt,
		size: bytes, sentAtLastAck: b.sentAtLastAck, totalSent: b.totalSent,
		totalAcked: b.totalAcked, inFlight: inFlight + bytes,
	})
}

func (b *bbrSender) OnCongestionEventEx(
	priorInFlight congestion.ByteCount, now monotime.Time,
	acked []congestion.AckedPacketInfo, lost []congestion.LostPacketInfo,
) {
	ackedBefore, lostBefore := b.totalAcked, b.totalLost
	if priorInFlight < b.targetCWND(1) {
		b.appLimited, b.endAppLimPN = true, b.lastSentPN
	}
	b.inFlight = priorInFlight
	var lastLost *sentPkt
	for _, p := range lost {
		b.inFlight -= p.BytesLost
		b.totalLost += p.BytesLost
		if sp := b.ring.get(p.PacketNumber); sp != nil {
			lastLost = sp
		}
	}

	isRoundStart := b.updateRoundAndRecovery(acked, len(lost) > 0)
	sampleRTT, maxSampleBW, sampleAppLim, maxInFlight, lastAckSP := b.sampleAckedPackets(now, acked)
	b.inFlight = max(b.inFlight, 0)

	lastSend := lastAckSP
	if lastLost != nil && (lastAckSP == nil ||
		(len(lost) > 0 && len(acked) > 0 && lost[len(lost)-1].PacketNumber > acked[len(acked)-1].PacketNumber)) {
		lastSend = lastLost
	}
	if lastSend != nil {
		b.lastAppLimited = lastSend.appLimited
		b.hasNoAppLimSample = b.hasNoAppLimSample || !b.lastAppLimited
	}

	bytesAcked, bytesLost := b.totalAcked-ackedBefore, b.totalLost-lostBefore
	var extraAcked congestion.ByteCount
	if bytesAcked > 0 {
		extraAcked = b.updateBandwidthAndAckHeight(bytesAcked, maxSampleBW, sampleAppLim, maxInFlight)
	}
	if b.carefulResume {
		b.updateCarefulResume(now, sampleRTT, len(lost) > 0)
	}
	var minRttExpired bool
	if sampleRTT != infRTT {
		minRttExpired = b.minRtt != 0 && now.After(b.minRttAt.Add(minRttExpiry))
		if minRttExpired || sampleRTT < b.minRtt || b.minRtt == 0 {
			b.minRtt, b.minRttAt = sampleRTT, now
		}
	}
	if len(lost) > 0 {
		b.lossEventsInRound++
		b.bytesLostInRound += bytesLost
	}
	b.updateModeAndGains(now, priorInFlight, isRoundStart, minRttExpired, len(lost) > 0, lastSend)
	b.updatePacingAndCWND(bytesAcked, bytesLost, extraAcked)
	b.pruneRingAndRound(acked, lost, isRoundStart)
}

func (b *bbrSender) updateRoundAndRecovery(acked []congestion.AckedPacketInfo, hasLoss bool) bool {
	if len(acked) == 0 {
		return false
	}
	isRoundStart, lastAck := false, acked[len(acked)-1].PacketNumber
	if b.roundEndPN == invalidPN || lastAck > b.roundEndPN {
		b.round++
		b.roundEndPN, isRoundStart = b.lastSentPN, true
	}
	if !b.atFullBW {
		return isRoundStart
	}
	if hasLoss {
		b.endRecPN = b.lastSentPN
	}
	if b.recState == recNone && hasLoss {
		b.recState, b.recWindow, b.roundEndPN = recConservation, 0, b.lastSentPN
	} else if b.recState != recNone {
		if b.recState == recConservation && isRoundStart {
			b.recState = recGrowth
		}
		if !hasLoss && lastAck > b.endRecPN {
			b.recState = recNone
		}
	}
	return isRoundStart
}

func (b *bbrSender) sampleAckedPackets(now monotime.Time, acked []congestion.AckedPacketInfo) (
	sampleRTT time.Duration, maxSampleBW Bandwidth, sampleAppLim bool,
	maxInFlight congestion.ByteCount, lastAckSP *sentPkt,
) {
	sampleRTT = infRTT
	for _, p := range acked {
		b.inFlight -= p.BytesAcked
		sp := b.ring.get(p.PacketNumber)
		if sp == nil {
			continue
		}
		b.totalAcked += sp.size
		b.sentAtLastAck, b.lastAckSent, b.lastAckAt = sp.totalSent, sp.sentTime, now
		if b.overestAvoid {
			if now.Before(b.recentAck[1].at) {
				b.recentAck[1].at = now
			} else if now.After(b.recentAck[1].at) {
				b.recentAck[0], b.recentAck[1].at = b.recentAck[1], now
			}
			b.recentAck[1].acked = b.totalAcked
		}
		if b.appLimited && (b.endAppLimPN == invalidPN || p.PacketNumber > b.endAppLimPN) {
			b.appLimited = false
		}
		if sp.lastAckSent.IsZero() {
			continue
		}
		sendRate := infBandwidth
		if sp.sentTime.After(sp.lastAckSent) {
			sendRate = BandwidthFromDelta(sp.totalSent-sp.sentAtLastAck, sp.sentTime.Sub(sp.lastAckSent))
		}
		a0Time, a0Acked := sp.lastAckAt, sp.totalAcked
		if b.overestAvoid {
			if ap, ok := b.chooseA0(sp.totalAcked); ok {
				a0Time, a0Acked = ap.at, ap.acked
			}
		}
		if ackDelta := now.Sub(a0Time); ackDelta > 0 {
			bw := min(sendRate, BandwidthFromDelta(b.totalAcked-a0Acked, ackDelta))
			lastAckSP = sp
			if rtt := now.Sub(sp.sentTime); rtt > 0 {
				sampleRTT = min(sampleRTT, rtt)
			}
			if bw > maxSampleBW {
				maxSampleBW, sampleAppLim = bw, sp.appLimited
			}
			maxInFlight = max(maxInFlight, b.totalAcked-sp.totalAcked)
		}
	}
	return
}

func (b *bbrSender) updateBandwidthAndAckHeight(
	bytesAcked congestion.ByteCount, maxSampleBW Bandwidth,
	sampleAppLim bool, maxInFlight congestion.ByteCount,
) congestion.ByteCount {
	oldMaxBW := b.maxBW.best()
	isNewMaxBW, estBW := maxSampleBW > oldMaxBW, max(oldMaxBW, maxSampleBW)
	if !sampleAppLim || isNewMaxBW {
		b.maxBW.update(maxSampleBW, uint64(maxSampleBW), b.round)
	}
	if maxSampleBW > 0 {
		higher, subst := maxSampleBW > b.measMaxBW.best(), maxInFlight >= b.initCWND/2
		if !sampleAppLim || (higher && subst) {
			b.measMaxBW.update(maxSampleBW, uint64(maxSampleBW), b.round)
		}
		if !sampleAppLim || (subst && b.totalAcked >= 2*b.initCWND && (higher || b.lastEstBps.Load() == 0)) {
			if est := b.measMaxBW.best() / BytesPerSecond; est > 0 {
				b.lastEstBps.Store(uint64(est))
				b.freshSeq.Add(1)
			}
		}
	}
	if b.reduceExtraAcked && isNewMaxBW {
		old := b.ackHeight.e
		b.ackHeight.clear()
		for _, ev := range old {
			if ev.key != 0 && ev.val.acked > 0 {
				if exp := bdpFromRttAndBW(ev.val.dt, estBW); exp < ev.val.acked {
					ev.val.extra = ev.val.acked - exp
					b.ackHeight.update(ev.val, uint64(ev.val.extra), ev.t)
				}
			}
		}
	}
	dt := b.lastAckAt.Sub(b.aggStart)
	exp := bdpFromRttAndBW(dt, estBW)
	var extraAcked congestion.ByteCount
	if b.aggStart.IsZero() || b.aggBytes <= congestion.ByteCount(b.ackAggThresh*float64(exp)) {
		b.aggBytes, b.aggStart = bytesAcked, b.lastAckAt
	} else {
		b.aggBytes += bytesAcked
		extraAcked = b.aggBytes - exp
		b.ackHeight.update(ackHeightEvt{extra: extraAcked, acked: b.aggBytes, dt: dt}, uint64(max(extraAcked, 0)), b.round)
	}
	if b.overestAvoid && extraAcked == 0 {
		p := b.recentAck[0]
		if p.acked == 0 {
			p = b.recentAck[1]
		}
		b.a0s = append(b.a0s, p)
	}
	return extraAcked
}

func (b *bbrSender) updateCarefulResume(now monotime.Time, sampleRTT time.Duration, hasLoss bool) {
	if sampleRTT != infRTT {
		b.resumeLatestRTT = sampleRTT
		b.resumeInflatedRTT = b.resumeInflatedRTT || (b.seedMinRTT > 0 && sampleRTT > b.seedMinRTT*3/2)
	}
	b.resumeSawLoss = b.resumeSawLoss || hasLoss
	severeInflate := b.seedMinRTT > 0 && b.resumeLatestRTT > b.seedMinRTT*2 &&
		b.resumeLatestRTT-b.seedMinRTT >= 10*time.Millisecond
	if (b.resumeInflatedRTT && b.resumeSawLoss) || severeInflate {
		b.maxBW.clear()
		b.measMaxBW.clear()
		b.cwnd, b.pacingRate, b.minRtt = b.initCWND, 0, b.resumeLatestRTT
		if b.minRtt > 0 {
			b.minRttAt = now
		}
		b.lastEstBps.Store(0)
		b.carefulResumeState = carefulResumeState{}
	} else if b.round >= 2 {
		b.carefulResume, b.seedPacingCap = false, 0
	}
}

func (b *bbrSender) updateModeAndGains(
	now monotime.Time, priorInFlight congestion.ByteCount,
	isRoundStart, minRttExpired, hasLoss bool, lastSend *sentPkt,
) {
	if b.mode == modeProbeBw {
		advanceCycle := now.After(b.lastCycleAt.Add(b.getMinRtt())) &&
			!(b.pacingGain > 1.0 && !hasLoss && priorInFlight < b.targetCWND(b.pacingGain))
		if advanceCycle || (b.pacingGain < 1.0 && b.inFlight <= b.targetCWND(1)) {
			b.cycleOffset = (b.cycleOffset + 1) % len(pacingGainCycle)
			b.lastCycleAt = now
			holdDrain := b.drainToTarget && b.pacingGain < 1.0 &&
				pacingGainCycle[b.cycleOffset] == 1.0 && b.inFlight > b.targetCWND(1)
			if !holdDrain {
				b.pacingGain = pacingGainCycle[b.cycleOffset]
			}
		}
	}
	if isRoundStart && !b.atFullBW && !b.lastAppLimited {
		bw := b.maxBW.best()
		grew := bw > 0 && (b.bwAtLastRound == 0 || (bw > b.bwAtLastRound && bw >= scaleBandwidth(b.bwAtLastRound, startupGrowth)))
		if grew {
			b.bwAtLastRound, b.fullBWRounds = bw, 0
			if b.startupAckAgg {
				b.ackHeight.reset(ackHeightEvt{}, 0, b.round)
			}
		} else {
			b.fullBWRounds++
			lossExit := b.lossEventsInRound >= startupLossCount && lastSend != nil && lastSend.inFlight > 0 &&
				b.bytesLostInRound > congestion.ByteCount(float64(lastSend.inFlight)*lossThreshold)
			if b.fullBWRounds >= b.numStartupRtts || lossExit {
				b.atFullBW = true
			}
		}
	}
	if b.mode == modeStartup && b.atFullBW {
		b.mode, b.pacingGain, b.cwndGain = modeDrain, b.drainGain, b.highCwndGain
	}
	if b.mode == modeDrain && b.inFlight <= b.targetCWND(1) {
		b.enterProbeBW(now)
	}
	if minRttExpired && !b.exitingQuiescence && b.mode != modeProbeRtt {
		b.mode, b.pacingGain, b.exitProbeRttAt = modeProbeRtt, 1.0, 0
	}
	if b.mode == modeProbeRtt {
		b.appLimited, b.endAppLimPN = true, b.lastSentPN
		if b.exitProbeRttAt.IsZero() {
			if b.inFlight < b.minCWND+congestion.MaxPacketBufferSize {
				b.exitProbeRttAt, b.probePassed = now.Add(probeRttTime), false
			}
		} else if b.probePassed = b.probePassed || isRoundStart; now.Sub(b.exitProbeRttAt) >= 0 && b.probePassed {
			b.minRttAt = now
			if !b.atFullBW {
				b.mode, b.pacingGain, b.cwndGain = modeStartup, b.highGain, b.highCwndGain
			} else {
				b.enterProbeBW(now)
			}
		}
	}
	b.exitingQuiescence = false
}

func (b *bbrSender) updatePacingAndCWND(bytesAcked, bytesLost, extraAcked congestion.ByteCount) {
	if bw := b.maxBW.best(); bw > 0 {
		target := scaleBandwidth(bw, b.pacingGain)
		var statsMinRTT time.Duration
		if b.rttStats != nil {
			statsMinRTT = b.rttStats.MinRTT()
		}
		switch {
		case b.atFullBW:
			b.pacingRate = target
		case b.pacingRate == 0 && statsMinRTT != 0:
			b.pacingRate = BandwidthFromDelta(b.initCWND, statsMinRTT)
		default:
			if b.detectOvershooting {
				b.bytesLostOvershoot += bytesLost
				lostTrigger := b.hasNoAppLimSample || b.bytesLostOvershoot*congestion.ByteCount(b.lostMult) > b.initCWND
				if b.pacingRate > target && b.bytesLostOvershoot > 0 && lostTrigger {
					var minRate Bandwidth
					if statsMinRTT > 0 {
						minRate = BandwidthFromDelta(b.minPacingCWND, statsMinRTT)
					}
					b.pacingRate = max(target, minRate)
					b.bytesLostOvershoot, b.detectOvershooting = 0, false
				}
			}
			if b.carefulResume && b.seedPacingCap > 0 {
				b.pacingRate = min(b.seedPacingCap, max(b.pacingRate, min(target, b.seedPacingCap)))
			} else {
				b.pacingRate = max(b.pacingRate, target)
			}
		}
	}
	if b.mode != modeProbeRtt {
		target := b.targetCWND(b.cwndGain)
		if b.atFullBW {
			b.cwnd = min(target+b.ackHeight.best().extra, b.cwnd+bytesAcked)
		} else {
			if b.startupAckAgg {
				target += extraAcked
			}
			if b.cwnd < target || b.totalAcked < b.initCWND {
				b.cwnd += bytesAcked
			}
		}
		b.cwnd = min(max(b.cwnd, b.minCWND), b.maxCWND)
	}
	if b.recState != recNone {
		if b.recWindow == 0 {
			b.recWindow = max(b.minCWND, b.inFlight+bytesAcked)
		} else {
			b.recWindow = max(b.mds, b.recWindow-min(b.recWindow, bytesLost))
			if b.recState == recGrowth {
				b.recWindow += bytesAcked
			}
			b.recWindow = max(b.minCWND, b.recWindow, b.inFlight+bytesAcked)
		}
	}
}

func (b *bbrSender) pruneRingAndRound(
	acked []congestion.AckedPacketInfo, lost []congestion.LostPacketInfo, isRoundStart bool,
) {
	keep := congestion.PacketNumber(max(112, int(b.reorderWinAtom.Load())+32))
	if b.mds > 0 && b.inFlight > 0 {
		inFlightPkts := congestion.PacketNumber(b.inFlight/b.mds) + 64
		keep = min(max(keep, inFlightPkts), maxTrackedPNSpan/2)
	}
	var leastUnacked congestion.PacketNumber
	if len(acked) > 0 {
		if lastPN := acked[len(acked)-1].PacketNumber; lastPN > keep {
			leastUnacked = lastPN - keep
		}
	} else if len(lost) > 0 {
		leastUnacked = lost[len(lost)-1].PacketNumber + 1
	}
	b.ring.removeUpTo(leastUnacked)
	if isRoundStart {
		b.lossEventsInRound, b.bytesLostInRound = 0, 0
	}
}

func (b *bbrSender) chooseA0(totalAcked congestion.ByteCount) (ackPoint, bool) {
	n := len(b.a0s) - b.a0Head
	if n <= 0 {
		return ackPoint{}, false
	}
	idx := n - 1
	for i := 1; i < n; i++ {
		if b.a0s[b.a0Head+i].acked > totalAcked {
			idx = i - 1
			break
		}
	}
	p := b.a0s[b.a0Head+idx]
	b.a0Head += idx
	if b.a0Head >= 64 {
		b.a0s, b.a0Head = b.a0s[:copy(b.a0s, b.a0s[b.a0Head:])], 0
	}
	return p, true
}

func (b *bbrSender) enterProbeBW(now monotime.Time) {
	b.mode, b.cwndGain = modeProbeBw, b.cwndGainConst
	b.cycleOffset = rand.IntN(congestion.PacketsPerConnectionID) % (len(pacingGainCycle) - 1)
	if b.cycleOffset >= 1 {
		b.cycleOffset++
	}
	b.lastCycleAt, b.pacingGain = now, pacingGainCycle[b.cycleOffset]
}

func (b *bbrSender) getMinRtt() time.Duration {
	if b.minRtt != 0 {
		return b.minRtt
	}
	if b.rttStats != nil {
		if r := b.rttStats.MinRTT(); r != 0 {
			return r
		}
	}
	return 100 * time.Millisecond
}

func (b *bbrSender) targetCWND(gain float64) congestion.ByteCount {
	if gain <= 0 {
		return b.minCWND
	}
	scaled := min(gain*float64(bdpFromRttAndBW(b.getMinRtt(), b.maxBW.best())), float64(1<<60))
	cwnd := congestion.ByteCount(scaled)
	if cwnd == 0 {
		cwnd = congestion.ByteCount(min(gain*float64(b.initCWND), float64(1<<60)))
	}
	return max(cwnd, b.minCWND)
}

func bdpFromRttAndBW(rtt time.Duration, bw Bandwidth) congestion.ByteCount {
	if rtt <= 0 || bw <= 0 {
		return 0
	}
	bytes := (float64(rtt) / float64(time.Second)) * (float64(bw) / float64(BytesPerSecond))
	return congestion.ByteCount(min(bytes, float64(1<<60)))
}

// GetInitialPacketSize chooses the initial QUIC datagram size based on remote address type.
func GetInitialPacketSize(addr net.Addr) congestion.ByteCount {
	if _, ok := addr.(*net.UDPAddr); ok {
		return congestion.InitialPacketSize
	}
	return congestion.MinInitialPacketSize
}
