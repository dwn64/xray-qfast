package adaptive

import (
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/common"
	"github.com/xtls/xray-core/transport/internet/qfast/fec"
)

// State is the adaptive rate controller state machine phase.
type State uint8

// Mode selects the default aggressiveness bias preset.
type Mode uint8

const (
	StateStartup State = iota
	StateDrain
	StateCruise
	StateProbeUp
)

const (
	ModeZeroRetx Mode = iota
	ModeBandwidth

	BiasZeroRetx  = 0.25
	BiasBandwidth = 0.85

	minWireBps            uint64 = 25_000        // 200 Kbps terrestrial floor
	maxSafeWireBps        uint64 = 4_000_000_000 // 32 Gbps single-connection safety cap (fits uint32 wire bytes/s)
	ackFallbackStaleAfter        = 600 * time.Millisecond
)

var (
	stateNames = [...]string{"startup", "drain", "cruise", "probe_up"}
	modeNames  = [...]string{"zero-retx", "bandwidth"}
	modeBiases = [...]float64{BiasZeroRetx, BiasBandwidth}
)

func (s State) String() string {
	if int(s) < len(stateNames) {
		return stateNames[s]
	}
	return "unknown"
}

func (m Mode) String() string { return modeNames[min(int(m), 1)] }
func (m Mode) Bias() float64  { return modeBiases[min(int(m), 1)] }

// Stats captures a thread-safe snapshot of adaptive congestion telemetry.
type Stats struct {
	Mode, State                      string
	Bias                             float64
	TargetWireBps, CruiseWireBps     uint64
	DeliveryBps, BWVarBps            uint64
	QueueMs, OWDJitterMs, ExtQueueMs uint16
	Calibrated                       bool
}

type rttHolder struct {
	p       congestion.RTTStatsProvider
	hasMeas interface{ HasMeasurement() bool }
}

type delivPoint struct {
	at  time.Time
	bps uint64
}

type sentPoint struct {
	end   time.Time
	dur   time.Duration
	bytes uint64
}

type fbRatePoint struct {
	at    time.Time
	winMs uint16
	bytes uint32
}

type probeState struct {
	preProbeDeliv, preProbeSent      uint64
	probeBestDeliv, probeSecondDeliv uint64
	probeBestSent                    uint64
	probeSamples                     int
}

type lossCompState struct {
	lossCompActive    bool
	lossCompBaseDeliv uint64
	lossCompDur       time.Duration
}

type streakState struct {
	highQDur, severeQDur, policerDur, queuedLossDur time.Duration
}

type flowState struct {
	probeState
	lossCompState
	streakState

	state                                                       State
	calibrated, hasRawQueue, lossCompSuppressed, unverifiedWarm bool
	cruiseBps, lastDelivBps                                     uint64
	startupBestDeliv, prevStartupDel                            uint64
	delivEWMA, bwVarBps                                         float64
	owdJitterMs, extQueueFloorMs                                float64
	preDrainDeliv, ewmaRandLoss                                 float64
	cruiseBaseLoss, probeGain                                   float64
	delivRing                                                   [24]delivPoint
	sentHist                                                    [32]sentPoint
	fbRateRing                                                  [6]fbRatePoint
	delivRingPos, sentHistPos, fbRatePos                        int
	activeFlowSamples                                           int
	qRecentCnt, qRecentPos                                      int
	mildTrimStreak                                              int
	collapseDur                                                 time.Duration
	probeSuccessStreak, probeFlatStreak                         int
	startupFlatCnt, startupCleanStreak                          int
	lastQueueMs, prevRawQueueMs, preDrainQueueMs                uint16
	qRecent                                                     [3]uint16
	stateEnteredAt, lastSampleAt, drainCooldownAt               time.Time
	lastProbeAt, lastStartupStep, startupRaisedAt               time.Time
	lastActiveAt, lastLowQueueAt, lastDelivAt                   time.Time
	probeCooldown                                               time.Duration
}

// Sender implements a delay-, delivery-, and FEC-aware adaptive congestion controller.
type Sender struct {
	isServer                                    bool
	mode                                        Mode
	bias                                        float64
	maxWireBps                                  uint64
	ratioFn                                     func() uint64
	initCwndPkts                                float64
	baseCwndMult, stExcessMult, stMinExcessMult float64
	stMaxQueueMs                                float64

	targetWireBps, startupBestDelivAtom, sentWireBytes atomic.Uint64
	maxDatagramSize, lastFBNs, startupCwndMinAtom      atomic.Int64
	calibratedAtom                                     atomic.Bool
	stateAtom, queueExcessBits, reorderPktsAtom        atomic.Uint32
	fwdQueueMsAtom                                     atomic.Uint32
	rttPtr                                             atomic.Pointer[rttHolder]
	pacer                                              *common.Pacer

	ackBytes, ackLost, ackTotal uint64
	ackWinAt                    monotime.Time

	mu sync.Mutex
	flowState
	lastNotifiedBps uint64
	onRateChanged   func(wireBps uint64)
}

var _ congestion.CongestionControl = (*Sender)(nil)

// NewSender creates an adaptive Sender in ModeZeroRetx.
func NewSender(seedWireBps, maxWireBps uint64, isServer bool, ratioFn func() uint64) *Sender {
	return NewSenderWithMode(seedWireBps, maxWireBps, isServer, ModeZeroRetx, ratioFn)
}

// NewSenderWithMode creates an adaptive Sender with the preset bias for mode.
func NewSenderWithMode(seedWireBps, maxWireBps uint64, isServer bool, mode Mode, ratioFn func() uint64) *Sender {
	s := NewSenderWithBias(seedWireBps, maxWireBps, isServer, mode.Bias(), ratioFn)
	s.mode = mode
	return s
}

// NewSenderWithBias creates an adaptive Sender parameterized continuously by bias in [0, 1].
func NewSenderWithBias(seedWireBps, maxWireBps uint64, isServer bool, bias float64, ratioFn func() uint64) *Sender {
	b, mode, now := clamp(bias, 0, 1), ModeZeroRetx, time.Now()
	if b >= 0.5 {
		mode = ModeBandwidth
	}
	if maxWireBps > 0 {
		maxWireBps = min(max(maxWireBps, minWireBps), maxSafeWireBps)
	}
	s := &Sender{
		isServer: isServer, mode: mode, bias: b, maxWireBps: maxWireBps, ratioFn: ratioFn,
		initCwndPkts: lerp(64.0, 96.0, b),
		baseCwndMult: lerp(2.05, 2.55, b), stExcessMult: lerp(0.75, 1.25, b),
		stMinExcessMult: lerp(0.40, 0.72, b), stMaxQueueMs: lerp(80.0, 210.0, b),
		flowState: flowState{lastSampleAt: now, lastLowQueueAt: now, owdJitterMs: 4.0},
	}
	s.maxDatagramSize.Store(int64(congestion.InitialPacketSize))
	s.fwdQueueMsAtom.Store(uint32(fec.OWDUnavailable))
	s.applySeedLocked(seedWireBps, now, true)
	s.pacer = common.NewPacer(s.effectivePayloadBps)
	s.pacer.SetMinPacingDelay(500 * time.Microsecond)
	s.pacer.SetBurstDuration(2*time.Millisecond, false)
	return s
}

func (s *Sender) lF(a, b float64) float64 { return lerp(a, b, s.bias) }
func (s *Sender) lI(a, b float64) int     { return int(math.Round(lerp(a, b, s.bias))) }
func (s *Sender) lD(a, b time.Duration) time.Duration {
	return time.Duration(lerp(float64(a), float64(b), s.bias))
}
func (s *Sender) lMul(v uint64, a, b float64) uint64 { return uint64(float64(v) * lerp(a, b, s.bias)) }
func (s *Sender) capBps(v uint64) uint64             { return clampBps(v, s.maxWireBps) }
func (s *Sender) scaleBps(v uint64, m float64) uint64 {
	return clampBps(uint64(float64(v)*m), s.maxWireBps)
}
func (s *Sender) baseProbeCool() time.Duration {
	return s.lD(1900*time.Millisecond, 950*time.Millisecond)
}
func (s *Sender) initProbeGain(bwCV float64) float64 {
	return s.lF(1.16, 1.26) + 0.08*clamp(bwCV, 0, 0.4)
}
func (s *Sender) QueueExcessFrac() float64 {
	return float64(math.Float32frombits(s.queueExcessBits.Load()))
}
func (s *Sender) Mode() Mode            { return s.mode }
func (s *Sender) Bias() float64         { return s.bias }
func (s *Sender) TargetWireBps() uint64 { return s.targetWireBps.Load() }

// InFastProbe reports whether the sender is actively ramping (Startup or ProbeUp)
// and benefits from higher-frequency (25ms) one-way delay sampling.
func (s *Sender) InFastProbe() bool {
	st := State(s.stateAtom.Load())
	return st == StateStartup || st == StateProbeUp
}

func (s *Sender) initColdCwnd() congestion.ByteCount {
	mds := max(congestion.ByteCount(s.maxDatagramSize.Load()), congestion.MinInitialPacketSize)
	return congestion.ByteCount(math.Round(float64(mds) * s.initCwndPkts))
}

// initStartupWireBps derives an MTU-scaled initial pacing rate from initColdCwnd without
// hardcoded Mbps constants; server downlinks start faster for high-BDP downloads while
// client uplinks start gentler for asymmetric broadband/cellular paths.
func (s *Sender) initStartupWireBps() uint64 {
	paceSec := s.lF(0.044, 0.032)
	if s.isServer {
		paceSec = s.lF(0.022, 0.016)
	}
	return uint64(float64(s.initColdCwnd()) / paceSec)
}

func (s *Sender) warmProbeParamsLocked() (time.Duration, float64) {
	if s.unverifiedWarm {
		return s.lD(300*time.Millisecond, 150*time.Millisecond), s.lF(1.28, 1.42)
	}
	return s.lD(550*time.Millisecond, 240*time.Millisecond), 0
}

func (s *Sender) applySeedLocked(seedWireBps uint64, now time.Time, initial bool) {
	s.probeGain = s.initProbeGain(0)
	if seedWireBps > 0 {
		s.cruiseBps, s.calibrated, s.unverifiedWarm = s.capBps(s.lMul(seedWireBps, 0.95, 1.00)), true, true
		s.enterStateLocked(StateCruise, now)
		warmCool, warmGain := s.warmProbeParamsLocked()
		s.probeCooldown = warmCool
		if warmGain > 0 {
			s.probeGain = warmGain
		}
	} else {
		s.cruiseBps, s.calibrated, s.unverifiedWarm = s.capBps(s.initStartupWireBps()), false, false
		s.enterStateLocked(StateStartup, now)
		if initial {
			s.probeCooldown = s.baseProbeCool()
		} else {
			s.probeCooldown = s.lD(550*time.Millisecond, 240*time.Millisecond)
		}
	}
	s.calibratedAtom.Store(s.calibrated)
	s.startupRaisedAt, s.lastProbeAt = now, now
	s.targetWireBps.Store(s.cruiseBps)
}

func (s *Sender) adaptiveProbeCoolLocked(grew, congested bool) time.Duration {
	cv := s.bwCVLocked()
	fast, base := s.lD(550*time.Millisecond, 280*time.Millisecond), s.baseProbeCool()
	slow := s.lD(3000*time.Millisecond, 1650*time.Millisecond)
	if grew {
		decay := math.Pow(0.82, float64(min(s.probeSuccessStreak, 4)))
		return clamp(time.Duration(float64(fast)*decay), 240*time.Millisecond, base)
	}
	if congested {
		return clamp(time.Duration(float64(slow)*clamp(1.0-0.6*cv, 0.65, 1.0)), base, slow)
	}
	stability := clamp(1.0-cv*6.0, 0, 1) * (0.35 + clamp(float64(s.probeFlatStreak)*0.25, 0, 0.75))
	return time.Duration(lerp(float64(base), float64(slow), clamp(stability, 0, 1)))
}

func (s *Sender) bwCVLocked() float64 {
	if s.delivEWMA < float64(minWireBps) {
		return 0
	}
	return clamp(s.bwVarBps/s.delivEWMA, 0, 0.6)
}

func (s *Sender) queueThresholdsLocked(minRTT time.Duration) (qLow, qHigh, qSevere uint16) {
	// Cap terrestrial/mobile base RTT at 500ms so bufferbloat or sleep-polluted minRTT
	// samples can never relax congestion thresholds into satellite-scale delays.
	rttMs := clamp(float64(minRTT)/float64(time.Millisecond), 1.0, 500.0)
	j := clamp(s.owdJitterMs, 1.0, 65.0)
	qLowFloor := min(s.lF(8, 16), max(2.0, s.lF(0.20, 0.35)*rttMs))
	qLowCeil := s.lF(42, 72)
	qHighAddFloor := min(s.lF(14, 34), max(4.0, s.lF(0.45, 0.85)*rttMs))
	qHighAddCeil := s.lF(72, 165)
	qSevAddFloor := min(s.lF(28, 60), max(8.0, s.lF(0.80, 1.25)*rttMs))
	qSevAddCeil := s.lF(140, 225)
	qLow = uint16(math.Round(clamp(s.lF(0.12, 0.25)*rttMs+0.70*j, qLowFloor, qLowCeil)))
	qHigh = qLow + uint16(math.Round(max(2.5*j, clamp(s.lF(0.28, 0.74)*rttMs, qHighAddFloor, qHighAddCeil))))
	qSevere = qHigh + uint16(math.Round(max(4.0*j, clamp(s.lF(0.50, 0.90)*rttMs, qSevAddFloor, qSevAddCeil))))
	return
}

func clampBps(bps, maxCap uint64) uint64 {
	bps = min(max(bps, minWireBps), maxSafeWireBps)
	if maxCap > 0 {
		return min(bps, maxCap)
	}
	return bps
}

// SetOnRateChanged registers a callback invoked whenever targetWireBps shifts by >= 5%.
func (s *Sender) SetOnRateChanged(fn func(wireBps uint64)) {
	s.mu.Lock()
	cur := s.targetWireBps.Load()
	s.onRateChanged, s.lastNotifiedBps = fn, cur
	s.mu.Unlock()
	if fn != nil {
		fn(cur)
	}
}

// CalibratedWireBps returns the converged cruise wire rate, or 0 if not yet calibrated.
func (s *Sender) CalibratedWireBps() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.calibrated {
		return 0
	}
	return s.cruiseBps
}

// Snapshot returns a point-in-time view of adaptive CC metrics for stats export.
func (s *Sender) Snapshot() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Stats{
		Mode: s.mode.String(), Bias: s.bias, State: s.state.String(),
		TargetWireBps: s.targetWireBps.Load(), CruiseWireBps: s.cruiseBps, DeliveryBps: s.lastDelivBps,
		QueueMs: s.lastQueueMs, OWDJitterMs: uint16(math.Round(clamp(s.owdJitterMs, 0, 1000))),
		BWVarBps: uint64(max(0.0, s.bwVarBps)), ExtQueueMs: uint16(math.Round(clamp(s.extQueueFloorMs, 0, 1000))),
		Calibrated: s.calibrated,
	}
}

// ResetForNetworkChange clears flow history and re-seeds after a network prefix migration.
func (s *Sender) ResetForNetworkChange(seedWireBps uint64) {
	now := time.Now()
	s.mu.Lock()
	s.flowState = flowState{lastSampleAt: now, lastLowQueueAt: now, owdJitterMs: 4.0}
	s.queueExcessBits.Store(0)
	s.reorderPktsAtom.Store(0)
	s.startupBestDelivAtom.Store(0)
	s.startupCwndMinAtom.Store(0)
	s.fwdQueueMsAtom.Store(uint32(fec.OWDUnavailable))
	s.applySeedLocked(seedWireBps, now, false)
	s.finishLocked(s.cruiseBps)
}

func (s *Sender) ratioMilli() uint64 {
	if s.ratioFn != nil {
		if r := s.ratioFn(); r > 1000 {
			return r
		}
	}
	return 1000
}

func (s *Sender) wireToPayloadBps(bps uint64) congestion.ByteCount {
	return max(congestion.ByteCount(1200), congestion.ByteCount((bps*1000)/s.ratioMilli()))
}

func (s *Sender) effectivePayloadBps() congestion.ByteCount {
	return s.wireToPayloadBps(s.targetWireBps.Load())
}

func (s *Sender) readRTT() (srtt, minRTT, latestRTT time.Duration, hasMeas bool) {
	if h := s.rttPtr.Load(); h != nil {
		srtt, minRTT, latestRTT, hasMeas = h.p.SmoothedRTT(), h.p.MinRTT(), h.p.LatestRTT(), true
		if h.hasMeas != nil {
			hasMeas = h.hasMeas.HasMeasurement()
		}
	}
	return
}

func (s *Sender) SetRTTStatsProvider(rttStats congestion.RTTStatsProvider) {
	if rttStats == nil {
		s.rttPtr.Store(nil)
		return
	}
	hm, _ := rttStats.(interface{ HasMeasurement() bool })
	s.rttPtr.Store(&rttHolder{p: rttStats, hasMeas: hm})
}

func (s *Sender) TimeUntilSend(congestion.ByteCount) monotime.Time { return s.pacer.TimeUntilSend() }
func (s *Sender) HasPacingBudget(now monotime.Time) bool {
	return s.pacer.Budget(now) >= congestion.ByteCount(s.maxDatagramSize.Load())
}
func (s *Sender) CanSend(inFlight congestion.ByteCount) bool {
	return inFlight <= s.GetCongestionWindow()
}
func (s *Sender) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
	s.ackLost++
}
func (s *Sender) OnRetransmissionTimeout(bool) {}
func (s *Sender) MaybeExitSlowStart()          {}
func (s *Sender) InSlowStart() bool            { return State(s.stateAtom.Load()) == StateStartup }
func (s *Sender) InRecovery() bool             { return false }

func (s *Sender) SetMaxDatagramSize(sz congestion.ByteCount) {
	if sz > 0 {
		s.maxDatagramSize.Store(int64(sz))
		s.pacer.SetMaxDatagramSize(sz)
	}
}

func (s *Sender) recordStartupCwndMin(cwnd congestion.ByteCount) {
	v := int64(cwnd)
	for {
		cur := s.startupCwndMinAtom.Load()
		if cur > 0 && cur <= v {
			return
		}
		if s.startupCwndMinAtom.CompareAndSwap(cur, v) {
			return
		}
	}
}

func (s *Sender) GetCongestionWindow() congestion.ByteCount {
	return s.getCongestionWindow(true)
}

func (s *Sender) getCongestionWindow(recordStartupMin bool) congestion.ByteCount {
	mds := congestion.ByteCount(s.maxDatagramSize.Load())
	inStartup := State(s.stateAtom.Load()) == StateStartup
	rtt, minRTT, latest, hasRTT := s.readRTT()
	if !hasRTT || rtt <= 0 {
		coldInit := s.initColdCwnd()
		var cwnd congestion.ByteCount
		if s.calibratedAtom.Load() {
			// Warm seeded resume: size pre-RTT flight from seed rate * 100ms initial RTT
			// without a low MiB ceiling that would starve high-BDP links.
			const warmPreRTTCap = congestion.ByteCount(256 * 1024 * 1024)
			cwnd = min(max(congestion.ByteCount(float64(s.effectivePayloadBps())*0.10), coldInit), warmPreRTTCap)
		} else {
			cwnd = coldInit
		}
		if recordStartupMin && inStartup {
			s.recordStartupCwndMin(cwnd)
		}
		return cwnd
	}
	cwndRTT := rtt
	if minRTT > 0 {
		cwndRTT = min(cwndRTT, max(minRTT*3, minRTT+350*time.Millisecond))
	}
	reorderBonus := clamp(float64(s.reorderPktsAtom.Load())/200.0, 0, 0.45)
	cwndRate := s.effectivePayloadBps()
	cwndMult := s.baseCwndMult + reorderBonus
	var cwnd congestion.ByteCount
	if inStartup {
		if bd := s.startupBestDelivAtom.Load(); bd > 0 {
			cwndRate = s.wireToPayloadBps(bd)
			excessMult := s.stExcessMult
			baseRTT := cwndRTT
			pipeRTT := cwndRTT
			if minRTT > 0 {
				rttMs := float64(minRTT) / float64(time.Millisecond)
				if rttMs > 0 {
					effStMaxQ := min(s.stMaxQueueMs, max(12.0, rttMs*s.lF(0.85, 1.45)))
					excessMult = min(excessMult, clamp(effStMaxQ/rttMs, s.stMinExcessMult, excessMult))
				}
				baseRTT = max(minRTT, min(cwndRTT, minRTT+min(15*time.Millisecond, max(2*time.Millisecond, minRTT/4))))
				pipeRTT = baseRTT
				// When forward queue is genuinely empty, keep enough base pipe flight for the
				// unqueued RTT (reverse ACK delay / 5G jitter) while strictly bounding the excess
				// probing margin to baseRTT * (excessMult + reorderBonus).
				qEmpty := max(uint32(5), min(uint32(25), uint32(rttMs*0.18)))
				if fwdQ := s.fwdQueueMsAtom.Load(); fwdQ != uint32(fec.OWDUnavailable) && fwdQ < qEmpty {
					qDur := time.Duration(fwdQ) * time.Millisecond
					if cwndRTT > qDur {
						unqueued := min(cwndRTT-qDur, max(minRTT*2, minRTT+200*time.Millisecond))
						pipeRTT = max(pipeRTT, unqueued)
					}
				}
			}
			cwnd = congestion.ByteCount(float64(cwndRate) * (pipeRTT.Seconds() + baseRTT.Seconds()*(excessMult+reorderBonus)))
		}
	}
	if cwnd == 0 {
		cwnd = congestion.ByteCount(float64(cwndRate) * cwndRTT.Seconds() * cwndMult)
	}
	if inStartup && s.startupBestDelivAtom.Load() == 0 && !s.calibratedAtom.Load() &&
		minRTT > 0 && latest > minRTT {
		rttMs := float64(minRTT) / float64(time.Millisecond)
		qEmpty := max(uint32(5), min(uint32(25), uint32(rttMs*0.18)))
		if latest-minRTT >= time.Duration(qEmpty)*time.Millisecond {
			if fwdQ := s.fwdQueueMsAtom.Load(); fwdQ == uint32(fec.OWDUnavailable) || fwdQ >= qEmpty {
				cwnd = min(cwnd, (s.initColdCwnd()*3)/2)
			}
		}
	}
	cwnd = max(cwnd, mds)
	if recordStartupMin && inStartup {
		s.recordStartupCwndMin(cwnd)
	}
	return cwnd
}

func (s *Sender) OnPacketSent(
	sentTime monotime.Time, _ congestion.ByteCount,
	_ congestion.PacketNumber, bytes congestion.ByteCount, isRetransmittable bool,
) {
	s.pacer.SentPacket(sentTime, bytes)
	if isRetransmittable && bytes > 128 {
		r := s.ratioMilli()
		wire := (uint64(bytes)*r + 500) / 1000
		if r > 1000 {
			wire += fec.HeaderSize
		}
		s.sentWireBytes.Add(wire)
	}
}

func (s *Sender) OnPacketAcked(_ congestion.PacketNumber, ackedBytes, _ congestion.ByteCount, eventTime monotime.Time) {
	if ackedBytes <= 0 || s.ratioFn != nil {
		return
	}
	s.ackBytes += uint64(ackedBytes)
	s.ackTotal++
	if s.ackWinAt.IsZero() {
		s.ackWinAt = eventTime
		return
	}
	dt := eventTime.Sub(s.ackWinAt)
	if !((dt >= 120*time.Millisecond && s.ackTotal >= 12) || (dt >= 250*time.Millisecond && s.ackTotal >= 3)) {
		return
	}
	now, ackBytes, ackLost, ackTotal := time.Now(), s.ackBytes, s.ackLost, s.ackTotal
	s.ackBytes, s.ackLost, s.ackTotal, s.ackWinAt = 0, 0, 0, eventTime
	if lastFB := s.lastFBNs.Load(); lastFB > 0 && now.UnixNano()-lastFB < int64(ackFallbackStaleAfter) {
		return
	}
	mds := uint64(max(s.maxDatagramSize.Load(), int64(congestion.MinInitialPacketSize)))
	var deliv uint64
	if ackBytes >= 2*mds {
		deliv = uint64(float64((ackBytes*s.ratioMilli())/1000) / dt.Seconds())
	}
	var lossBps uint16
	if tot := ackTotal + ackLost; tot > 0 {
		lossBps = uint16(min((ackLost*10000)/tot, 10000))
	}
	s.onFeedbackAt(fec.LinkFeedback{
		WindowMs: uint16(min(int(dt/time.Millisecond), 0xFFFF)), RawLossBps: lossBps,
		RxTotal: uint16(min(ackTotal, 0xFFFF)), LostTotal: uint16(min(ackLost, 0xFFFF)),
		RxWireBytes: uint32(min(ackBytes, uint64(0xFFFFFFFF))), DeliveryBps: deliv, OWDDeltaMs: fec.OWDUnavailable,
	}, now, false)
}

// OnLinkFeedback feeds receiver-side FEC delivery, loss, reorder, and OWD telemetry into the CC.
func (s *Sender) OnLinkFeedback(fb fec.LinkFeedback) {
	now := time.Now()
	s.lastFBNs.Store(now.UnixNano())
	s.onFeedbackAt(fb, now, true)
}

type fbContext struct {
	now                             time.Time
	elapsed, minRTT                 time.Duration
	rttMs, rawLoss, policerLossMin  float64
	initGain                        float64
	sentBps, alignedSentBps         uint64
	delivBps                        uint64
	curTarget, anchor               uint64
	hasQueue                        bool
	rawQueueMs, queueMs, effQueueMs uint16
	qLow, qHigh, qSevere            uint16
}

func bumpDur(cond bool, dur *time.Duration, dt time.Duration) {
	if cond {
		*dur += min(dt, 150*time.Millisecond)
	} else {
		*dur = 0
	}
}

func (s *Sender) onFeedbackAt(fb fec.LinkFeedback, now time.Time, fromFEC bool) {
	srtt, minRTT, latestRTT, hasRTT := s.readRTT()
	if latestRTT <= 0 {
		latestRTT = srtt
	}
	if hasRTT && minRTT <= 0 && latestRTT <= 0 {
		hasRTT = false
	}
	if minRTT <= 0 {
		minRTT = 120 * time.Millisecond
	}
	if fb.ReorderPkts > 0 {
		s.reorderPktsAtom.Store(uint32(fb.ReorderPkts))
	} else if prev := s.reorderPktsAtom.Load(); prev > 0 {
		s.reorderPktsAtom.Store((prev * 7) / 8)
	}

	s.mu.Lock()
	c, isActive := s.sampleMetricsLocked(fb, now, srtt, minRTT, latestRTT, hasRTT, fromFEC)
	if !isActive && s.state != StateDrain {
		s.streakState = streakState{}
		s.mu.Unlock()
		return
	}
	if isActive {
		s.handleIdleResumeLocked(now)
	}
	if s.updateStreaksAndCheckCollapseLocked(&c) {
		return
	}
	next := c.curTarget
	switch s.state {
	case StateStartup:
		next = s.stepStartupLocked(&c)
	case StateDrain:
		next = s.stepDrainLocked(&c)
	case StateCruise:
		next = s.stepCruiseLocked(&c)
	case StateProbeUp:
		next = s.stepProbeUpLocked(&c)
	}
	s.finishLocked(next)
}

func (s *Sender) alignedSentBpsLocked(now time.Time, lag, winDur time.Duration, fallback uint64) uint64 {
	if lag <= 25*time.Millisecond {
		return fallback
	}
	winDur = clamp(winDur, 25*time.Millisecond, 500*time.Millisecond)
	tEnd := now.Add(-lag)
	tStart := tEnd.Add(-winDur)
	var overlapBytes float64
	var overlapDur time.Duration
	for _, pt := range s.sentHist {
		if pt.dur <= 0 || pt.end.IsZero() {
			continue
		}
		ptStart := pt.end.Add(-pt.dur)
		lo := ptStart
		if tStart.After(lo) {
			lo = tStart
		}
		hi := pt.end
		if tEnd.Before(hi) {
			hi = tEnd
		}
		if hi.After(lo) {
			ov := hi.Sub(lo)
			overlapDur += ov
			overlapBytes += float64(pt.bytes) * (float64(ov) / float64(pt.dur))
		}
	}
	if overlapDur >= (winDur*4)/10 && overlapBytes > 0 {
		return uint64(overlapBytes / overlapDur.Seconds())
	}
	return fallback
}

func (s *Sender) sampleMetricsLocked(
	fb fec.LinkFeedback, now time.Time, srtt, minRTT, latestRTT time.Duration, hasRTT, fromFEC bool,
) (fbContext, bool) {
	elapsed := max(now.Sub(s.lastSampleAt), 15*time.Millisecond)
	sentBytes := s.sentWireBytes.Swap(0)
	s.lastSampleAt = now
	sentBps, delivBps, curTarget := uint64(float64(sentBytes)/elapsed.Seconds()), fb.DeliveryBps, s.targetWireBps.Load()
	s.sentHist[s.sentHistPos] = sentPoint{end: now, dur: elapsed, bytes: sentBytes}
	s.sentHistPos = (s.sentHistPos + 1) % len(s.sentHist)
	winDur := elapsed
	if fb.WindowMs >= 20 {
		winDur = time.Duration(fb.WindowMs) * time.Millisecond
	}
	lag := srtt
	if lag <= 0 {
		lag = minRTT
	}
	alignedSentBps := s.alignedSentBpsLocked(now, lag, winDur, sentBps)
	if fromFEC && fb.WindowMs > 0 {
		s.fbRateRing[s.fbRatePos] = fbRatePoint{at: now, winMs: fb.WindowMs, bytes: fb.RxWireBytes}
		s.fbRatePos = (s.fbRatePos + 1) % len(s.fbRateRing)
	}
	if delivBps == 0 {
		mds := uint64(max(s.maxDatagramSize.Load(), int64(congestion.MinInitialPacketSize)))
		minSingleBytes := max(uint64(4*mds), uint64(4096))
		if fb.WindowMs >= 50 && uint64(fb.RxWireBytes) >= minSingleBytes {
			delivBps = (uint64(fb.RxWireBytes) * 1000) / uint64(fb.WindowMs)
		} else if fromFEC && fb.WindowMs > 0 {
			// Synthesize sliding-window delivery rate across consecutive urgent feedbacks
			// (e.g. from legacy peers) without stitching across >=250ms sparse app pauses.
			var sumMs, sumBytes uint64
			for _, pt := range s.fbRateRing {
				if pt.winMs > 0 && !pt.at.IsZero() && now.Sub(pt.at) <= 250*time.Millisecond {
					sumMs += uint64(pt.winMs)
					sumBytes += uint64(pt.bytes)
				}
			}
			if sumMs >= 40 && sumBytes >= 6*1024 {
				delivBps = (sumBytes * 1000) / sumMs
			}
		}
	}
	if delivBps > 0 && sentBps > 0 {
		if upper := max(curTarget, max(sentBps, alignedSentBps)) * 22 / 10; upper > minWireBps {
			delivBps = min(delivBps, upper)
		}
	}

	var rawQueueMs uint16
	hasQueue := false
	if fromFEC && fb.OWDDeltaMs != fec.OWDUnavailable {
		rawQueueMs, hasQueue = fb.OWDDeltaMs, true
	} else if latestRTT > 0 && minRTT > 0 {
		if latestRTT > minRTT {
			rawQueueMs = uint16(min(int((latestRTT-minRTT)/time.Millisecond), 60000))
		}
		hasQueue = true
	}
	queueMs := s.lastQueueMs
	if hasQueue {
		if s.hasRawQueue {
			if diff := math.Abs(float64(rawQueueMs) - float64(s.prevRawQueueMs)); diff <= 180.0 {
				s.owdJitterMs = clamp(ewmaDt(s.owdJitterMs, diff, 0.15, elapsed), 1.0, 65.0)
			}
		}
		s.prevRawQueueMs, s.hasRawQueue = rawQueueMs, true
		if fromFEC && fb.OWDDeltaMs != fec.OWDUnavailable {
			// Receiver's owdTracker already runs a 3-sample median filter; skip a second
			// cascaded median to eliminate 100-200ms of unnecessary phase lag.
			queueMs = rawQueueMs
		} else {
			queueMs = s.pushQueueSampleLocked(rawQueueMs)
		}
		s.lastQueueMs = queueMs
	}
	if fromFEC {
		if fb.OWDDeltaMs != fec.OWDUnavailable {
			s.fwdQueueMsAtom.Store(uint32(max(rawQueueMs, queueMs)))
		} else {
			s.fwdQueueMsAtom.Store(uint32(fec.OWDUnavailable))
		}
	}

	rawLoss := float64(fb.RawLossBps) / 10000.0
	qLow, qHigh, qSevere := s.queueThresholdsLocked(minRTT)
	elapsedMs := uint64(max(int64(elapsed/time.Millisecond), 15))
	minActiveBytes := max(uint64(256), min(uint64(6*1024), (curTarget*elapsedMs)/2000))
	effActiveTarget := curTarget
	cwndMin := congestion.ByteCount(s.startupCwndMinAtom.Swap(0))
	if s.state == StateStartup {
		// Bound effActiveTarget by the actual wire rate our Startup CWND allows over actual RTT,
		// so CWND-capped Startup (preFBCap or startupBestDelivAtom) can never deadlock isActive.
		curCwnd := s.getCongestionWindow(false)
		if cwndMin <= 0 || curCwnd < cwndMin {
			cwndMin = curCwnd
		}
		actualRTT := minRTT
		if hasRTT {
			actualRTT = max(srtt, max(latestRTT, minRTT))
		}
		if actualRTT < 40*time.Millisecond {
			actualRTT = 40 * time.Millisecond
		}
		cwndWireBytes := (float64(cwndMin) * float64(s.ratioMilli())) / 1000.0
		if capBps := uint64(cwndWireBytes / actualRTT.Seconds()); capBps > 0 {
			effActiveTarget = min(effActiveTarget, capBps)
		}
	}
	startupSig := s.state == StateStartup && delivBps > 0 && ((hasQueue && queueMs >= qLow) || rawLoss >= 0.04)
	isActive := sentBytes >= minActiveBytes && (sentBps >= (effActiveTarget*68)/100 || startupSig)

	if delivBps > 0 {
		s.lastDelivBps, s.lastDelivAt = delivBps, now
		if s.delivEWMA == 0 {
			s.delivEWMA = float64(delivBps)
		} else if isActive || delivBps >= uint64(s.delivEWMA*0.75) {
			s.bwVarBps = ewmaDt(s.bwVarBps, math.Abs(float64(delivBps)-s.delivEWMA), 0.16, elapsed)
			alpha := 0.35
			if float64(delivBps) > s.delivEWMA {
				switch s.state {
				case StateStartup:
					alpha = 0.70
				case StateProbeUp:
					alpha = 0.60
				}
			}
			s.delivEWMA = ewmaDt(s.delivEWMA, float64(delivBps), alpha, elapsed)
		}
		s.delivRing[s.delivRingPos] = delivPoint{at: now, bps: delivBps}
		s.delivRingPos = (s.delivRingPos + 1) % len(s.delivRing)
		if isActive {
			s.activeFlowSamples = min(s.activeFlowSamples+1, 1000)
		}
	}

	effQueueMs := queueMs
	if hasQueue {
		if float64(queueMs) < s.extQueueFloorMs {
			s.extQueueFloorMs = ewmaDt(s.extQueueFloorMs, float64(queueMs), 0.35, elapsed)
		} else {
			dtSteps := clamp(float64(elapsed)/float64(100*time.Millisecond), 0.15, 5.0)
			if s.extQueueFloorMs *= math.Pow(0.992, dtSteps); s.extQueueFloorMs < 5 {
				s.extQueueFloorMs = 0
			}
		}
		delivDrop := s.state != StateDrain && s.activeFlowSamples >= 4 &&
			s.delivEWMA > 0 && uint64(s.delivEWMA) < (s.cruiseBps*65)/100
		if queueMs >= qSevere+220 || delivDrop {
			s.extQueueFloorMs = 0
		}
		if s.extQueueFloorMs > 5 {
			effQueueMs = uint16(math.Round(max(0.0, float64(queueMs)-s.extQueueFloorMs*0.72)))
		}
		if effQueueMs <= qLow {
			s.lastLowQueueAt = now
		}
		excess := clamp((float64(effQueueMs)-float64(qLow))/max(25.0, float64(qSevere-qLow)), 0, 1)
		s.queueExcessBits.Store(math.Float32bits(float32(excess)))
	}

	return fbContext{
		now: now, elapsed: elapsed, minRTT: minRTT, rttMs: clamp(float64(minRTT)/float64(time.Millisecond), 1.0, 2000.0),
		rawLoss: rawLoss, policerLossMin: s.lF(0.12, 0.19), initGain: s.initProbeGain(s.bwCVLocked()),
		sentBps: sentBps, alignedSentBps: alignedSentBps, delivBps: delivBps,
		curTarget: curTarget, anchor: s.deliveryAnchorLocked(now, delivBps),
		hasQueue: hasQueue, rawQueueMs: rawQueueMs, queueMs: queueMs, effQueueMs: effQueueMs,
		qLow: qLow, qHigh: qHigh, qSevere: qSevere,
	}, isActive
}

func (s *Sender) handleIdleResumeLocked(now time.Time) {
	wasIdle := !s.lastActiveAt.IsZero() && now.Sub(s.lastActiveAt) >= 2*time.Second
	s.lastActiveAt = now
	if !wasIdle || s.state != StateCruise {
		return
	}
	s.probeFlatStreak, s.unverifiedWarm = 0, true
	warmCool, warmGain := s.warmProbeParamsLocked()
	if warmGain > 0 {
		s.probeGain = max(s.probeGain, warmGain)
	}
	s.probeCooldown = min(s.probeCooldown, warmCool)
	rw := s.lD(250*time.Millisecond, 120*time.Millisecond)
	if s.probeCooldown > rw && now.Sub(s.lastProbeAt) > s.probeCooldown-rw {
		s.lastProbeAt = now.Add(-(s.probeCooldown - rw))
	}
}

func (s *Sender) updateStreaksAndCheckCollapseLocked(c *fbContext) bool {
	if (!c.hasQueue || c.effQueueMs <= c.qLow+22) && c.rawLoss < 0.35 {
		a := 0.15
		if c.rawLoss > s.ewmaRandLoss {
			a = 0.45
		}
		s.ewmaRandLoss = ewmaDt(s.ewmaRandLoss, c.rawLoss, a, c.elapsed)
		if c.rawLoss < 0.015 && (!c.hasQueue || c.effQueueMs <= c.qLow) {
			s.lossCompSuppressed = false
		}
	} else if c.hasQueue && c.effQueueMs >= c.qHigh {
		dtSteps := clamp(float64(c.elapsed)/float64(100*time.Millisecond), 0.15, 3.0)
		s.ewmaRandLoss *= math.Pow(0.5, dtSteps)
		s.lossCompState = lossCompState{}
	}

	bumpDur(c.hasQueue && c.effQueueMs >= c.qHigh, &s.highQDur, c.elapsed)
	if c.hasQueue && s.highQDur == 0 {
		s.mildTrimStreak = 0
	}
	bumpDur(c.hasQueue && (c.effQueueMs >= c.qSevere || c.queueMs >= c.qSevere+160), &s.severeQDur, c.elapsed)

	excessPol := c.rawLoss
	if s.state == StateCruise && s.cruiseBaseLoss > 0 {
		excessPol = max(0.0, c.rawLoss-s.cruiseBaseLoss)
	}
	refSent := c.alignedSentBps
	if refSent == 0 {
		refSent = c.sentBps
	}
	rateDeliv := c.delivBps
	shortUrgentNoRate := false
	if rateDeliv == 0 && c.elapsed < 50*time.Millisecond {
		if s.lastDelivBps > 0 && !s.lastDelivAt.IsZero() && c.now.Sub(s.lastDelivAt) <= 140*time.Millisecond {
			rateDeliv = s.lastDelivBps
		} else if c.rawLoss > 0 {
			shortUrgentNoRate = true
		}
	}
	hasRates, ratio := rateDeliv > 0 && refSent > 0, 0.0
	if hasRates {
		ratio = float64(rateDeliv) / float64(refSent)
	}
	if !shortUrgentNoRate {
		bumpDur(hasRates && excessPol >= c.policerLossMin && ratio < s.lF(0.79, 0.71), &s.policerDur, c.elapsed)
		bumpDur(c.hasQueue && c.effQueueMs >= c.qHigh && hasRates && c.rawLoss >= 0.08 && ratio < 0.86, &s.queuedLossDur, c.elapsed)
	}

	queuedCollapse := c.hasQueue && c.effQueueMs >= c.qHigh && hasRates && c.rawLoss >= 0.22 && ratio < 0.58
	hardDropCollapse := hasRates && c.rawLoss >= 0.38 && ratio < 0.50
	if !shortUrgentNoRate {
		bumpDur(queuedCollapse || hardDropCollapse, &s.collapseDur, c.elapsed)
	}

	qColNeed := max(200*time.Millisecond, clamp(c.minRTT, 100*time.Millisecond, 260*time.Millisecond))
	hColNeed := max(300*time.Millisecond, clamp(c.minRTT, 150*time.Millisecond, 320*time.Millisecond))
	if ((queuedCollapse && s.collapseDur >= qColNeed) || (hardDropCollapse && s.collapseDur >= hColNeed)) && rateDeliv > 0 {
		clear(s.delivRing[:])
		s.delivRing[0], s.delivRingPos = delivPoint{at: c.now, bps: rateDeliv}, 1
		s.delivEWMA, s.extQueueFloorMs, s.collapseDur, s.mildTrimStreak = float64(rateDeliv), 0, 0, 0
		s.streakState = streakState{}
		s.finishLocked(s.backoffAndDrainLocked(c, s.lMul(rateDeliv, 0.92, 0.97)))
		return true
	}
	return false
}

func (s *Sender) stepStartupLocked(c *fbContext) uint64 {
	severeFrac, kneeFrac := s.lF(0.95, 1.00), s.lF(0.97, 1.00)
	sevNeed := max(200*time.Millisecond, clamp(c.minRTT, 100*time.Millisecond, 260*time.Millisecond))
	polNeed := time.Duration(s.lI(2, 3)) * 100 * time.Millisecond
	highNeed := time.Duration(s.lI(2, 3)) * 100 * time.Millisecond
	severeHit := (c.hasQueue && ((s.bias < 0.5 && c.effQueueMs >= c.qSevere) || s.severeQDur >= sevNeed)) ||
		(c.hasQueue && c.effQueueMs >= c.qHigh && c.rawLoss >= s.lF(0.05, 0.08)) ||
		(s.policerDur >= polNeed && (s.startupFlatCnt >= 1 || c.rawLoss >= 0.35))
	congestedKnee := c.hasQueue && s.highQDur >= highNeed && s.prevStartupDel > 0 &&
		c.delivBps > 0 && float64(c.delivBps) < float64(s.prevStartupDel)*s.lF(1.10, 1.06)
	if (severeHit || congestedKnee) && c.anchor > 0 {
		frac := kneeFrac
		if severeHit {
			frac, s.probeCooldown = severeFrac, s.adaptiveProbeCoolLocked(false, true)
		} else {
			s.probeCooldown = s.baseProbeCool()
		}
		s.setCruiseLocked(s.scaleBps(c.anchor, frac), c.rawLoss)
		return s.drainNowLocked(c)
	}
	if c.hasQueue && c.effQueueMs >= c.qHigh {
		if base := max(c.delivBps, c.anchor); base > 0 {
			// While waiting for a second confirmation tick to exit Startup, throttle back
			// toward observed delivery instead of continuing to pump at 2-3x Startup gain.
			hold := s.capBps(uint64(float64(base) * s.lF(1.02, 1.12)))
			return min(c.curTarget, hold)
		}
	}
	if c.delivBps == 0 {
		return c.curTarget
	}

	queueRising, effDeliv := c.hasQueue && c.effQueueMs >= c.qLow, c.delivBps
	if c.sentBps > 0 {
		if capD := (max(c.curTarget, c.sentBps) * 120) / 100; capD > minWireBps {
			effDeliv = min(effDeliv, capD)
		}
	}
	refSent := c.alignedSentBps
	if refSent == 0 {
		refSent = c.sentBps
	}
	if !queueRising && c.rawLoss > 0.005 && c.rawLoss < 0.35 && refSent > 0 && c.delivBps >= (refSent*55)/100 {
		effDeliv = uint64(float64(c.delivBps) / (1.0 - c.rawLoss))
	}
	if c.hasQueue && c.effQueueMs >= uint16(math.Round(max(15.0, s.owdJitterMs*2.5))) && effDeliv < (c.curTarget*88)/100 {
		queueRising = true
	}

	grew := s.startupBestDeliv == 0 || effDeliv >= (s.startupBestDeliv*107)/100
	s.startupBestDeliv = max(s.startupBestDeliv, effDeliv)
	if s.startupBestDeliv > 0 && (effDeliv >= (c.curTarget*65)/100 || queueRising || s.activeFlowSamples >= 2) {
		s.startupBestDelivAtom.Store(s.startupBestDeliv)
	}
	if queueRising || c.rawLoss >= 0.015 {
		s.startupCleanStreak = 0
	}
	gain := s.startupGain(false, !queueRising && c.rawLoss < 0.015 && s.startupCleanStreak >= 1)
	if queueRising {
		gain = s.lF(1.06, 1.16)
	} else if c.rawLoss >= c.policerLossMin {
		gain = s.lF(1.25, 1.45)
	}
	cand := uint64(float64(effDeliv) * gain)
	policerDrop := c.rawLoss >= 0.30 && refSent > 0 && c.delivBps < (refSent*60)/100
	if cand >= (c.curTarget*104)/100 && !policerDrop {
		next := s.capBps(cand)
		if next >= (c.curTarget*108)/100 || s.startupRaisedAt.IsZero() {
			s.startupRaisedAt = c.now
		}
		if !queueRising && c.rawLoss < 0.015 {
			s.startupCleanStreak = min(s.startupCleanStreak+1, 16)
		}
		s.startupFlatCnt, s.prevStartupDel, s.lastStartupStep = 0, c.delivBps, c.now
		s.updateStartupCruiseLocked(effDeliv, next, c.rawLoss, kneeFrac)
		if s.maxWireBps > 0 && next >= s.maxWireBps {
			s.setCruiseLocked(s.maxWireBps, c.rawLoss)
			s.toCruiseLocked(c.now)
		}
		return next
	}

	next := c.curTarget
	if cand < c.curTarget && (queueRising || policerDrop) {
		next = s.capBps(cand)
	}
	raiseWait := clamp(c.minRTT+90*time.Millisecond, 120*time.Millisecond, 420*time.Millisecond)
	readyRaise := s.startupRaisedAt.IsZero() || c.now.Sub(s.startupRaisedAt) >= raiseWait || queueRising || policerDrop
	readyStep := s.lastStartupStep.IsZero() || c.now.Sub(s.lastStartupStep) >= max(c.minRTT/2, 90*time.Millisecond)
	if readyRaise && readyStep {
		nonCongBurst := !queueRising && c.rawLoss > 0.015 && c.rawLoss < 0.28 &&
			refSent > 0 && float64(c.delivBps) >= float64(refSent)*(1.0-c.rawLoss)*0.80
		if grew && (!queueRising || effDeliv >= (c.curTarget*80)/100) {
			s.startupFlatCnt = 0
		} else if !nonCongBurst && (c.sentBps >= (c.curTarget*78)/100 || queueRising) &&
			(queueRising || effDeliv < (c.curTarget*76)/100) {
			s.startupFlatCnt++
		}
		flatNeeded := s.lI(2, 3)
		if !c.hasQueue || c.effQueueMs < c.qHigh {
			flatNeeded = s.lI(3, 4)
		}
		if !queueRising && c.rawLoss > 0.02 && c.rawLoss < 0.28 {
			flatNeeded += 2
		}
		if s.startupFlatCnt >= flatNeeded && c.anchor > 0 {
			s.setCruiseLocked(s.scaleBps(c.anchor, kneeFrac), c.rawLoss)
			s.lastProbeAt, s.probeCooldown = c.now, s.baseProbeCool()
			if s.bias < 0.5 && queueRising && c.effQueueMs >= c.qLow+25 {
				return s.drainNowLocked(c)
			}
			s.enterStateLocked(StateCruise, c.now)
			return s.cruiseBps
		}
		s.updateStartupCruiseLocked(effDeliv, next, c.rawLoss, kneeFrac)
		s.prevStartupDel, s.lastStartupStep = c.delivBps, c.now
	}
	return next
}

func (s *Sender) stepDrainLocked(c *fbContext) uint64 {
	elapsed := c.now.Sub(s.stateEnteredAt)
	minDrain := clamp(
		c.minRTT, s.lD(150*time.Millisecond, 100*time.Millisecond), s.lD(420*time.Millisecond, 320*time.Millisecond),
	)
	maxDrain := clamp(
		time.Duration(float64(c.minRTT)*s.lF(3.5, 2.5)),
		s.lD(380*time.Millisecond, 260*time.Millisecond), s.lD(1100*time.Millisecond, 750*time.Millisecond),
	)
	refSent := c.alignedSentBps
	if refSent == 0 {
		refSent = c.sentBps
	}
	extMinQ := min(uint16(65), max(uint16(12), c.qHigh))
	extQueueHeld := c.hasQueue && elapsed >= max(minDrain+100*time.Millisecond, 260*time.Millisecond) &&
		s.preDrainQueueMs >= extMinQ && float64(c.queueMs) >= float64(s.preDrainQueueMs)*0.82 &&
		float64(c.rawQueueMs) >= float64(s.preDrainQueueMs)*0.80 && c.queueMs < c.qSevere+140 && c.rawLoss < 0.03 &&
		refSent > 0 && c.delivBps > 0 && float64(c.delivBps) >= float64(refSent)*0.82 &&
		float64(c.delivBps) <= float64(refSent)*1.12 && s.preDrainDeliv > 0 && s.delivEWMA >= s.preDrainDeliv*0.65

	drained := (c.hasQueue && c.effQueueMs <= c.qLow && elapsed >= 80*time.Millisecond) ||
		elapsed >= maxDrain || extQueueHeld || (elapsed >= minDrain && c.hasQueue && c.effQueueMs < c.qHigh)
	if drained {
		if extQueueHeld {
			extCap := max(160.0, float64(c.qSevere))
			s.extQueueFloorMs, s.mildTrimStreak = clamp(max(s.extQueueFloorMs, float64(c.queueMs)*0.88), 0, extCap), 0
		}
		s.toCruiseLocked(c.now)
		s.drainCooldownAt = c.now.Add(clamp(c.minRTT*2, 220*time.Millisecond, 520*time.Millisecond))
		s.highQDur, s.severeQDur, s.queuedLossDur = 0, 0, 0
		return s.cruiseBps
	}
	return s.capBps(s.drainTargetBps(s.cruiseBps, c))
}

func (s *Sender) stepCruiseLocked(c *fbContext) uint64 {
	if s.maxWireBps > 0 {
		s.cruiseBps = min(s.cruiseBps, s.maxWireBps)
	}
	inCooldown := c.now.Before(s.drainCooldownAt)
	if !inCooldown {
		sevNeed := max(time.Duration(s.lI(2, 3))*100*time.Millisecond, clamp(c.minRTT, 100*time.Millisecond, 260*time.Millisecond))
		if c.anchor > 0 && s.severeQDur >= sevNeed {
			sevFloor := s.lF(0.76, 0.86)
			if s.activeFlowSamples >= 4 && c.queueMs >= c.qSevere+240 &&
				s.delivEWMA > 0 && uint64(s.delivEWMA) < (s.cruiseBps*65)/100 {
				sevFloor = 0.60
			}
			cCap := s.lMul(s.cruiseBps, 0.91, 0.96)
			backed := max(min(cCap, s.lMul(c.anchor, 0.93, 0.99)), uint64(float64(s.cruiseBps)*sevFloor))
			if af := s.lMul(c.anchor, 0.88, 0.95); af <= cCap {
				backed = max(backed, af)
			}
			return s.backoffAndDrainLocked(c, backed)
		}
		if c.anchor > 0 && s.queuedLossDur >= 400*time.Millisecond {
			s.queuedLossDur, s.highQDur = 0, 0
			target := max(min(s.cruiseBps, s.lMul(c.anchor, 0.95, 0.99)), s.lMul(s.cruiseBps, 0.86, 0.92))
			return s.cruiseBackoffLocked(c.now, c.minRTT, target, c.initGain, true)
		}
		highNeed := time.Duration(s.lI(3, 6)) * 100 * time.Millisecond
		if c.anchor > 0 && s.highQDur >= highNeed {
			s.mildTrimStreak++
			if s.mildTrimStreak >= 2 && c.hasQueue && c.queueMs >= min(uint16(65), max(uint16(12), c.qHigh)) && c.queueMs < c.qSevere && c.rawLoss < 0.03 {
				s.highQDur, s.mildTrimStreak = 0, 0
				return s.drainNowLocked(c)
			}
			s.highQDur = 0
			lo := s.lMul(s.cruiseBps, 0.87, 0.92)
			target := max(min(s.lMul(s.cruiseBps, 0.96, 0.98), s.lMul(c.anchor, 0.96, 0.99)), lo)
			return s.cruiseBackoffLocked(c.now, c.minRTT, target, c.initGain, false)
		}
		polNeed := max(time.Duration(s.lI(3, 4))*100*time.Millisecond, clamp(c.minRTT, 150*time.Millisecond, 320*time.Millisecond))
		if s.policerDur >= polNeed && c.delivBps > 0 {
			s.policerDur = 0
			return s.cruiseBackoffLocked(c.now, c.minRTT, s.lMul(c.anchor, 0.95, 1.00), c.initGain, true)
		}
		// Guard against 20s OWD min-offset baseline drift (LEDBAT late-comer effect):
		// only drain when effective (self-induced) queue stays meaningfully above qLow for >=20s,
		// avoiding periodic 20s sawtooth dips on clean or external-shared-queue links.
		driftThresh := c.qLow + max(uint16(10), c.qLow/2)
		if c.hasQueue && c.effQueueMs >= driftThresh && !s.lastLowQueueAt.IsZero() &&
			c.now.Sub(s.lastLowQueueAt) >= 20*time.Second && c.rawLoss < 0.05 {
			s.lastLowQueueAt = c.now
			return s.drainNowLocked(c)
		}
	}

	next := s.compensatedCruiseLocked(c)
	belowCap := s.maxWireBps == 0 || s.cruiseBps < s.maxWireBps
	if belowCap && !inCooldown && c.now.Sub(s.lastProbeAt) >= s.probeCooldown && (!c.hasQueue || c.effQueueMs < c.qHigh) {
		base := s.cruiseBps
		if s.delivEWMA >= 1 {
			base = min(base, uint64(s.delivEWMA))
		}
		s.probeState = probeState{preProbeDeliv: base, preProbeSent: max(c.sentBps, next), probeBestSent: c.sentBps}
		s.lossCompState = lossCompState{}
		s.enterStateLocked(StateProbeUp, c.now)
		return s.scaleBps(s.cruiseBps, s.probeGain)
	}
	return next
}

func (s *Sender) stepProbeUpLocked(c *fbContext) uint64 {
	elapsed, warmup := c.now.Sub(s.stateEnteredAt), clamp((c.minRTT*9)/10, 60*time.Millisecond, 400*time.Millisecond)
	if c.delivBps > 0 && elapsed >= warmup {
		s.probeSamples++
		if c.delivBps >= s.probeBestDeliv {
			s.probeSecondDeliv, s.probeBestDeliv = s.probeBestDeliv, c.delivBps
		} else {
			s.probeSecondDeliv = max(s.probeSecondDeliv, c.delivBps)
		}
	}
	s.probeBestSent = max(s.probeBestSent, c.sentBps)

	probeTarget := s.scaleBps(s.cruiseBps, s.probeGain)
	probeDur := clamp(c.minRTT*2+80*time.Millisecond, 220*time.Millisecond, 750*time.Millisecond)
	abortLoss := s.lF(0.035, 0.085)
	abortQueue := c.effQueueMs >= c.qSevere || c.queueMs >= c.qSevere+160 ||
		(c.effQueueMs >= c.qHigh && c.rawLoss >= abortLoss)
	if c.hasQueue && abortQueue {
		base := s.preProbeDeliv
		if c.anchor > 0 {
			base = c.anchor
		}
		return s.backoffAndDrainLocked(c, max(min(s.lMul(base, 0.95, 1.00), s.cruiseBps), s.lMul(s.cruiseBps, 0.80, 0.86)))
	}
	earlyOK := elapsed >= warmup+100*time.Millisecond && s.probeSamples >= 2 &&
		(!c.hasQueue || c.effQueueMs <= c.qLow) && c.rawLoss < 0.04 && s.probeBestDeliv >= (probeTarget*88)/100
	if elapsed < probeDur && !earlyOK {
		return probeTarget
	}

	repBest := s.probeBestDeliv
	if repBest == 0 {
		repBest = c.delivBps
	} else if s.probeSamples >= 3 && s.probeSecondDeliv > 0 {
		repBest = s.probeSecondDeliv
	}
	effBest := repBest
	if c.rawLoss > 0.005 && c.rawLoss < 0.30 && (!c.hasQueue || c.effQueueMs <= c.qLow+15) {
		effBest = uint64(float64(effBest) / (1.0 - c.rawLoss))
	}
	effBest = min(effBest, probeTarget)
	delivDelta := float64(max(repBest, s.preProbeDeliv) - s.preProbeDeliv)
	sentDelta := max(1.0, float64(max(s.probeBestSent, s.preProbeSent)-s.preProbeSent))
	gainRatio := delivDelta / sentDelta
	grewDeliver := effBest >= (s.preProbeDeliv*104)/100 && (c.rawLoss < 0.05 || gainRatio >= 0.35)
	mildQFrac := s.lF(0.96, 0.99)

	if grewDeliver && (!c.hasQueue || c.effQueueMs < c.qHigh) {
		wasUnverified := s.unverifiedWarm
		s.setCruiseLocked(s.capBps(s.lMul(effBest, 0.985, 1.02)), c.rawLoss)
		s.lossCompSuppressed, s.probeFlatStreak = false, 0
		s.probeSuccessStreak++
		s.probeGain = min(s.probeGain*s.lF(1.12, 1.17), s.lF(1.45, 1.62))
		s.probeCooldown = s.adaptiveProbeCoolLocked(true, false)

		roomAbove, lowQ := s.maxWireBps == 0 || effBest < (s.maxWireBps*92)/100, !c.hasQueue || c.effQueueMs <= c.qLow
		escalate := s.probeSuccessStreak >= 2 || wasUnverified ||
			(s.bias >= 0.5 && effBest >= (probeTarget*92)/100 && (!c.hasQueue || c.effQueueMs <= c.qLow/2))
		if roomAbove && lowQ && c.rawLoss < 0.10 && effBest >= (probeTarget*86)/100 && escalate {
			s.probeGain, s.startupFlatCnt, s.startupCleanStreak, s.unverifiedWarm = c.initGain, 0, 1, false
			s.startupBestDeliv, s.prevStartupDel = effBest, c.delivBps
			s.startupRaisedAt, s.lastStartupStep = c.now, c.now
			s.startupBestDelivAtom.Store(effBest)
			s.enterStateLocked(StateStartup, c.now)
			return s.scaleBps(effBest, s.startupGain(true, wasUnverified))
		}
		s.unverifiedWarm = false
		s.toCruiseLocked(c.now)
		return s.cruiseBps
	}
	s.unverifiedWarm = false
	if grewDeliver && c.hasQueue && c.effQueueMs >= c.qHigh && c.effQueueMs < c.qSevere {
		s.setCruiseLocked(s.scaleBps(effBest, mildQFrac), c.rawLoss)
		s.probeSuccessStreak, s.probeFlatStreak, s.probeGain, s.probeCooldown = 0, 0, c.initGain, s.baseProbeCool()
		return s.finishProbeQueueLocked(c)
	}

	s.probeSuccessStreak, s.probeGain = 0, c.initGain
	if c.hasQueue && c.effQueueMs >= c.qHigh {
		s.probeFlatStreak, s.lossCompSuppressed, s.probeCooldown = 0, true, s.adaptiveProbeCoolLocked(false, true)
		bestSafe := min(s.preProbeDeliv, probeTarget)
		if c.anchor > bestSafe {
			bestSafe = min(c.anchor, s.cruiseBps, probeTarget)
		}
		if bestSafe > 0 {
			s.setCruiseLocked(s.scaleBps(bestSafe, mildQFrac), 0)
		}
		return s.finishProbeQueueLocked(c)
	}
	s.probeFlatStreak++
	s.probeCooldown = s.adaptiveProbeCoolLocked(false, false)
	if c.rawLoss >= abortLoss && gainRatio < 0.25 && repBest > 0 && repBest < s.cruiseBps {
		s.setCruiseLocked(s.scaleBps(repBest, mildQFrac), 0)
		s.lossCompSuppressed = true
	}
	s.toCruiseLocked(c.now)
	return s.cruiseBps
}

var startupGainTbl = [2][5]float64{
	{2.15, 2.75, 1.22, 2.65, 3.00},
	{1.90, 2.45, 1.25, 2.50, 2.90},
}

func (s *Sender) startupGain(resume, boost bool) float64 {
	row := &startupGainTbl[0]
	if resume {
		row = &startupGainTbl[1]
	}
	g := s.lF(row[0], row[1])
	if boost {
		return min(g*row[2], s.lF(row[3], row[4]))
	}
	return g
}

func (s *Sender) updatePacerBurstLocked(_ uint64) {
	if s.pacer == nil {
		return
	}
	if s.policerDur > 0 {
		// Under shallow token-bucket policers, bound bursts by time (~1ms of line rate, 2*MDS floor)
		// instead of a fixed byte cap so high-speed policers (e.g. 500M-10G) are never throttled.
		s.pacer.SetBurstDuration(1*time.Millisecond, true)
		return
	}
	s.pacer.SetBurstDuration(2*time.Millisecond, false)
}

func (s *Sender) finishLocked(nextTarget uint64) {
	bps := s.capBps(nextTarget)
	s.targetWireBps.Store(bps)
	s.updatePacerBurstLocked(bps)
	var notifyFn func(uint64)
	if s.onRateChanged != nil {
		if prev := s.lastNotifiedBps; prev == 0 || bps*100 >= prev*105 || bps*100 <= prev*95 {
			s.lastNotifiedBps, notifyFn = bps, s.onRateChanged
		}
	}
	s.mu.Unlock()
	if notifyFn != nil {
		notifyFn(bps)
	}
}

func (s *Sender) drainNowLocked(c *fbContext) uint64 {
	s.enterStateLocked(StateDrain, c.now)
	s.preDrainQueueMs, s.preDrainDeliv = c.queueMs, s.delivEWMA
	return s.capBps(s.drainTargetBps(s.cruiseBps, c))
}

func (s *Sender) backoffAndDrainLocked(c *fbContext, newCruise uint64) uint64 {
	s.setCruiseLocked(s.capBps(newCruise), 0)
	s.probeSuccessStreak, s.probeFlatStreak, s.lossCompSuppressed = 0, 0, true
	s.probeGain, s.probeCooldown = c.initGain, s.adaptiveProbeCoolLocked(false, true)
	return s.drainNowLocked(c)
}

func (s *Sender) cruiseBackoffLocked(
	now time.Time, minRTT time.Duration, newCruise uint64, initGain float64, suppressComp bool,
) uint64 {
	s.setCruiseLocked(s.capBps(newCruise), 0)
	s.probeSuccessStreak, s.probeGain = 0, initGain
	s.probeCooldown, s.lastProbeAt = s.adaptiveProbeCoolLocked(false, true), now
	// Hold off subsequent Cruise backoffs for at least 1 RTT so in-flight packets reflect the cut.
	if cd := now.Add(clamp(minRTT, 100*time.Millisecond, 320*time.Millisecond)); cd.After(s.drainCooldownAt) {
		s.drainCooldownAt = cd
	}
	s.lossCompSuppressed = s.lossCompSuppressed || suppressComp
	return s.cruiseBps
}

func (s *Sender) finishProbeQueueLocked(c *fbContext) uint64 {
	if s.bias < 0.45 {
		return s.drainNowLocked(c)
	}
	s.toCruiseLocked(c.now)
	return s.cruiseBps
}

func (s *Sender) updateStartupCruiseLocked(effDeliv, nextTarget uint64, rawLoss, kneeFrac float64) {
	nextCruise := s.capBps(max(min(s.cruiseBps, nextTarget), min(uint64(float64(effDeliv)*kneeFrac), nextTarget)))
	if s.activeFlowSamples >= 2 {
		s.setCruiseLocked(nextCruise, rawLoss)
	} else {
		s.cruiseBps = nextCruise
	}
}

func (s *Sender) enterStateLocked(st State, now time.Time) {
	s.state, s.stateEnteredAt = st, now
	s.stateAtom.Store(uint32(st))
}

func (s *Sender) toCruiseLocked(now time.Time) {
	s.enterStateLocked(StateCruise, now)
	s.lastProbeAt = now
}

func (s *Sender) setCruiseLocked(bps uint64, observedLoss float64) {
	s.cruiseBps, s.calibrated = bps, true
	s.cruiseBaseLoss = clamp(observedLoss, 0, 0.30)
	s.lossCompState = lossCompState{}
	s.calibratedAtom.Store(true)
}

func (s *Sender) pushQueueSampleLocked(ms uint16) uint16 {
	s.qRecent[s.qRecentPos] = ms
	s.qRecentPos, s.qRecentCnt = (s.qRecentPos+1)%3, min(s.qRecentCnt+1, 3)
	a, b, c := s.qRecent[0], s.qRecent[1], s.qRecent[2]
	switch s.qRecentCnt {
	case 1:
		return a
	case 2:
		return uint16((uint32(a) + uint32(b)) / 2)
	default:
		return a + b + c - min(a, b, c) - max(a, b, c)
	}
}

func (s *Sender) compensatedCruiseLocked(c *fbContext) uint64 {
	extra := min(s.ewmaRandLoss-s.cruiseBaseLoss, s.lF(0.08, 0.20))
	if s.lossCompSuppressed || s.policerDur > 0 || (c.hasQueue && c.effQueueMs > c.qLow+22) || extra <= 0.012 {
		s.lossCompState = lossCompState{}
		return s.cruiseBps
	}
	if s.lossCompActive {
		s.lossCompDur += min(c.elapsed, 150*time.Millisecond)
		verifyNeed := max(300*time.Millisecond, clamp(c.minRTT, 150*time.Millisecond, 350*time.Millisecond))
		if s.lossCompDur >= verifyNeed && s.lossCompBaseDeliv > 0 && c.delivBps > 0 {
			if c.delivBps < uint64(float64(s.lossCompBaseDeliv)*(1.0+extra*0.35)) {
				s.lossCompSuppressed = true
				s.lossCompState = lossCompState{}
				return s.cruiseBps
			}
			s.lossCompDur = 0
		}
	} else {
		s.lossCompState = lossCompState{lossCompActive: true, lossCompBaseDeliv: c.delivBps}
	}
	return s.scaleBps(s.cruiseBps, 1.0/(1.0-extra))
}

func (s *Sender) deliveryAnchorLocked(now time.Time, latest uint64) uint64 {
	winTTL := s.lD(2200*time.Millisecond, 3000*time.Millisecond)
	var best uint64
	for _, pt := range s.delivRing {
		if pt.bps > best && now.Sub(pt.at) <= winTTL {
			best = pt.bps
		}
	}
	if s.delivEWMA > 0 {
		if ewmaCap := uint64(s.delivEWMA * s.lF(1.14, 1.22)); best == 0 || ewmaCap < best {
			best = ewmaCap
		}
	}
	if best == 0 {
		return latest
	}
	return best
}

func (s *Sender) drainTargetBps(cruise uint64, c *fbContext) uint64 {
	qExcessRatio := max(0.0, float64(c.queueMs)-float64(c.qLow)) / max(c.rttMs, 40.0)
	frac := clamp(1.0-s.lF(0.34, 0.20)*qExcessRatio, s.lF(0.52, 0.68), s.lF(0.84, 0.92))
	if c.queueMs >= c.qSevere+300 {
		frac = min(frac, 0.55)
	}
	return uint64(float64(cruise) * frac)
}

func lerp(a, b, t float64) float64   { return a + (b-a)*t }
func ewma(cur, v, a float64) float64 { return a*v + (1-a)*cur }
func ewmaDt(cur, v, a100 float64, dt time.Duration) float64 {
	dtMs := clamp(float64(dt)/float64(time.Millisecond), 15.0, 500.0)
	a := 1.0 - math.Pow(1.0-clamp(a100, 0, 0.99), dtMs/100.0)
	return a*v + (1-a)*cur
}
func clamp[T ~float64 | ~int64](v, lo, hi T) T { return min(max(v, lo), hi) }
