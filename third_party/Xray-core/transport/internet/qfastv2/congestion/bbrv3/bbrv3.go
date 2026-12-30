package bbrv3

import (
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
	"github.com/xtls/xray-core/transport/internet/qfastv2/congestion/common"
)

// Priority selects QFAST V2 queuing/throughput trade-off.
type Priority uint8

const (
	PriorityZeroRetx  Priority = 0
	PriorityBandwidth Priority = 1
)

// State represents the BBRv3-QFast state machine phase.
type State uint8

const (
	StateCarefulResume State = iota
	StateStartup
	StateDrain
	StateProbeBW
	StateProbeRTT
)

type probeSubState uint8

const (
	subCruise probeSubState = iota
	subRefill
	subUp
	subDown
)

const (
	minWireBps     uint64 = 25_000        // 200 Kbps floor
	maxSafeWireBps uint64 = 4_000_000_000 // 32 Gbps safety cap

	startupGain        = 2.77 // 2 / ln(2) theoretical fastest non-oscillating growth
	drainGain          = 0.65
	probeUpGain        = 1.25
	probeDownGain      = 0.75
	bloatTrimGain      = 0.85
	probeRTTInterval   = 10 * time.Second
	probeRTTMinDur     = 80 * time.Millisecond
	probeRTTMaxDur     = 150 * time.Millisecond
	bwWindowRounds     = 10
	initPktRingSize    = 256   // 14 KB per normal/idle conn; auto-grows on high BDP
	maxPktRingSize     = 16384 // covers >22 MB in flight (~1.8 Gbps @ 100ms RTT)
	ringShrinkInterval = 10 * time.Second
	normalPacingDelay  = 500 * time.Microsecond
	normalBurstDur     = 2 * time.Millisecond
	policerPacingDelay = 500 * time.Microsecond
	policerBurstDur    = time.Millisecond
	owdUnavailableVal  = uint32(0xFFFFFFFF)
)

var stateNames = [...]string{"careful_resume", "startup", "drain", "probe_bw", "probe_rtt"}

func (s State) String() string {
	if int(s) < len(stateNames) {
		return stateNames[s]
	}
	return "unknown"
}

// Stats exposes a thread-safe telemetry snapshot for QFAST stats export and Careful Resume caching.
type Stats struct {
	State      string
	PacingBps  uint64
	MaxBWBps   uint64
	SafeBps    uint64
	MinRTT     time.Duration
	QueueMs    uint32
	InPolicer  bool
	InCongDrop bool
}

type sentMeta struct {
	pn            congestion.PacketNumber
	sentTime      monotime.Time
	firstSentTime monotime.Time
	delivered     uint64
	deliveredAt   monotime.Time
	appLimited    bool
	valid         bool
}

type bwSample struct {
	round uint64
	bps   uint64
}

// Sender implements QFAST V2's clean BBRv3-QFast congestion controller:
//   - Per-ACK delivery-rate and bytes-in-flight conservation (works directly on wire bytes incl. FEC);
//   - Fast 0-RTT Startup (32/64-pkt smoothed IW + 2.77x growth immune to non-congestive physical loss);
//   - RFC 9000 Careful Resume safe warm-start from in-memory bandwidth/minRTT hints;
//   - Clean 2x2 loss/queue classifier separating physical loss, shallow Policer, bufferbloat, and congestion.
type Sender struct {
	isServer   bool
	priority   Priority
	maxWireBps uint64

	rttPtr        atomic.Pointer[rttHolder]
	mds           atomic.Int64
	pacingBps     atomic.Uint64
	safeBpsAtom   atomic.Uint64
	stateAtom     atomic.Uint32
	congDropAtm   atomic.Bool
	policerActive atomic.Bool
	owdMsAtom     atomic.Uint32
	owdAtNs       atomic.Int64
	owdAtRTTNs    atomic.Int64
	owdNeedsRTT   atomic.Bool
	pacer         *common.Pacer

	mu sync.Mutex

	state    State
	subState probeSubState

	// Careful Resume parameters.
	resumeRateBps uint64
	resumeMinRTT  time.Duration
	resumeRounds  int

	// Packet delivery-rate estimator (BBR-style).
	deliveredBytes uint64
	deliveredAt    monotime.Time
	firstSentTime  monotime.Time
	lastSentPN     congestion.PacketNumber
	roundEndPN     congestion.PacketNumber
	roundCount     uint64
	appLimitedEnd  congestion.PacketNumber
	sentRing       []sentMeta
	sentRingMask   uint64
	sentRingHighAt monotime.Time

	// Bandwidth & RTT filters.
	bwRing           [bwWindowRounds]bwSample
	initBps          uint64
	measuredBWBps    uint64
	maxBWBps         uint64
	safeBWBps        uint64
	minRTT           time.Duration
	minRTTStamp      monotime.Time
	probeRTTMin      time.Duration
	probeRTTDrained  bool
	probeRTTHardExit monotime.Time

	// Startup / ProbeBW / ProbeRTT bookkeeping.
	fullBW                   uint64
	fullBWRounds             int
	inflightHi               congestion.ByteCount
	probeAt                  monotime.Time
	probeRTTExitAt           monotime.Time
	roundAcked               int
	roundLost                int
	roundNotAppLimited       bool
	roundMinRTT              time.Duration
	policerStrikes           int
	policerSmoothRounds      int
	policerCleanProbes       int
	policerCooldownRounds    int
	policerCruiseLossRounds  int
	policerCruiseCleanRounds int
	policerLockBW            uint64
	policerLockPN            congestion.PacketNumber
	upRounds                 int
	downRounds               int
	drainRounds              int
	cruiseRounds             int
	bloatTrimRounds          int
	probeStartQueueMs        uint32
	startupBaseQ             uint32
	inPolicer                bool
	policerPhysLoss          bool
	lastRoundCongDrop        bool
	physLossEst              float64
	lastRoundDeliv           uint64
	prevRoundDeliv           uint64
	lastQueueMs              uint32
	pacingGain               float64
	cwndGain                 float64
	bwUpdateFn               func(safeBps uint64, minRTT time.Duration)
}

type rttHolder struct {
	p       congestion.RTTStatsProvider
	hasMeas interface{ HasMeasurement() bool }
}

var _ congestion.CongestionControlEx = (*Sender)(nil)

// Config configures a BBRv3-QFast congestion controller.
type Config struct {
	IsServer    bool
	Priority    Priority
	MaxWireBps  uint64 // optional cap (0 = unlimited)
	SeedSafeBps uint64 // optional Careful Resume safe wire rate
	SeedMinRTT  time.Duration
	OnSafeBW    func(safeBps uint64, minRTT time.Duration)
}

func NewSender(cfg Config) *Sender {
	if cfg.MaxWireBps > 0 {
		cfg.MaxWireBps = min(max(cfg.MaxWireBps, minWireBps), maxSafeWireBps)
	}
	s := &Sender{
		isServer:      cfg.IsServer,
		priority:      cfg.Priority,
		maxWireBps:    cfg.MaxWireBps,
		lastSentPN:    -1,
		roundEndPN:    -1,
		policerLockPN: -1,
		sentRing:      make([]sentMeta, initPktRingSize),
		sentRingMask:  initPktRingSize - 1,
		bwUpdateFn:    cfg.OnSafeBW,
	}
	s.mds.Store(int64(congestion.InitialPacketSize))
	s.owdMsAtom.Store(owdUnavailableVal)

	initBps := s.initStartupWireBps()
	s.initBps = initBps
	if cfg.SeedSafeBps > 0 && cfg.SeedMinRTT > 0 {
		// RFC 9000 Careful Resume: start safely at 0.5x remembered safe bandwidth.
		resumeBps := s.clampRate(max(cfg.SeedSafeBps/2, initBps))
		s.state = StateCarefulResume
		s.resumeRateBps = resumeBps
		s.resumeMinRTT = cfg.SeedMinRTT
		s.maxBWBps = resumeBps
		s.measuredBWBps = resumeBps
		s.bwRing[0] = bwSample{round: 0, bps: resumeBps}
		s.pacingGain = 1.0
		s.cwndGain = 2.0
		s.pacingBps.Store(resumeBps)
	} else {
		s.state = StateStartup
		s.maxBWBps = initBps
		s.pacingGain = startupGain
		s.cwndGain = 2.0
		s.pacingBps.Store(initBps)
	}
	s.stateAtom.Store(uint32(s.state))

	s.pacer = common.NewPacer(s.currentPacingRate)
	s.pacer.SetMinPacingDelay(normalPacingDelay)
	s.pacer.SetBurstDuration(normalBurstDur, false)
	return s
}

func (s *Sender) initCwndPkts() congestion.ByteCount {
	if s.isServer {
		return 64 // ~80 KB smoothed first flight: delivers webpage TLS + HTML + CSS in RTT #1
	}
	return 32 // ~40 KB uplink first flight: sends all concurrent webpage requests in 0-RTT
}

func (s *Sender) initStartupWireBps() uint64 {
	mds := max(congestion.ByteCount(s.mds.Load()), congestion.MinInitialPacketSize)
	// Spread initial flight smoothly over 30ms instead of slamming shallow queues in 0.1ms.
	bps := uint64(float64(s.initCwndPkts()*mds) / 0.030)
	return s.clampRate(bps)
}

func (s *Sender) clampRate(bps uint64) uint64 {
	bps = min(max(bps, minWireBps), maxSafeWireBps)
	if s.maxWireBps > 0 && bps > s.maxWireBps {
		return s.maxWireBps
	}
	return bps
}

func (s *Sender) currentPacingRate() congestion.ByteCount {
	return max(congestion.ByteCount(minWireBps), congestion.ByteCount(s.pacingBps.Load()))
}

// OnOWDFeedback feeds peer-reported relative one-way queuing delay (in ms) from QFAST_FEEDBACK.
func (s *Sender) OnOWDFeedback(owdDeltaMs uint32) {
	s.owdMsAtom.Store(owdDeltaMs)
	s.owdAtNs.Store(time.Now().UnixNano())
	s.owdNeedsRTT.Store(true)
	srtt, _, latestRTT, hasMeas := s.readRTT()
	if hasMeas {
		rttSample := latestRTT
		if rttSample <= 0 {
			rttSample = srtt
		}
		if rttSample > 0 {
			s.owdAtRTTNs.Store(int64(rttSample))
		}
	}
}

// InCongestionTailDrop reports whether the 2x2 classifier currently detects congestive tail drops
// (high queue + loss) so FEC ignores excess congestion loss without stripping physical loss floor.
func (s *Sender) InCongestionTailDrop() bool { return s.congDropAtm.Load() }

// PolicerPacingRate implements congestion.PolicerPacingProvider: returns the active pacing
// rate (bytes/sec) when shallow-policer smoothing is active, or 0 on normal buffered links.
func (s *Sender) PolicerPacingRate() uint64 {
	if !s.policerActive.Load() {
		return 0
	}
	return s.pacingBps.Load()
}

// InFastProbe reports whether CC is actively ramping and benefits from 25ms OWD sampling.
func (s *Sender) InFastProbe() bool {
	st := State(s.stateAtom.Load())
	return st == StateStartup || st == StateCarefulResume
}

// SafeBWBps returns the calibrated ProbeBW safe wire bandwidth (0 before ProbeBW calibration).
func (s *Sender) SafeBWBps() uint64 { return s.safeBpsAtom.Load() }

func (s *Sender) Snapshot() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Stats{
		State:      s.state.String(),
		PacingBps:  s.pacingBps.Load(),
		MaxBWBps:   s.maxBWBps,
		SafeBps:    s.safeBWBps,
		MinRTT:     s.minRTT,
		QueueMs:    s.lastQueueMs,
		InPolicer:  s.inPolicer,
		InCongDrop: s.congDropAtm.Load(),
	}
}

func (s *Sender) SetRTTStatsProvider(p congestion.RTTStatsProvider) {
	if p == nil {
		s.rttPtr.Store(nil)
		return
	}
	hm, _ := p.(interface{ HasMeasurement() bool })
	s.rttPtr.Store(&rttHolder{p: p, hasMeas: hm})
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

func (s *Sender) SetMaxDatagramSize(sz congestion.ByteCount) {
	if sz > 0 {
		s.mds.Store(int64(sz))
		s.pacer.SetMaxDatagramSize(sz)
	}
}

func (s *Sender) TimeUntilSend(congestion.ByteCount) monotime.Time { return s.pacer.TimeUntilSend() }
func (s *Sender) HasPacingBudget(now monotime.Time) bool {
	return s.pacer.Budget(now) >= congestion.ByteCount(s.mds.Load())
}
func (s *Sender) CanSend(inFlight congestion.ByteCount) bool {
	return inFlight <= s.GetCongestionWindow()
}
func (s *Sender) InSlowStart() bool {
	st := State(s.stateAtom.Load())
	return st == StateStartup || st == StateCarefulResume
}
func (s *Sender) InRecovery() bool             { return false }
func (s *Sender) MaybeExitSlowStart()          {}
func (s *Sender) OnRetransmissionTimeout(bool) {}
func (s *Sender) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime.Time) {
}
func (s *Sender) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
}

func (s *Sender) growSentRingLocked(pn congestion.PacketNumber, sentTime monotime.Time) {
	old := &s.sentRing[uint64(pn)&s.sentRingMask]
	if !old.valid || old.pn == pn || len(s.sentRing) >= maxPktRingSize {
		return
	}
	if sentTime.Sub(old.sentTime) >= 2*time.Second {
		return
	}
	newSize := min(len(s.sentRing)*2, maxPktRingSize)
	newMask := uint64(newSize - 1)
	next := make([]sentMeta, newSize)
	for i := range s.sentRing {
		m := s.sentRing[i]
		if m.valid {
			next[uint64(m.pn)&newMask] = m
		}
	}
	s.sentRing = next
	s.sentRingMask = newMask
	s.sentRingHighAt = sentTime
}

func (s *Sender) maybeShrinkSentRingLocked(now monotime.Time) {
	if len(s.sentRing) <= initPktRingSize {
		return
	}
	if s.sentRingHighAt.IsZero() {
		s.sentRingHighAt = now
		return
	}
	if now.Sub(s.sentRingHighAt) < ringShrinkInterval {
		return
	}
	s.sentRingHighAt = now
	live := 0
	for i := range s.sentRing {
		m := &s.sentRing[i]
		if m.valid && now.Sub(m.sentTime) < 2*time.Second {
			live++
		}
	}
	if live > len(s.sentRing)/4 {
		return
	}
	newSize := initPktRingSize
	for newSize < len(s.sentRing) && newSize < live*4 {
		newSize *= 2
	}
	for newSize < len(s.sentRing) {
		newMask := uint64(newSize - 1)
		next := make([]sentMeta, newSize)
		collision := false
		for i := range s.sentRing {
			m := s.sentRing[i]
			if !m.valid || now.Sub(m.sentTime) >= 2*time.Second {
				continue
			}
			idx := uint64(m.pn) & newMask
			if next[idx].valid {
				collision = true
				break
			}
			next[idx] = m
		}
		if !collision {
			s.sentRing = next
			s.sentRingMask = newMask
			return
		}
		newSize *= 2
	}
}

func (s *Sender) appLimitThresholdLocked() congestion.ByteCount {
	cwnd := s.getCwndLocked()
	halfCwnd := cwnd / 2
	mds := max(congestion.ByteCount(s.mds.Load()), congestion.MinInitialPacketSize)
	if s.minRTT > 0 && s.maxBWBps > 0 {
		srtt, _, _, _ := s.readRTT()
		pipeRTT := s.pipeRTTLocked(s.minRTT, srtt)
		bdp := congestion.ByteCount(float64(s.maxBWBps) * pipeRTT.Seconds())
		if bdpThresh := max(4*mds, (bdp*3)/4); bdpThresh < halfCwnd {
			return bdpThresh
		}
	}
	return halfCwnd
}

func (s *Sender) OnPacketSent(
	sentTime monotime.Time, bytesInFlight congestion.ByteCount,
	pn congestion.PacketNumber, bytes congestion.ByteCount, isRetransmittable bool,
) {
	s.pacer.SentPacket(sentTime, bytes)
	if !isRetransmittable || bytes <= 0 {
		return
	}
	s.mu.Lock()
	if bytesInFlight == 0 || s.deliveredAt.IsZero() {
		s.firstSentTime = sentTime
		s.deliveredAt = sentTime
	}
	s.lastSentPN = pn
	// Detect application-limited sending without misclassifying pace-limited ProbeBW Cruise
	// (where steady inFlight ~= 1.0*BDP < cwnd/2 when cwndGain = 2.25 in bandwidth priority).
	if bytesInFlight < s.appLimitThresholdLocked() {
		s.appLimitedEnd = pn
	}
	s.maybeShrinkSentRingLocked(sentTime)
	s.growSentRingLocked(pn, sentTime)
	s.sentRing[uint64(pn)&s.sentRingMask] = sentMeta{
		pn:            pn,
		sentTime:      sentTime,
		firstSentTime: s.firstSentTime,
		delivered:     s.deliveredBytes,
		deliveredAt:   s.deliveredAt,
		appLimited:    s.appLimitedEnd >= pn,
		valid:         true,
	}
	s.mu.Unlock()
}

func (s *Sender) GetCongestionWindow() congestion.ByteCount {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getCwndLocked()
}

func (s *Sender) getCwndLocked() congestion.ByteCount {
	mds := max(congestion.ByteCount(s.mds.Load()), congestion.MinInitialPacketSize)
	if s.state == StateProbeRTT {
		return 4 * mds
	}
	srtt, minRTT, _, hasRTT := s.readRTT()
	rtt := s.minRTT
	if rtt <= 0 {
		rtt = minRTT
	}
	if rtt <= 0 {
		rtt = srtt
	}
	if !hasRTT || rtt <= 0 {
		if s.state == StateCarefulResume && s.resumeMinRTT > 0 {
			const maxWarmPreRTT = congestion.ByteCount(4 * 1024 * 1024)
			bdp := congestion.ByteCount(float64(s.resumeRateBps) * s.resumeMinRTT.Seconds() * 1.5)
			return min(max(bdp, s.initCwndPkts()*mds), maxWarmPreRTT)
		}
		return s.initCwndPkts() * mds
	}
	gain := s.cwndGain
	if gain <= 0 {
		gain = 2.0
	}
	_, highQ := s.queueThresholdsLocked(rtt)
	competingQueue := (s.subState == subCruise && s.bloatTrimRounds >= 2 && s.lastQueueMs >= highQ) ||
		((s.subState == subRefill || s.subState == subUp) && s.probeStartQueueMs >= highQ)
	if s.state == StateProbeBW && s.subState == subUp && competingQueue && gain < 2.5 {
		// Give ProbeBW_UP enough CWND headroom to actually send at 1.25x inside a pre-existing
		// competing CUBIC standing queue without letting solo flows overflow shallow 1-BDP FIFOs.
		gain = 2.5
	}
	if s.state == StateStartup && s.roundCount == 0 {
		// Never multiply the synthetic unmeasured initBps guess by 2.0*RTT on Round-0 ACKs;
		// scale Round-0 CWND strictly from real measured delivery once available.
		if s.measuredBWBps == 0 {
			return s.initCwndPkts() * mds
		}
		cwnd := congestion.ByteCount(float64(s.measuredBWBps) * s.pipeRTTLocked(rtt, srtt).Seconds() * gain)
		return max(cwnd, s.initCwndPkts()*mds)
	}
	cwnd := congestion.ByteCount(float64(s.maxBWBps) * s.pipeRTTLocked(rtt, srtt).Seconds() * gain)
	if s.state == StateProbeBW && !s.inPolicer && s.inflightHi == 0 && !s.congDropAtm.Load() &&
		competingQueue && srtt > rtt && (s.subState == subUp || s.lastRoundDeliv >= (s.maxBWBps*80)/100) {
		// When competing with loss-based flows (e.g. TCP CUBIC) or high scheduling jitter whose
		// elevated RTT persists past bloatTrim while loss is non-congestive, give CWND bounded
		// headroom (<= 3.0*minRTT) so CWND does not starve Cruise or ProbeBW_UP below 1.0x/1.25x.
		compRTT := min(time.Duration(float64(srtt)*1.25), rtt*3)
		if compCwnd := congestion.ByteCount(float64(s.maxBWBps) * compRTT.Seconds()); compCwnd > cwnd {
			cwnd = compCwnd
		}
	}
	if s.inflightHi > 0 && s.state != StateStartup && s.state != StateCarefulResume {
		cwnd = min(cwnd, s.inflightHi)
	}
	if s.state == StateStartup {
		if s.startupBaseQ >= 20 && srtt > (rtt*15)/10 && !s.congDropAtm.Load() {
			// When Round-1 already observed a >=20ms scheduling/HOL-jitter floor and srtt > 1.5*minRTT,
			// 2.0*minRTT*BW starves Startup below its 1.25x growth threshold. Grant bounded CWND
			// headroom (<= 3.0*minRTT) while non-congested; clean 1-BDP FIFOs have startupBaseQ==0.
			jitRTT := min(time.Duration(float64(srtt)*1.40), rtt*3)
			if jitCwnd := congestion.ByteCount(float64(s.maxBWBps) * jitRTT.Seconds()); jitCwnd > cwnd {
				cwnd = jitCwnd
			}
		}
		cwnd = max(cwnd, s.initCwndPkts()*mds)
	}
	return max(cwnd, 4*mds)
}

func (s *Sender) queueThresholdsLocked(minRTT time.Duration) (targetQ, highQ uint32) {
	rttMs := clampFloat(float64(minRTT)/float64(time.Millisecond), 5.0, 500.0)
	if s.priority == PriorityBandwidth {
		targetQ = uint32(math.Round(clampFloat(0.35*rttMs, 15.0, 45.0)))
		highQ = max(targetQ*2, targetQ+35)
	} else {
		targetQ = uint32(math.Round(clampFloat(0.15*rttMs, 8.0, 20.0)))
		highQ = max(targetQ*2, targetQ+18)
	}
	return
}

func (s *Sender) freshOWDLocked() (uint32, bool) {
	if owd := s.owdMsAtom.Load(); owd != owdUnavailableVal {
		if ts := s.owdAtNs.Load(); ts > 0 && time.Now().UnixNano()-ts < int64(5*time.Second) {
			return owd, true
		}
	}
	return 0, false
}

// pipeRTTLocked returns the round-trip duration needed to keep the forward pipe full without
// building forward queue. Equals minRTT on unidirectional paths, and includes bounded reverse-path
// ACK queuing delay on full-duplex links when fresh peer OWD confirms low forward queue.
func (s *Sender) pipeRTTLocked(minRTT, srtt time.Duration) time.Duration {
	if minRTT <= 0 {
		return srtt
	}
	if s.state != StateProbeBW && s.state != StateDrain {
		// Never credit reverse-path RTT during 2.77x Startup: forward queue can grow faster
		// than periodic OWD feedback, causing stale low-OWD readings to hallucinate revQ and
		// inflate Startup CWND past a 1-BDP FIFO buffer.
		return minRTT
	}
	owdMs, ok := s.freshOWDLocked()
	if !ok || srtt <= minRTT {
		return minRTT
	}
	_, highQ := s.queueThresholdsLocked(minRTT)
	if owdMs >= highQ {
		return minRTT
	}
	// Only credit reverse-path delay observed at or before the latest OWD feedback so a
	// sudden forward bottleneck drop (srtt spike before new OWD arrives) never inflates CWND.
	confirmedRTT := srtt
	if owdRTT := time.Duration(s.owdAtRTTNs.Load()); owdRTT > 0 && owdRTT < confirmedRTT {
		confirmedRTT = owdRTT
	}
	fwdQ := time.Duration(owdMs) * time.Millisecond
	if confirmedRTT <= minRTT+fwdQ {
		return minRTT
	}
	revQ := confirmedRTT - minRTT - fwdQ
	maxRevQ := min(max(minRTT*3, 150*time.Millisecond), 250*time.Millisecond)
	return minRTT + min(revQ, maxRevQ)
}

func (s *Sender) currentQueueMsLocked(queueRTT, minRTT time.Duration) uint32 {
	rttQ := uint32(0)
	hasRTTQ := queueRTT > 0 && minRTT > 0
	if hasRTTQ && queueRTT > minRTT {
		rttQ = uint32(min((queueRTT-minRTT)/time.Millisecond, 60000))
	}
	if owd, ok := s.freshOWDLocked(); ok {
		est := owd
		if owdRTT := time.Duration(s.owdAtRTTNs.Load()); owdRTT > 0 && queueRTT > owdRTT {
			// Immediately surface post-OWD standing RTT jumps so a sudden forward bottleneck drop
			// is never masked by a stale low-OWD reading waiting in the new queue.
			extraMs := uint32(min((queueRTT-owdRTT)/time.Millisecond, 60000))
			est = min(owd+extraMs, 60000)
		}
		if hasRTTQ {
			// True forward standing queue cannot exceed total round-trip standing queue
			// (fwdQ <= fwdQ + revQ = roundMinRTT - minRTT). Capping by rttQ strips symmetric
			// OWD jitter (median - min ~= J) without delaying step-down or duplex revQ filtering.
			return min(est, rttQ)
		}
		return est
	}
	return rttQ
}

func (s *Sender) OnCongestionEventEx(
	priorInFlight congestion.ByteCount, eventTime monotime.Time,
	acked []congestion.AckedPacketInfo, lost []congestion.LostPacketInfo,
) {
	srtt, rttMin, latestRTT, hasRTT := s.readRTT()

	s.mu.Lock()
	var notifyFn func(uint64, time.Duration)
	var notifySafe uint64
	var notifyRTT time.Duration

	// 1. Update minRTT & ProbeRTT tracking (drain to <=4*MDS before measuring to avoid
	// poisoning minRTT with pre-drain bufferbloat, while re-anchoring cleanly on route shifts).
	mds := max(congestion.ByteCount(s.mds.Load()), congestion.MinInitialPacketSize)
	var ackedBytes, lostBytes congestion.ByteCount
	for _, a := range acked {
		ackedBytes += a.BytesAcked
	}
	for _, l := range lost {
		lostBytes += l.BytesLost
		meta := &s.sentRing[uint64(l.PacketNumber)&s.sentRingMask]
		if meta.valid && meta.pn == l.PacketNumber {
			meta.valid = false
		}
	}
	postInFlight := congestion.ByteCount(0)
	if priorInFlight > ackedBytes+lostBytes {
		postInFlight = priorInFlight - ackedBytes - lostBytes
	}

	if hasRTT {
		sampleRTT := latestRTT
		if sampleRTT <= 0 {
			sampleRTT = rttMin
		}
		if len(acked) > 0 && sampleRTT > 0 {
			if s.owdNeedsRTT.Swap(false) {
				s.owdAtRTTNs.Store(int64(sampleRTT))
			}
			if s.roundMinRTT == 0 || sampleRTT < s.roundMinRTT {
				s.roundMinRTT = sampleRTT
			}
		}
		if s.state == StateProbeRTT {
			wasDrained := s.probeRTTDrained
			if !s.probeRTTDrained && postInFlight <= 4*mds {
				s.probeRTTDrained = true
				s.probeRTTMin = 0
				baseRTT := s.minRTT
				if baseRTT <= 0 {
					baseRTT = sampleRTT
				}
				dur := clampDur(baseRTT, probeRTTMinDur, probeRTTMaxDur)
				s.probeRTTExitAt = eventTime.Add(dur)
			}
			// Record drained RTT sample once flight was already at <=4*MDS when this ACK arrived.
			if (wasDrained || priorInFlight <= 4*mds) && sampleRTT > 0 {
				if s.probeRTTMin == 0 || sampleRTT < s.probeRTTMin {
					s.probeRTTMin = sampleRTT
				}
			}
		}
		if sampleRTT > 0 && (s.minRTT == 0 || sampleRTT <= s.minRTT) {
			if s.state == StateStartup && s.minRTT > 0 && sampleRTT < s.minRTT {
				// A downward minRTT shift during Startup is path jitter discovery (not new
				// queuing): fold the shift into startupBaseQ so Startup CWND & queue growth
				// stay anchored to actual jitter rather than aborting at 5 Mbps.
				dropMs := uint32(min((s.minRTT-sampleRTT)/time.Millisecond, 60))
				s.startupBaseQ = min(s.startupBaseQ+dropMs, 60)
			}
			s.minRTT = sampleRTT
			s.minRTTStamp = eventTime
		}
	}
	effMinRTT := s.minRTT
	if effMinRTT <= 0 {
		effMinRTT = max(rttMin, srtt)
	}
	if effMinRTT <= 0 {
		effMinRTT = 100 * time.Millisecond
	}

	// 2. Measure delivery rate from newly wire-acked packets (BBR BandwidthSampler math).
	// Scale minimum sample interval with RTT so sub-5ms LAN/datacenter paths measure full line rate.
	minDt := clampDur(effMinRTT/4, 500*time.Microsecond, 5*time.Millisecond)
	var maxAckedPN congestion.PacketNumber = -1
	var bestSampleBps uint64
	var latestAckedSent monotime.Time
	sampleAppLimited := true
	for _, a := range acked {
		s.deliveredBytes += uint64(a.BytesAcked)
		if a.PacketNumber > maxAckedPN {
			maxAckedPN = a.PacketNumber
		}
		meta := &s.sentRing[uint64(a.PacketNumber)&s.sentRingMask]
		if !meta.valid || meta.pn != a.PacketNumber {
			continue
		}
		sendDt := meta.sentTime.Sub(meta.firstSentTime)
		ackDt := eventTime.Sub(meta.deliveredAt)
		dt := max(sendDt, ackDt)
		if dt >= minDt && s.deliveredBytes > meta.delivered {
			bps := uint64(float64(s.deliveredBytes-meta.delivered) / dt.Seconds())
			if bps > bestSampleBps {
				bestSampleBps = bps
			}
			if !meta.appLimited {
				sampleAppLimited = false
			}
		}
		if meta.sentTime.After(latestAckedSent) {
			latestAckedSent = meta.sentTime
		}
		meta.valid = false
	}
	if len(acked) > 0 {
		s.deliveredAt = eventTime
		if !latestAckedSent.IsZero() {
			s.firstSentTime = latestAckedSent
		}
	}

	s.roundAcked += len(acked)
	s.roundLost += len(lost)

	// 3. Advance round boundary & record delivery rate sample.
	roundEnded := false
	if s.roundEndPN < 0 && s.lastSentPN >= 0 {
		s.roundEndPN = s.lastSentPN
	}
	if maxAckedPN >= s.roundEndPN && s.roundEndPN >= 0 {
		roundEnded = true
		s.roundCount++
		s.roundEndPN = s.lastSentPN
		if s.roundCount == 1 && s.measuredBWBps > 0 && s.maxBWBps > s.measuredBWBps {
			// Clear the synthetic Round-0 initBps floor once Round 1 begins.
			s.maxBWBps = s.measuredBWBps
		}
	}

	if bestSampleBps > 0 {
		bestSampleBps = s.clampRate(bestSampleBps)
		if !sampleAppLimited {
			s.roundNotAppLimited = true
		}
		if !sampleAppLimited || bestSampleBps >= s.maxBWBps {
			s.recordBWSampleLocked(bestSampleBps)
		}
		s.lastRoundDeliv = bestSampleBps
	}

	queueRTT := s.roundMinRTT
	if queueRTT <= 0 {
		queueRTT = latestRTT
	}
	queueMs := s.currentQueueMsLocked(queueRTT, effMinRTT)
	s.lastQueueMs = queueMs
	targetQ, highQ := s.queueThresholdsLocked(effMinRTT)

	if roundEnded && (s.roundAcked+s.roundLost) > 0 {
		roundLoss := float64(s.roundLost) / float64(s.roundAcked+s.roundLost)
		notAppLim := s.roundNotAppLimited || priorInFlight >= s.appLimitThresholdLocked()
		s.stepRoundLocked(eventTime, maxAckedPN, priorInFlight, effMinRTT, srtt, latestRTT, queueMs, targetQ, highQ, roundLoss, notAppLim)
		s.roundAcked, s.roundLost, s.roundNotAppLimited = 0, 0, false
		s.roundMinRTT = 0
		policerSuppressFEC := s.inPolicer && (!s.policerPhysLoss || s.subState == subUp || s.subState == subRefill || s.policerCooldownRounds > 0)
		s.congDropAtm.Store(s.lastRoundCongDrop || policerSuppressFEC)
	} else if s.state == StateProbeRTT && s.probeRTTReadyToExitLocked(eventTime) {
		s.exitProbeRTTLocked(eventTime)
	}
	s.maybeShrinkSentRingLocked(eventTime)

	// Update pacing rate & pacer burst tightness.
	// On unpoliced links, 2ms burst / 500us pacing delay maximizes GSO batch efficiency.
	// Under a shallow token-bucket policer, keep 1ms/tightFloor in the pacer (absorbing OS timer
	// granularity) while activating sendQueue sub-millisecond GSO micro-chunk smoothing.
	var rate uint64
	if s.state == StateStartup && s.roundCount == 0 {
		if s.measuredBWBps > 0 {
			rate = s.clampRate(uint64(float64(s.measuredBWBps) * s.pacingGain))
		} else {
			rate = s.initBps
		}
	} else {
		rate = s.clampRate(uint64(float64(s.maxBWBps) * s.pacingGain))
	}
	s.pacingBps.Store(rate)
	policerSmooth := s.inPolicer || s.policerStrikes > 0 || s.policerSmoothRounds > 0
	s.policerActive.Store(policerSmooth)
	if policerSmooth {
		s.pacer.SetMinPacingDelay(policerPacingDelay)
		s.pacer.SetBurstDuration(policerBurstDur, true)
	} else {
		s.pacer.SetMinPacingDelay(normalPacingDelay)
		s.pacer.SetBurstDuration(normalBurstDur, false)
	}
	s.stateAtom.Store(uint32(s.state))

	// Publish calibrated safe bandwidth for Careful Resume cache once in steady ProbeBW.
	if s.state == StateProbeBW && s.maxBWBps >= minWireBps && effMinRTT > 0 {
		if s.safeBWBps == 0 {
			s.safeBWBps = s.maxBWBps
		} else {
			s.safeBWBps = (s.safeBWBps*3 + s.maxBWBps) / 4
		}
		s.safeBpsAtom.Store(s.safeBWBps)
		if s.bwUpdateFn != nil && roundEnded {
			notifyFn, notifySafe, notifyRTT = s.bwUpdateFn, s.safeBWBps, effMinRTT
		}
	}
	s.mu.Unlock()

	if notifyFn != nil {
		notifyFn(notifySafe, notifyRTT)
	}
}

func (s *Sender) recordBWSampleLocked(bps uint64) {
	if s.policerCooldownRounds > 0 && s.policerLockBW > 0 && bps > s.policerLockBW {
		// Ignore stale pre-cut high-rate probe ACKs while draining down to policerLockBW.
		return
	}
	idx := int(s.roundCount % bwWindowRounds)
	if s.bwRing[idx].round != s.roundCount || bps > s.bwRing[idx].bps {
		s.bwRing[idx] = bwSample{round: s.roundCount, bps: bps}
	}
	var best uint64
	for _, pt := range s.bwRing {
		if pt.bps > best && s.roundCount-pt.round < bwWindowRounds {
			best = pt.bps
		}
	}
	if best > 0 {
		clamped := s.clampRate(best)
		s.measuredBWBps = clamped
		if s.roundCount == 0 {
			// During partial round 0 (initial flight still draining), keep maxBWBps floored by
			// initBps while pacing/CWND consult measuredBWBps safely.
			s.maxBWBps = max(s.initBps, clamped)
		} else if s.inPolicer && s.policerLockBW > 0 {
			// On a locked policer, hold maxBWBps pinned to policerLockBW outside subUp so
			// neither timer jitter decays it nor transient probe ACK compression leaves
			// Cruise over-pacing above the token bucket ceiling.
			if s.subState == subUp {
				s.maxBWBps = max(clamped, s.policerLockBW)
			} else {
				s.maxBWBps = s.policerLockBW
			}
		} else {
			s.maxBWBps = clamped
		}
	}
}

func (s *Sender) resetBWToLocked(bps uint64) {
	bps = s.clampRate(bps)
	clear(s.bwRing[:])
	idx := int(s.roundCount % bwWindowRounds)
	s.bwRing[idx] = bwSample{round: s.roundCount, bps: bps}
	s.maxBWBps = bps
	s.measuredBWBps = bps
}

// stepRoundLocked implements the clean 2x2 loss/queue classifier and BBRv3 transitions.
func (s *Sender) stepRoundLocked(
	now monotime.Time,
	maxAckedPN congestion.PacketNumber,
	inFlight congestion.ByteCount,
	minRTT, srtt, latestRTT time.Duration,
	queueMs, targetQ, highQ uint32,
	roundLoss float64,
	notAppLimited bool,
) {
	curPacing := s.pacingBps.Load()
	deliv := s.lastRoundDeliv
	prevDeliv := s.prevRoundDeliv
	if deliv > 0 {
		s.prevRoundDeliv = deliv
	}

	// Track baseline non-congestive physical loss during uncongested phases (low queue without
	// policer hit, draining below 0.90x, or cleanly growing Startup) so jittery lossy links
	// (e.g. Wi-Fi/5G RLC/netem HOL jitter + 5% physical loss) do not misclassify physical loss
	// as permanent congestive tail drops.
	startupGrowing := s.state == StateStartup && deliv > 0 && curPacing > 0 &&
		float64(deliv) >= float64(curPacing)*0.80 && roundLoss < 0.12 &&
		(s.fullBW == 0 || s.maxBWBps >= uint64(float64(s.fullBW)*1.20))
	probeUpGrowing := s.state == StateProbeBW && s.subState == subUp && deliv > 0 &&
		s.fullBW > 0 && deliv >= uint64(float64(s.fullBW)*1.12) && roundLoss < 0.12
	policerCoolingDown := (s.policerLockPN >= 0 && maxAckedPN < s.policerLockPN) || s.policerCooldownRounds > 0
	if s.policerCooldownRounds > 0 {
		s.policerCooldownRounds--
	}
	flatDeliv := prevDeliv > 0 && float64(deliv) < float64(prevDeliv)*1.15
	probeUpSampled := s.state == StateProbeBW && s.subState == subUp && s.upRounds >= 1
	probeLossThresh := 0.08
	probeDelivFrac := 0.92
	if s.inPolicer {
		probeLossThresh = max(0.05, s.physLossEst+0.04)
		probeDelivFrac = 0.94
	}
	probeUpPolicer := !policerCoolingDown && probeUpSampled && notAppLimited &&
		queueMs < targetQ && s.roundLost >= 4 && roundLoss >= probeLossThresh && deliv > 0 && curPacing > 0 && float64(deliv) < float64(curPacing)*probeDelivFrac
	policerBurstDrop := !policerCoolingDown && notAppLimited && queueMs < targetQ && roundLoss >= 0.12 &&
		deliv > 0 && curPacing > 0 && float64(deliv) < float64(curPacing)*0.85
	policerHit := probeUpPolicer || (!policerCoolingDown && notAppLimited && queueMs < targetQ && roundLoss >= 0.08 &&
		deliv > 0 && curPacing > 0 && float64(deliv) < float64(curPacing)*0.88 && flatDeliv)

	// Update baseline physical loss estimate during phases where congestion/policer drops
	// cannot explain wire loss (draining below 0.90x, cleanly growing Startup, or low-queue
	// Startup before jitter/queueing builds — never 1.0x ProbeBW Cruise on unconfirmed policers).
	uncongestedSample := !policerHit && !policerBurstDrop && !policerCoolingDown && !s.inPolicer &&
		(s.pacingGain < 0.90 || startupGrowing || probeUpGrowing || (s.state == StateStartup && queueMs < targetQ))
	if uncongestedSample {
		alpha := 0.25
		if roundLoss > s.physLossEst {
			alpha = 0.75
		}
		s.physLossEst = clampFloat(alpha*roundLoss+(1-alpha)*s.physLossEst, 0, 0.50)
		if s.physLossEst < 0.005 {
			s.physLossEst = 0
		}
	}

	// --- 2x2 Classifier ---
	// Cell (High Queue + Excess Loss): Congestive tail drop.
	// Require >=3 lost packets and clear excess loss above baseline physical loss so random
	// physical loss on jittery wireless/RLC links cannot trigger a false congestive death spiral.
	excessLoss := roundLoss - s.physLossEst
	congLossThresh := max(0.03, 0.03+s.physLossEst)
	overdrivingLoss := curPacing > 0 && deliv > 0 && float64(deliv) < float64(curPacing)*0.85
	congTailDrop := !probeUpGrowing && queueMs >= targetQ && s.roundLost >= 3 && roundLoss >= 0.03 &&
		(excessLoss >= congLossThresh || (overdrivingLoss && excessLoss >= 0.03))
	// Cell (High Queue + Low Loss): Pure bufferbloat.
	pureBloat := queueMs >= targetQ && excessLoss < 0.02
	// Cell (Low Queue + Loss + Growing Delivery): Non-congestive physical loss -> CC holds steady, FEC absorbs!

	if policerHit || policerBurstDrop {
		// Hold micro-chunk smoothing across >=4 rounds after a shallow-bucket burst drop so
		// Startup ramps smoothly to the true policer rate instead of flip-flopping 2ms bursts.
		s.policerSmoothRounds = max(s.policerSmoothRounds, 4)
	} else if !s.inPolicer && s.policerSmoothRounds > 0 {
		s.policerSmoothRounds--
	}

	wasInPolicer := s.inPolicer
	policerClimbed := false
	if policerHit {
		s.policerStrikes++
		// Confirm Policer on 2 consecutive flat strikes in Startup/Cruise, or 1 strike during sampled ProbeBW subUp.
		if s.policerStrikes >= 2 || probeUpPolicer {
			s.inPolicer = true
			s.policerCleanProbes = 0
			if deliv > 0 {
				s.policerLockBW = max((deliv*96)/100, (s.maxBWBps*85)/100)
			}
		}
	} else {
		s.policerStrikes = 0
		// Keep tight policer pacing while climbing up toward the true policer rate; only climb
		// when excess loss stays low (<2%) and leave a 4% safety margin for L2/IP/UDP headers so
		// Cruise never skims drops off the top of the token bucket. Exit after 3 clean climbs.
		if s.inPolicer && probeUpSampled &&
			excessLoss < 0.03 && s.policerLockBW > 0 && deliv >= (s.policerLockBW*105)/100 {
			oldLock := s.policerLockBW
			newLock := (deliv * 98) / 100
			if newLock > oldLock {
				s.policerLockBW = newLock
				policerClimbed = true
			}
			if excessLoss < 0.02 && deliv >= (oldLock*108)/100 {
				s.policerCleanProbes++
				if s.policerCleanProbes >= 3 {
					s.inPolicer = false
					s.policerLockBW = 0
					s.policerCleanProbes = 0
					s.policerSmoothRounds = 0
					s.policerPhysLoss = false
					s.policerCruiseLossRounds = 0
					s.policerCruiseCleanRounds = 0
				}
			} else {
				s.policerCleanProbes = 0
			}
		}
	}
	if !s.inPolicer {
		s.policerPhysLoss = false
		s.policerCruiseLossRounds = 0
		s.policerCruiseCleanRounds = 0
	} else if s.state == StateProbeBW && s.subState == subCruise && !policerCoolingDown && !policerHit {
		// Distinguish persistent physical loss on a policed link (>=0.8% across >=2 Cruise rounds)
		// from sporadic 1-2 packet timer-jitter edge drops on a clean 0%-loss policer.
		if roundLoss >= 0.008 && s.roundLost >= 2 {
			s.policerCruiseLossRounds++
			s.policerCruiseCleanRounds = 0
			if s.policerCruiseLossRounds >= 2 {
				s.policerPhysLoss = true
			}
		} else if s.roundLost == 0 {
			s.policerCruiseLossRounds = 0
			s.policerCruiseCleanRounds++
			if s.policerCruiseCleanRounds >= 3 {
				s.policerPhysLoss = false
			}
		}
	}
	// Suppress FEC on active congestion/policer drops and clean policer Cruise jitter, while
	// exposing persistent physical loss during locked policer Cruise so FEC protects it!
	s.lastRoundCongDrop = congTailDrop || policerHit || policerCoolingDown || (s.state == StateStartup && policerBurstDrop)
	s.congDropAtm.Store(s.lastRoundCongDrop || (s.inPolicer && !s.policerPhysLoss))

	bdp := congestion.ByteCount(float64(s.maxBWBps) * s.pipeRTTLocked(minRTT, srtt).Seconds())

	switch s.state {
	case StateCarefulResume:
		s.resumeRounds++
		rttBlown := s.resumeMinRTT > 0 && latestRTT > max(s.resumeMinRTT*2, s.resumeMinRTT+60*time.Millisecond)
		if rttBlown || (queueMs >= highQ && roundLoss >= 0.05) || policerHit {
			// Safe Retreat: bottleneck shrank or path changed — immediately drop to observed delivery and Drain.
			if deliv > 0 {
				s.resetBWToLocked(deliv)
			}
			s.inflightHi = max(bdp, 8*congestion.ByteCount(s.mds.Load()))
			s.enterDrainLocked()
			return
		}
		if s.resumeRounds >= 2 {
			// Validated warm path: transition seamlessly to Startup (or ProbeBW if already near cap).
			if s.maxWireBps > 0 && s.maxBWBps >= (s.maxWireBps*90)/100 {
				s.enterProbeBWLocked(now)
			} else {
				s.state = StateStartup
				s.pacingGain = startupGain
				s.cwndGain = 2.0
				s.fullBW = s.maxBWBps
				s.fullBWRounds = 0
			}
		}

	case StateStartup:
		if s.inPolicer && s.fullBWRounds >= 2 && deliv > 0 {
			// During 2.77x Startup with 2.0x CWND, a drop-on-arrival policer suffers CWND idle gaps
			// that depress measured delivery below the true policer rate. Exit Startup once fullBW
			// plateaus, lock cleanly slightly below observed peak, and wait 3 cooldown rounds
			// before evaluating Cruise drops or probing higher under tight pacing.
			safeLock := (max(deliv, s.maxBWBps) * 96) / 100
			s.resetBWToLocked(safeLock)
			s.policerLockBW = safeLock
			s.policerLockPN = s.lastSentPN
			s.policerCooldownRounds = 3
			s.policerStrikes = 0
			newBDP := congestion.ByteCount(float64(s.maxBWBps) * s.pipeRTTLocked(minRTT, srtt).Seconds())
			s.inflightHi = max((newBDP*15)/10, 8*congestion.ByteCount(s.mds.Load()))
			s.enterProbeBWLocked(now)
			s.probeAt = now.Add(clampDur(minRTT*10, 400*time.Millisecond, 800*time.Millisecond))
			return
		}
		if s.roundCount == 1 {
			// Anchor Startup's Round-1 baseline delay offset from srtt-minRTT (capped <= 60ms)
			// rather than owd alone (whose 15s min-bucket starts at 0 before seeing a low-jitter
			// packet), so wireless/RLC HOL-jitter floors do not falsely abort Startup at 4 Mbps,
			// while clean 1-BDP FIFOs have srtt==minRTT (startupBaseQ==0) and still exit immediately.
			baseQ := queueMs
			if srtt > minRTT {
				baseQ = max(baseQ, uint32(min((srtt-minRTT)/time.Millisecond, 60)))
			}
			s.startupBaseQ = min(baseQ, 60)
		}
		startupQGrowth := uint32(0)
		if queueMs > s.startupBaseQ {
			startupQGrowth = queueMs - s.startupBaseQ
		}
		if s.roundCount >= 2 && (startupQGrowth >= highQ || (queueMs >= highQ && roundLoss >= 0.12)) &&
			roundLoss >= 0.02 && (!startupGrowing || roundLoss >= 0.12) {
			// Immediately exit Startup on high-queue congestive tail drop instead of dumping
			// another full 2.77x RTT burst into an already-overflowing FIFO router buffer,
			// while ignoring non-congestive physical loss on jittery links still scaling cleanly.
			if inFlight > 0 {
				s.inflightHi = max(bdp, (inFlight*85)/100)
			}
			if deliv > 0 && deliv < s.maxBWBps {
				s.resetBWToLocked((s.maxBWBps + deliv) / 2)
			}
			s.enterDrainLocked()
			return
		}
		if s.maxBWBps >= uint64(float64(s.fullBW)*1.25) {
			s.fullBW = s.maxBWBps
			s.fullBWRounds = 0
		} else if notAppLimited && s.lastRoundDeliv > 0 {
			s.fullBWRounds++
		}
		if s.fullBWRounds >= 3 || (s.maxWireBps > 0 && s.maxBWBps >= s.maxWireBps) {
			s.enterDrainLocked()
		}

	case StateDrain:
		// Drain Startup excess down to 1*BDP, bounded to 3 rounds so high-jitter paths
		// (where avgRTT > minRTT/drainGain) or reverse-path ACK queuing can never trap Drain
		// in an infinite exponential decay spiral.
		s.drainRounds++
		if inFlight <= bdp || s.drainRounds >= 3 {
			s.enterProbeBWLocked(now)
		}

	case StateProbeBW:
		// Periodic 10s ProbeRTT baseline refresh (synchronizes minRTT + OWD baseline).
		if !s.minRTTStamp.IsZero() && now.Sub(s.minRTTStamp) >= probeRTTInterval && inFlight > 4*congestion.ByteCount(s.mds.Load()) {
			s.enterProbeRTTLocked(now, minRTT)
			return
		}
		if policerHit && s.inPolicer && deliv > 0 && (probeUpPolicer || s.policerStrikes >= 3) {
			var safeLock uint64
			if probeUpPolicer && deliv >= (s.maxBWBps*85)/100 {
				// Lock cleanly below observed policed delivery so we stop hammering the token bucket.
				safeLock = max((deliv*96)/100, (s.maxBWBps*88)/100)
			} else {
				// Cruise itself hit sustained policer drops (policer shrank): track observed delivery
				// without plunging to a transient loss-recovery dip.
				safeLock = max((deliv*95)/100, s.maxBWBps/2)
			}
			s.resetBWToLocked(safeLock)
			s.policerLockBW = safeLock
			s.policerLockPN = s.lastSentPN
			s.policerCooldownRounds = 3
			s.policerStrikes = 0
			s.policerCleanProbes = 0
			newBDP := congestion.ByteCount(float64(s.maxBWBps) * s.pipeRTTLocked(minRTT, srtt).Seconds())
			s.inflightHi = max((newBDP*15)/10, 8*congestion.ByteCount(s.mds.Load()))
			s.subState = subCruise
			s.cruiseRounds = 0
			s.bloatTrimRounds = 0
			s.pacingGain = 1.0
			if !wasInPolicer {
				// First lock came from unsmoothed bursts that may have depressed deliv below
				// the true policer ceiling; probe back up promptly now that micro-pacing is active.
				s.probeAt = now.Add(clampDur(minRTT*8, 250*time.Millisecond, 500*time.Millisecond))
			} else {
				s.probeAt = now.Add(clampDur(minRTT*30, 2000*time.Millisecond, 4000*time.Millisecond))
			}
			return
		}
		stepDownBW := func(congDrop bool) uint64 {
			targetBW := s.maxBWBps
			if congDrop {
				targetBW = (s.maxBWBps * 90) / 100
			}
			if deliv > 0 && deliv < s.maxBWBps {
				if queueMs >= highQ*2 && deliv < (s.maxBWBps*70)/100 {
					// Severe bottleneck step-down with deep standing queue: converge swiftly
					// toward observed delivery so subDown drains instead of still overdriving.
					// Guard against heavy-loss recovery temporarily depressing deliv too far.
					if !congDrop && roundLoss < 0.05 && deliv < s.maxBWBps/2 {
						targetBW = deliv
					} else {
						targetBW = max((deliv*3+s.maxBWBps)/4, s.maxBWBps/4)
					}
				} else {
					targetBW = min(targetBW, (s.maxBWBps+deliv)/2)
				}
			}
			return targetBW
		}
		expectedBW := s.maxBWBps
		if curPacing > 0 && curPacing < expectedBW {
			expectedBW = curPacing
		}
		switch s.subState {
		case subCruise:
			// True overdriving: high forward queue while actual non-app-limited delivery
			// falls below what we are pacing (only after >=2 full 1.0x cruise rounds so
			// leftover Drain 0.65x / subDown 0.75x / bloatTrim 0.85x flights never
			// self-trigger overDriving, while severe drops < 55% at >=2*highQ react immediately).
			overDriving := queueMs >= highQ && notAppLimited && deliv > 0 &&
				((s.cruiseRounds >= 2 && deliv < (expectedBW*88)/100) ||
					(queueMs >= highQ*2 && deliv < (expectedBW*55)/100))
			if congTailDrop {
				s.resetBWToLocked(stepDownBW(true))
				newBDP := congestion.ByteCount(float64(s.maxBWBps) * s.pipeRTTLocked(minRTT, srtt).Seconds())
				if inFlight > 0 {
					s.inflightHi = max(newBDP, min((inFlight*85)/100, newBDP*2))
				}
				s.subState = subDown
				s.downRounds = 0
				s.cruiseRounds = 0
				s.bloatTrimRounds = 0
				s.pacingGain = probeDownGain
				s.probeAt = now.Add(clampDur(minRTT*6, 350*time.Millisecond, 900*time.Millisecond))
			} else if overDriving {
				s.resetBWToLocked(stepDownBW(false))
				newBDP := congestion.ByteCount(float64(s.maxBWBps) * s.pipeRTTLocked(minRTT, srtt).Seconds())
				if inFlight > 0 {
					s.inflightHi = max(newBDP, min((inFlight*85)/100, newBDP*2))
				}
				s.subState = subDown
				s.downRounds = 0
				s.cruiseRounds = 0
				s.bloatTrimRounds = 0
				s.pacingGain = probeDownGain
			} else if !now.Before(s.probeAt) && (s.maxWireBps == 0 || s.maxBWBps < s.maxWireBps) {
				// Always allow scheduled ProbeBW_UP when not overdriving, even when a
				// sibling or competing CUBIC flow holds standing queue.
				s.subState = subRefill
				s.inflightHi = 0
				s.cruiseRounds = 0
				s.bloatTrimRounds = 0
				s.probeStartQueueMs = queueMs
				s.fullBW = s.maxBWBps
			} else if (queueMs >= highQ || pureBloat) && s.bloatTrimRounds < 2 {
				// Brief 1-2 round 0.85x drain clears solo-flow bufferbloat without letting a
				// permanent competing CUBIC queue decay bwRing[10] into self-starvation.
				s.bloatTrimRounds++
				s.cruiseRounds = 0
				s.pacingGain = bloatTrimGain
			} else {
				if queueMs < targetQ {
					s.bloatTrimRounds = 0
				}
				s.pacingGain = 1.0
				s.cruiseRounds++
			}
		case subRefill:
			s.subState = subUp
			s.upRounds = 0
			s.probeStartQueueMs = min(s.probeStartQueueMs, queueMs)
			if s.inPolicer {
				s.pacingGain = 1.12
			} else {
				s.pacingGain = probeUpGain
			}
		case subUp:
			s.upRounds++
			minGrowth := 1.10
			if s.inPolicer {
				minGrowth = 1.05
			}
			// Distinguish self-built queue growth from a pre-existing CUBIC standing queue:
			// if queue was already >= highQ before probing and delivery is still growing with
			// zero tail drops, allow up to 6 rounds to claim fair share against CUBIC.
			queueJump := max(targetQ, uint32(35))
			queueGrew := queueMs >= highQ && (s.probeStartQueueMs < highQ || queueMs >= s.probeStartQueueMs+queueJump)
			severeStepDown := queueMs >= highQ*2 && notAppLimited && deliv > 0 && deliv < (s.maxBWBps*70)/100
			if congTailDrop || severeStepDown || (s.upRounds >= 2 && queueGrew && !probeUpGrowing) {
				targetBW := stepDownBW(congTailDrop)
				if targetBW < s.maxBWBps && (congTailDrop || severeStepDown || deliv < (expectedBW*88)/100) {
					s.resetBWToLocked(targetBW)
				}
				if congTailDrop || severeStepDown {
					newBDP := congestion.ByteCount(float64(s.maxBWBps) * s.pipeRTTLocked(minRTT, srtt).Seconds())
					if inFlight > 0 {
						s.inflightHi = max(newBDP, min((inFlight*85)/100, newBDP*2))
					}
				}
				s.subState = subDown
				s.downRounds = 0
				s.pacingGain = probeDownGain
			} else if s.upRounds >= 2 && (s.maxBWBps < uint64(float64(s.fullBW)*minGrowth) || s.upRounds >= 6) {
				// upRounds == 1 completes ACKs for packets sent during subRefill (1.0x);
				// wait for upRounds >= 2 so packets actually paced at probeUpGain are sampled.
				if s.inPolicer && queueMs < targetQ {
					// A drop-on-arrival policer has no router queue to drain; return straight to
					// 1.0x Cruise at policerLockBW and space out the next probe unless climbing cleanly.
					if s.policerLockBW > 0 {
						s.resetBWToLocked(s.policerLockBW)
					}
					s.subState = subCruise
					s.cruiseRounds = 0
					s.bloatTrimRounds = 0
					s.pacingGain = 1.0
					if policerClimbed {
						s.probeAt = now.Add(clampDur(minRTT*10, 400*time.Millisecond, 800*time.Millisecond))
					} else {
						s.probeAt = now.Add(clampDur(minRTT*30, 2000*time.Millisecond, 4000*time.Millisecond))
					}
				} else {
					s.subState = subDown
					s.downRounds = 0
					s.pacingGain = probeDownGain
				}
			}
			if s.upRounds >= 2 {
				s.fullBW = s.maxBWBps
			}
		case subDown:
			s.downRounds++
			if s.downRounds >= 2 && queueMs >= highQ && notAppLimited && deliv > 0 && deliv < (expectedBW*70)/100 {
				// Still overdriving a shrunken bottleneck during subDown: track observed
				// delivery directly so 0.75x pacing drains the queue instead of still filling it.
				s.resetBWToLocked(deliv)
				bdp = congestion.ByteCount(float64(s.maxBWBps) * s.pipeRTTLocked(minRTT, srtt).Seconds())
			}
			maxDownRounds := 2
			if queueMs >= highQ*2 {
				maxDownRounds = 4
			}
			if inFlight <= bdp || s.downRounds >= maxDownRounds {
				s.subState = subCruise
				s.cruiseRounds = 0
				s.bloatTrimRounds = 0
				s.pacingGain = 1.0
				s.probeAt = now.Add(clampDur(minRTT*6, 350*time.Millisecond, 1200*time.Millisecond))
			}
		}

	case StateProbeRTT:
		if s.probeRTTReadyToExitLocked(now) {
			s.exitProbeRTTLocked(now)
		}
	}
}

func (s *Sender) probeRTTReadyToExitLocked(now monotime.Time) bool {
	if s.probeRTTDrained && !s.probeRTTExitAt.IsZero() && !now.Before(s.probeRTTExitAt) {
		return true
	}
	return !s.probeRTTHardExit.IsZero() && !now.Before(s.probeRTTHardExit)
}

func (s *Sender) enterDrainLocked() {
	s.state = StateDrain
	s.drainRounds = 0
	s.pacingGain = drainGain
	s.cwndGain = 2.0
}

func (s *Sender) enterProbeBWLocked(now monotime.Time) {
	s.state = StateProbeBW
	s.subState = subCruise
	s.cruiseRounds = 0
	s.bloatTrimRounds = 0
	s.pacingGain = 1.0
	if s.priority == PriorityBandwidth {
		s.cwndGain = 2.25
	} else {
		s.cwndGain = 2.0
	}
	rtt := s.minRTT
	if rtt <= 0 {
		rtt = 100 * time.Millisecond
	}
	s.probeAt = now.Add(clampDur(rtt*8, 500*time.Millisecond, 2*time.Second))
}

func (s *Sender) enterProbeRTTLocked(now monotime.Time, minRTT time.Duration) {
	s.state = StateProbeRTT
	s.pacingGain = 1.0
	s.probeRTTMin = 0
	s.probeRTTDrained = false
	s.probeRTTExitAt = 0
	s.probeRTTHardExit = now.Add(max(minRTT*4, 500*time.Millisecond))
}

func (s *Sender) exitProbeRTTLocked(now monotime.Time) {
	if s.probeRTTMin > 0 {
		s.minRTT = s.probeRTTMin
	}
	s.probeRTTMin = 0
	s.probeRTTDrained = false
	s.probeRTTExitAt = 0
	s.probeRTTHardExit = 0
	s.minRTTStamp = now
	s.enterProbeBWLocked(now)
}

func clampFloat(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampDur(v, lo, hi time.Duration) time.Duration {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
