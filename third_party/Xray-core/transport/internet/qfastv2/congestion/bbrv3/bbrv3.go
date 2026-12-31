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

	startupGain          = 2.77 // 2 / ln(2) theoretical fastest non-oscillating growth
	startupGainBandwidth = 2.89 // 2 / ln(2) full theoretical Startup pacing gain
	drainGain            = 0.65
	probeUpGain          = 1.25
	probeDownGain        = 0.75
	bloatTrimGain        = 0.85
	probeRTTInterval     = 10 * time.Second
	probeRTTMinDur       = 80 * time.Millisecond
	probeRTTMaxDur       = 150 * time.Millisecond
	bwWindowRounds       = 10
	initPktRingSize      = 256   // 14 KB per normal/idle conn; auto-grows on high BDP
	maxPktRingSize       = 16384 // covers >22 MB in flight (~1.8 Gbps @ 100ms RTT)
	ringShrinkInterval   = 10 * time.Second
	normalPacingDelay    = 500 * time.Microsecond
	normalBurstDur       = 2 * time.Millisecond
	policerPacingDelay   = 500 * time.Microsecond
	policerBurstDur      = time.Millisecond
	owdUnavailableVal    = uint32(0xFFFFFFFF)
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
	deliveredRevQ time.Duration
	deliveredRTT  time.Duration
	flightID      uint32
	appLimited    bool
	valid         bool
}

type bwSample struct {
	round uint64
	bps   uint64
}

// Sender implements QFAST V2's clean BBRv3-QFast congestion controller:
//   - Per-ACK delivery-rate and bytes-in-flight conservation (works directly on wire bytes incl. FEC);
//   - Fast 0-RTT Startup (48/64-pkt smoothed IW + 2.77x growth immune to non-congestive physical loss);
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
	fastProbeAtom atomic.Bool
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
	deliveredBytes     uint64
	deliveredAt        monotime.Time
	deliveredRevQ      time.Duration
	deliveredRTT       time.Duration
	firstSentTime      monotime.Time
	lastSentPN         congestion.PacketNumber
	roundEndPN         congestion.PacketNumber
	roundCount         uint64
	appLimitedEnd      congestion.PacketNumber
	flightID           uint32
	curFlightPace      uint64
	prevFlightID       uint32
	prevFlightPace     uint64
	trainFlightID      uint32
	trainFirstSent     monotime.Time
	trainFirstAck      monotime.Time
	trainFirstDeliv    uint64
	trainActive        bool
	round0TrainValid   bool
	round1HoldInitPace bool
	round1HoldInitPrev bool
	reStartupFloorBps  uint64
	lastSendActiveAt   monotime.Time
	lastFullFlightAt   monotime.Time
	sentRing           []sentMeta
	sentRingMask       uint64
	sentRingHighAt     monotime.Time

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
	probeRTTSkips    int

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
	burstPolicerHits         int
	unsmoothedCleanRounds    int
	physGrowRounds           int
	policerCleanProbes       int
	policerCooldownRounds    int
	policerCruiseLossRounds  int
	policerCruiseCleanRounds int
	policerLockBW            uint64
	policerPeakBW            uint64
	policerCutPrevBW         uint64
	policerCutPrevDeliv      uint64
	policerCutPrevLoss       float64
	policerLockPN            congestion.PacketNumber
	roundStartPacing         uint64
	upRounds                 int
	downRounds               int
	drainRounds              int
	cruiseRounds             int
	bloatTrimRounds          int
	probeFlatStreak          int
	probeStartQueueMs        uint32
	prevRoundQueueMs         uint32
	lastOWDMs                uint32
	lastRevQ                 time.Duration
	startupRevQStreak        int
	startupRevQ              time.Duration
	startupBaseQ             uint32
	inPolicer                bool
	policerPhysLoss          bool
	lastRoundCongDrop        bool
	physLossEst              float64
	prevRoundLoss            float64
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
		// RFC 9000 Careful Resume: launch warmly at 0.65x remembered safe bandwidth
		// (keeping 35% safety margin for Safe Retreat while avoiding sluggish 0.5x starts).
		resumeBps := s.clampRate(max((cfg.SeedSafeBps*65)/100, initBps))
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
		s.pacingGain = s.startupPacingGain()
		s.cwndGain = 2.0
		s.pacingBps.Store(initBps)
	}
	s.stateAtom.Store(uint32(s.state))
	s.fastProbeAtom.Store(true)

	s.pacer = common.NewPacer(s.currentPacingRate)
	s.pacer.SetMinPacingDelay(normalPacingDelay)
	s.pacer.SetBurstDuration(normalBurstDur, false)
	return s
}

func (s *Sender) startupPacingGain() float64 {
	if s.priority == PriorityBandwidth {
		return startupGainBandwidth
	}
	return startupGain
}

func (s *Sender) initCwndPkts() congestion.ByteCount {
	if s.isServer {
		return 64 // ~80 KB smoothed first flight: delivers webpage TLS + HTML + CSS in RTT #1
	}
	return 48 // ~58 KB uplink first flight: accelerates cold-start uploads and concurrent requests
}

func (s *Sender) initStartupWireBps() uint64 {
	mds := max(congestion.ByteCount(s.mds.Load()), congestion.MinInitialPacketSize)
	// Spread initial flight smoothly so high-BDP paths launch near ~31-38 Mbps (server)
	// or ~19-26 Mbps (client) without slamming shallow queues in 0.1ms.
	paceSec := 0.024
	if s.isServer {
		paceSec = 0.020
		if s.priority == PriorityBandwidth {
			paceSec = 0.016
		}
	} else if s.priority == PriorityBandwidth {
		paceSec = 0.018
	}
	bps := uint64(float64(s.initCwndPkts()*mds) / paceSec)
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

// InFastProbe reports whether CC is actively ramping or probing up and benefits from 25ms OWD sampling.
func (s *Sender) InFastProbe() bool {
	if s.fastProbeAtom.Load() {
		return true
	}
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
		minThresh := 4 * mds
		if s.state == StateStartup && !s.inPolicer && s.roundLost == 0 {
			// Prevent tiny webpage/ping bursts from being misclassified as non-app-limited
			// during Startup when maxBWBps is temporarily depressed (which would increment
			// fullBWRounds and prematurely exit Startup into low-rate ProbeBW).
			targetQ, _ := s.queueThresholdsLocked(s.minRTT)
			if s.lastQueueMs < targetQ {
				minThresh = max(minThresh, (s.initCwndPkts()*mds)/2)
			}
		}
		if bdpThresh := max(minThresh, (bdp*3)/4); bdpThresh < halfCwnd {
			return bdpThresh
		}
	}
	return halfCwnd
}

func (s *Sender) advanceFlightLocked() {
	s.prevFlightID = s.flightID
	s.prevFlightPace = s.curFlightPace
	s.flightID++
	pace := s.pacingBps.Load()
	if s.roundCount == 0 && s.initBps > pace {
		pace = s.initBps
	}
	s.curFlightPace = pace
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
	sendGap := time.Duration(0)
	if !s.lastSendActiveAt.IsZero() && sentTime.After(s.lastSendActiveAt) {
		sendGap = sentTime.Sub(s.lastSendActiveAt)
	}
	stallThresh := 25 * time.Millisecond
	if s.minRTT > 0 {
		stallThresh = clampDur(s.minRTT/4, 15*time.Millisecond, 60*time.Millisecond)
	}
	if bytesInFlight <= bytes || s.deliveredAt.IsZero() {
		s.firstSentTime = sentTime
		s.deliveredAt = sentTime
		s.deliveredRevQ = 0
		s.deliveredRTT = 0
		s.advanceFlightLocked()
	} else if s.state == StateStartup && sendGap >= stallThresh {
		// New flight after a Startup CWND-fill stall gap so the dead stall wait
		// does not dilute the next flight's ACK-train dispersion measurement.
		s.advanceFlightLocked()
	} else if p := s.pacingBps.Load(); p > s.curFlightPace {
		s.curFlightPace = p
	}
	if sendGap >= 1500*time.Millisecond {
		// Idle-resume fast re-probe: after >=1.5s quiet gap, probe promptly for freed bandwidth
		// instead of waiting up to 2s in stale ProbeBW Cruise.
		if s.state == StateProbeBW && (!s.inPolicer || sendGap >= 5*time.Second) {
			s.probeFlatStreak = 0
			rtt := s.minRTT
			if rtt <= 0 {
				rtt = 100 * time.Millisecond
			}
			soon := sentTime.Add(clampDur(rtt*2, 100*time.Millisecond, 300*time.Millisecond))
			if s.probeAt.IsZero() || soon.Before(s.probeAt) {
				s.probeAt = soon
			}
		}
	}
	s.lastSendActiveAt = sentTime
	s.lastSentPN = pn
	// Detect application-limited sending without misclassifying pace-limited ProbeBW Cruise
	// (where steady inFlight ~= 1.0*BDP < cwnd/2 when cwndGain = 2.25 in bandwidth priority).
	appThresh := s.appLimitThresholdLocked()
	if bytesInFlight < appThresh {
		s.appLimitedEnd = pn
	} else {
		// Transition from light/idle/app-limited traffic (e.g. webpage load, speedtest pings)
		// to saturated bulk demand while stuck in low-rate ProbeBW Cruise: immediately re-enter
		// exponential Startup (or pull probeAt forward) instead of stalling <1 MB/s for ~1s.
		fullGap := time.Duration(0)
		if !s.lastFullFlightAt.IsZero() && sentTime.After(s.lastFullFlightAt) {
			fullGap = sentTime.Sub(s.lastFullFlightAt)
		}
		if s.state == StateProbeBW && s.subState == subCruise && !s.inPolicer &&
			s.policerSmoothRounds == 0 && !s.congDropAtm.Load() && fullGap >= 800*time.Millisecond {
			rtt := s.minRTT
			if rtt <= 0 {
				rtt = 100 * time.Millisecond
			}
			targetQ, _ := s.queueThresholdsLocked(rtt)
			if s.lastQueueMs < targetQ {
				if s.maxBWBps < s.initBps && (s.maxWireBps == 0 || s.maxBWBps < (s.maxWireBps*85)/100) {
					s.state = StateStartup
					s.subState = subCruise
					s.pacingGain = s.startupPacingGain()
					s.cwndGain = 2.0
					s.fullBW = s.maxBWBps
					s.fullBWRounds = 0
					s.probeFlatStreak = 0
					s.startupBaseQ = s.lastQueueMs
					s.inflightHi = 0
					s.trainActive = false
					if s.maxBWBps < s.initBps/2 {
						s.reStartupFloorBps = s.clampRate(s.initBps / 2)
					} else {
						s.reStartupFloorBps = 0
					}
					rate := s.clampRate(uint64(float64(s.maxBWBps) * s.pacingGain))
					if s.reStartupFloorBps > rate {
						rate = s.reStartupFloorBps
					}
					s.pacingBps.Store(rate)
					s.stateAtom.Store(uint32(s.state))
					s.fastProbeAtom.Store(true)
					s.advanceFlightLocked()
				} else {
					s.probeFlatStreak = 0
					soon := sentTime.Add(clampDur(rtt, 50*time.Millisecond, 150*time.Millisecond))
					if s.probeAt.IsZero() || soon.Before(s.probeAt) {
						s.probeAt = soon
					}
				}
			}
		}
		s.lastFullFlightAt = sentTime
	}
	s.maybeShrinkSentRingLocked(sentTime)
	s.growSentRingLocked(pn, sentTime)
	s.sentRing[uint64(pn)&s.sentRingMask] = sentMeta{
		pn:            pn,
		sentTime:      sentTime,
		firstSentTime: s.firstSentTime,
		delivered:     s.deliveredBytes,
		deliveredAt:   s.deliveredAt,
		deliveredRevQ: s.deliveredRevQ,
		deliveredRTT:  s.deliveredRTT,
		flightID:      s.flightID,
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
			const maxWarmPreRTT = congestion.ByteCount(8 * 1024 * 1024)
			bdp := congestion.ByteCount(float64(s.resumeRateBps) * s.resumeMinRTT.Seconds() * 1.5)
			return min(max(bdp, s.initCwndPkts()*mds), maxWarmPreRTT)
		}
		return s.initCwndPkts() * mds
	}
	gain := s.cwndGain
	if gain <= 0 {
		gain = 2.0
	}
	if s.state == StateStartup {
		// Only apply the 1.35x Round-0/1 CWND cap when BW was genuinely seeded high from a
		// short 20ms ACK-train (to protect 1-BDP FIFOs), or after a heavy policer strike.
		// When Round-0 ACK-train did NOT fire (e.g. jitter/ACK compression collapsed maxBWBps
		// to diluted IW/RTT), clamping to 1.35x starves Round 1 below 1.25x growth and trips
		// fullBWRounds -> plateauCap deadlock!
		highTrainSeed := s.round0TrainValid && s.maxBWBps >= s.initBps/2
		if ((s.roundCount <= 1 && highTrainSeed) || (s.policerStrikes > 0 && s.prevRoundLoss >= 0.35)) && gain > 1.35 {
			gain = 1.35
		} else if s.fullBWRounds >= 1 {
			// Apply plateauCap only when Startup is genuinely near a pipe/buffer limit
			// (either high-rate ACK-train seed, non-trivial queue, or packet loss), never
			// when a clean zero-queue flow is still CWND-limited below initBps/2.
			targetQ, _ := s.queueThresholdsLocked(rtt)
			if highTrainSeed || s.maxBWBps >= s.initBps/2 || s.lastQueueMs >= targetQ/2 || s.roundLost > 0 {
				effLoss := s.physLossEst
				if s.lastQueueMs < targetQ && s.prevRoundLoss > effLoss && s.prevRoundLoss < 0.35 {
					effLoss = s.prevRoundLoss
				}
				lossScale := 1.0
				if effLoss >= 0.12 {
					lossScale = 1.5
				}
				plateauCap := min(2.0, 1.35/max(1.0-effLoss*lossScale, 0.50))
				if gain > plateauCap {
					gain = plateauCap
				}
			}
		}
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
		if s.roundCount >= 1 && s.startupRevQStreak >= 2 && s.startupRevQ > 0 && s.roundLost == 0 && !s.congDropAtm.Load() {
			// Confirmed multi-sample low-OWD reverse-path ACK queuing on full-duplex links
			// (e.g. 500M DL sharing a saturated 100M UL ACK path): ensure Startup CWND covers
			// min(gain, 1.45)*(minRTT + confirmedRevQ) so heavy reverse queuing (>0.4*minRTT)
			// does not starve Startup below 1.25x growth without inflating symmetric 500+500M
			// Startup queue overshoot or touching pipeRTTLocked / 1-BDP unidirectional FIFOs.
			revGain := min(gain, 1.45)
			revCwnd := congestion.ByteCount(float64(s.maxBWBps) * (rtt + s.startupRevQ).Seconds() * revGain)
			if revCwnd > cwnd {
				cwnd = revCwnd
			}
		}
		if s.startupBaseQ >= 20 && srtt > (rtt*15)/10 && !s.congDropAtm.Load() {
			// When Round-1 already observed a >=20ms scheduling/HOL-jitter floor and srtt > 1.5*minRTT,
			// 2.0*minRTT*BW starves Startup below its 1.25x growth threshold. Grant bounded CWND
			// headroom (<= 3.0*minRTT) while non-congested; clean 1-BDP FIFOs have startupBaseQ==0.
			jitRTT := min(time.Duration(float64(srtt)*1.40), rtt*3)
			if jitCwnd := congestion.ByteCount(float64(s.maxBWBps) * jitRTT.Seconds()); jitCwnd > cwnd {
				cwnd = jitCwnd
			}
		}
		if s.round1HoldInitPace && s.roundCount == 1 {
			// Pair Round-1 initBps pacing hold with 2x initial flight CWND (~153KB server /
			// ~115KB client) so compressed-ACK/jittery cold starts actually probe at initBps
			// over ~40ms instead of stalling idle on initCwnd for the rest of the RTT.
			cwnd = max(cwnd, s.initCwndPkts()*2*mds)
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
	// Only credit reverse-path delay observed at or before the latest OWD feedback so a
	// sudden forward bottleneck drop (srtt spike before new OWD arrives) never inflates CWND.
	// fwdQ is explicitly subtracted, so unidirectional forward bufferbloat always yields revQ==0
	// while full-duplex paths keep reverse-path ACK delay credit even when forward queue rises.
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

// currentRevQLocked estimates confirmed reverse-path ACK queuing delay using min(srtt, latestRTT, owdAtRTT)
// minus (minRTT + fwdQ). Zero on unidirectional and symmetric-jitter links; tracks reverse queue drops
// immediately on full-duplex links so reverse-queue draining cannot compress ackDt and inflate maxBWBps.
func (s *Sender) currentRevQLocked(minRTT, srtt, latestRTT time.Duration) time.Duration {
	owdMs, ok := s.freshOWDLocked()
	if !ok {
		s.lastRevQ = 0
		return 0
	}
	if minRTT <= 0 || srtt <= minRTT {
		s.lastOWDMs = owdMs
		s.lastRevQ = 0
		return 0
	}
	confirmedRTT := srtt
	if latestRTT > 0 && latestRTT < confirmedRTT {
		confirmedRTT = latestRTT
	}
	if owdRTT := time.Duration(s.owdAtRTTNs.Load()); owdRTT > 0 && owdRTT < confirmedRTT {
		confirmedRTT = owdRTT
	}
	fwdQ := time.Duration(owdMs) * time.Millisecond
	var revQ time.Duration
	if confirmedRTT > minRTT+fwdQ {
		revQ = confirmedRTT - minRTT - fwdQ
		maxRevQ := min(max(minRTT*3, 150*time.Millisecond), 250*time.Millisecond)
		revQ = min(revQ, maxRevQ)
	}
	// When forward OWD is actively jumping upward (e.g. rapid Startup queue fill), OWD's
	// 3-sample median lags latestRTT/srtt; never let that lag hallucinate an upward revQ spike
	// on unidirectional paths, while always allowing true reverse-queue drops to register immediately.
	if owdMs > s.lastOWDMs+4 && revQ > s.lastRevQ {
		revQ = s.lastRevQ
	}
	s.lastOWDMs = owdMs
	s.lastRevQ = revQ
	return revQ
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
				effBase := s.minRTT
				if effBase <= 0 {
					effBase = rttMin
				}
				if s.state == StateStartup && s.roundCount >= 1 && s.roundLost == 0 && !s.congDropAtm.Load() && effBase > 0 {
					owdMs, ok := s.freshOWDLocked()
					tQ, _ := s.queueThresholdsLocked(effBase)
					fwdQ := time.Duration(owdMs) * time.Millisecond
					minRev := max(time.Duration(tQ)*time.Millisecond, 15*time.Millisecond)
					checkRTT := sampleRTT
					if srtt > 0 && srtt < checkRTT {
						checkRTT = srtt
					}
					if ok && owdMs < tQ && owdMs <= s.lastOWDMs+4 && checkRTT > effBase+fwdQ+minRev {
						curRev := min(checkRTT-effBase-fwdQ, min(max(effBase*3, 150*time.Millisecond), 250*time.Millisecond))
						s.startupRevQStreak++
						if s.startupRevQStreak == 1 || curRev < s.startupRevQ {
							s.startupRevQ = curRev
						} else {
							s.startupRevQ = (s.startupRevQ + curRev) / 2
						}
					} else {
						s.startupRevQStreak = 0
						s.startupRevQ = 0
					}
				} else {
					s.startupRevQStreak = 0
					s.startupRevQ = 0
				}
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
			if s.minRTT > 0 && sampleRTT < s.minRTT {
				s.probeRTTSkips = 0
				if s.state == StateStartup {
					// A downward minRTT shift during Startup is path jitter discovery (not new
					// queuing): fold the shift into startupBaseQ so Startup CWND & queue growth
					// stay anchored to actual jitter rather than aborting at 5 Mbps.
					dropMs := uint32(min((s.minRTT-sampleRTT)/time.Millisecond, 60))
					s.startupBaseQ = min(s.startupBaseQ+dropMs, 60)
				}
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
	curRevQ := s.currentRevQLocked(effMinRTT, srtt, latestRTT)
	minDt := clampDur(effMinRTT/4, 500*time.Microsecond, 5*time.Millisecond)
	var maxAckedPN congestion.PacketNumber = -1
	var bestSampleBps uint64
	var latestAckedSent monotime.Time
	var trainMetaFlight uint32
	hasTrainMeta := false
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
		if meta.deliveredRevQ > curRevQ {
			// Restore true receiver-side delivery interval when reverse-path ACK queue drained
			// between meta.deliveredAt and eventTime (prevents full-duplex ACK-compression spikes).
			// During rapid 2.77x Startup queue fill, OWD's 25ms/3-sample median can lag latestRTT;
			// require observed RTT to actually drop (>4ms) during Startup so unidirectional Startup
			// never falsely deflates BW, while ProbeBW applies full revDrop even if fwdQ rises.
			revDrop := meta.deliveredRevQ - curRevQ
			if s.state == StateStartup && meta.deliveredRTT > 0 && latestRTT > 0 && meta.deliveredRTT <= latestRTT+4*time.Millisecond {
				revDrop = 0
			}
			ackDt += revDrop
		}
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
		if !hasTrainMeta || meta.sentTime.After(latestAckedSent) {
			latestAckedSent = meta.sentTime
			trainMetaFlight = meta.flightID
			hasTrainMeta = true
		}
		meta.valid = false
	}
	s.roundAcked += len(acked)
	s.roundLost += len(lost)

	queueRTT := s.roundMinRTT
	if queueRTT <= 0 {
		queueRTT = latestRTT
	}
	queueMs := s.currentQueueMsLocked(queueRTT, effMinRTT)
	// Also track instantaneous smoothed queue so mid-round Startup queue growth from an
	// initially empty buffer is immediately visible even while roundMinRTT stays at minRTT.
	instQueueRTT := latestRTT
	if srtt > 0 && (instQueueRTT <= 0 || srtt < instQueueRTT) {
		instQueueRTT = srtt
	}
	instQueueMs := s.currentQueueMsLocked(instQueueRTT, effMinRTT)
	startupQ := max(queueMs, instQueueMs)
	s.lastQueueMs = queueMs
	targetQ, highQ := s.queueThresholdsLocked(effMinRTT)

	lowRoundLoss := s.roundLost <= 3 || s.roundLost*100 <= (s.roundAcked+s.roundLost)*8 ||
		(s.roundCount == 0 && s.policerStrikes == 0 && s.policerSmoothRounds == 0 &&
			s.roundLost*100 <= (s.roundAcked+s.roundLost)*32)
	revQMs := uint32(curRevQ / time.Millisecond)
	if revQMs >= targetQ {
		s.trainActive = false
	}
	if hasTrainMeta && !latestAckedSent.IsZero() && s.state == StateStartup && !s.inPolicer &&
		startupQ < highQ && revQMs < targetQ && lowRoundLoss {
		// Flight-scoped ACK-train dispersion sampler: avoids +RTT denominator dilution on
		// Round-0 and post-idle bursts (e.g. 64 pkts paced over 20ms on a 220ms RTT link).
		// Forward queue stretches ackSpan (conservative, never inflates), so gate on
		// startupQ < highQ (tolerating normal 10-25ms WAN/Wi-Fi/5G jitter) while still
		// requiring low reverse queue (revQMs < targetQ), ackSpan >= sendSpan/2, and sendCap.
		if !s.trainActive || trainMetaFlight > s.trainFlightID {
			s.trainActive = true
			s.trainFlightID = trainMetaFlight
			s.trainFirstSent = latestAckedSent
			s.trainFirstAck = eventTime
			s.trainFirstDeliv = s.deliveredBytes
		} else if trainMetaFlight == s.trainFlightID && s.deliveredBytes > s.trainFirstDeliv {
			sendSpan := latestAckedSent.Sub(s.trainFirstSent)
			ackSpan := eventTime.Sub(s.trainFirstAck)
			trainBytes := s.deliveredBytes - s.trainFirstDeliv
			trainMinDt := max(minDt, 4*time.Millisecond)
			if sendSpan >= trainMinDt && sendSpan < effMinRTT && ackSpan >= trainMinDt &&
				ackSpan >= sendSpan/2 && trainBytes >= uint64(8*mds) {
				trainDt := max(sendSpan, ackSpan)
				trainBps := uint64(float64(trainBytes) / trainDt.Seconds())
				var sendCap uint64
				switch trainMetaFlight {
				case s.flightID:
					sendCap = s.curFlightPace
				case s.prevFlightID:
					sendCap = s.prevFlightPace
				default:
					sendCap = s.pacingBps.Load()
				}
				if s.roundCount == 0 && s.initBps > sendCap {
					sendCap = s.initBps
				}
				if sendCap > 0 && trainBps > sendCap {
					trainBps = sendCap
				}
				if s.roundCount == 0 {
					s.round0TrainValid = true
				}
				if trainBps > bestSampleBps {
					bestSampleBps = trainBps
					if trainBytes >= uint64(12*mds) {
						sampleAppLimited = false
					}
				}
			}
		}
	}
	if len(acked) > 0 {
		s.deliveredAt = eventTime
		s.deliveredRevQ = curRevQ
		if latestRTT > 0 {
			s.deliveredRTT = latestRTT
		}
		if !latestAckedSent.IsZero() {
			s.firstSentTime = latestAckedSent
		}
	}

	// 3. Advance round boundary & record delivery rate sample.
	roundEnded := false
	s.round1HoldInitPrev = s.round1HoldInitPace
	if s.roundEndPN < 0 && s.lastSentPN >= 0 {
		s.roundEndPN = s.lastSentPN
	}
	if maxAckedPN >= s.roundEndPN && s.roundEndPN >= 0 {
		roundEnded = true
		s.roundCount++
		s.roundEndPN = s.lastSentPN
		s.reStartupFloorBps = 0
		if s.roundCount == 1 {
			if s.measuredBWBps > 0 && s.maxBWBps > s.measuredBWBps {
				// Clear the synthetic Round-0 initBps floor once Round 1 begins.
				s.maxBWBps = s.measuredBWBps
			}
			// If Round 0 finished without congestion/heavy loss yet ACK-train could not sample
			// (e.g. cold ARP / Wi-Fi / 4G-5G RRC wakeup released compressed ACKs or mild jitter),
			// hold Round-1 pacing at 1.0x initBps (with 2x IW CWND) so Startup does not collapse
			// to <1 MB/s for 3+ wasted RTTs.
			r0LowLoss := s.roundLost <= 2 || s.roundLost*100 <= max(s.roundAcked+s.roundLost, 1)*8
			if !s.round0TrainValid && s.state == StateStartup && !s.inPolicer &&
				r0LowLoss && startupQ < highQ {
				s.round1HoldInitPace = true
			}
		} else if s.roundCount >= 2 {
			s.round1HoldInitPace = false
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

	if roundEnded && (s.roundAcked+s.roundLost) > 0 {
		roundLoss := float64(s.roundLost) / float64(s.roundAcked+s.roundLost)
		notAppLim := s.roundNotAppLimited || priorInFlight >= s.appLimitThresholdLocked()
		stepQ := queueMs
		if s.roundLost >= 3 && instQueueMs >= targetQ &&
			((s.roundCount == 1 && roundLoss >= 0.05) ||
				(instQueueMs >= highQ && (s.state == StateStartup || (s.state == StateDrain && s.drainRounds == 0)))) {
			// Surface FIFO queue overflow built mid-round during Startup/initial Drain even
			// though packet #1 of the round saw an empty queue (roundMinRTT == minRTT).
			stepQ = max(stepQ, instQueueMs)
		}
		s.stepRoundLocked(eventTime, maxAckedPN, priorInFlight, effMinRTT, srtt, latestRTT, stepQ, targetQ, highQ, roundLoss, notAppLim)
		s.round1HoldInitPrev = false
		s.roundAcked, s.roundLost, s.roundNotAppLimited = 0, 0, false
		s.roundMinRTT = 0
		policerSuppressFEC := (s.inPolicer && (!s.policerPhysLoss || s.subState == subUp || s.subState == subRefill || s.policerCooldownRounds > 0)) ||
			(s.policerSmoothRounds > 0 && s.physLossEst < 0.005)
		s.congDropAtm.Store(s.lastRoundCongDrop || policerSuppressFEC)
	} else if !s.inPolicer && len(lost) > 0 && s.roundLost >= 3 &&
		queueMs < targetQ && s.physLossEst < 0.005 && s.prevRoundLoss < 0.01 &&
		(s.roundNotAppLimited || priorInFlight >= s.appLimitThresholdLocked()) &&
		(s.maxBWBps >= 10_000_000 || s.pacingBps.Load() >= 25_000_000) &&
		((s.state == StateStartup && s.roundCount >= 2) ||
			(s.state != StateStartup && s.maxBWBps >= 20_000_000)) &&
		s.roundLost*100 >= (s.roundAcked+s.roundLost)*2 {
		// Mid-round sudden 0% -> >=2% zero-queue loss jump at high rate (2ms GSO burst
		// >= 20-50KB hitting a shallow token-bucket policer): engage micro-pacing and mute
		// FEC IMMEDIATELY before OnWireOutcomes runs, preventing 1 full RTT of policer
		// burst drops from poisoning fec.Controller.baselinePhysLoss, while NEVER firing on
		// low-rate or app-limited physical-loss flows (e.g. 4-30 Mbps UDP/TCP).
		s.policerSmoothRounds = max(s.policerSmoothRounds, 4)
		s.congDropAtm.Store(true)
	} else if s.state == StateStartup && s.roundCount >= 1 && startupQ > s.startupBaseQ+highQ*2 &&
		priorInFlight >= s.initCwndPkts()*mds {
		// Immediate mid-round Startup exit if fresh forward queue exceeds 2*highQ so
		// high-RTT / 1-BDP FIFO paths enter Drain BEFORE overflowing the router buffer.
		// Never slash maxBWBps on zero-loss exits (a single mid-round stretched ACK must not
		// erase an honest congestion-free BW measurement); Drain 0.65x clears the queue cleanly.
		hasMidDrops := s.roundLost >= 3 && s.roundAcked+s.roundLost > 0
		if hasMidDrops {
			if s.lastRoundDeliv > 0 && s.lastRoundDeliv < (s.maxBWBps*90)/100 {
				s.resetBWToLocked((s.maxBWBps + s.lastRoundDeliv) / 2)
			} else {
				s.resetBWToLocked((s.maxBWBps * 90) / 100)
			}
			bdp := congestion.ByteCount(float64(s.maxBWBps) * s.pipeRTTLocked(effMinRTT, srtt).Seconds())
			if priorInFlight > 0 {
				s.inflightHi = max(bdp, (priorInFlight*85)/100)
			}
			midLoss := float64(s.roundLost) / float64(s.roundAcked+s.roundLost)
			if midLoss-s.physLossEst >= max(0.05, 0.03+s.physLossEst) {
				s.lastRoundCongDrop = true
				s.congDropAtm.Store(true)
			}
		}
		s.enterDrainLocked()
	} else if s.state == StateDrain {
		bdp := congestion.ByteCount(float64(s.maxBWBps) * s.pipeRTTLocked(effMinRTT, srtt).Seconds())
		if postInFlight <= bdp {
			if !s.inPolicer && queueMs < targetQ {
				s.lastRoundCongDrop = false
				s.congDropAtm.Store(false)
			}
			s.enterProbeBWLocked(eventTime)
		}
	} else if s.state == StateProbeRTT && s.probeRTTReadyToExitLocked(eventTime) {
		s.exitProbeRTTLocked(eventTime)
	}
	s.maybeShrinkSentRingLocked(eventTime)

	// Update pacing rate & pacer burst tightness.
	// On unpoliced links, 2ms burst / 500us pacing delay maximizes GSO batch efficiency.
	// Under a shallow token-bucket policer, keep 1ms/tightFloor in the pacer (absorbing OS timer
	// granularity) while activating sendQueue sub-millisecond GSO micro-chunk smoothing.
	effGain := s.pacingGain
	if s.state == StateStartup && s.roundCount >= 1 && s.policerStrikes > 0 && s.prevRoundLoss >= 0.35 && effGain > 1.25 {
		// After a heavy (>=35%) Startup zero-queue policer strike, hold confirmation pacing at
		// 1.25x instead of dumping another full 2.77x burst into the shallow token bucket.
		effGain = 1.25
	}
	if s.state == StateStartup && s.roundCount >= 1 && startupQ > s.startupBaseQ+highQ && effGain > 1.15 {
		// While fresh forward queue is already >= highQ during Startup, stop pouring 2.77x
		// into the filling buffer while awaiting round confirmation.
		effGain = 1.15
	}
	var rate uint64
	if s.state == StateStartup && s.roundCount == 0 {
		if s.measuredBWBps > 0 {
			rate = s.clampRate(uint64(float64(s.measuredBWBps) * effGain))
		} else {
			rate = s.initBps
		}
	} else {
		rate = s.clampRate(uint64(float64(s.maxBWBps) * effGain))
	}
	if s.round1HoldInitPace {
		if s.state != StateStartup || s.roundCount != 1 || startupQ >= highQ || s.inPolicer ||
			(s.roundLost > 3 && s.roundLost*100 > max(s.roundAcked+s.roundLost, 1)*12) {
			s.round1HoldInitPace = false
		} else if rate < s.initBps {
			rate = s.initBps
		}
	}
	if s.reStartupFloorBps > 0 {
		if s.state != StateStartup || s.inPolicer || startupQ >= targetQ || s.roundLost > 0 {
			s.reStartupFloorBps = 0
		} else if rate < s.reStartupFloorBps {
			rate = s.reStartupFloorBps
		}
	}
	s.pacingBps.Store(rate)
	if roundEnded {
		s.roundStartPacing = rate
	}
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
	if s.state != StateStartup || s.roundLost > 0 || s.congDropAtm.Load() {
		s.startupRevQStreak = 0
		s.startupRevQ = 0
	}
	s.fastProbeAtom.Store(s.state == StateStartup || s.state == StateCarefulResume ||
		(s.state == StateProbeBW && (s.subState == subRefill || s.subState == subUp || s.subState == subDown ||
			revQMs >= targetQ || queueMs >= targetQ)))

	// Publish calibrated safe bandwidth for Careful Resume cache (server & client memory).
	// Primary calibration happens in steady ProbeBW; also publish a conservative Startup/Drain
	// measurement after >=2 rounds of real non-app-limited delivery so short speedtests/bursts
	// populate warm-start memory even before reaching ProbeBW.
	if effMinRTT > 0 && hasRTT {
		if s.state == StateProbeBW && s.maxBWBps >= minWireBps {
			if s.safeBWBps == 0 {
				s.safeBWBps = s.maxBWBps
			} else {
				s.safeBWBps = (s.safeBWBps*3 + s.maxBWBps) / 4
			}
			s.safeBpsAtom.Store(s.safeBWBps)
			if s.bwUpdateFn != nil && roundEnded {
				notifyFn, notifySafe, notifyRTT = s.bwUpdateFn, s.safeBWBps, effMinRTT
			}
		} else if roundEnded && (s.state == StateDrain || (s.state == StateStartup && s.roundCount >= 2)) &&
			s.measuredBWBps >= minWireBps && s.lastRoundDeliv >= minWireBps &&
			!s.inPolicer && !s.congDropAtm.Load() && queueMs < highQ &&
			priorInFlight >= s.appLimitThresholdLocked() {
			est := min(s.measuredBWBps, s.lastRoundDeliv)
			est = s.clampRate((est * 80) / 100)
			if est > s.safeBWBps {
				s.safeBWBps = est
				s.safeBpsAtom.Store(s.safeBWBps)
				if s.bwUpdateFn != nil {
					notifyFn, notifySafe, notifyRTT = s.bwUpdateFn, s.safeBWBps, effMinRTT
				}
			}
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
	evalPacing := curPacing
	if s.state == StateStartup {
		if s.roundStartPacing > 0 {
			evalPacing = s.roundStartPacing
		} else if s.roundCount <= 1 && s.curFlightPace > 0 {
			evalPacing = s.curFlightPace
		}
	}
	deliv := s.lastRoundDeliv
	prevDeliv := s.prevRoundDeliv
	if deliv > 0 {
		s.prevRoundDeliv = deliv
	}

	prevLoss := s.prevRoundLoss
	s.prevRoundLoss = roundLoss
	prevQueueMs := s.prevRoundQueueMs
	s.prevRoundQueueMs = queueMs

	// Track baseline non-congestive physical loss during uncongested phases (low queue without
	// policer hit, draining below 0.90x, or cleanly growing Startup) so jittery lossy links
	// (e.g. Wi-Fi/5G RLC/netem HOL jitter + 5-20% physical loss) do not misclassify physical loss
	// as permanent congestive tail drops or shallow policer drops.
	// Distinguish persistent high physical loss (15-20% while delivery scales >= 1.25x,
	// even when Startup CWND 1.35-2.0x caps send rate below 2.77-2.89x pacing) from a sudden
	// shallow-policer crossing jump (0% -> 10% burst clip -> 18% ceiling clip on a 0%-loss policer).
	// When policerSmoothRounds > 0 (a 0% -> loss jump already engaged micro-pacing), require 2
	// consecutive growing high-loss rounds (physGrowRounds >= 2) before clearing smooth hold so
	// a single burst-clip -> ceiling-clip jump on a high-rate policer cannot poison physLossEst.
	maxLossJump := prevLoss*1.8 + 0.08
	if s.policerSmoothRounds > 0 && s.physLossEst < 0.005 {
		// Under active 0%-baseline policer verification, only clear smooth hold for
		// consistent physical loss (not a policer ramp 6% -> 12% -> 22% escalating with rate).
		maxLossJump = prevLoss*1.30 + 0.04
	}
	physGrow := prevLoss >= 0.05 && roundLoss >= 0.05 && roundLoss < 0.35 &&
		roundLoss <= maxLossJump &&
		prevDeliv > 0 && float64(deliv) >= float64(prevDeliv)*1.25
	if physGrow {
		s.physGrowRounds++
	} else {
		s.physGrowRounds = 0
	}
	persistentHighPhys := physGrow && (s.policerSmoothRounds == 0 || s.physGrowRounds >= 2)
	if persistentHighPhys && queueMs < targetQ && !s.inPolicer {
		// Sustained growing delivery across consecutive >=5% loss rounds proves loss is physical,
		// not a shallow token-bucket clip: clear temporary smooth hold so physLossEst updates promptly.
		s.policerSmoothRounds = 0
		s.burstPolicerHits = 0
	}
	startupGrowing := s.state == StateStartup && deliv > 0 && evalPacing > 0 &&
		((float64(deliv) >= float64(evalPacing)*0.80 && roundLoss < 0.12 &&
			(s.fullBW == 0 || s.maxBWBps >= uint64(float64(s.fullBW)*1.20))) || persistentHighPhys)
	probeUpGrowing := s.state == StateProbeBW && s.subState == subUp && deliv > 0 &&
		s.fullBW > 0 && deliv >= uint64(float64(s.fullBW)*1.12) && roundLoss < 0.35
	policerCoolingDown := (s.policerLockPN >= 0 && maxAckedPN < s.policerLockPN) || s.policerCooldownRounds > 0
	if s.policerCooldownRounds > 0 {
		s.policerCooldownRounds--
	}

	// Physical-loss invariance check inside locked policer Cruise: if a prior Cruise rate cut
	// lowered delivery proportionally WITHOUT reducing loss rate, those drops are physical loss
	// (not a shrunk policer) — learn physLossEst and restore the cut instead of ratcheting to 0!
	if s.inPolicer && s.state == StateProbeBW && s.subState == subCruise && !policerCoolingDown &&
		queueMs < targetQ && s.policerCutPrevBW > 0 && s.policerLockBW < s.policerCutPrevBW &&
		deliv > 0 && roundLoss < 0.35 {
		if deliv < (s.policerCutPrevDeliv*94)/100 && roundLoss >= 0.05 && roundLoss >= s.policerCutPrevLoss*0.65 {
			oldPhys := s.physLossEst
			s.policerPhysLoss = true
			s.physLossEst = clampFloat(max(s.physLossEst, roundLoss), 0, 0.50)
			s.policerLockBW = s.policerCutPrevBW
			s.resetBWToLocked(s.policerLockBW)
			s.policerStrikes = 0
			if oldPhys < roundLoss*0.5 {
				// We were previously blind to this physical loss when locking; probe promptly
				// to verify whether true link capacity is above policerLockBW.
				s.probeAt = now.Add(clampDur(minRTT*4, 150*time.Millisecond, 400*time.Millisecond))
			}
		}
		s.policerCutPrevBW = 0
	}
	// When locked on a policed link with confirmed physical loss, keep physLossEst updated during
	// steady Cruise whenever delivery matches expected post-physical-loss survival.
	if s.inPolicer && s.policerPhysLoss && s.state == StateProbeBW && s.subState == subCruise &&
		!policerCoolingDown && queueMs < targetQ && roundLoss < 0.35 &&
		deliv > 0 && curPacing > 0 && float64(deliv) >= float64(curPacing)*max(1.0-roundLoss, 0.55)*0.85 {
		alpha := 0.25
		if roundLoss > s.physLossEst {
			alpha = 0.50
		}
		s.physLossEst = clampFloat(alpha*roundLoss+(1-alpha)*s.physLossEst, 0, 0.50)
	}

	flatDeliv := prevDeliv > 0 && float64(deliv) < float64(prevDeliv)*1.15
	excessLossPre := max(0.0, roundLoss-s.physLossEst)
	expWireSurv := max(1.0-s.physLossEst, 0.55)
	probeUpSampled := s.state == StateProbeBW && s.subState == subUp && s.upRounds >= 1
	probeExcessThresh := max(0.06, 0.06+0.35*s.physLossEst)
	probeDelivFrac := 0.92
	if s.inPolicer {
		if s.policerPhysLoss && s.physLossEst > 0 {
			// Account for binomial variance on moderate-BDP physical-loss links (e.g. 20% loss
			// over ~135 pkts has sigma=3.4%) so random variance does not slap down valid climbs.
			probeExcessThresh = max(0.06, 0.05+0.35*s.physLossEst)
			probeDelivFrac = 0.90
		} else {
			probeExcessThresh = 0.04
			probeDelivFrac = 0.94
		}
	}
	probeUpFlat := s.fullBW == 0 || deliv < (s.fullBW*108)/100
	probeUpPolicer := !policerCoolingDown && probeUpSampled && notAppLimited &&
		queueMs < targetQ && s.roundLost >= 4 && excessLossPre >= probeExcessThresh &&
		probeUpFlat && deliv > 0 && curPacing > 0 && float64(deliv) < float64(curPacing)*expWireSurv*probeDelivFrac
	r0PhysDeliveryOK := s.state == StateStartup && s.roundCount <= 1 &&
		roundLoss < 0.25 && deliv > 0 && evalPacing > 0 &&
		float64(deliv) >= float64(evalPacing)*max(1.0-roundLoss, 0.55)*0.75
	r0BurstThresh := 0.12
	if s.state == StateStartup && (s.roundCount <= 1 || s.round1HoldInitPrev) {
		// On Round 0 (or held-init-pace Round 1), deliv may be CWND-diluted (IW/RTT << initBps)
		// when ACK-train is skipped; do not fire policerBurstDrop & blind FEC unless loss is
		// unmistakably policer-level (>=24%).
		r0BurstThresh = 0.24
	}
	// If delivery scaled >= 1.25x during Startup with <30% loss BEFORE micro-pacing was engaged
	// (or on an already-confirmed physical-loss link), we have not hit a flat policer ceiling
	// (e.g. Round-1 loss was held by FEC and first surfaces on Round 2). Once 0%-baseline
	// micro-pacing is already active (policerSmoothRounds > 0 && physLossEst < 0.005),
	// a >=12% zero-queue drop with deliv < 0.84*evalPacing IS hitting the policer ceiling!
	startupDelivGrew := s.state == StateStartup && roundLoss < 0.30 &&
		(s.policerSmoothRounds == 0 || s.physLossEst >= 0.005) &&
		prevDeliv > 0 && float64(deliv) >= float64(prevDeliv)*1.25
	policerBurstDrop := !policerCoolingDown && !startupGrowing && !startupDelivGrew && !r0PhysDeliveryOK && notAppLimited && queueMs < targetQ &&
		excessLossPre >= r0BurstThresh && deliv > 0 && evalPacing > 0 &&
		float64(deliv) < float64(evalPacing)*expWireSurv*0.84
	cruiseExcessThresh := max(0.08, 0.08+0.40*s.physLossEst)
	policerHit := probeUpPolicer || (!policerCoolingDown && !startupGrowing && notAppLimited && queueMs < targetQ &&
		excessLossPre >= cruiseExcessThresh && deliv > 0 && evalPacing > 0 &&
		float64(deliv) < float64(evalPacing)*expWireSurv*0.88 && flatDeliv)

	// Detect a sudden 0% -> >=2% zero-queue loss jump at high rate (Startup or Drain/ProbeBW
	// where 2ms GSO bursts >= 20-50KB exceed a 32-64KB ISP policer token bucket even below the
	// sustained policer rate): do NOT poison physLossEst, and engage micro-pacing to verify!
	// Gate on notAppLimited + high wire rate (>=80 Mbps BW or >=200 Mbps pacing) so low-rate
	// or app-limited physical-loss flows (e.g. 4 Mbps UDP) are never muted.
	suddenStartupPolicerClip := !s.inPolicer && notAppLimited && queueMs < targetQ && s.physLossEst < 0.005 &&
		prevLoss < 0.01 && roundLoss >= 0.02 && s.roundLost >= 3 &&
		((s.state == StateStartup && s.roundCount >= 2 && (s.maxBWBps >= 10_000_000 || evalPacing >= 25_000_000)) ||
			(s.state != StateStartup && s.maxBWBps >= 20_000_000 && roundLoss >= 0.03))

	// Update baseline physical loss estimate ONLY when queue is genuinely uncongested
	// (low queue in Startup/ProbeUp, steady Cruise with >=1 full 1.0x round of persistent
	// non-policer physical loss, or genuinely draining >=1 full <0.90x round with non-high queue)
	// — NEVER let leftover Startup/ProbeUp FIFO overflow flights poison physLossEst!
	drainingCleanFlight := s.pacingGain < 0.90 && queueMs < highQ &&
		!(s.state == StateDrain && s.drainRounds == 0) &&
		!(s.state == StateProbeBW && s.subState == subDown && s.downRounds == 0)
	cruisePhysSample := s.state == StateProbeBW && s.subState == subCruise && s.cruiseRounds >= 1 &&
		queueMs < targetQ && s.policerStrikes == 0 && s.policerSmoothRounds == 0 &&
		roundLoss < 0.35 && (s.physLossEst >= 0.03 || prevLoss >= 0.08)
	uncongestedSample := !policerHit && !policerBurstDrop && !suddenStartupPolicerClip &&
		!policerCoolingDown && !s.inPolicer && s.policerSmoothRounds == 0 &&
		(drainingCleanFlight ||
			(queueMs < targetQ && (startupGrowing || probeUpGrowing || s.state == StateStartup)) ||
			cruisePhysSample)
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
	excessLoss := max(0.0, roundLoss-s.physLossEst)
	congLossThresh := max(0.03, 0.03+s.physLossEst)
	overdriveExcessThresh := max(0.03, 0.03+0.5*s.physLossEst)
	overdrivingLoss := curPacing > 0 && deliv > 0 && float64(deliv) < float64(curPacing)*max(1.0-s.physLossEst, 0.55)*0.85
	congTailDrop := !probeUpGrowing && queueMs >= targetQ && s.roundLost >= 3 && roundLoss >= 0.03 &&
		(excessLoss >= congLossThresh || (overdrivingLoss && excessLoss >= overdriveExcessThresh))
	// Cell (High Queue + Low Loss): Pure bufferbloat.
	pureBloat := queueMs >= targetQ && excessLoss < 0.02
	// Cell (Low Queue + Loss + Growing Delivery): Non-congestive physical loss -> CC holds steady, FEC absorbs!

	burstPolicerConfirmed := false
	if suddenStartupPolicerClip {
		s.burstPolicerHits++
		s.unsmoothedCleanRounds = 0
		if s.state != StateStartup {
			s.policerSmoothRounds = max(s.policerSmoothRounds, 8)
			if s.state == StateProbeBW && s.burstPolicerHits >= 2 {
				// Turning micro-pacing off after an earlier burst clip reproduced the zero-queue
				// burst drop in ProbeBW: confirm shallow token-bucket policer permanently instead
				// of oscillating 2ms bursts <-> 4 smooth rounds and poisoning FEC!
				burstPolicerConfirmed = true
			}
		} else {
			s.policerSmoothRounds = max(s.policerSmoothRounds, 4)
		}
	} else if policerHit || policerBurstDrop {
		// Hold micro-chunk smoothing across >=4 rounds after a shallow-bucket burst drop so
		// Startup ramps smoothly to the true policer rate instead of flip-flopping 2ms bursts.
		s.policerSmoothRounds = max(s.policerSmoothRounds, 4)
		s.unsmoothedCleanRounds = 0
	} else if !s.inPolicer {
		if s.policerSmoothRounds > 0 {
			s.policerSmoothRounds--
		} else if s.roundLost == 0 || queueMs >= highQ {
			s.unsmoothedCleanRounds++
			if s.unsmoothedCleanRounds >= 20 || queueMs >= highQ {
				s.burstPolicerHits = 0
			}
		}
	}

	policerLockPct := func(bw uint64) uint64 {
		// High-rate (>400 Mbps) 1436B QUIC payload sits ~2.9% below L2/L3 policed wire rate;
		// leaving a 5% margin avoids continuous 1-2% kernel timer-jitter edge drops on 1 Gbps
		// policers while still delivering >920 Mbps steady goodput.
		if bw >= 50_000_000 {
			return (bw * 95) / 100
		}
		return (bw * 96) / 100
	}
	wasInPolicer := s.inPolicer
	policerClimbed := false
	if burstPolicerConfirmed {
		s.inPolicer = true
		s.policerCleanProbes = 0
		s.policerStrikes = 0
		baseBW := s.maxBWBps
		if deliv > baseBW {
			baseBW = deliv
		}
		if baseBW > 0 {
			safeLock := policerLockPct(baseBW)
			s.policerLockBW = safeLock
			s.policerPeakBW = max(s.policerPeakBW, baseBW)
		}
	} else if policerHit || policerBurstDrop {
		s.policerStrikes++
		// Confirm Policer on 2 consecutive strikes in Startup/Cruise (including an initial
		// Startup policerBurstDrop crossing followed by a flat policerHit), or 1 strike during
		// sampled ProbeBW subUp.
		if s.policerStrikes >= 2 || probeUpPolicer {
			s.inPolicer = true
			s.policerCleanProbes = 0
			if deliv > 0 {
				if wasInPolicer && s.state == StateProbeBW && s.subState == subCruise && !probeUpPolicer && s.policerLockBW > 0 {
					s.policerCutPrevBW = s.policerLockBW
					s.policerCutPrevDeliv = deliv
					s.policerCutPrevLoss = roundLoss
				}
				s.policerLockBW = max(policerLockPct(deliv), (s.maxBWBps*85)/100)
				s.policerPeakBW = max(s.policerPeakBW, max(deliv, s.maxBWBps))
			}
		}
	} else {
		s.policerStrikes = 0
		// Keep tight policer pacing while climbing up toward the true policer rate; only climb
		// when excess loss stays low (<2% on clean policers, or within 2-sigma binomial tolerance
		// on physical-loss links) and leave a genuine 4-5% safety margin for IP/UDP headers + timer
		// jitter so Cruise never skims drops off the top of the token bucket. Only exit policer
		// mode after sustained clean climbs far above policerPeakBW (or a real buffer forms).
		climbExcessThresh := 0.02
		if s.policerPhysLoss && s.physLossEst > 0 {
			climbExcessThresh = max(0.02, 0.02+0.25*s.physLossEst)
		}
		if s.inPolicer && probeUpSampled &&
			excessLoss < climbExcessThresh && s.policerLockBW > 0 {
			oldLock := s.policerLockBW
			climbThresh := (oldLock * 105) / 100
			effDeliv := deliv
			if s.policerPhysLoss && s.physLossEst > 0 {
				// On a policed (or falsely locked) link with physical loss, delivery scales by
				// (1 - physLossEst); compare post-loss delivery against expected survival so
				// high physical loss cannot mathematically trap policerLockBW forever.
				surv := max(1.0-s.physLossEst, 0.55)
				climbThresh = uint64(float64(oldLock) * surv * 1.05)
				effDeliv = s.clampRate(uint64(float64(deliv) / surv))
			}
			if deliv >= climbThresh {
				newLock := policerLockPct(effDeliv)
				if newLock > oldLock {
					s.policerLockBW = newLock
					policerClimbed = true
				}
				abovePeak := s.policerPeakBW == 0 || effDeliv >= (s.policerPeakBW*135)/100
				if effDeliv >= (oldLock*108)/100 && abovePeak {
					s.policerCleanProbes++
					if s.policerCleanProbes >= 4 {
						s.inPolicer = false
						s.policerLockBW = 0
						s.policerPeakBW = 0
						s.policerCleanProbes = 0
						s.policerSmoothRounds = 0
						s.burstPolicerHits = 0
						s.policerPhysLoss = false
						s.policerCruiseLossRounds = 0
						s.policerCruiseCleanRounds = 0
					}
				} else {
					s.policerCleanProbes = 0
				}
			}
		}
	}
	if !s.inPolicer {
		s.policerPhysLoss = false
		s.policerCruiseLossRounds = 0
		s.policerCruiseCleanRounds = 0
	} else if s.state == StateProbeBW && s.subState == subCruise && !policerCoolingDown && !policerHit && !burstPolicerConfirmed {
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
	// Suppress FEC on active congestion/policer drops, 0%-baseline policer burst verification,
	// and clean policer Cruise jitter, while exposing persistent physical loss during locked
	// policer Cruise so FEC protects it!
	policerVerifying := s.policerSmoothRounds > 0 && s.physLossEst < 0.005 && queueMs < targetQ && roundLoss >= 0.02 && !persistentHighPhys
	s.lastRoundCongDrop = congTailDrop || policerHit || policerCoolingDown ||
		suddenStartupPolicerClip || policerVerifying || burstPolicerConfirmed ||
		(s.state == StateStartup && policerBurstDrop)
	s.congDropAtm.Store(s.lastRoundCongDrop || (s.inPolicer && !s.policerPhysLoss) ||
		(s.policerSmoothRounds > 0 && s.physLossEst < 0.005))

	// During uncongested ProbeBW Cruise on a persistent physical-loss link, raw post-loss
	// delivery is (1-p)*pacing; without accounting for confirmed non-congestive wire loss,
	// bwRing[10] decays geometrically as (1-p)^k whenever probeAt exceeds 10 rounds.
	// Reconstruct wire-equivalent delivery strictly capped by curPacing so it never inflates
	// above actual send rate and immediately turns off if queue builds or loss ceases.
	if s.state == StateProbeBW && s.subState == subCruise && !s.inPolicer &&
		!policerHit && !policerBurstDrop && !congTailDrop &&
		queueMs < targetQ && notAppLimited && deliv > 0 && curPacing > 0 {
		wireLoss := min(s.physLossEst, roundLoss)
		if wireLoss >= 0.02 && wireLoss < 0.35 {
			compDeliv := min(uint64(float64(deliv)/(1.0-wireLoss)), curPacing)
			if compDeliv > deliv {
				s.recordBWSampleLocked(compDeliv)
			}
		}
	}

	bdp := congestion.ByteCount(float64(s.maxBWBps) * s.pipeRTTLocked(minRTT, srtt).Seconds())

	switch s.state {
	case StateCarefulResume:
		rttBlown := s.resumeMinRTT > 0 && latestRTT > max(s.resumeMinRTT*2, s.resumeMinRTT+60*time.Millisecond)
		if rttBlown || (queueMs >= highQ && roundLoss >= 0.05) || policerHit {
			// Safe Retreat: bottleneck shrank or path changed — immediately drop and Drain.
			// Guard against tiny app-limited packets (e.g. 4KB TLS ServerHello -> 20KB/s deliv)
			// locking the connection at a microscopic rate on transient wakeup jitter.
			if deliv > 0 {
				retreatBW := deliv
				if !notAppLimited {
					retreatBW = min(s.resumeRateBps/2, max(deliv, s.initBps/2))
				}
				s.resetBWToLocked(retreatBW)
			}
			s.inflightHi = max(bdp, 8*congestion.ByteCount(s.mds.Load()))
			s.enterDrainLocked()
			return
		}
		// Do NOT burn Careful Resume on tiny control/TLS/ping packets before real bulk traffic
		// starts: keep bwRing refreshed with resumeRateBps across light rounds so the warm
		// memory never expires after 10 small RTTs!
		mdsNow := max(congestion.ByteCount(s.mds.Load()), congestion.MinInitialPacketSize)
		warmTested := notAppLimited || s.roundAcked >= 16 || inFlight >= min(bdp/2, (s.initCwndPkts()*mdsNow)/2)
		if !warmTested {
			idx := int(s.roundCount % bwWindowRounds)
			s.bwRing[idx] = bwSample{round: s.roundCount, bps: s.resumeRateBps}
			s.maxBWBps = max(s.maxBWBps, s.resumeRateBps)
			s.measuredBWBps = max(s.measuredBWBps, s.resumeRateBps)
			return
		}
		s.resumeRounds++
		if s.resumeRounds >= 2 || (s.resumeRounds >= 1 && queueMs < targetQ && excessLoss < 0.03) {
			// Validated warm path: transition seamlessly to Startup (or ProbeBW if already near cap).
			if s.maxWireBps > 0 && s.maxBWBps >= (s.maxWireBps*90)/100 {
				s.enterProbeBWLocked(now)
			} else {
				s.state = StateStartup
				s.pacingGain = s.startupPacingGain()
				s.cwndGain = 2.0
				s.fullBW = s.maxBWBps
				s.fullBWRounds = 0
				s.trainActive = false
				s.advanceFlightLocked()
			}
		}

	case StateStartup:
		if s.inPolicer && (s.fullBWRounds >= 1 || flatDeliv || (policerBurstDrop && roundLoss >= 0.35)) && deliv > 0 {
			// During 2.77x Startup with 2.0x CWND, a drop-on-arrival policer suffers CWND idle gaps
			// that depress measured delivery below the true policer rate. Exit Startup once policer
			// is confirmed and delivery stops scaling, lock cleanly slightly below observed peak, and
			// wait 3 cooldown rounds before evaluating Cruise drops or probing higher under tight pacing.
			// Cap maxBWBps by 1.25*deliv when locking so an unpoliced token-bucket burst
			// sample (e.g. 45M on a 20M policer) cannot lock Cruise 2x above the policer rate.
			lockRef := max(deliv, min(s.maxBWBps, (deliv*125)/100))
			safeLock := policerLockPct(lockRef)
			s.policerPeakBW = max(s.policerPeakBW, lockRef)
			s.resetBWToLocked(safeLock)
			s.policerLockBW = safeLock
			s.policerLockPN = s.lastSentPN
			s.policerCooldownRounds = 3
			s.policerStrikes = 0
			newBDP := congestion.ByteCount(float64(s.maxBWBps) * s.pipeRTTLocked(minRTT, srtt).Seconds())
			s.inflightHi = max((newBDP*15)/10, 8*congestion.ByteCount(s.mds.Load()))
			s.enterProbeBWLocked(now)
			s.probeAt = now.Add(clampDur(minRTT*10, 300*time.Millisecond, 700*time.Millisecond))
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
		if s.roundCount >= 2 && (startupQGrowth >= highQ || (queueMs >= highQ && excessLoss >= 0.10)) &&
			excessLoss >= 0.02 && (!startupGrowing || excessLoss >= 0.10) {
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
		if s.measuredBWBps > 0 && s.maxBWBps >= uint64(float64(s.fullBW)*1.25) {
			s.fullBW = s.maxBWBps
			s.fullBWRounds = 0
		} else if notAppLimited && s.lastRoundDeliv > 0 && s.measuredBWBps > 0 {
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
		// Allow skipping at most 1 consecutive blackout when queue & RTT are already sitting
		// squarely at minRTT, while guaranteeing a real drain runs at least every 20s to catch
		// late-joiner standing queues, OWD 15s baseline drift, and downward route RTT shifts.
		if !s.minRTTStamp.IsZero() && now.Sub(s.minRTTStamp) >= probeRTTInterval && inFlight > 4*congestion.ByteCount(s.mds.Load()) {
			rttSlack := clampDur(minRTT/20, 3*time.Millisecond, 8*time.Millisecond)
			if s.probeRTTSkips < 1 && queueMs <= 2 && latestRTT > 0 && latestRTT <= minRTT+rttSlack && (srtt <= 0 || srtt <= minRTT+rttSlack*2) {
				s.minRTTStamp = now
				s.probeRTTSkips++
			} else {
				s.enterProbeRTTLocked(now, minRTT)
				return
			}
		}
		if burstPolicerConfirmed && s.inPolicer && s.policerLockBW > 0 {
			s.resetBWToLocked(s.policerLockBW)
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
			s.probeAt = now.Add(clampDur(minRTT*10, 300*time.Millisecond, 700*time.Millisecond))
			return
		}
		if policerHit && s.inPolicer && deliv > 0 && (probeUpPolicer || s.policerStrikes >= 3) {
			var safeLock uint64
			if probeUpPolicer && deliv >= (s.maxBWBps*85)/100 {
				// Lock cleanly below observed policed delivery so we stop hammering the token bucket.
				safeLock = max(policerLockPct(deliv), (s.maxBWBps*88)/100)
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
			} else if !now.Before(s.probeAt) && (s.maxWireBps == 0 || s.maxBWBps < s.maxWireBps) &&
				(queueMs < highQ || (s.bloatTrimRounds >= 2 && s.cruiseRounds >= 2)) {
				// Always allow scheduled ProbeBW_UP when not overdriving (after giving solo
				// bufferbloat 2 bloatTrim rounds + 2 full 1.0x Cruise rounds so overestimated
				// maxBWBps triggers overDriving first, while permanent competing CUBIC queues
				// delivering >=88% at 1.0x proceed cleanly to ProbeBW_UP).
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
				if s.policerPhysLoss {
					s.pacingGain = 1.20
				} else {
					s.pacingGain = 1.12
				}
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
			// If probing started from an empty queue (< targetQ) yet forward queue ALREADY crossed
			// highQ on round 1 without delivery growing (typical on full-duplex when already at/above
			// bottleneck), exit immediately instead of pumping a 2nd full 1.25x RTT into the buffer.
			earlyEmptyQueueHit := s.upRounds >= 1 && s.probeStartQueueMs < targetQ && queueMs >= highQ && !probeUpGrowing
			severeStepDown := queueMs >= highQ*2 && notAppLimited && deliv > 0 && deliv < (s.maxBWBps*70)/100
			if congTailDrop || severeStepDown || earlyEmptyQueueHit || (s.upRounds >= 2 && queueGrew && !probeUpGrowing) {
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
				s.probeFlatStreak = min(s.probeFlatStreak+1, 4)
				s.subState = subDown
				s.downRounds = 0
				s.pacingGain = probeDownGain
			} else if !s.inPolicer && !wasInPolicer && s.policerSmoothRounds == 0 && !policerHit && !policerBurstDrop &&
				excessLoss < 0.02 && roundLoss <= max(s.physLossEst*1.35+0.015, 0.02) && queueMs < targetQ && !congTailDrop &&
				s.pipeRTTLocked(minRTT, srtt) <= (minRTT*3)/2 &&
				s.fullBW > 0 &&
				((s.upRounds >= 2 && s.maxBWBps >= uint64(float64(s.fullBW)*1.18)) ||
					(s.upRounds >= 1 && s.maxBWBps < s.initBps && deliv >= uint64(float64(s.fullBW)*1.15))) &&
				(s.maxWireBps == 0 || s.maxBWBps < (s.maxWireBps*92)/100) {
				// Cleanly absorbed ProbeBW_UP with empty queue and zero excess congestion loss:
				// re-enter exponential Startup to claim freed / stepped-up bandwidth in 2-3 RTTs
				// instead of crawling +25% per second (tolerate normal physical loss absorbed by FEC).
				s.state = StateStartup
				s.subState = subCruise
				s.pacingGain = s.startupPacingGain()
				s.cwndGain = 2.0
				s.fullBW = s.maxBWBps
				s.fullBWRounds = 0
				s.probeFlatStreak = 0
				s.startupBaseQ = queueMs
				s.inflightHi = 0
				s.trainActive = false
				s.advanceFlightLocked()
				return
			} else if s.upRounds >= 2 && (s.maxBWBps < uint64(float64(s.fullBW)*minGrowth) || s.upRounds >= 6) {
				// upRounds == 1 completes ACKs for packets sent during subRefill (1.0x);
				// wait for upRounds >= 2 so packets actually paced at probeUpGain are sampled.
				grewEnough := s.maxBWBps >= uint64(float64(s.fullBW)*minGrowth)
				if grewEnough {
					s.probeFlatStreak = 0
				} else {
					s.probeFlatStreak = min(s.probeFlatStreak+1, 4)
				}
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
						if s.roundLost == 0 || s.policerPhysLoss {
							s.probeAt = now.Add(clampDur(minRTT*6, 150*time.Millisecond, 400*time.Millisecond))
						} else {
							s.probeAt = now.Add(clampDur(minRTT*10, 350*time.Millisecond, 800*time.Millisecond))
						}
					} else if s.policerPhysLoss {
						s.probeAt = now.Add(clampDur(minRTT*10, 600*time.Millisecond, 1200*time.Millisecond))
					} else {
						s.probeAt = now.Add(clampDur(minRTT*30, 2000*time.Millisecond, 4000*time.Millisecond))
					}
				} else {
					s.subState = subDown
					s.downRounds = 0
					s.pacingGain = probeDownGain
				}
			} else if s.upRounds >= 2 && s.maxBWBps >= uint64(float64(s.fullBW)*minGrowth) {
				s.probeFlatStreak = 0
			}
			if s.upRounds >= 2 {
				s.fullBW = s.maxBWBps
			}
		case subDown:
			s.downRounds++
			queueNotDraining := queueMs+8 >= prevQueueMs
			overdrivingDown := s.downRounds >= 2 && queueMs >= highQ && notAppLimited && deliv > 0 &&
				(deliv < (expectedBW*70)/100 ||
					(queueMs >= highQ*2 && queueNotDraining && deliv < (s.maxBWBps*82)/100 && curPacing > 0 && deliv < (curPacing*95)/100))
			if overdrivingDown {
				// Still overdriving a shrunken/overestimated bottleneck during subDown: track observed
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
				s.probeAt = now.Add(s.nextProbeIntervalLocked(minRTT))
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
	s.trainActive = false
	s.round1HoldInitPace = false
	s.reStartupFloorBps = 0
	s.startupRevQStreak = 0
	s.startupRevQ = 0
}

func (s *Sender) nextProbeIntervalLocked(minRTT time.Duration) time.Duration {
	if minRTT <= 0 {
		minRTT = 100 * time.Millisecond
	}
	if s.probeFlatStreak <= 0 {
		return clampDur(minRTT*6, 450*time.Millisecond, 800*time.Millisecond)
	}
	if s.probeFlatStreak == 1 {
		return clampDur(minRTT*10, 650*time.Millisecond, 1100*time.Millisecond)
	}
	return clampDur(minRTT*12, 850*time.Millisecond, 1400*time.Millisecond)
}

func (s *Sender) enterProbeBWLocked(now monotime.Time) {
	s.state = StateProbeBW
	s.subState = subCruise
	s.cruiseRounds = 0
	s.bloatTrimRounds = 0
	s.probeFlatStreak = 0
	s.pacingGain = 1.0
	s.trainActive = false
	s.round1HoldInitPace = false
	s.reStartupFloorBps = 0
	if s.lastFullFlightAt.IsZero() {
		s.lastFullFlightAt = now
	}
	if s.priority == PriorityBandwidth {
		s.cwndGain = 2.25
	} else {
		s.cwndGain = 2.0
	}
	rtt := s.minRTT
	if rtt <= 0 {
		rtt = 100 * time.Millisecond
	}
	s.probeAt = now.Add(clampDur(rtt*6, 450*time.Millisecond, 800*time.Millisecond))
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
	s.probeRTTSkips = 0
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
