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

	startupGain       = 2.77 // 2 / ln(2) theoretical fastest non-oscillating growth
	drainGain         = 0.65
	probeUpGain       = 1.25
	probeDownGain     = 0.75
	bloatTrimGain     = 0.85
	probeRTTInterval  = 10 * time.Second
	probeRTTMinDur    = 80 * time.Millisecond
	probeRTTMaxDur    = 150 * time.Millisecond
	bwWindowRounds    = 10
	pktRingMask       = 2047 // 2048-slot power-of-two in-flight delivery tracker
	owdUnavailableVal = uint32(0xFFFFFFFF)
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
	State       string
	PacingBps   uint64
	MaxBWBps    uint64
	SafeBps     uint64
	MinRTT      time.Duration
	QueueMs     uint32
	InPolicer   bool
	InCongDrop  bool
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

	rttPtr      atomic.Pointer[rttHolder]
	mds         atomic.Int64
	pacingBps   atomic.Uint64
	safeBpsAtom atomic.Uint64
	stateAtom   atomic.Uint32
	congDropAtm atomic.Bool
	owdMsAtom   atomic.Uint32
	owdAtNs     atomic.Int64
	pacer       *common.Pacer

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
	sentRing       [pktRingMask + 1]sentMeta

	// Bandwidth & RTT filters.
	bwRing      [bwWindowRounds]bwSample
	maxBWBps    uint64
	safeBWBps   uint64
	minRTT      time.Duration
	minRTTStamp monotime.Time

	// Startup / ProbeBW / ProbeRTT bookkeeping.
	fullBW           uint64
	fullBWRounds     int
	inflightHi       congestion.ByteCount
	probeAt          monotime.Time
	probeRTTExitAt   monotime.Time
	roundAcked         int
	roundLost          int
	roundNotAppLimited bool
	roundCongStrikes   int
	policerStrikes     int
	policerLockBW      uint64
	policerLockPN      congestion.PacketNumber
	upRounds           int
	inPolicer          bool
	lastRoundDeliv     uint64
	prevRoundDeliv     uint64
	lastQueueMs        uint32
	pacingGain       float64
	cwndGain         float64
	bwUpdateFn       func(safeBps uint64, minRTT time.Duration)
}

type rttHolder struct {
	p       congestion.RTTStatsProvider
	hasMeas interface{ HasMeasurement() bool }
}

var _ congestion.CongestionControlEx = (*Sender)(nil)

// Config configures a BBRv3-QFast congestion controller.
type Config struct {
	IsServer     bool
	Priority     Priority
	MaxWireBps   uint64 // optional cap (0 = unlimited)
	SeedSafeBps  uint64 // optional Careful Resume safe wire rate
	SeedMinRTT   time.Duration
	OnSafeBW     func(safeBps uint64, minRTT time.Duration)
}

func NewSender(cfg Config) *Sender {
	if cfg.MaxWireBps > 0 {
		cfg.MaxWireBps = min(max(cfg.MaxWireBps, minWireBps), maxSafeWireBps)
	}
	s := &Sender{
		isServer:   cfg.IsServer,
		priority:   cfg.Priority,
		maxWireBps:    cfg.MaxWireBps,
		lastSentPN:    -1,
		roundEndPN:    -1,
		policerLockPN: -1,
		bwUpdateFn:    cfg.OnSafeBW,
	}
	s.mds.Store(int64(congestion.InitialPacketSize))
	s.owdMsAtom.Store(owdUnavailableVal)

	initBps := s.initStartupWireBps()
	if cfg.SeedSafeBps > 0 && cfg.SeedMinRTT > 0 {
		// RFC 9000 Careful Resume: start safely at 0.5x remembered safe bandwidth.
		resumeBps := s.clampRate(max(cfg.SeedSafeBps/2, initBps))
		s.state = StateCarefulResume
		s.resumeRateBps = resumeBps
		s.resumeMinRTT = cfg.SeedMinRTT
		s.maxBWBps = resumeBps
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
	s.pacer.SetMinPacingDelay(500 * time.Microsecond)
	s.pacer.SetBurstDuration(2*time.Millisecond, false)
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
}

// InCongestionTailDrop reports whether the 2x2 classifier currently detects congestive tail drops
// (high queue + loss) so FEC ignores excess congestion loss without stripping physical loss floor.
func (s *Sender) InCongestionTailDrop() bool { return s.congDropAtm.Load() }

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
func (s *Sender) CanSend(inFlight congestion.ByteCount) bool { return inFlight <= s.GetCongestionWindow() }
func (s *Sender) InSlowStart() bool {
	st := State(s.stateAtom.Load())
	return st == StateStartup || st == StateCarefulResume
}
func (s *Sender) InRecovery() bool              { return false }
func (s *Sender) MaybeExitSlowStart()           {}
func (s *Sender) OnRetransmissionTimeout(bool)  {}
func (s *Sender) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime.Time) {
}
func (s *Sender) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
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
	// Detect application-limited sending when in-flight is well below CWND.
	if bytesInFlight < s.getCwndLocked()/2 {
		s.appLimitedEnd = pn
	}
	s.sentRing[uint64(pn)&pktRingMask] = sentMeta{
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
	cwnd := congestion.ByteCount(float64(s.maxBWBps) * rtt.Seconds() * gain)
	if s.inflightHi > 0 && s.state != StateStartup && s.state != StateCarefulResume {
		cwnd = min(cwnd, s.inflightHi)
	}
	if s.state == StateStartup {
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

func (s *Sender) currentQueueMsLocked(latestRTT, minRTT time.Duration) uint32 {
	if owd := s.owdMsAtom.Load(); owd != owdUnavailableVal {
		if ts := s.owdAtNs.Load(); ts > 0 && time.Now().UnixNano()-ts < int64(5*time.Second) {
			return owd
		}
	}
	if latestRTT > minRTT && minRTT > 0 {
		return uint32(min((latestRTT-minRTT)/time.Millisecond, 60000))
	}
	return 0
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

	// 1. Update minRTT & ProbeRTT timestamp.
	if hasRTT && rttMin > 0 {
		if s.minRTT == 0 || rttMin <= s.minRTT || eventTime.Sub(s.minRTTStamp) >= probeRTTInterval {
			if s.minRTT == 0 || rttMin <= s.minRTT {
				s.minRTT = rttMin
				s.minRTTStamp = eventTime
			}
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
	var maxAckedPN congestion.PacketNumber = -1
	var bestSampleBps uint64
	var latestAckedSent monotime.Time
	sampleAppLimited := true
	for _, a := range acked {
		s.deliveredBytes += uint64(a.BytesAcked)
		if a.PacketNumber > maxAckedPN {
			maxAckedPN = a.PacketNumber
		}
		meta := &s.sentRing[uint64(a.PacketNumber)&pktRingMask]
		if !meta.valid || meta.pn != a.PacketNumber {
			continue
		}
		sendDt := meta.sentTime.Sub(meta.firstSentTime)
		ackDt := eventTime.Sub(meta.deliveredAt)
		dt := max(sendDt, ackDt)
		if dt >= 5*time.Millisecond && s.deliveredBytes > meta.delivered {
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

	queueMs := s.currentQueueMsLocked(latestRTT, effMinRTT)
	s.lastQueueMs = queueMs
	targetQ, highQ := s.queueThresholdsLocked(effMinRTT)

	if roundEnded && (s.roundAcked+s.roundLost) > 0 {
		roundLoss := float64(s.roundLost) / float64(s.roundAcked+s.roundLost)
		notAppLim := s.roundNotAppLimited || priorInFlight >= s.getCwndLocked()/2
		s.stepRoundLocked(eventTime, maxAckedPN, priorInFlight, effMinRTT, latestRTT, queueMs, targetQ, highQ, roundLoss, notAppLim)
		s.roundAcked, s.roundLost, s.roundNotAppLimited = 0, 0, false
	} else if s.state == StateProbeRTT && !s.probeRTTExitAt.IsZero() && !eventTime.Before(s.probeRTTExitAt) {
		s.exitProbeRTTLocked(eventTime)
	}

	// Update pacing rate & pacer burst tightness.
	// 2ms burst duration is the exact mathematical minimum where max(bw*2ms, 2*MDS)
	// never clips residual (< MDS) + 1ms wakeup tokens at any rate (including 10-25 Mbps)
	// while remaining ~5x below a 28 KiB shallow Policer bucket.
	rate := s.clampRate(uint64(float64(s.maxBWBps) * s.pacingGain))
	s.pacingBps.Store(rate)
	s.pacer.SetBurstDuration(2*time.Millisecond, s.inPolicer)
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
		if s.roundCount == 0 {
			// During partial round 0 (initial flight still draining), never cliff-drop
			// initial pacing guess on the first 1-2 packet ACK.
			s.maxBWBps = max(s.maxBWBps, clamped)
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
}

// stepRoundLocked implements the clean 2x2 loss/queue classifier and BBRv3 transitions.
func (s *Sender) stepRoundLocked(
	now monotime.Time,
	maxAckedPN congestion.PacketNumber,
	inFlight congestion.ByteCount,
	minRTT, latestRTT time.Duration,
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

	// --- 2x2 Classifier ---
	// Cell (High Queue + Loss): Congestive tail drop.
	// Require >=3 lost packets and >=3% loss while queued so 1-2 packet random physical bursts
	// cannot unfairly trigger congestive backoff on smaller flows sharing a bottleneck.
	congTailDrop := queueMs >= targetQ && s.roundLost >= 3 && roundLoss >= 0.03
	// Cell (Low Queue + High Loss + Flat Non-App-Limited Delivery): Shallow token-bucket Policer.
	// Never classify app-limited low-rate traffic (e.g. UDP probes/gaming), growing Startup ramps,
	// or leftover pre-cut in-flight losses (before policerLockPN drains) as a new Policer event.
	policerCoolingDown := s.policerLockPN >= 0 && maxAckedPN < s.policerLockPN
	flatDeliv := prevDeliv > 0 && float64(deliv) < float64(prevDeliv)*1.15
	probeUpSampled := s.state == StateProbeBW && s.subState == subUp && s.upRounds >= 1
	probeUpPolicer := !policerCoolingDown && probeUpSampled && notAppLimited &&
		queueMs < targetQ && roundLoss >= 0.12 && deliv > 0 && curPacing > 0 && float64(deliv) < float64(curPacing)*0.86
	policerHit := probeUpPolicer || (!policerCoolingDown && notAppLimited && queueMs < targetQ && roundLoss >= 0.08 &&
		deliv > 0 && curPacing > 0 && float64(deliv) < float64(curPacing)*0.88 && flatDeliv)
	// Cell (High Queue + Low Loss): Pure bufferbloat.
	pureBloat := queueMs >= targetQ && roundLoss < 0.02
	// Cell (Low Queue + Loss + Growing Delivery): Non-congestive physical loss -> CC holds steady, FEC absorbs!

	if policerHit {
		s.policerStrikes++
		// Confirm Policer on 2 consecutive flat strikes in Startup/Cruise, or 1 strike during sampled ProbeBW subUp.
		if s.policerStrikes >= 2 || probeUpPolicer {
			s.inPolicer = true
			if deliv > 0 {
				s.policerLockBW = max(deliv, (s.maxBWBps*85)/100)
			}
		}
	} else {
		s.policerStrikes = 0
		// Only exit policer lock when a sampled probe genuinely delivers >=10% above the locked rate with low loss.
		if s.inPolicer && probeUpSampled &&
			roundLoss < 0.05 && s.policerLockBW > 0 && deliv >= (s.policerLockBW*110)/100 {
			s.inPolicer = false
			s.policerLockBW = 0
		}
	}
	s.congDropAtm.Store(congTailDrop || s.inPolicer)

	bdp := congestion.ByteCount(float64(s.maxBWBps) * minRTT.Seconds())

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
			// that depress measured delivery to ~72% of the true policer rate. Exit Startup immediately
			// to stop overdriving, hold peak observed BW without cutting it further, and schedule a
			// prompt ProbeBW_UP (1.20x < cwndGain) to calibrate the true policer ceiling cleanly.
			safeLock := max(deliv, s.maxBWBps)
			s.resetBWToLocked(safeLock)
			s.policerLockBW = safeLock
			s.policerLockPN = s.lastSentPN
			s.policerStrikes = 0
			s.inflightHi = max(bdp, 8*congestion.ByteCount(s.mds.Load()))
			s.enterProbeBWLocked(now)
			s.probeAt = now.Add(clampDur(minRTT*2, 150*time.Millisecond, 300*time.Millisecond))
			return
		}
		if queueMs >= highQ && roundLoss >= 0.02 {
			// Immediately exit Startup on high-queue congestive tail drop instead of dumping
			// another full 2.77x RTT burst into an already-overflowing FIFO router buffer.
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
		// Per BBRv3 spec, always drain inFlight down to 1*BDP (never short-circuit on queueMs==0,
		// which can be masked by an inflated minRTT when a flow joins a standing FIFO queue).
		if inFlight <= bdp {
			s.enterProbeBWLocked(now)
		}

	case StateProbeBW:
		// Periodic 10s ProbeRTT baseline refresh (synchronizes minRTT + OWD baseline).
		if !s.minRTTStamp.IsZero() && now.Sub(s.minRTTStamp) >= probeRTTInterval && inFlight > 4*congestion.ByteCount(s.mds.Load()) {
			s.enterProbeRTTLocked(now, minRTT)
			return
		}
		if policerHit && s.inPolicer && deliv > 0 && (probeUpPolicer || s.policerStrikes >= 2) {
			var safeLock uint64
			if probeUpPolicer && deliv >= (s.maxBWBps*85)/100 {
				// Probing above cruise hit the policer ceiling: hold 96% of peak delivery
				// without double-ratcheting below the policer limit.
				safeLock = (max(deliv, s.maxBWBps) * 96) / 100
			} else {
				// Cruise itself hit sustained policer drops (policer shrank): track observed delivery.
				safeLock = (deliv * 96) / 100
			}
			s.resetBWToLocked(safeLock)
			s.policerLockBW = safeLock
			s.policerLockPN = s.lastSentPN
			s.policerStrikes = 0
			s.inflightHi = max(bdp, (bdp*12)/10)
			s.subState = subCruise
			s.pacingGain = 1.0
			s.probeAt = now.Add(clampDur(minRTT*8, 500*time.Millisecond, 1000*time.Millisecond))
			return
		}
		switch s.subState {
		case subCruise:
			if congTailDrop {
				if inFlight > 0 {
					s.inflightHi = max(bdp, (inFlight*85)/100)
				}
				targetBW := (s.maxBWBps * 90) / 100
				if deliv > 0 && deliv < s.maxBWBps {
					targetBW = min(targetBW, (s.maxBWBps+deliv)/2)
				}
				s.resetBWToLocked(targetBW)
				s.subState = subDown
				s.pacingGain = probeDownGain
				s.probeAt = now.Add(clampDur(minRTT*6, 350*time.Millisecond, 900*time.Millisecond))
			} else if !now.Before(s.probeAt) && (s.maxWireBps == 0 || s.maxBWBps < s.maxWireBps) {
				// Always allow scheduled ProbeBW_UP even when a sibling flow holds mild queue,
				// so smaller flows converge cleanly to fair share (BBRv3 multi-flow fairness).
				s.subState = subRefill
				s.inflightHi = 0
				s.fullBW = s.maxBWBps
			} else if queueMs >= highQ {
				// Standing high queue in Cruise (e.g. a sibling flow joined the bottleneck):
				// drain promptly and shed stale pre-contention peak BW for fast fairness convergence.
				if inFlight > 0 {
					s.inflightHi = max(bdp, (inFlight*88)/100)
				}
				if deliv > 0 && deliv < s.maxBWBps {
					s.resetBWToLocked((s.maxBWBps*2 + deliv) / 3)
				}
				s.subState = subDown
				s.pacingGain = probeDownGain
			} else if pureBloat {
				s.pacingGain = bloatTrimGain
			} else {
				s.pacingGain = 1.0
			}
		case subRefill:
			s.subState = subUp
			s.upRounds = 0
			if s.inPolicer {
				s.pacingGain = 1.20
			} else {
				s.pacingGain = probeUpGain
			}
		case subUp:
			s.upRounds++
			minGrowth := 1.10
			if s.inPolicer {
				minGrowth = 1.05
			}
			if congTailDrop || (s.upRounds >= 2 && queueMs >= highQ) {
				if inFlight > 0 {
					s.inflightHi = max(bdp, (inFlight*85)/100)
				}
				targetBW := s.maxBWBps
				if congTailDrop {
					targetBW = (s.maxBWBps * 90) / 100
				}
				if deliv > 0 && deliv < s.maxBWBps {
					targetBW = min(targetBW, (s.maxBWBps+deliv)/2)
				}
				if targetBW < s.maxBWBps {
					s.resetBWToLocked(targetBW)
				}
				s.subState = subDown
				s.pacingGain = probeDownGain
			} else if s.upRounds >= 2 && s.maxBWBps < uint64(float64(s.fullBW)*minGrowth) {
				// upRounds == 1 completes ACKs for packets sent during subRefill (1.0x);
				// wait for upRounds >= 2 so packets actually paced at probeUpGain are sampled.
				s.subState = subDown
				s.pacingGain = probeDownGain
			}
			if s.upRounds >= 2 {
				s.fullBW = s.maxBWBps
			}
		case subDown:
			if inFlight <= bdp {
				s.subState = subCruise
				s.pacingGain = 1.0
				s.probeAt = now.Add(clampDur(minRTT*6, 350*time.Millisecond, 1200*time.Millisecond))
			}
		}

	case StateProbeRTT:
		if !s.probeRTTExitAt.IsZero() && !now.Before(s.probeRTTExitAt) {
			s.exitProbeRTTLocked(now)
		}
	}
}

func (s *Sender) enterDrainLocked() {
	s.state = StateDrain
	s.pacingGain = drainGain
	s.cwndGain = 2.0
}

func (s *Sender) enterProbeBWLocked(now monotime.Time) {
	s.state = StateProbeBW
	s.subState = subCruise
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
	dur := clampDur(minRTT, probeRTTMinDur, probeRTTMaxDur)
	s.probeRTTExitAt = now.Add(dur)
}

func (s *Sender) exitProbeRTTLocked(now monotime.Time) {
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
