package bbrv3

import (
	"container/heap"
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
)

// simRTTStats implements RFC 6298 / QUIC RTT estimation cleanly in virtual time.
type simRTTStats struct {
	minRTT    time.Duration
	latestRTT time.Duration
	srtt      time.Duration
	rttvar    time.Duration
}

func (r *simRTTStats) MinRTT() time.Duration        { return r.minRTT }
func (r *simRTTStats) LatestRTT() time.Duration     { return r.latestRTT }
func (r *simRTTStats) SmoothedRTT() time.Duration   { return r.srtt }
func (r *simRTTStats) MeanDeviation() time.Duration { return r.rttvar }
func (r *simRTTStats) MaxAckDelay() time.Duration   { return 25 * time.Millisecond }
func (r *simRTTStats) PTO(bool) time.Duration {
	return r.srtt + max(4*r.rttvar, time.Millisecond) + 25*time.Millisecond
}
func (r *simRTTStats) SetMaxAckDelay(time.Duration) {}
func (r *simRTTStats) SetInitialRTT(time.Duration)  {}
func (r *simRTTStats) HasMeasurement() bool         { return r.srtt > 0 }
func (r *simRTTStats) UpdateRTT(latest, _ time.Duration) {
	if latest <= 0 {
		return
	}
	r.latestRTT = latest
	if r.minRTT == 0 || latest < r.minRTT {
		r.minRTT = latest
	}
	if r.srtt == 0 {
		r.srtt = latest
		r.rttvar = latest / 2
		return
	}
	diff := r.srtt - latest
	if diff < 0 {
		diff = -diff
	}
	r.rttvar = (3*r.rttvar + diff) / 4
	r.srtt = (7*r.srtt + latest) / 8
}

// simFECModel models QFAST V2's sliding-window FEC redundancy response to non-congestive wire loss.
type simFECModel struct {
	prio       Priority
	ewmaLoss   float64
	cleanPkts  int
	inCongDrop bool
}

func (m *simFECModel) onOutcome(acked, lost int, inCongDrop bool) {
	m.inCongDrop = inCongDrop
	tot := acked + lost
	if tot <= 0 {
		return
	}
	if inCongDrop {
		if lost == 0 {
			m.cleanPkts += acked
			if m.cleanPkts >= 384 {
				m.ewmaLoss *= 0.85
			}
		}
		return
	}
	if lost == 0 {
		m.cleanPkts += acked
		if m.cleanPkts >= 768 {
			m.ewmaLoss = 0
			return
		}
	} else {
		m.cleanPkts = 0
	}
	p := float64(lost) / float64(tot)
	a := 0.20
	if p > m.ewmaLoss {
		a = 0.45
	}
	m.ewmaLoss = a*p + (1-a)*m.ewmaLoss
}

func (m *simFECModel) redundancy(sinceIdle uint64) float64 {
	r := 0.0
	if m.ewmaLoss > 0.003 {
		k := 2.2
		rMax := 0.80
		if m.prio == PriorityBandwidth {
			k = 1.2
			rMax = 0.45
		}
		p := min(m.ewmaLoss, 0.50)
		r = min((p/(1.0-p))+k*math.Sqrt(p*(1.0-p)/32.0), rMax)
	}
	if sinceIdle < 16 {
		floor := 0.35
		if m.prio == PriorityBandwidth {
			floor = 0.18
		}
		r = max(r, floor)
	} else if sinceIdle < 64 {
		floor := 0.20
		if m.prio == PriorityBandwidth {
			floor = 0.10
		}
		r = max(r, floor)
	}
	return r
}

// --- Pure Virtual-Clock Discrete-Event Network Simulator (Zero Wall-Clock / CPU Noise) ---

type vEventKind uint8

const (
	evSendTick vEventKind = iota
	evPktArrive
	evAckArrive
	evCubicSend
	evCubicAck
	evBGLoad
	evStepChange
)

type vEvent struct {
	at      monotime.Time
	seq     uint64
	kind    vEventKind
	flowID  int
	pn      congestion.PacketNumber
	size    int
	sentAt  monotime.Time
	qDelay  time.Duration // true forward queuing delay experienced by this packet at bottleneck
	sendUs  uint32
	dropped bool
	isFEC   bool
}

type vEventHeap []vEvent

func (h vEventHeap) Len() int { return len(h) }
func (h vEventHeap) Less(i, j int) bool {
	if h[i].at == h[j].at {
		return h[i].seq < h[j].seq
	}
	return h[i].at.Before(h[j].at)
}
func (h vEventHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *vEventHeap) Push(x any)   { *h = append(*h, x.(vEvent)) }
func (h *vEventHeap) Pop() any     { old := *h; n := len(old); v := old[n-1]; *h = old[:n-1]; return v }

type vLinkCfg struct {
	linkBps        float64       // bottleneck serialization rate in bytes/sec
	queueBytes     int           // FIFO tail-drop buffer bytes
	policerBps     float64       // optional drop-on-arrival token-bucket policer bytes/sec
	policerBurst   float64       // policer token bucket burst bytes
	aqmDropRate    float64       // optional AQM/CoDel/RED random drop rate (even at low queue)
	aqmMinQueueMs  float64       // queue threshold above which AQM drop activates (0 = always)
	oneWayDelay    time.Duration // base one-way propagation delay
	revQueueDelay  time.Duration // optional reverse-path ACK queuing delay
	jitter         time.Duration // uniform random extra delay [0..jitter]
	reorderSpread  time.Duration // optional ECMP/5G HARQ out-of-order spread (with quicpsk-style adaptive reorder threshold)
	physLossRate   float64       // Gilbert-Elliott physical/random loss rate
	physMeanBurst  float64       // Gilbert-Elliott mean consecutive drop burst (>= 1.0)
	cubicFlows     int           // number of competing TCP CUBIC flows sharing the bottleneck!
	bgLoadBps      float64       // optional aggregate competing background flows injected into same FIFO queue
	stepAt         time.Duration // optional mid-run bottleneck/policer step change time
	stepLinkBps    float64       // new bottleneck rate after stepAt
	stepPolicerBps float64       // new policer rate after stepAt
	stormStart     time.Duration // optional transient loss storm start
	stormEnd       time.Duration // optional transient loss storm end
	stormLoss      float64       // optional transient loss storm drop rate
}

type vBottleneck struct {
	cfg           vLinkCfg
	rng           *rand.Rand
	txBusyAt      monotime.Time
	lastDeliverAt monotime.Time
	tokens        float64
	tokAt         monotime.Time
	inBad         bool
}

func newVBottleneck(cfg vLinkCfg, start monotime.Time, seed uint64) *vBottleneck {
	if cfg.physMeanBurst < 1.0 {
		cfg.physMeanBurst = 1.0
	}
	return &vBottleneck{
		cfg:    cfg,
		rng:    rand.New(rand.NewPCG(seed, seed^0x55aa55aa)),
		tokens: cfg.policerBurst,
		tokAt:  start,
	}
}

func (b *vBottleneck) queueBytesAt(now monotime.Time) int {
	if b.cfg.linkBps <= 0 || !b.txBusyAt.After(now) {
		return 0
	}
	return int(b.txBusyAt.Sub(now).Seconds() * b.cfg.linkBps)
}

func (b *vBottleneck) queueDelayAt(now monotime.Time) time.Duration {
	if !b.txBusyAt.After(now) {
		return 0
	}
	return b.txBusyAt.Sub(now)
}

// transmit simulates policer + FIFO queue + AQM + Gilbert-Elliott physical loss + delay.
func (b *vBottleneck) transmit(now monotime.Time, size int) (deliverAt monotime.Time, dropped bool) {
	// 1. Shallow token-bucket policer (zero queueing, instant drop on overflow).
	if b.cfg.policerBps > 0 {
		dt := now.Sub(b.tokAt).Seconds()
		if dt > 0 {
			b.tokens = min(b.cfg.policerBurst, b.tokens+dt*b.cfg.policerBps)
			b.tokAt = now
		}
		if float64(size) > b.tokens {
			return 0, true
		}
		b.tokens -= float64(size)
	}

	// 2. Bottleneck FIFO serialization + tail-drop check.
	depart := now
	qMs := 0.0
	if b.cfg.linkBps > 0 {
		if b.txBusyAt.After(now) {
			queued := int(b.txBusyAt.Sub(now).Seconds() * b.cfg.linkBps)
			qMs = b.txBusyAt.Sub(now).Seconds() * 1000.0
			if b.cfg.queueBytes > 0 && queued+size > b.cfg.queueBytes {
				return 0, true
			}
			depart = b.txBusyAt
		}
		// Optional AQM / CoDel / RED probabilistic drop.
		if b.cfg.aqmDropRate > 0 && qMs >= b.cfg.aqmMinQueueMs {
			if b.rng.Float64() < b.cfg.aqmDropRate {
				return 0, true
			}
		}
		serDur := time.Duration(float64(size) / b.cfg.linkBps * float64(time.Second))
		b.txBusyAt = depart.Add(serDur)
	}

	// 3. Gilbert-Elliott bursty physical loss.
	if b.cfg.physLossRate > 0 {
		p := b.cfg.physLossRate
		mb := b.cfg.physMeanBurst
		p2g := 1.0 / mb
		g2b := p / (mb * (1.0 - p))
		if b.inBad {
			if b.rng.Float64() < p2g {
				b.inBad = false
			}
		} else if b.rng.Float64() < g2b {
			b.inBad = true
		}
		if b.inBad {
			return 0, true
		}
	}

	delay := b.cfg.oneWayDelay
	if b.cfg.jitter > 0 {
		delay += time.Duration(b.rng.Int64N(int64(b.cfg.jitter)))
	}
	deliverAt = depart.Add(delay)
	// Preserve realistic FIFO router link ordering (packets on a single path do not overtake
	// each other by 50+ packets just from link jitter, preventing fake spurious loss).
	if deliverAt.Before(b.lastDeliverAt) {
		deliverAt = b.lastDeliverAt
	}
	b.lastDeliverAt = deliverAt
	return deliverAt, false
}

type vSentPkt struct {
	pn     congestion.PacketNumber
	sentAt monotime.Time
	size   int
	isFEC  bool
	acked  bool
	lost   bool
}

type vQFastFlow struct {
	id       int
	sender   *Sender
	rttStats *simRTTStats
	fecModel *simFECModel

	mtu              int
	nextPN           congestion.PacketNumber
	oldestUnackedPN  congestion.PacketNumber
	inFlight         congestion.ByteCount
	sent             map[congestion.PacketNumber]*vSentPkt
	spuriouslyLost   map[congestion.PacketNumber]congestion.PacketNumber
	reorderThresh    congestion.PacketNumber
	largestAcked     congestion.PacketNumber
	ackedPending     []congestion.AckedPacketInfo
	lastAckFlush     monotime.Time
	lastOWDSent      monotime.Time
	fecCredit        float64
	sinceIdleSources uint64
	sendArmed        bool

	// Telemetry
	goodputBytes    uint64
	wireSentBytes   uint64
	fecSentBytes    uint64
	pktsSent        uint64
	pktsLost        uint64
	pktsAcked       uint64
	secGoodput      []uint64 // per-0.5s bucket goodput bytes
	totalTransfer   uint64   // optional finite transfer target (0 = unlimited bulk)
	completedAt     monotime.Time
	quietUntil      monotime.Time // optional quiet/pause window
	seedLowRateDone bool
}

type vCubicFlow struct {
	id           int
	mtu          int
	cwnd         float64
	ssthresh     float64
	wMax         float64
	kCubic       float64
	epochStart   monotime.Time
	inFlight     int
	nextPN       congestion.PacketNumber
	lastLossAt   monotime.Time
	goodputBytes uint64
	sendArmed    bool
}

type vSimResult struct {
	qfastGoodputMBps  []float64 // steady goodput per flow (MB/s)
	qfastFirstSecMB   []float64 // bytes delivered in first 1.0s (MB)
	qfastBucketsMBps  [][]float64
	qfastCompletedDur []time.Duration
	qfastSnapshots    []Stats
	qfastLossPct      []float64
	qfastFECRatioPct  []float64
	cubicTotalMBps    float64
	avgQueueMs        float64
}

func runVirtualNetSim(
	cfg vLinkCfg, numQFast int, prio Priority, duration time.Duration,
	finiteTransfer uint64, seed uint64,
) vSimResult {
	start := monotime.Now()
	bn := newVBottleneck(cfg, start, seed)
	evq := &vEventHeap{}
	heap.Init(evq)
	var evSeq uint64
	pushEv := func(e vEvent) {
		evSeq++
		e.seq = evSeq
		heap.Push(evq, e)
	}

	numBuckets := int(duration/(500*time.Millisecond)) + 2
	qFlows := make([]*vQFastFlow, numQFast)
	for i := range numQFast {
		rtt := &simRTTStats{}
		s := NewSender(Config{IsServer: true, Priority: prio})
		s.SetRTTStatsProvider(rtt)
		s.SetMaxDatagramSize(1400)
		f := &vQFastFlow{
			id:             i,
			sender:         s,
			rttStats:       rtt,
			fecModel:       &simFECModel{prio: prio},
			mtu:            1400,
			sent:           make(map[congestion.PacketNumber]*vSentPkt, 4096),
			spuriouslyLost: make(map[congestion.PacketNumber]congestion.PacketNumber, 256),
			reorderThresh:  3,
			largestAcked:   -1,
			secGoodput:     make([]uint64, numBuckets),
			totalTransfer:  finiteTransfer,
			sendArmed:      true,
		}
		qFlows[i] = f
		// Stagger multi-flow starts by 10ms.
		pushEv(vEvent{at: start.Add(time.Duration(i*10) * time.Millisecond), kind: evSendTick, flowID: i})
	}

	cFlows := make([]*vCubicFlow, cfg.cubicFlows)
	for i := range cfg.cubicFlows {
		// Competing CUBIC flows start pre-warmed near steady share so they immediately hold
		// a realistic standing public-internet queue before/as QFAST V2 enters!
		initShare := max(float64(cfg.queueBytes)/float64(max(cfg.cubicFlows, 1)), 64*1400.0)
		cf := &vCubicFlow{
			id:         i,
			mtu:        1400,
			cwnd:       initShare,
			ssthresh:   initShare,
			wMax:       initShare,
			epochStart: start,
			sendArmed:  true,
		}
		cFlows[i] = cf
		pushEv(vEvent{at: start.Add(time.Duration(i*2) * time.Millisecond), kind: evCubicSend, flowID: i})
	}

	if cfg.bgLoadBps > 0 {
		pushEv(vEvent{at: start, kind: evBGLoad})
	}
	if cfg.stepAt > 0 && (cfg.stepLinkBps > 0 || cfg.stepPolicerBps > 0) {
		pushEv(vEvent{at: start.Add(cfg.stepAt), kind: evStepChange})
	}

	endAt := start.Add(duration)
	var qSampleSum float64
	var qSampleCnt int

	flushAckBatch := func(f *vQFastFlow, now monotime.Time) {
		if len(f.ackedPending) == 0 {
			return
		}
		// Detect losses using standard 3-packet reorder threshold + time threshold.
		srtt := f.rttStats.SmoothedRTT()
		if srtt <= 0 {
			srtt = 100 * time.Millisecond
		}
		lossDelay := max(time.Duration(float64(max(srtt, f.rttStats.LatestRTT()))*1.125), time.Millisecond)
		var lostInfo []congestion.LostPacketInfo
		// O(1) amortized scan starting from oldestUnackedPN instead of scanning the entire map!
		for pn := f.oldestUnackedPN; pn < f.nextPN; pn++ {
			sp, ok := f.sent[pn]
			if !ok {
				if pn == f.oldestUnackedPN {
					f.oldestUnackedPN++
				}
				continue
			}
			if pn+f.reorderThresh <= f.largestAcked || now.Sub(sp.sentAt) >= lossDelay {
				sp.lost = true
				f.inFlight = max(0, f.inFlight-congestion.ByteCount(sp.size))
				f.pktsLost++
				lostInfo = append(lostInfo, congestion.LostPacketInfo{
					PacketNumber: pn,
					BytesLost:    congestion.ByteCount(sp.size),
				})
				if cfg.reorderSpread > 0 {
					f.spuriouslyLost[pn] = f.largestAcked
				}
				delete(f.sent, pn)
				if pn == f.oldestUnackedPN {
					f.oldestUnackedPN++
				}
			} else {
				// Packets are in strictly increasing sentAt & PN order, so later packets
				// are neither reorder-lost nor time-lost yet!
				break
			}
		}
		priorInFlight := f.inFlight
		for _, a := range f.ackedPending {
			priorInFlight += a.BytesAcked
		}
		for _, l := range lostInfo {
			priorInFlight += l.BytesLost
		}
		f.sender.OnCongestionEventEx(priorInFlight, now, f.ackedPending, lostInfo)
		f.fecModel.onOutcome(len(f.ackedPending), len(lostInfo), f.sender.InCongestionTailDrop())
		f.ackedPending = f.ackedPending[:0]
		f.lastAckFlush = now

		// Wake sender if newly unblocked by CWND.
		if !f.sendArmed && (f.totalTransfer == 0 || f.completedAt.IsZero()) {
			f.sendArmed = true
			wake := f.sender.TimeUntilSend(f.inFlight)
			if wake.Before(now) || wake.IsZero() {
				wake = now
			}
			pushEv(vEvent{at: wake, kind: evSendTick, flowID: f.id})
		}
	}

	for evq.Len() > 0 {
		ev := heap.Pop(evq).(vEvent)
		if ev.at.After(endAt) {
			break
		}
		now := ev.at

		switch ev.kind {
		case evBGLoad:
			// Inject aggregate competing background flows (e.g. hundreds of public-internet
			// TCP flows maintaining a standing router queue on the shared peering link).
			const bgBurst = 16 * 1400
			step := time.Duration(float64(bgBurst) / cfg.bgLoadBps * float64(time.Second))
			if step < 100*time.Microsecond {
				step = 100 * time.Microsecond
			}
			for range 16 {
				bn.transmit(now, 1400)
			}
			pushEv(vEvent{at: now.Add(step), kind: evBGLoad})

		case evStepChange:
			if cfg.stepLinkBps > 0 {
				bn.cfg.linkBps = cfg.stepLinkBps
			}
			if cfg.stepPolicerBps > 0 {
				bn.cfg.policerBps = cfg.stepPolicerBps
			}

		case evSendTick:
			f := qFlows[ev.flowID]
			f.sendArmed = false
			if f.totalTransfer > 0 && !f.completedAt.IsZero() {
				continue
			}
			if !f.quietUntil.IsZero() && now.Before(f.quietUntil) {
				f.sendArmed = true
				pushEv(vEvent{at: f.quietUntil, kind: evSendTick, flowID: f.id})
				continue
			}
			// Send until either CWND or pacer burst budget is exhausted (matching real QUIC send loop).
			for f.sender.CanSend(f.inFlight) && f.sender.HasPacingBudget(now) {
				if f.totalTransfer > 0 && f.goodputBytes >= f.totalTransfer {
					break
				}
				r := f.fecModel.redundancy(f.sinceIdleSources)
				isFEC := false
				if f.fecCredit >= 1.0 {
					f.fecCredit -= 1.0
					isFEC = true
				} else {
					f.sinceIdleSources++
					f.fecCredit += r
				}
				pn := f.nextPN
				f.nextPN++
				sz := f.mtu
				f.inFlight += congestion.ByteCount(sz)
				f.wireSentBytes += uint64(sz)
				if isFEC {
					f.fecSentBytes += uint64(sz)
				}
				f.pktsSent++
				f.sent[pn] = &vSentPkt{pn: pn, sentAt: now, size: sz, isFEC: isFEC}
				f.sender.OnPacketSent(now, f.inFlight, pn, congestion.ByteCount(sz), true)

				var sendUs uint32
				owdSpace := 50 * time.Millisecond
				if f.sender.InFastProbe() {
					owdSpace = 25 * time.Millisecond
				}
				if f.lastOWDSent.IsZero() || now.Sub(f.lastOWDSent) >= owdSpace {
					f.lastOWDSent = now
					sendUs = uint32(now.Sub(start).Microseconds()) + 1
				}

				qDelay := bn.queueDelayAt(now)
				delivAt, dropped := bn.transmit(now, sz)
				if !dropped && cfg.stormLoss > 0 && now.Sub(start) >= cfg.stormStart && now.Sub(start) < cfg.stormEnd {
					if bn.rng.Float64() < cfg.stormLoss {
						dropped = true
					}
				}
				if !dropped {
					if cfg.reorderSpread > 0 {
						delivAt = now.Add(qDelay).Add(cfg.oneWayDelay).Add(time.Duration(bn.rng.Int64N(int64(cfg.reorderSpread))))
					}
					pushEv(vEvent{
						at: delivAt, kind: evPktArrive, flowID: f.id,
						pn: pn, size: sz, sentAt: now, qDelay: qDelay, sendUs: sendUs, isFEC: isFEC,
					})
				}
			}
			// Re-arm next send tick if CWND still allows sending.
			if f.sender.CanSend(f.inFlight) {
				wake := f.sender.TimeUntilSend(f.inFlight)
				if wake.IsZero() || !wake.After(now) {
					wake = now.Add(500 * time.Microsecond)
				}
				f.sendArmed = true
				pushEv(vEvent{at: wake, kind: evSendTick, flowID: f.id})
			}

		case evPktArrive:
			f := qFlows[ev.flowID]
			qSampleSum += ev.qDelay.Seconds() * 1000.0
			qSampleCnt++
			if ev.sendUs > 0 {
				// Deliver true relative one-way forward queuing delay (without propagation delay).
				f.sender.OnOWDFeedback(uint32(ev.qDelay / time.Millisecond))
			}
			// Reverse ACK returns after one-way propagation delay + optional reverse-path queue.
			pushEv(vEvent{
				at:     now.Add(cfg.oneWayDelay + cfg.revQueueDelay),
				kind:   evAckArrive,
				flowID: f.id,
				pn:     ev.pn,
				size:   ev.size,
				sentAt: ev.sentAt,
				isFEC:  ev.isFEC,
			})

		case evAckArrive:
			f := qFlows[ev.flowID]
			if cfg.reorderSpread > 0 {
				if _, wasSpurious := f.spuriouslyLost[ev.pn]; wasSpurious {
					delete(f.spuriouslyLost, ev.pn)
					// Mirror quicpsk sentPacketHandler adaptiveReorderPkt (cap 512).
					if gap := f.largestAcked - ev.pn + 16; gap > f.reorderThresh {
						f.reorderThresh = min(gap, 512)
					}
					if !ev.isFEC {
						f.goodputBytes += uint64(ev.size)
						bIdx := int(now.Sub(start) / (500 * time.Millisecond))
						if bIdx >= 0 && bIdx < len(f.secGoodput) {
							f.secGoodput[bIdx] += uint64(ev.size)
						}
					}
					continue
				}
			}
			sp, ok := f.sent[ev.pn]
			if !ok || sp.acked {
				continue
			}
			sp.acked = true
			delete(f.sent, ev.pn)
			f.inFlight = max(0, f.inFlight-congestion.ByteCount(sp.size))
			f.pktsAcked++
			if !sp.isFEC {
				f.goodputBytes += uint64(sp.size)
				bIdx := int(now.Sub(start) / (500 * time.Millisecond))
				if bIdx >= 0 && bIdx < len(f.secGoodput) {
					f.secGoodput[bIdx] += uint64(sp.size)
				}
				if f.totalTransfer > 0 && f.completedAt.IsZero() && f.goodputBytes >= f.totalTransfer {
					f.completedAt = now
				}
			}
			if ev.pn > f.largestAcked {
				f.largestAcked = ev.pn
				f.rttStats.UpdateRTT(now.Sub(ev.sentAt), 0)
			}
			f.ackedPending = append(f.ackedPending, congestion.AckedPacketInfo{
				PacketNumber: ev.pn,
				BytesAcked:   congestion.ByteCount(sp.size),
				ReceivedTime: now,
			})
			// Coalesce ACKs realistically (every 4 packets or 2ms) like QUIC ACK aggregation.
			if len(f.ackedPending) >= 4 || f.lastAckFlush.IsZero() || now.Sub(f.lastAckFlush) >= 2*time.Millisecond {
				flushAckBatch(f, now)
			}

		case evCubicSend:
			cf := cFlows[ev.flowID]
			cf.sendArmed = false
			sent := 0
			for float64(cf.inFlight+cf.mtu) <= cf.cwnd && sent < 8 {
				cf.inFlight += cf.mtu
				cf.nextPN++
				delivAt, dropped := bn.transmit(now, cf.mtu)
				if dropped {
					// CUBIC multiplicative decrease (beta = 0.7), at most once per RTT.
					if cf.lastLossAt.IsZero() || now.Sub(cf.lastLossAt) >= cfg.oneWayDelay*2 {
						cf.lastLossAt = now
						cf.wMax = cf.cwnd
						cf.cwnd = max(cf.cwnd*0.70, float64(4*cf.mtu))
						cf.ssthresh = cf.cwnd
						cf.epochStart = now
						cf.kCubic = math.Cbrt((cf.wMax * 0.30) / (0.4 * float64(cf.mtu)))
					}
					pushEv(vEvent{at: now.Add(cfg.oneWayDelay * 2), kind: evCubicAck, flowID: cf.id, size: cf.mtu, dropped: true})
				} else {
					pushEv(vEvent{at: delivAt.Add(cfg.oneWayDelay), kind: evCubicAck, flowID: cf.id, size: cf.mtu, dropped: false})
				}
				sent++
			}
			if float64(cf.inFlight+cf.mtu) <= cf.cwnd {
				cf.sendArmed = true
				pushEv(vEvent{at: now.Add(500 * time.Microsecond), kind: evCubicSend, flowID: cf.id})
			}

		case evCubicAck:
			cf := cFlows[ev.flowID]
			cf.inFlight = max(0, cf.inFlight-ev.size)
			if !ev.dropped {
				cf.goodputBytes += uint64(ev.size)
				// CUBIC congestion avoidance (plus Reno floor).
				tSec := now.Sub(cf.epochStart).Seconds()
				wCubic := 0.4*math.Pow(tSec-cf.kCubic, 3)*float64(cf.mtu) + cf.wMax
				renoInc := float64(cf.mtu*cf.mtu) / max(cf.cwnd, float64(cf.mtu))
				if wCubic > cf.cwnd {
					cf.cwnd += min((wCubic-cf.cwnd)/max(cf.cwnd/float64(cf.mtu), 1.0), float64(cf.mtu))
				} else {
					cf.cwnd += renoInc
				}
			}
			if !cf.sendArmed && float64(cf.inFlight+cf.mtu) <= cf.cwnd {
				cf.sendArmed = true
				pushEv(vEvent{at: now, kind: evCubicSend, flowID: cf.id})
			}
		}
	}

	res := vSimResult{
		qfastGoodputMBps:  make([]float64, numQFast),
		qfastFirstSecMB:   make([]float64, numQFast),
		qfastBucketsMBps:  make([][]float64, numQFast),
		qfastCompletedDur: make([]time.Duration, numQFast),
		qfastSnapshots:    make([]Stats, numQFast),
		qfastLossPct:      make([]float64, numQFast),
		qfastFECRatioPct:  make([]float64, numQFast),
	}
	for i, f := range qFlows {
		// Compute steady-state goodput over the second half of the run (or full run if short).
		halfIdx := len(f.secGoodput) / 2
		var steadyBytes uint64
		steadyBuckets := 0
		for b := halfIdx; b < int(duration/(500*time.Millisecond)); b++ {
			steadyBytes += f.secGoodput[b]
			steadyBuckets++
		}
		if steadyBuckets > 0 {
			res.qfastGoodputMBps[i] = float64(steadyBytes) / (float64(steadyBuckets) * 0.5) / 1e6
		}
		if len(f.secGoodput) >= 2 {
			res.qfastFirstSecMB[i] = float64(f.secGoodput[0]+f.secGoodput[1]) / 1e6
		}
		buckets := make([]float64, int(duration/(500*time.Millisecond)))
		for b := range buckets {
			buckets[b] = float64(f.secGoodput[b]) / 0.5 / 1e6
		}
		res.qfastBucketsMBps[i] = buckets
		if !f.completedAt.IsZero() {
			res.qfastCompletedDur[i] = f.completedAt.Sub(start)
		}
		res.qfastSnapshots[i] = f.sender.Snapshot()
		if f.pktsSent > 0 {
			res.qfastLossPct[i] = float64(f.pktsLost) * 100.0 / float64(f.pktsSent)
		}
		if f.wireSentBytes > f.fecSentBytes {
			res.qfastFECRatioPct[i] = float64(f.fecSentBytes) * 100.0 / float64(f.wireSentBytes-f.fecSentBytes)
		}
	}
	var cBytes uint64
	for _, cf := range cFlows {
		cBytes += cf.goodputBytes
	}
	res.cubicTotalMBps = float64(cBytes) / duration.Seconds() / 1e6
	if qSampleCnt > 0 {
		res.avgQueueMs = qSampleSum / float64(qSampleCnt)
	}
	return res
}

// Scenario 1: Harsh congested public internet peering — 2 Gbps (250 MB/s) shared bottleneck,
// 140ms base RTT, heavy competing public background traffic + 6 CUBIC flows maintaining a
// real standing router queue + tail drops, PLUS 6% shared AQM/bursty loss (B=2).
func TestVirtualSim_HarshCongestedPublicInternetVsCubic(t *testing.T) {
	cfg := vLinkCfg{
		linkBps:       250_000_000, // 2 Gbps (250 MB/s)
		queueBytes:    25_000_000,  // ~100ms standing FIFO buffer
		oneWayDelay:   70 * time.Millisecond,
		jitter:        8 * time.Millisecond,
		physLossRate:  0.06,
		physMeanBurst: 2.0,
		cubicFlows:    6,
		bgLoadBps:     110_000_000, // 110 MB/s competing aggregate peering load -> real congestion!
	}
	res := runVirtualNetSim(cfg, 1, PriorityZeroRetx, 6*time.Second, 0, 1001)
	t.Logf("Scenario 1A Harsh Public (250MB/s, 140ms RTT, 110MB/s bg + 6x CUBIC, 6%% B=2 loss): steady=%.1f MB/s, first1s=%.1f MB, cubicTotal=%.1f MB/s, avgQ=%.1fms, loss=%.1f%%, fec=%.1f%%, snap=%+v",
		res.qfastGoodputMBps[0], res.qfastFirstSecMB[0], res.cubicTotalMBps, res.avgQueueMs,
		res.qfastLossPct[0], res.qfastFECRatioPct[0], res.qfastSnapshots[0])
	t.Logf("  0.5s goodput timeline (MB/s): %.1f", res.qfastBucketsMBps[0])
	if res.qfastGoodputMBps[0] < 90.0 {
		t.Fatalf("Scenario 1A FAILED: harsh public internet goodput collapsed to %.1f MB/s (want >= 90 MB/s)", res.qfastGoodputMBps[0])
	}

	// Scenario 1B: Pure CUBIC standing-queue contention (100 MB/s bottleneck, 100ms RTT,
	// 8 competing TCP CUBIC flows saturating the 100ms FIFO buffer -> real 60-90ms standing queue + tail drops!).
	cfgCubic := vLinkCfg{
		linkBps:     100_000_000, // 100 MB/s (800 Mbps)
		queueBytes:  10_000_000,  // 100ms FIFO buffer filled by CUBIC!
		oneWayDelay: 50 * time.Millisecond,
		cubicFlows:  8,
	}
	resCubic := runVirtualNetSim(cfgCubic, 1, PriorityZeroRetx, 6*time.Second, 0, 1011)
	t.Logf("Scenario 1B Standing CUBIC Queue (100MB/s, 100ms RTT, 8x CUBIC): qfast=%.1f MB/s, cubicTotal=%.1f MB/s (avg/cubic=%.1f MB/s), avgQ=%.1fms, loss=%.1f%%, snap=%+v",
		resCubic.qfastGoodputMBps[0], resCubic.cubicTotalMBps, resCubic.cubicTotalMBps/8.0,
		resCubic.avgQueueMs, resCubic.qfastLossPct[0], resCubic.qfastSnapshots[0])
	// Fair share against 8 CUBIC flows is 100/9 = 11.1 MB/s; Hybrid BBR+Brutal should strongly
	// outperform fair share (>= 25 MB/s) instead of starving under CUBIC's standing queue!
	if resCubic.qfastGoodputMBps[0] < 25.0 {
		t.Fatalf("Scenario 1B FAILED: QFAST V2 starved against 8 CUBIC flows: %.1f MB/s (want >= 25 MB/s)", resCubic.qfastGoodputMBps[0])
	}
}

// Scenario 2: Extreme harsh public internet (250 MB/s, 160ms RTT, 12% bursty loss B=2.5 + competing load).
func TestVirtualSim_ExtremeLossPublicInternet(t *testing.T) {
	cfg := vLinkCfg{
		linkBps:       250_000_000,
		queueBytes:    25_000_000,
		oneWayDelay:   80 * time.Millisecond,
		jitter:        10 * time.Millisecond,
		physLossRate:  0.12,
		physMeanBurst: 2.5,
		cubicFlows:    4,
		bgLoadBps:     100_000_000, // 100 MB/s competing peering load
	}
	res := runVirtualNetSim(cfg, 1, PriorityBandwidth, 8*time.Second, 0, 1002)
	t.Logf("Scenario 2 Extreme Public (250MB/s, 160ms RTT, 4x CUBIC, 12%% B=2.5 loss): steady=%.1f MB/s, cubicTotal=%.1f MB/s, avgQ=%.1fms, fec=%.1f%%, snap=%+v",
		res.qfastGoodputMBps[0], res.cubicTotalMBps, res.avgQueueMs, res.qfastFECRatioPct[0], res.qfastSnapshots[0])
	if res.qfastGoodputMBps[0] < 60.0 {
		t.Fatalf("Scenario 2 FAILED: extreme loss public internet collapsed to %.1f MB/s (want >= 60 MB/s)", res.qfastGoodputMBps[0])
	}
}

// Scenario 3: Public internet shallow-queue CoDel/AQM random drop (1 Gbps = 125 MB/s, 120ms RTT,
// 6% AQM random drops at <15ms queue — previously triggered false Policer jail at ~2 MB/s!).
func TestVirtualSim_PublicAQMNoFalsePolicerJail(t *testing.T) {
	cfg := vLinkCfg{
		linkBps:       125_000_000, // 1 Gbps (125 MB/s)
		queueBytes:    10_000_000,
		aqmDropRate:   0.06,
		aqmMinQueueMs: 0, // AQM/random drop even at 0ms queue!
		oneWayDelay:   60 * time.Millisecond,
		jitter:        5 * time.Millisecond,
	}
	res := runVirtualNetSim(cfg, 1, PriorityZeroRetx, 6*time.Second, 0, 1003)
	t.Logf("Scenario 3 Public CoDel/AQM (125MB/s, 120ms RTT, 6%% zero-queue AQM drop): steady=%.1f MB/s, first1s=%.1f MB, fec=%.1f%%, snap=%+v",
		res.qfastGoodputMBps[0], res.qfastFirstSecMB[0], res.qfastFECRatioPct[0], res.qfastSnapshots[0])
	if res.qfastGoodputMBps[0] < 65.0 {
		t.Fatalf("Scenario 3 FAILED: CoDel/AQM trapped flow at %.1f MB/s (want >= 65 MB/s)", res.qfastGoodputMBps[0])
	}
}

// Scenario 4: Good line cold start (200 MB/s = 1.6 Gbps, 100ms & 150ms RTT, 0% loss).
// Previously stalled around ~20 MB/s for ~1 second before accelerating!
func TestVirtualSim_GoodLineColdStartNo20MBpsStall(t *testing.T) {
	for _, rttMs := range []int{60, 100, 150} {
		cfg := vLinkCfg{
			linkBps:     200_000_000, // 200 MB/s (1.6 Gbps)
			queueBytes:  30_000_000,
			oneWayDelay: time.Duration(rttMs/2) * time.Millisecond,
			jitter:      2 * time.Millisecond,
		}
		res := runVirtualNetSim(cfg, 1, PriorityZeroRetx, 3*time.Second, 0, uint64(1040+rttMs))
		t.Logf("Scenario 4 Good Line Cold Start (200MB/s, %dms RTT): first1s=%.1f MB, steady=%.1f MB/s, 0.5s timeline=%.1f, snap=%+v",
			rttMs, res.qfastFirstSecMB[0], res.qfastGoodputMBps[0], res.qfastBucketsMBps[0], res.qfastSnapshots[0])
		minFirst1s := 70.0
		if rttMs <= 60 {
			minFirst1s = 100.0
		} else if rttMs >= 150 {
			minFirst1s = 25.0
		}
		if res.qfastFirstSecMB[0] < minFirst1s {
			t.Fatalf("Scenario 4 (%dms RTT) FAILED: first-second cold start only %.1f MB (want >= %.1f MB)", rttMs, res.qfastFirstSecMB[0], minFirst1s)
		}
		if res.qfastGoodputMBps[0] < 160.0 {
			t.Fatalf("Scenario 4 (%dms RTT) FAILED: steady goodput only %.1f MB/s (want >= 160 MB/s)", rttMs, res.qfastGoodputMBps[0])
		}
	}
}

// Scenario 5: Webpage first-screen small files (300 KB & 600 KB on 100ms RTT with 3% B=2 loss).
func TestVirtualSim_WebpageFirstScreenSmallFiles(t *testing.T) {
	cfg := vLinkCfg{
		linkBps:       100_000_000, // 100 MB/s
		queueBytes:    10_000_000,
		oneWayDelay:   50 * time.Millisecond,
		jitter:        3 * time.Millisecond,
		physLossRate:  0.03,
		physMeanBurst: 2.0,
	}
	res300 := runVirtualNetSim(cfg, 1, PriorityZeroRetx, 2*time.Second, 300*1024, 1051)
	res600 := runVirtualNetSim(cfg, 1, PriorityZeroRetx, 2*time.Second, 600*1024, 1052)
	t.Logf("Scenario 5 Webpage Small Files (100ms RTT, 3%% B=2 loss): 300KB=%v (%.2f RTTs), 600KB=%v (%.2f RTTs)",
		res300.qfastCompletedDur[0].Round(time.Millisecond), float64(res300.qfastCompletedDur[0])/float64(100*time.Millisecond),
		res600.qfastCompletedDur[0].Round(time.Millisecond), float64(res600.qfastCompletedDur[0])/float64(100*time.Millisecond))
	if res300.qfastCompletedDur[0] == 0 || res300.qfastCompletedDur[0] > 280*time.Millisecond {
		t.Fatalf("Scenario 5 FAILED: 300KB webpage took %v (want <= 280ms)", res300.qfastCompletedDur[0])
	}
	if res600.qfastCompletedDur[0] == 0 || res600.qfastCompletedDur[0] > 350*time.Millisecond {
		t.Fatalf("Scenario 5 FAILED: 600KB webpage took %v (want <= 350ms)", res600.qfastCompletedDur[0])
	}
}

// Scenario 6: Clean solo bottleneck sudden step-down (300 Mbps -> 80 Mbps at t=3s).
func TestVirtualSim_SoloBottleneckStepDownAndShallowPolicer(t *testing.T) {
	// 6A: 300 Mbps -> 80 Mbps step-down on clean solo FIFO.
	stepCfg := vLinkCfg{
		linkBps:     37_500_000, // 300 Mbps
		queueBytes:  3_000_000,
		oneWayDelay: 40 * time.Millisecond,
		stepAt:      3 * time.Second,
		stepLinkBps: 10_000_000, // 80 Mbps
	}
	resStep := runVirtualNetSim(stepCfg, 1, PriorityZeroRetx, 6*time.Second, 0, 1061)
	t.Logf("Scenario 6A Step-Down (37.5->10 MB/s at 3s): timeline=%.1f MB/s, finalSnap=%+v",
		resStep.qfastBucketsMBps[0], resStep.qfastSnapshots[0])
	if resStep.qfastBucketsMBps[0][4] < 28.0 {
		t.Fatalf("Scenario 6A FAILED: pre-step throughput too low: %.1f MB/s", resStep.qfastBucketsMBps[0][4])
	}
	if resStep.qfastSnapshots[0].MaxBWBps > 14_000_000 {
		t.Fatalf("Scenario 6A FAILED: failed to converge down after 300M->80M step: MaxBWBps=%d", resStep.qfastSnapshots[0].MaxBWBps)
	}

	// 6B: Shallow Token-Bucket Policer (100 Mbps = 12.5 MB/s, 36 KB burst, 60ms RTT, 0% physical loss).
	polCfg := vLinkCfg{
		linkBps:      250_000_000,
		queueBytes:   10_000_000,
		policerBps:   12_500_000, // 100 Mbps policer
		policerBurst: 36 * 1024,  // shallow 36 KB burst
		oneWayDelay:  30 * time.Millisecond,
	}
	resPol := runVirtualNetSim(polCfg, 1, PriorityZeroRetx, 6*time.Second, 0, 1062)
	t.Logf("Scenario 6B Shallow Policer (12.5 MB/s, 36KB burst, 60ms RTT): steady=%.1f MB/s, loss=%.1f%%, snap=%+v",
		resPol.qfastGoodputMBps[0], resPol.qfastLossPct[0], resPol.qfastSnapshots[0])
	if resPol.qfastGoodputMBps[0] < 9.5 {
		t.Fatalf("Scenario 6B FAILED: policer steady goodput %.1f MB/s < 9.5 MB/s", resPol.qfastGoodputMBps[0])
	}

	// 6C: Two-Flow QFAST V2 Self-Fairness (100 MB/s bottleneck, 80ms RTT, 1% loss).
	fairCfg := vLinkCfg{
		linkBps:       100_000_000,
		queueBytes:    8_000_000,
		oneWayDelay:   40 * time.Millisecond,
		jitter:        3 * time.Millisecond,
		physLossRate:  0.01,
		physMeanBurst: 1.5,
	}
	resFair := runVirtualNetSim(fairCfg, 2, PriorityZeroRetx, 8*time.Second, 0, 1063)
	x1, x2 := resFair.qfastGoodputMBps[0], resFair.qfastGoodputMBps[1]
	jain := (x1 + x2) * (x1 + x2) / (2.0 * (x1*x1 + x2*x2))
	t.Logf("Scenario 6C 2-Flow Fairness (100MB/s, 80ms RTT, 1%% loss): flow1=%.1f MB/s flow2=%.1f MB/s sum=%.1f MB/s Jain=%.3f",
		x1, x2, x1+x2, jain)
	if jain < 0.88 || x1+x2 < 75.0 {
		t.Fatalf("Scenario 6C FAILED: 2-flow fairness Jain=%.3f sum=%.1f MB/s (%.1f vs %.1f)", jain, x1+x2, x1, x2)
	}
}

// Scenario 7: Reused connection sitting at 20 MB/s after a quiet gap (>500ms) on a 200 MB/s good line
// must immediately probe and escalate to full bandwidth instead of stalling ~1s at 20 MB/s.
func TestVirtualSim_ReusedConnectionNo20MBpsPlateau(t *testing.T) {
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &simRTTStats{minRTT: 80 * time.Millisecond, latestRTT: 80 * time.Millisecond, srtt: 80 * time.Millisecond}
	s.SetRTTStatsProvider(rtt)
	s.SetMaxDatagramSize(1400)
	s.OnOWDFeedback(0)

	now := monotime.Now()
	s.mu.Lock()
	s.minRTT = 80 * time.Millisecond
	s.minRTTStamp = now
	s.resetBWToLocked(20_000_000) // sitting at 20 MB/s after earlier small webpage loads
	s.enterProbeBWLocked(now)
	s.probeAt = now.Add(1100 * time.Millisecond) // scheduled >1s away!
	s.lastFullFlightAt = now
	s.mu.Unlock()

	// After 600ms quiet gap, saturated bulk flight arrives: probeAt must pull to NOW immediately!
	bulkAt := now.Add(600 * time.Millisecond)
	bdp := congestion.ByteCount(float64(20_000_000) * 0.08)
	s.OnPacketSent(bulkAt, bdp, 500, 1400, true)

	s.mu.Lock()
	probeWait := s.probeAt.Sub(bulkAt)
	s.mu.Unlock()
	if probeWait > 0 {
		t.Fatalf("reused 20 MB/s connection delayed probeAt by %v instead of probing immediately", probeWait)
	}

	// Next round enters subRefill -> subUp -> delivers 26 MB/s -> immediately escalates to StateStartup!
	s.mu.Lock()
	s.roundAcked, s.roundLost = 200, 0
	s.lastRoundDeliv = 20_000_000
	s.pacingBps.Store(20_000_000)
	s.stepRoundLocked(bulkAt.Add(80*time.Millisecond), 700, bdp, s.minRTT, rtt.srtt, rtt.latestRTT, 0, 12, 30, 0, true)
	if s.subState != subRefill {
		s.mu.Unlock()
		t.Fatalf("expected immediate subRefill on reused 20 MB/s connection, got sub=%v", s.subState)
	}
	s.stepRoundLocked(bulkAt.Add(160*time.Millisecond), 900, bdp, s.minRTT, rtt.srtt, rtt.latestRTT, 0, 12, 30, 0, true)
	if s.subState != subUp {
		s.mu.Unlock()
		t.Fatalf("expected subUp after 1 round, got sub=%v", s.subState)
	}
	s.lastRoundDeliv = 26_000_000
	s.recordBWSampleLocked(26_000_000)
	s.pacingBps.Store(26_000_000)
	s.stepRoundLocked(bulkAt.Add(240*time.Millisecond), 1100, bdp*2, s.minRTT, rtt.srtt, rtt.latestRTT, 0, 12, 30, 0, true)
	escalated := s.state == StateStartup
	s.mu.Unlock()
	if !escalated {
		t.Fatalf("reused 20 MB/s connection failed to escalate to StateStartup on 26 MB/s probe, state=%s", s.Snapshot().State)
	}
}

// Scenario 8: Adversarial regressions — bloatTrimHeld overdriving guard, transient 35% loss
// storm recovery (exiting policer jail cleanly), 2-flow deep-buffer fairness, reverse-path
// congestion + 10% loss, ECMP/5G reordering + 8% loss, and policer step-down.
func TestVirtualSim_AdversarialResilienceAndRecovery(t *testing.T) {
	// 8A: Direct unit regression — bloatTrimHeld must NEVER ratchet extQueueFloorMs while pacing >= 1.0x.
	{
		s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
		rtt := &simRTTStats{minRTT: 100 * time.Millisecond, latestRTT: 180 * time.Millisecond, srtt: 180 * time.Millisecond}
		s.SetRTTStatsProvider(rtt)
		s.SetMaxDatagramSize(1400)
		now := monotime.Now()
		s.mu.Lock()
		s.minRTT = 100 * time.Millisecond
		s.minRTTStamp = now
		s.resetBWToLocked(50_000_000)
		s.enterProbeBWLocked(now)
		s.probeAt = now.Add(10 * time.Second)
		s.bloatTrimRounds = 2
		s.drainStartQueueMs = 60
		s.extQueueFloorMs = 20
		s.pacingGain = 1.10
		s.pacingBps.Store(55_000_000)
		s.lastRoundDeliv = 50_000_000
		s.roundAcked = 200
		s.stepRoundLocked(now.Add(100*time.Millisecond), 200, 5_000_000, 100*time.Millisecond, 250*time.Millisecond, 250*time.Millisecond, 150, 15, 38, 0, true)
		gotExt := s.extQueueFloorMs
		s.mu.Unlock()
		if gotExt > 20.0 {
			t.Fatalf("Scenario 8A FAILED: extQueueFloorMs ratcheted while pacingGain=1.10x (20ms -> %.1fms)", gotExt)
		}
	}

	// 8B: Transient 1-second 35% loss storm on a clean 100 MB/s solo FIFO — must exit inPolicer
	// cleanly after storm ends, keep ExtQueueMs == 0, and recover near full 100 MB/s.
	stormCfg := vLinkCfg{
		linkBps:     100_000_000,
		queueBytes:  10_000_000,
		oneWayDelay: 50 * time.Millisecond,
		stormStart:  2 * time.Second,
		stormEnd:    3 * time.Second,
		stormLoss:   0.35,
	}
	resStorm := runVirtualNetSim(stormCfg, 1, PriorityZeroRetx, 8*time.Second, 0, 3005)
	t.Logf("Scenario 8B Transient 35%% Storm Recovery: steady=%.1f MB/s, avgQ=%.1fms, timeline=%.1f, snap=%+v",
		resStorm.qfastGoodputMBps[0], resStorm.avgQueueMs, resStorm.qfastBucketsMBps[0], resStorm.qfastSnapshots[0])
	if resStorm.qfastGoodputMBps[0] < 80.0 {
		t.Fatalf("Scenario 8B FAILED: post-storm recovery only %.1f MB/s (want >= 80 MB/s)", resStorm.qfastGoodputMBps[0])
	}
	if resStorm.qfastSnapshots[0].InPolicer {
		t.Fatalf("Scenario 8B FAILED: stuck in InPolicer=true 5s after transient storm ended")
	}
	if resStorm.qfastSnapshots[0].ExtQueueMs > 0 {
		t.Fatalf("Scenario 8B FAILED: solo link falsely locked ExtQueueMs=%d", resStorm.qfastSnapshots[0].ExtQueueMs)
	}

	// 8C: 2-flow QFAST V2 on a deep-buffer 200ms FIFO (25 MB/s, 100ms RTT) — must avoid
	// self-bloat / starvation collapse (Jain >= 0.88, ExtQueueMs == 0).
	deepFairCfg := vLinkCfg{
		linkBps:     25_000_000,
		queueBytes:  5_000_000,
		oneWayDelay: 50 * time.Millisecond,
	}
	resDF := runVirtualNetSim(deepFairCfg, 2, PriorityZeroRetx, 10*time.Second, 0, 2008)
	x1, x2 := resDF.qfastGoodputMBps[0], resDF.qfastGoodputMBps[1]
	jain := (x1 + x2) * (x1 + x2) / (2.0 * (x1*x1 + x2*x2))
	t.Logf("Scenario 8C 2-Flow Deep-Buffer 25MB/s (200ms FIFO): f1=%.2f f2=%.2f Jain=%.3f avgQ=%.1fms snap0=%+v snap1=%+v",
		x1, x2, jain, resDF.avgQueueMs, resDF.qfastSnapshots[0], resDF.qfastSnapshots[1])
	if jain < 0.88 || x1+x2 < 20.0 {
		t.Fatalf("Scenario 8C FAILED: 2-flow deep-buffer Jain=%.3f sum=%.1f MB/s (%.1f vs %.1f)", jain, x1+x2, x1, x2)
	}

	// 8D: Reverse-path congestion (60ms reverse ACK queue) + 10% forward bursty loss.
	revCfg := vLinkCfg{
		linkBps:       100_000_000,
		queueBytes:    10_000_000,
		oneWayDelay:   50 * time.Millisecond,
		revQueueDelay: 60 * time.Millisecond,
		physLossRate:  0.10,
		physMeanBurst: 2.0,
	}
	resRev := runVirtualNetSim(revCfg, 1, PriorityZeroRetx, 6*time.Second, 0, 3003)
	t.Logf("Scenario 8D RevCong 60ms + 10%% Loss: steady=%.1f MB/s, avgQ=%.1fms, snap=%+v",
		resRev.qfastGoodputMBps[0], resRev.avgQueueMs, resRev.qfastSnapshots[0])
	if resRev.qfastGoodputMBps[0] < 60.0 {
		t.Fatalf("Scenario 8D FAILED: reverse congestion + 10%% loss collapsed to %.1f MB/s (want >= 60 MB/s)", resRev.qfastGoodputMBps[0])
	}

	// 8E: ECMP / 5G HARQ 6ms packet reordering + 8% real bursty loss (with quicpsk adaptive reorder threshold).
	reordCfg := vLinkCfg{
		linkBps:       100_000_000,
		queueBytes:    10_000_000,
		oneWayDelay:   50 * time.Millisecond,
		reorderSpread: 6 * time.Millisecond,
		physLossRate:  0.08,
		physMeanBurst: 2.0,
	}
	resReord := runVirtualNetSim(reordCfg, 1, PriorityZeroRetx, 6*time.Second, 0, 3004)
	t.Logf("Scenario 8E Reorder 6ms + 8%% Loss: steady=%.1f MB/s, snap=%+v",
		resReord.qfastGoodputMBps[0], resReord.qfastSnapshots[0])
	if resReord.qfastGoodputMBps[0] < 55.0 {
		t.Fatalf("Scenario 8E FAILED: reordering + 8%% loss collapsed to %.1f MB/s (want >= 55 MB/s)", resReord.qfastGoodputMBps[0])
	}

	// 8F: Policer step-down (250 Mbps -> 50 Mbps at t=3s).
	polStepCfg := vLinkCfg{
		linkBps:        250_000_000,
		queueBytes:     10_000_000,
		oneWayDelay:    40 * time.Millisecond,
		policerBps:     31_250_000,
		policerBurst:   48 * 1024,
		stepAt:         3 * time.Second,
		stepPolicerBps: 6_250_000,
	}
	resPolStep := runVirtualNetSim(polStepCfg, 1, PriorityZeroRetx, 8*time.Second, 0, 3006)
	t.Logf("Scenario 8F Policer Step-Down (31.25->6.25 MB/s): steady=%.1f MB/s, snap=%+v",
		resPolStep.qfastGoodputMBps[0], resPolStep.qfastSnapshots[0])
	if resPolStep.qfastGoodputMBps[0] < 5.0 || resPolStep.qfastSnapshots[0].MaxBWBps > 7_500_000 {
		t.Fatalf("Scenario 8F FAILED: policer step-down steady=%.1f MB/s snap=%+v", resPolStep.qfastGoodputMBps[0], resPolStep.qfastSnapshots[0])
	}
}

func TestHybridStartupReEntryAndProbeGainAndRefillPacing(t *testing.T) {
	// 1. Re-entering StateStartup from subUp under a standing external queue must anchor
	//    startupBaseQ to raw queueMs (not effQueueMs), so the very next ACK keeps StateStartup
	//    at full startupPacingGain instead of immediately aborting to StateDrain or clamping to 1.15x.
	{
		s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
		rtt := &simRTTStats{minRTT: 100 * time.Millisecond, latestRTT: 180 * time.Millisecond, srtt: 180 * time.Millisecond}
		s.SetRTTStatsProvider(rtt)
		s.SetMaxDatagramSize(1400)
		s.OnOWDFeedback(80)

		now := monotime.Now()
		s.mu.Lock()
		s.minRTT = 100 * time.Millisecond
		s.minRTTStamp = now
		s.roundCount = 10
		s.resetBWToLocked(50_000_000)
		s.enterProbeBWLocked(now)
		s.extQueueFloorMs = 95.0 // effQueueMs = 80 - 0.75*95 = 9 < targetQ (15)
		s.subState = subUp
		s.upRounds = 1
		s.fullBW = 50_000_000
		s.lastRoundDeliv = 60_000_000
		s.recordBWSampleLocked(60_000_000)
		s.pacingBps.Store(65_000_000)
		s.roundAcked = 200
		s.stepRoundLocked(now.Add(100*time.Millisecond), 500, 6_000_000, 100*time.Millisecond, 180*time.Millisecond, 180*time.Millisecond, 80, 15, 33, 0, true)
		stateAfter := s.state
		baseQAfter := s.startupBaseQ
		s.roundEndPN = 1000 // ensure next ACK is mid-round (triggers mid-round Startup checks)
		s.mu.Unlock()

		if stateAfter != StateStartup {
			t.Fatalf("expected subUp under standing external queue to re-enter StateStartup, got %s", stateAfter)
		}
		if baseQAfter != 80 {
			t.Fatalf("expected startupBaseQ anchored to raw queueMs=80, got %d", baseQAfter)
		}

		// Mid-round ACK with unchanged 80ms standing queue must NOT abort to Drain or clamp pacing to 1.15x.
		s.OnCongestionEventEx(200*1400, now.Add(110*time.Millisecond), []congestion.AckedPacketInfo{
			{PacketNumber: 501, BytesAcked: 1400, ReceivedTime: now.Add(110 * time.Millisecond)},
		}, nil)
		snap := s.Snapshot()
		if snap.State != StateStartup.String() {
			t.Fatalf("mid-round ACK under unchanged standing queue aborted StateStartup to %s", snap.State)
		}
		minWantPace := uint64(float64(60_000_000) * 2.5)
		if snap.PacingBps < minWantPace {
			t.Fatalf("mid-round ACK throttled StateStartup pacing to %d B/s (want >= %d B/s)", snap.PacingBps, minWantPace)
		}
	}

	// 2. Multi-round subUp climb (when effQueueMs >= targetQ prevents Startup re-entry) must
	//    apply escalated probeGain directly to pacingGain on non-policer flows, while keeping
	//    inPolicer flows untouched.
	{
		s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
		rtt := &simRTTStats{minRTT: 100 * time.Millisecond, latestRTT: 120 * time.Millisecond, srtt: 120 * time.Millisecond}
		s.SetRTTStatsProvider(rtt)
		s.SetMaxDatagramSize(1400)
		now := monotime.Now()
		s.mu.Lock()
		s.minRTT = 100 * time.Millisecond
		s.minRTTStamp = now
		s.roundCount = 10
		s.resetBWToLocked(50_000_000)
		s.enterProbeBWLocked(now)
		s.subState = subUp
		s.upRounds = 1
		s.fullBW = 50_000_000
		s.pacingGain = s.probeGain
		s.probeStartQueueMs = 20
		s.lastRoundDeliv = 56_000_000
		s.recordBWSampleLocked(56_000_000)
		s.pacingBps.Store(65_000_000)
		s.roundAcked = 200
		// queueMs=20 >= targetQ(15) && < highQ(33) keeps flow in subUp (no Startup re-entry).
		s.stepRoundLocked(now.Add(100*time.Millisecond), 600, 5_000_000, 100*time.Millisecond, 120*time.Millisecond, 120*time.Millisecond, 20, 15, 33, 0, true)
		gotProbeGain := s.probeGain
		gotPacingGain := s.pacingGain
		sub := s.subState
		s.mu.Unlock()

		if sub != subUp {
			t.Fatalf("expected continued subUp climb, got subState=%v", sub)
		}
		if gotProbeGain <= probeUpGain+0.05 || math.Abs(gotPacingGain-gotProbeGain) > 1e-6 {
			t.Fatalf("expected escalated probeGain applied to pacingGain (>%.2f), got probeGain=%.4f pacingGain=%.4f",
				probeUpGain, gotProbeGain, gotPacingGain)
		}
	}

	// 3. subCruise -> subRefill transition must always reset pacingGain to 1.0 even after
	//    bloatTrimGain (0.85) or loss-compensated Cruise (>1.0).
	for _, priorGain := range []float64{bloatTrimGain, 1.30} {
		s := NewSender(Config{IsServer: true, Priority: PriorityBandwidth})
		rtt := &simRTTStats{minRTT: 80 * time.Millisecond, latestRTT: 85 * time.Millisecond, srtt: 85 * time.Millisecond}
		s.SetRTTStatsProvider(rtt)
		s.SetMaxDatagramSize(1400)
		now := monotime.Now()
		s.mu.Lock()
		s.minRTT = 80 * time.Millisecond
		s.minRTTStamp = now
		s.roundCount = 10
		s.resetBWToLocked(50_000_000)
		s.enterProbeBWLocked(now)
		s.probeAt = now
		s.pacingGain = priorGain
		s.bloatTrimRounds = 1
		s.roundAcked = 200
		s.lastRoundDeliv = 50_000_000
		s.pacingBps.Store(50_000_000)
		s.stepRoundLocked(now.Add(80*time.Millisecond), 700, 4_000_000, 80*time.Millisecond, 85*time.Millisecond, 85*time.Millisecond, 5, 28, 63, 0, true)
		sub := s.subState
		gain := s.pacingGain
		s.mu.Unlock()
		if sub != subRefill || gain != 1.0 {
			t.Fatalf("priorGain=%.2f: expected subRefill with pacingGain=1.0, got sub=%v pacingGain=%.2f", priorGain, sub, gain)
		}
	}
}

// Scenario 9: Full sub-250ms RTT matrix (20ms / 50ms / 100ms / 150ms / 200ms / 250ms) covering
// good-line cold start, harsh congested public internet vs CUBIC, zero-queue AQM, and webpage small files.
func TestVirtualSim_Sub250msRTTMatrix(t *testing.T) {
	// 9A: Good line 200 MB/s cold start across 20ms..250ms RTT (3s run).
	for _, rttMs := range []int{20, 50, 100, 150, 200, 250} {
		bdpBytes := int(200_000_000 * float64(rttMs) / 1000.0)
		cfg := vLinkCfg{
			linkBps:     200_000_000,
			queueBytes:  max(bdpBytes, 10_000_000),
			oneWayDelay: time.Duration(rttMs/2) * time.Millisecond,
			jitter:      2 * time.Millisecond,
		}
		res := runVirtualNetSim(cfg, 1, PriorityZeroRetx, 4*time.Second, 0, uint64(9000+rttMs))
		t.Logf("9A GoodLine 200MB/s RTT=%3dms: first1s=%5.1f MB, steady=%5.1f MB/s, 0.5s=%.1f, snap=%+v",
			rttMs, res.qfastFirstSecMB[0], res.qfastGoodputMBps[0], res.qfastBucketsMBps[0], res.qfastSnapshots[0])
		if res.qfastGoodputMBps[0] < 180.0 {
			t.Fatalf("9A (RTT=%dms) FAILED: steady=%.1f MB/s < 180 MB/s", rttMs, res.qfastGoodputMBps[0])
		}
	}

	// 9B: Harsh congested public internet (250 MB/s, 110 MB/s bg + 6x CUBIC, 6% B=2 loss) at 180ms / 220ms / 250ms RTT.
	for _, rttMs := range []int{180, 220, 250} {
		cfg := vLinkCfg{
			linkBps:       250_000_000,
			queueBytes:    35_000_000,
			oneWayDelay:   time.Duration(rttMs/2) * time.Millisecond,
			jitter:        8 * time.Millisecond,
			physLossRate:  0.06,
			physMeanBurst: 2.0,
			cubicFlows:    6,
			bgLoadBps:     110_000_000,
		}
		res := runVirtualNetSim(cfg, 1, PriorityZeroRetx, 8*time.Second, 0, uint64(9100+rttMs))
		t.Logf("9B HarshPublic 250MB/s RTT=%3dms (6%% B=2 + 6xCUBIC + 110MB/s bg): first1s=%5.1f MB, steady=%5.1f MB/s, cubic=%.1f MB/s, avgQ=%.1fms, fec=%.1f%%, snap=%+v",
			rttMs, res.qfastFirstSecMB[0], res.qfastGoodputMBps[0], res.cubicTotalMBps, res.avgQueueMs, res.qfastFECRatioPct[0], res.qfastSnapshots[0])
		if res.qfastGoodputMBps[0] < 90.0 {
			t.Fatalf("9B (RTT=%dms) FAILED: harsh public steady=%.1f MB/s < 90 MB/s", rttMs, res.qfastGoodputMBps[0])
		}
	}

	// 9C: Pure 8x CUBIC standing queue (100 MB/s, 100ms FIFO) at 200ms & 250ms RTT.
	for _, rttMs := range []int{200, 250} {
		cfg := vLinkCfg{
			linkBps:     100_000_000,
			queueBytes:  10_000_000,
			oneWayDelay: time.Duration(rttMs/2) * time.Millisecond,
			cubicFlows:  8,
		}
		res := runVirtualNetSim(cfg, 1, PriorityZeroRetx, 8*time.Second, 0, uint64(9200+rttMs))
		t.Logf("9C StandingCUBIC 100MB/s RTT=%3dms (8xCUBIC): steady=%5.1f MB/s, cubicTotal=%.1f MB/s (avg=%.1f), avgQ=%.1fms, snap=%+v",
			rttMs, res.qfastGoodputMBps[0], res.cubicTotalMBps, res.cubicTotalMBps/8.0, res.avgQueueMs, res.qfastSnapshots[0])
		if res.qfastGoodputMBps[0] < 50.0 {
			t.Fatalf("9C (RTT=%dms) FAILED: starved vs 8xCUBIC steady=%.1f MB/s < 50 MB/s", rttMs, res.qfastGoodputMBps[0])
		}
	}

	// 9D: Zero-queue 6% CoDel/AQM (125 MB/s) at 200ms & 250ms RTT.
	for _, rttMs := range []int{200, 250} {
		cfg := vLinkCfg{
			linkBps:       125_000_000,
			queueBytes:    15_000_000,
			aqmDropRate:   0.06,
			aqmMinQueueMs: 0,
			oneWayDelay:   time.Duration(rttMs/2) * time.Millisecond,
			jitter:        5 * time.Millisecond,
		}
		res := runVirtualNetSim(cfg, 1, PriorityZeroRetx, 8*time.Second, 0, uint64(9300+rttMs))
		t.Logf("9D ZeroQ-AQM 125MB/s RTT=%3dms (6%% AQM): first1s=%5.1f MB, steady=%5.1f MB/s, fec=%.1f%%, snap=%+v",
			rttMs, res.qfastFirstSecMB[0], res.qfastGoodputMBps[0], res.qfastFECRatioPct[0], res.qfastSnapshots[0])
		if res.qfastGoodputMBps[0] < 85.0 {
			t.Fatalf("9D (RTT=%dms) FAILED: zero-queue AQM steady=%.1f MB/s < 85 MB/s", rttMs, res.qfastGoodputMBps[0])
		}
	}

	// 9E: Webpage first-screen small files (300 KB / 600 KB, 3% B=2 loss) at 50ms / 150ms / 200ms / 250ms RTT.
	for _, rttMs := range []int{50, 150, 200, 250} {
		cfg := vLinkCfg{
			linkBps:       100_000_000,
			queueBytes:    15_000_000,
			oneWayDelay:   time.Duration(rttMs/2) * time.Millisecond,
			jitter:        3 * time.Millisecond,
			physLossRate:  0.03,
			physMeanBurst: 2.0,
		}
		r300 := runVirtualNetSim(cfg, 1, PriorityZeroRetx, 3*time.Second, 300*1024, uint64(9400+rttMs))
		r600 := runVirtualNetSim(cfg, 1, PriorityZeroRetx, 3*time.Second, 600*1024, uint64(9500+rttMs))
		t.Logf("9E Webpage RTT=%3dms (3%% B=2 loss): 300KB=%v (%.2f RTT), 600KB=%v (%.2f RTT)",
			rttMs,
			r300.qfastCompletedDur[0].Round(time.Millisecond), float64(r300.qfastCompletedDur[0])/float64(time.Duration(rttMs)*time.Millisecond),
			r600.qfastCompletedDur[0].Round(time.Millisecond), float64(r600.qfastCompletedDur[0])/float64(time.Duration(rttMs)*time.Millisecond))
		maxDur := time.Duration(rttMs)*3*time.Millisecond + 40*time.Millisecond
		if r300.qfastCompletedDur[0] == 0 || r300.qfastCompletedDur[0] > maxDur ||
			r600.qfastCompletedDur[0] == 0 || r600.qfastCompletedDur[0] > maxDur {
			t.Fatalf("9E (RTT=%dms) FAILED: 300KB=%v 600KB=%v (want <= %v)", rttMs, r300.qfastCompletedDur[0], r600.qfastCompletedDur[0], maxDur)
		}
	}
}

// TestScaleInvariance_UltraHighBDP_1PBpsAt250ms verifies that the congestion controller has zero
// hidden rate/byte/RTT walls even on a theoretical 1 PB/s @ 250ms RTT path (BDP = 250 TB):
//   - CarefulResume does not clip pre-RTT CWND to an arbitrary 8 MB ceiling;
//   - O(1) delivRing fallback measures delivery accurately even when >65536 packets wrap sentRing;
//   - queueThresholds, probe intervals, and ProbeRTT dwell scale proportionally with RTT (250ms).
func TestScaleInvariance_UltraHighBDP_1PBpsAt250ms(t *testing.T) {
	const onePBps uint64 = 1_000_000_000_000_000 // 1 PB/s (10^15 B/s)
	const rtt250 = 250 * time.Millisecond

	// 1. CarefulResume on 1 PB/s @ 250ms must launch at 0.80 PB/s with full BDP CWND (zero 8MB/32Gbps wall).
	sWarm := NewSender(Config{
		IsServer:    true,
		Priority:    PriorityZeroRetx,
		SeedSafeBps: onePBps,
		SeedMinRTT:  rtt250,
	})
	if snap := sWarm.Snapshot(); snap.PacingBps != (onePBps*80)/100 {
		t.Fatalf("CarefulResume pacing clipped: got %d, want %d", snap.PacingBps, (onePBps*80)/100)
	}
	wantWarmCwnd := congestion.ByteCount(float64((onePBps*80)/100) * rtt250.Seconds() * 1.5)
	if cwnd := sWarm.GetCongestionWindow(); cwnd < (wantWarmCwnd*95)/100 {
		t.Fatalf("CarefulResume CWND clipped at high BDP: got %d, want >= %d", cwnd, (wantWarmCwnd*95)/100)
	}

	// 2. Dimensionless RTT invariants at 250ms: targetQ=0.15*250=38ms, probe intervals >= 4/6/10 RTTs, ProbeRTT >= 1 RTT.
	sWarm.mu.Lock()
	tq, hq := sWarm.queueThresholdsLocked(rtt250)
	sWarm.probeFlatStreak = 0
	p0 := sWarm.nextProbeIntervalLocked(rtt250)
	sWarm.probeFlatStreak = 1
	p1 := sWarm.nextProbeIntervalLocked(rtt250)
	sWarm.probeFlatStreak = 2
	p2 := sWarm.nextProbeIntervalLocked(rtt250)
	sWarm.mu.Unlock()
	if tq < 35 || hq < 70 {
		t.Fatalf("queueThresholdsLocked(250ms) artificially capped: targetQ=%d highQ=%d", tq, hq)
	}
	if p0 < rtt250*4 || p1 < rtt250*6 || p2 < rtt250*10 {
		t.Fatalf("nextProbeIntervalLocked(250ms) truncated below round counts: p0=%v p1=%v p2=%v", p0, p1, p2)
	}
	if probeRTTMaxDur < rtt250 {
		t.Fatalf("probeRTTMaxDur=%v < 250ms RTT", probeRTTMaxDur)
	}

	// 3. O(1) delivRing fallback when in-flight packets exceed maxPktRingSize (65536) at 1 PB/s @ 250ms.
	s := NewSender(Config{IsServer: true, Priority: PriorityZeroRetx})
	rtt := &simRTTStats{minRTT: rtt250, latestRTT: rtt250, srtt: rtt250}
	s.SetRTTStatsProvider(rtt)
	s.SetMaxDatagramSize(1400)
	now := monotime.Now()
	s.mu.Lock()
	s.minRTT = rtt250
	s.minRTTStamp = now
	s.sentRing = make([]sentMeta, maxPktRingSize)
	s.sentRingMask = maxPktRingSize - 1
	s.mu.Unlock()

	// Send > maxPktRingSize packets so PN 1..1000 are overwritten in sentRing before ACK arrives.
	const wrapPkts = maxPktRingSize + 2000
	const pktBytes = congestion.ByteCount(1_000_000_000) // aggregate super-packet accounting to exercise 1 PB/s scale
	for i := range wrapPkts {
		tSend := now.Add(time.Duration(i) * time.Microsecond)
		s.OnPacketSent(tSend, congestion.ByteCount(i+1)*pktBytes, congestion.PacketNumber(i+1), pktBytes, true)
	}
	// ACK the earliest wrapped packets (PN 1..250) after 250ms delivering 250 TB in 250ms = 1 PB/s!
	ackAt := now.Add(rtt250)
	acked := make([]congestion.AckedPacketInfo, 0, 250)
	for i := 1; i <= 250; i++ {
		acked = append(acked, congestion.AckedPacketInfo{
			PacketNumber: congestion.PacketNumber(i),
			BytesAcked:   1_000_000_000_000, // 1 TB each -> 250 TB / 0.25s = 1 PB/s
			ReceivedTime: ackAt,
		})
	}
	s.OnCongestionEventEx(250_000_000_000_000, ackAt, acked, nil)
	snap := s.Snapshot()
	if snap.MaxBWBps < (onePBps*80)/100 {
		t.Fatalf("O(1) delivRing fallback failed after sentRing wrap at 1 PB/s @ 250ms: got MaxBWBps=%d B/s", snap.MaxBWBps)
	}
	if cwnd := s.GetCongestionWindow(); cwnd <= 0 {
		t.Fatalf("CWND overflowed at 1 PB/s @ 250ms: cwnd=%d", cwnd)
	}
}
