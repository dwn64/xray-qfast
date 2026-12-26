package fec

import (
	"encoding/binary"
	"net"
	"time"
)

const (
	ModeAuto, ModeFixed, ModeOff                  = "auto", "fixed", "off"
	ProfileZeroRetx, ProfileBalanced              = "zero-retx", "balanced"
	ProfileBandwidth, ProfileEco, ProfileExtreme  = "bandwidth", "eco", "extreme"
	TierSmall, TierMedium, TierBulk, TierMegaBulk = 0, 1, 2, 3

	// Wire header byte 0 layout: [magic:2=0b11][frameType:2][flags:4].
	headerMagicMask, headerMagic         = 0xC0, 0xC0
	frameTypeShift, frameTypeMask        = 4, 0x03
	frameData, frameParity               = uint8(0), uint8(1)
	frameFeedback, frameRawSeq           = uint8(2), uint8(3)
	flagSmallBucket, flagDup             = uint8(1 << 0), uint8(1 << 1)
	flagXOROnly, flagDataSeq             = uint8(1 << 2), uint8(1 << 3)
	fbSubFeedbackV2, fbSubOwd            = uint8(0x01), uint8(0x04)
	fbFlagHeavilyReordered               = uint8(1 << 0)
	OWDUnavailable                uint16 = 0xFFFF

	HeaderSize, FeedbackSize                  = 12, 40
	owdFrameSize, owdBucketCount              = 16, 8
	owdMaxJumpUs                              = 10_000_000
	owdSendSpacing, owdFastSendSpacing        = 100 * time.Millisecond, 25 * time.Millisecond
	owdBucketDuration                         = 2500 * time.Millisecond
	owdMaxSkewPpm, owdMaxSkewFitPpm           = 500.0, 550.0
	owdMaxSkewResidualUs                      = 1500.0
	MaxDataShards, MaxParityShards            = 32, 32
	MaxTotalShards                            = 48
	MaxPayloadSize, MaxShardBufSize           = 1452, 1454
	MaxPeerStates, MaxGroupsPerPeer           = 4096, 512
	UnauthMaxGroupsPerPeer                    = 2
	DefaultMaxRXShardBytes                    = 64 * 1024 * 1024
	DefaultServerMaxRXShardBytes              = 128 * 1024 * 1024
	UnauthMaxRXShardBytes                     = 2 * 1024 * 1024
	UnauthMaxPeersPerIP                       = 4
	UnauthMaxTotalPeers                       = 64
	DefaultMaxOverhead                        = 50
	DefaultBandwidthMaxOH                     = 40
	DefaultZeroRetxMaxOH                      = 100
	DefaultZeroRetxBulkMaxOH                  = 50
	DefaultBandwidthBulkMaxOH                 = 30
	DefaultBalancedBulkMaxOH                  = 40
	DefaultSmallThreshold                     = 256
	MediumThreshold                           = 680
	maxInterleave                             = 4
	DefaultDataShards                         = 8
	DefaultParityShards                       = 2
	DefaultFlushInterval                      = 8 * time.Millisecond
	DefaultSocketBufBytes                     = 8 * 1024 * 1024
	smallBucketBit                     uint32 = 1 << 31
	peerIdleTimeout                           = 90 * time.Second
	unauthPeerIdleTimeout                     = 5 * time.Second
	groupIdleTimeout                          = 1500 * time.Millisecond
	tierIdleResetWindow                       = 800 * time.Millisecond
	feedbackInterval                          = 100 * time.Millisecond
	feedbackUrgentMinGap                      = 20 * time.Millisecond
	firstPktDupIdleWindow                     = 2 * time.Second
	firstPktDupBurstCount                     = 3
)

var (
	monoEpoch        = time.Now()
	defaultAutoMaxOH = map[string]int{ProfileBalanced: DefaultMaxOverhead, ProfileBandwidth: DefaultBandwidthMaxOH}
)

func monoMicros(now time.Time) uint32 { return uint32(now.Sub(monoEpoch).Microseconds()) }

// Config configures a PacketConn FEC wrapper.
type Config struct {
	Mode, Profile                              string
	MaxOverhead, DataShards, ParityShards      int
	SmallThreshold, MaxPayload                 int
	FlushInterval                              time.Duration
	FirstPktDup, IsServer                      bool
	MaxRXShardBytes, UnauthRXShardBytes        int64
	explicitMaxOverhead, explicitFlushInterval bool
	OnParamsChanged                            func(int, int, time.Duration, uint64)
	OnLinkFeedback                             func(LinkFeedback)
	RTTStatsProvider                           func() (time.Duration, time.Duration, time.Duration)
}

func defInt[T ~int | ~int64](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}

func (c Config) normalized() Config {
	if c.Mode != ModeFixed && c.Mode != ModeOff {
		c.Mode = ModeAuto
	}
	switch c.Profile {
	case ProfileEco:
		c.Profile = ProfileBalanced
	case ProfileBalanced, ProfileBandwidth, ProfileExtreme:
	default:
		c.Profile = ProfileZeroRetx
	}
	c.MaxOverhead = clampInt(c.MaxOverhead, 0, 100)
	if c.MaxOverhead > 0 {
		c.explicitMaxOverhead = true
	} else if c.Mode == ModeAuto {
		c.MaxOverhead = defInt(defaultAutoMaxOH[c.Profile], DefaultZeroRetxMaxOH)
	}
	defRXMax := int64(DefaultMaxRXShardBytes)
	if c.IsServer {
		defRXMax = int64(DefaultServerMaxRXShardBytes)
	}
	c.MaxRXShardBytes = defInt(c.MaxRXShardBytes, defRXMax)
	c.UnauthRXShardBytes = defInt(c.UnauthRXShardBytes, int64(UnauthMaxRXShardBytes))
	c.DataShards = clampInt(defInt(c.DataShards, DefaultDataShards), 1, MaxDataShards)
	c.ParityShards = clampInt(c.ParityShards, 0, min(MaxParityShards, MaxTotalShards-c.DataShards))
	c.explicitFlushInterval = c.FlushInterval > 0
	c.FlushInterval = clampVal(defInt(c.FlushInterval, DefaultFlushInterval), time.Millisecond, 100*time.Millisecond)
	c.SmallThreshold = clampInt(defInt(c.SmallThreshold, DefaultSmallThreshold), 64, 600)
	if c.MaxPayload <= 0 || c.MaxPayload > MaxPayloadSize {
		c.MaxPayload = MaxPayloadSize
	}
	return c
}

// mediumThreshold computes the medium-bucket payload cutoff proportionally to the active MTU
// so three-tier bucketing remains balanced across 860..1500 outer MTUs.
func (c Config) mediumThreshold() int {
	maxPay := c.MaxPayload
	if maxPay <= 0 {
		maxPay = MaxPayloadSize
	}
	hi := max(c.SmallThreshold+64, maxPay-64)
	return clampInt((maxPay*56)/100, c.SmallThreshold+64, hi)
}

func (c Config) tinyACKMaxBytes() int {
	return clampInt(c.SmallThreshold/2, 80, tinyACKMaxBytes)
}

// Stats exposes cumulative packet counters and live adaptive FEC telemetry.
type Stats struct {
	TxData, TxParity, TxDup, TxRawSeq, TxFeedback              uint64
	RxData, RxParity, RxDupDropped, RxRecovered, RxUnrecovered uint64
	RxFeedback, RxPassthrough                                  uint64
	CurrentD, CurrentP, CurrentTier                            int
	RatioMilli, DeliveryBps                                    uint64
	RawLossBps, ReorderPkts, ReorderAgeMs, OWDDeltaMs          uint16
}

// LinkFeedback carries receiver-measured link metrics delivered to congestion control.
type LinkFeedback struct {
	WindowMs, RawLossBps, RxTotal, LostTotal          uint16
	Recovered, Unrecovered, ReorderPkts, ReorderAgeMs uint16
	OWDDeltaMs, LossRuns                              uint16
	MaxBurst                                          uint8
	HeavilyReorder                                    bool
	RxWireBytes                                       uint32
	DeliveryBps                                       uint64
}

type feedbackMsg struct {
	sessionID, rxWireBytes, rxBytesKB                 uint32
	deliveryBps                                       uint64
	windowMs, rawLossBps, rxTotal, lostTotal          uint16
	recovered, unrecovered, reorderPkts, reorderAgeMs uint16
	owdDeltaMs, lossRuns                              uint16
	maxBurst, flags                                   uint8
}

func (m feedbackMsg) toLinkFeedback() LinkFeedback {
	return LinkFeedback{
		WindowMs: m.windowMs, RawLossBps: m.rawLossBps, MaxBurst: m.maxBurst,
		HeavilyReorder: m.flags&fbFlagHeavilyReordered != 0,
		RxTotal:        m.rxTotal, LostTotal: m.lostTotal, Recovered: m.recovered, Unrecovered: m.unrecovered,
		RxWireBytes: m.rxWireBytes, DeliveryBps: m.deliveryBps,
		ReorderPkts: m.reorderPkts, ReorderAgeMs: m.reorderAgeMs, OWDDeltaMs: m.owdDeltaMs, LossRuns: m.lossRuns,
	}
}

func encodeHeader(dst []byte, ftype, flags, d, p, shardIdx uint8, sessionID, groupID uint32) {
	dst[0] = headerMagic | ((ftype & frameTypeMask) << frameTypeShift) | (flags & 0x0F)
	dst[1], dst[2], dst[3] = d, p, shardIdx
	binary.BigEndian.PutUint32(dst[4:8], sessionID)
	binary.BigEndian.PutUint32(dst[8:12], groupID)
}

func isFECFrame(b []byte) bool { return len(b) > 0 && (b[0]&headerMagicMask) == headerMagic }

func encodeFeedback(dst []byte, m feedbackMsg) {
	be := binary.BigEndian
	dst[0], dst[1], dst[10], dst[11] = headerMagic|(frameFeedback<<frameTypeShift)|fbSubFeedbackV2, 1, m.maxBurst, m.flags
	be.PutUint16(dst[2:4], m.windowMs)
	be.PutUint32(dst[4:8], m.sessionID)
	be.PutUint16(dst[8:10], m.rawLossBps)
	be.PutUint16(dst[12:14], m.rxTotal)
	be.PutUint16(dst[14:16], m.lostTotal)
	be.PutUint16(dst[16:18], m.recovered)
	be.PutUint16(dst[18:20], m.unrecovered)
	be.PutUint32(dst[20:24], m.rxWireBytes)
	be.PutUint32(dst[24:28], uint32(min(m.deliveryBps, uint64(^uint32(0)))))
	be.PutUint16(dst[28:30], m.reorderPkts)
	be.PutUint16(dst[30:32], m.reorderAgeMs)
	be.PutUint16(dst[32:34], m.owdDeltaMs)
	be.PutUint16(dst[34:36], m.lossRuns)
	// Bytes [36:40] stay reserved (0) for future protocol extensions; uint32 bytes/s already covers 34.36 Gbps.
	be.PutUint32(dst[36:40], 0)
}

func decodeFeedback(src []byte) (feedbackMsg, bool) {
	if len(src) < FeedbackSize || (src[0]&0x0F) != fbSubFeedbackV2 {
		return feedbackMsg{}, false
	}
	be := binary.BigEndian
	wb := be.Uint32(src[20:24])
	delivBps := uint64(be.Uint32(src[24:28]))
	return feedbackMsg{
		windowMs: be.Uint16(src[2:4]), sessionID: be.Uint32(src[4:8]), rawLossBps: be.Uint16(src[8:10]),
		maxBurst: src[10], flags: src[11], rxTotal: be.Uint16(src[12:14]), lostTotal: be.Uint16(src[14:16]),
		recovered: be.Uint16(src[16:18]), unrecovered: be.Uint16(src[18:20]), rxWireBytes: wb,
		deliveryBps: delivBps, reorderPkts: be.Uint16(src[28:30]),
		reorderAgeMs: be.Uint16(src[30:32]), owdDeltaMs: be.Uint16(src[32:34]),
		lossRuns: be.Uint16(src[34:36]), rxBytesKB: wb / 1024,
	}, true
}

type owdBucket struct {
	set      bool
	started  time.Time
	minOffUs int32
}

// owdTracker estimates relative one-way queuing delay with a windowed min-offset baseline,
// bounded linear clock-skew compensation, and a 3-sample median filter.
type owdTracker struct {
	init, valid, hasSkew   bool
	lastAt                 time.Time
	buckets                [owdBucketCount]owdBucket
	curIdx, recCnt, recPos int
	skewPpm                float64
	recent                 [3]uint16
}

func (o *owdTracker) record(sendMonoUs uint32, now time.Time) uint16 {
	offUs := int32(monoMicros(now) - sendMonoUs)
	minOff, found := o.minOffset(now)
	diff := int32(offUs - minOff)
	if !o.init || !found || now.Sub(o.lastAt) >= 60*time.Second || diff > owdMaxJumpUs || diff < -owdMaxJumpUs {
		*o = owdTracker{init: true, valid: true, lastAt: now, recCnt: 1, recPos: 1}
		o.buckets[0] = owdBucket{set: true, started: now, minOffUs: offUs}
		return 0
	}
	o.lastAt = now
	if b := &o.buckets[o.curIdx]; !b.set || now.Sub(b.started) >= owdBucketDuration {
		o.updateSkew(now)
		o.curIdx = (o.curIdx + 1) % owdBucketCount
		o.buckets[o.curIdx] = owdBucket{set: true, started: now, minOffUs: offUs}
	} else if int32(offUs-b.minOffUs) < 0 {
		b.minOffUs = offUs
	}
	minOff, _ = o.minOffset(now)
	deltaUs := max(int32(0), int32(offUs-minOff))
	o.recent[o.recPos] = uint16(min(uint32(deltaUs)/1000, 60000))
	o.recPos = (o.recPos + 1) % 3
	o.recCnt = min(o.recCnt+1, 3)
	o.valid = true
	return o.median()
}

// updateSkew fits an ordinary-least-squares line over completed bucket minima to track
// hardware crystal / NTP slew drift (<= 500 ppm) without mistaking steep congestion ramps for skew.
func (o *owdTracker) updateSkew(now time.Time) {
	maxAge := owdBucketCount * owdBucketDuration
	var xs, ys [owdBucketCount]float64
	var t0 time.Time
	var y0 int32
	n := 0
	var sumX, sumY, minX, maxX float64
	for i := range o.buckets {
		b := &o.buckets[i]
		if !b.set || now.Sub(b.started) > maxAge {
			continue
		}
		if n == 0 {
			t0, y0 = b.started, b.minOffUs
		}
		x := b.started.Sub(t0).Seconds()
		y := float64(int32(b.minOffUs - y0))
		xs[n], ys[n] = x, y
		sumX += x
		sumY += y
		if n == 0 || x < minX {
			minX = x
		}
		if n == 0 || x > maxX {
			maxX = x
		}
		n++
	}
	if n < 4 || maxX-minX < 7.0 {
		return
	}
	meanX, meanY := sumX/float64(n), sumY/float64(n)
	var sxx, sxy float64
	for i := range n {
		dx := xs[i] - meanX
		sxx += dx * dx
		sxy += dx * (ys[i] - meanY)
	}
	if sxx <= 1.0 {
		return
	}
	slope := sxy / sxx
	if slope < -owdMaxSkewFitPpm || slope > owdMaxSkewFitPpm {
		return
	}
	var maxRes float64
	for i := range n {
		res := (ys[i] - meanY) - slope*(xs[i]-meanX)
		if res < 0 {
			res = -res
		}
		if res > maxRes {
			maxRes = res
		}
	}
	if maxRes > owdMaxSkewResidualUs {
		return
	}
	clamped := clampVal(slope, -owdMaxSkewPpm, owdMaxSkewPpm)
	if !o.hasSkew {
		o.skewPpm, o.hasSkew = clamped, true
	} else {
		o.skewPpm = 0.35*clamped + 0.65*o.skewPpm
	}
}

func (o *owdTracker) minOffset(now time.Time) (best int32, found bool) {
	maxAge := owdBucketCount * owdBucketDuration
	for i := range o.buckets {
		b := &o.buckets[i]
		age := now.Sub(b.started)
		if !b.set || age > maxAge {
			b.set = false
			continue
		}
		proj := b.minOffUs
		if o.hasSkew && age > 0 {
			proj += int32(o.skewPpm * age.Seconds())
		}
		if !found || int32(proj-best) < 0 {
			best, found = proj, true
		}
	}
	return
}

func (o *owdTracker) median() uint16 {
	switch {
	case !o.valid || o.recCnt == 0:
		return OWDUnavailable
	case o.recCnt == 1:
		return o.recent[0]
	case o.recCnt == 2:
		return uint16((uint32(o.recent[0]) + uint32(o.recent[1])) / 2)
	default:
		a, b, c := o.recent[0], o.recent[1], o.recent[2]
		return a + b + c - min(a, b, c) - max(a, b, c)
	}
}

func (o *owdTracker) current(now time.Time) uint16 {
	if !o.valid || (!o.lastAt.IsZero() && now.Sub(o.lastAt) > 5*time.Second) {
		return OWDUnavailable
	}
	return o.median()
}

func (tp *txPeer) claimOwdSlot(now time.Time) bool {
	if tp == nil {
		return false
	}
	spacing := owdSendSpacing
	if tp.isFastOwdProbe() {
		spacing = owdFastSendSpacing
	}
	nowNs, prevNs := now.UnixNano(), tp.lastOwdNs.Load()
	return (prevNs <= 0 || nowNs-prevNs >= int64(spacing)) && tp.lastOwdNs.CompareAndSwap(prevNs, nowNs)
}

func (tp *txPeer) tryClaimOwdFrame(now time.Time) (pkt [owdFrameSize]byte, ok bool) {
	if !tp.claimOwdSlot(now) {
		return pkt, false
	}
	pkt[0], pkt[1] = headerMagic|(frameFeedback<<frameTypeShift)|fbSubOwd, 1
	binary.BigEndian.PutUint32(pkt[4:8], tp.sessionID)
	binary.BigEndian.PutUint32(pkt[8:12], monoMicros(now))
	return pkt, true
}

func (pc *PacketConn) maybeSendOwdSample(tp *txPeer, addr net.Addr, now time.Time) {
	if tp == nil || addr == nil || !tp.claimOwdSlot(now) {
		return
	}
	wb := wirePool.get(owdFrameSize)
	pkt := (*wb)[:owdFrameSize]
	pkt[0], pkt[1], pkt[2], pkt[3] = headerMagic|(frameFeedback<<frameTypeShift)|fbSubOwd, 1, 0, 0
	binary.BigEndian.PutUint32(pkt[4:8], tp.sessionID)
	binary.BigEndian.PutUint32(pkt[8:12], monoMicros(now))
	clear(pkt[12:owdFrameSize])
	_, _ = pc.WriteRawUnwrapped(pkt, addr)
	wirePool.put(wb)
}

func (pc *PacketConn) handleRXOwd(raw []byte, addr net.Addr, now time.Time) {
	if len(raw) < owdFrameSize {
		return
	}
	sessID, sendUs := binary.BigEndian.Uint32(raw[4:8]), binary.BigEndian.Uint32(raw[8:12])
	pc.rxMu.Lock()
	rp := pc.rxBySess[sessID]
	if rp != nil && rp.authenticated {
		rp.lastAddr, rp.lastSeen = addr, now
		rp.lastSeenNs.Store(now.UnixNano())
	} else {
		rp = nil
	}
	pc.rxMu.Unlock()
	if rp != nil {
		rp.mu.Lock()
		if rp.alive.Load() {
			rp.owd.record(sendUs, now)
		}
		rp.mu.Unlock()
	}
}
