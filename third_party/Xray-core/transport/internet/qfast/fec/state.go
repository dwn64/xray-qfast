package fec

import (
	"crypto/subtle"
	"encoding/binary"
	"math/bits"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	rawReorderWindow         = 32
	seqBitmapBits            = 256
	maxAdaptiveReorderWindow = 224
	maxAdaptiveReorderPkts   = 200
	maxSeqJump               = 2048
	ratioWinMinBytes         = 32 * 1024
	tinyACKMaxBytes          = 112
	tinyACKMinWindowPkts     = 25

	maxAdaptiveReorderAge = 180 * time.Millisecond
	earlyDoneBaseAge      = 15 * time.Millisecond
	groupSettleAge        = 45 * time.Millisecond
	reorderDecayInterval  = 4 * time.Second
	ratioWinMinElapsed    = 100 * time.Millisecond
	tinyACKRateWindow     = 100 * time.Millisecond
	tinyACKIdleReset      = 250 * time.Millisecond
)

// seqBitmap256 tracks arrivals in a 256-slot sliding window relative to highest seq.
type seqBitmap256 [4]uint64

func (b *seqBitmap256) resetOne()         { *b = seqBitmap256{1} }
func (b *seqBitmap256) has(a uint32) bool { return a < seqBitmapBits && (b[a>>6]&(1<<(a&63))) != 0 }

func (b *seqBitmap256) set(a uint32) {
	if a < seqBitmapBits {
		b[a>>6] |= 1 << (a & 63)
	}
}

func (b *seqBitmap256) shiftLeft(n uint32) {
	if n >= seqBitmapBits {
		*b = seqBitmap256{}
		return
	}
	if n == 0 {
		return
	}
	w, k := n>>6, n&63
	for i := 3; i >= 0; i-- {
		var v uint64
		if uint32(i) >= w {
			v = b[uint32(i)-w] << k
			if k > 0 && uint32(i) > w {
				v |= b[uint32(i)-w-1] >> (64 - k)
			}
		}
		b[i] = v
	}
}

type peerAddrKey struct {
	ap  netip.AddrPort
	str string
}

type rxShardBudget struct {
	authUsed, unauthUsed atomic.Int64
	authMax, unauthMax   int64
}

type deliveredPacket struct {
	data []byte
	buf  *[]byte
	addr net.Addr
}

type detachedParityGroup struct {
	sessionID, groupID                  uint32
	addr                                net.Addr
	flags                               uint8
	actualD, actualP, shardSize, xorLen int
	xorMode, hasDeferred                bool
	xorBuf                              *[]byte
	shards                              [MaxDataShards]*[]byte
	rawSegs                             [MaxDataShards][]byte
	lens                                [MaxDataShards]int
}

func makePeerAddrKey(addr net.Addr) peerAddrKey {
	if ua, ok := addr.(*net.UDPAddr); ok {
		if ap := ua.AddrPort(); ap.IsValid() {
			return peerAddrKey{ap: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}
		}
	}
	if addr == nil {
		return peerAddrKey{}
	}
	return peerAddrKey{str: addr.String()}
}

func makePeerIPKey(addr net.Addr) netip.Addr { return makePeerAddrKey(addr).ap.Addr() }

func (b *rxShardBudget) slot(auth bool) (*atomic.Int64, int64) {
	if auth {
		return &b.authUsed, b.authMax
	}
	return &b.unauthUsed, b.unauthMax
}

func (b *rxShardBudget) tryReserve(bytes int64, auth bool) bool {
	if b == nil || bytes <= 0 {
		return true
	}
	c, lim := b.slot(auth)
	for {
		cur := c.Load()
		if cur+bytes > lim {
			return false
		}
		if c.CompareAndSwap(cur, cur+bytes) {
			return true
		}
	}
}

func (b *rxShardBudget) release(bytes int64, auth bool) {
	if b != nil && bytes > 0 {
		c, _ := b.slot(auth)
		c.Add(-bytes)
	}
}

func releaseShardSlice(shards []*[]byte, lens []int, n int) {
	for i := range n {
		if shards[i] != nil {
			shardPool.put(shards[i])
			shards[i] = nil
		}
		if lens != nil {
			lens[i] = 0
		}
	}
}

func xorFold(buf **[]byte, curLen *int, data []byte, prependLen bool) {
	off := 0
	if prependLen {
		off = 2
	}
	slen := off + len(data)
	if *curLen == 0 {
		dst := (**buf)[:slen]
		if prependLen {
			binary.BigEndian.PutUint16(dst[:2], uint16(len(data)))
		}
		copy(dst[off:slen], data)
		*curLen = slen
		return
	}
	dst := (**buf)[:max(*curLen, slen)]
	if slen > *curLen {
		clear(dst[*curLen:slen])
		*curLen = slen
	}
	if prependLen {
		dst[0] ^= byte(len(data) >> 8)
		dst[1] ^= byte(len(data))
	}
	subtle.XORBytes(dst[off:slen], dst[off:slen], data)
}

func releaseXORBuf(bp **[]byte) {
	if *bp != nil {
		shardPool.put(*bp)
		*bp = nil
	}
}

func (g *detachedParityGroup) wireBytes() uint64 {
	return uint64(g.actualP * (HeaderSize + g.shardSize))
}

func (g *detachedParityGroup) releaseShards() {
	releaseXORBuf(&g.xorBuf)
	releaseShardSlice(g.shards[:], g.lens[:], g.actualD)
	if g.hasDeferred {
		clear(g.rawSegs[:g.actualD])
		g.hasDeferred = false
	}
}

func encodeDataShard(dst, payload []byte) int {
	binary.BigEndian.PutUint16(dst[:2], uint16(len(payload)))
	return 2 + copy(dst[2:], payload)
}

type wireRatioWindow struct {
	winStart                                                 time.Time
	winPayloadBytes, winLargeBytes, winWireBytes, lastWinPay uint64
}

type txPeer struct {
	mu                          sync.Mutex
	sessionID, rawSeq           uint32
	nextLargeGID, interleaveCur uint32
	dataSeq                     uint16
	addr                        net.Addr
	alive                       atomic.Bool
	cfg                         Config
	ctrlPtr                     atomic.Pointer[adaptiveController]
	large                       [maxInterleave]txBucket
	medium, small               txBucket
	burstRemaining, tinyWinCnt  int
	inActiveSet, tinyHighRate   bool
	lastActive, lastLargeActive time.Time
	lastTX, tinyWinStart        time.Time
	lastTXNs                    atomic.Int64
	wireRatioWindow
	actualRatioMilli atomic.Uint64
	lastOwdNs        atomic.Int64
	feedbackFn       atomic.Pointer[func(LinkFeedback)]
	fastOwdFn        atomic.Pointer[func() bool]
}

func (tp *txPeer) isFastOwdProbe() bool {
	if fn := tp.fastOwdFn.Load(); fn != nil && *fn != nil {
		return (*fn)()
	}
	return false
}

func (tp *txPeer) controller() *adaptiveController { return tp.ctrlPtr.Load() }

func (tp *txPeer) materializeOpenBucketsLocked() {
	for i := range tp.large {
		tp.large[i].materializeDeferredLocked()
	}
	tp.medium.materializeDeferredLocked()
	tp.small.materializeDeferredLocked()
}

func (tp *txPeer) releaseBucketsLocked() {
	for i := range tp.large {
		tp.large[i].release()
	}
	tp.medium.release()
	tp.small.release()
}

func (tp *txPeer) hasOpenBucketsLocked() bool {
	if tp.small.count > 0 || tp.medium.count > 0 {
		return true
	}
	for i := range tp.large {
		if tp.large[i].count > 0 {
			return true
		}
	}
	return false
}

func (tp *txPeer) allocLargeGroupIDLocked() uint32 {
	gid := tp.nextLargeGID
	if gid == 0 || (gid&smallBucketBit) != 0 {
		gid = 1
	}
	tp.nextLargeGID = advanceGroupID(gid)
	return gid
}

func (tp *txPeer) release() {
	tp.mu.Lock()
	tp.releaseBucketsLocked()
	tp.mu.Unlock()
}

func (tp *txPeer) resetWireRatioLocked(now time.Time) {
	tp.wireRatioWindow = wireRatioWindow{winStart: now}
	tp.actualRatioMilli.Store(0)
}

func (tp *txPeer) clampRatioOnPromote(plannedMilli uint64) {
	if ceil := max(plannedMilli, uint64(1000)) + 30; tp.actualRatioMilli.Load() > ceil {
		tp.actualRatioMilli.Store(ceil)
	}
}

func (tp *txPeer) refundParityWireBytes(wireBytes uint64) {
	if wireBytes > 0 && tp != nil {
		tp.mu.Lock()
		tp.winWireBytes = max(tp.winPayloadBytes, tp.winWireBytes-min(tp.winWireBytes, wireBytes))
		tp.mu.Unlock()
	}
}

func (tp *txPeer) effectiveRatioMilli() uint64 {
	if ctrl := tp.controller(); ctrl.cfg.Mode != ModeOff {
		return max(ctrl.ratioMilliFast(), tp.actualRatioMilli.Load())
	}
	return 1000
}

func (tp *txPeer) shouldBypassTinyACKLocked(pktLen int, now time.Time) bool {
	if pktLen > tp.cfg.tinyACKMaxBytes() {
		return false
	}
	switch {
	case tp.tinyWinStart.IsZero() || now.Sub(tp.tinyWinStart) >= tinyACKIdleReset:
		tp.tinyWinStart, tp.tinyWinCnt, tp.tinyHighRate = now, 1, false
	case now.Sub(tp.tinyWinStart) >= tinyACKRateWindow:
		tp.tinyHighRate = tp.tinyWinCnt >= tinyACKMinWindowPkts
		tp.tinyWinStart, tp.tinyWinCnt = now, 1
	default:
		tp.tinyWinCnt++
		if tp.tinyWinCnt >= tinyACKMinWindowPkts {
			tp.tinyHighRate = true
		}
	}
	return tp.tinyHighRate
}

func sameTXConfig(a, b Config) bool {
	return a.Mode == b.Mode && a.Profile == b.Profile && a.MaxOverhead == b.MaxOverhead &&
		a.explicitMaxOverhead == b.explicitMaxOverhead && a.DataShards == b.DataShards &&
		a.ParityShards == b.ParityShards && a.FlushInterval == b.FlushInterval &&
		a.FirstPktDup == b.FirstPktDup && a.SmallThreshold == b.SmallThreshold
}

func newTXPeer(sessionID uint32, addr net.Addr, cfg Config) *txPeer {
	burst, now := 0, time.Now()
	if cfg.Mode != ModeOff && cfg.FirstPktDup {
		burst = firstPktDupBurstCount
	}
	tp := &txPeer{
		sessionID: sessionID, nextLargeGID: 1, addr: addr, cfg: cfg,
		small:          txBucket{groupID: smallBucketBit | 1},
		burstRemaining: burst, lastTX: now, wireRatioWindow: wireRatioWindow{winStart: now},
	}
	tp.lastTXNs.Store(now.UnixNano())
	tp.ctrlPtr.Store(newAdaptiveController(cfg))
	tp.lastOwdNs.Store(now.UnixNano())
	tp.alive.Store(true)
	return tp
}

func (tp *txPeer) recordWireBytesKindLocked(payloadBytes, wireBytes uint64, isLarge bool, now time.Time) {
	ctrl := tp.controller()
	maxCap := max(ctrl.ratioMilliFast()*4, uint64(64000))
	if payloadBytes == 0 && wireBytes > 0 {
		if !isLarge && ctrl.cfg.Mode == ModeAuto {
			return
		}
		if tp.winPayloadBytes == 0 && tp.lastWinPay > 0 {
			prev := max(tp.actualRatioMilli.Load(), uint64(1000))
			delta := ((wireBytes*1000 + tp.lastWinPay/2) / tp.lastWinPay) / 2
			tp.actualRatioMilli.Store(min(prev+delta, maxCap))
			return
		}
	}
	tp.winPayloadBytes += payloadBytes
	tp.winWireBytes += wireBytes
	if isLarge {
		tp.winLargeBytes += payloadBytes
	}
	elapsed := now.Sub(tp.winStart)
	winReady := tp.winPayloadBytes >= ratioWinMinBytes ||
		(elapsed >= ratioWinMinElapsed && tp.winPayloadBytes >= 4096) || elapsed >= 5*ratioWinMinElapsed
	if tp.winPayloadBytes == 0 || tp.winWireBytes < tp.winPayloadBytes || !winReady {
		return
	}
	var lastPay uint64
	if ctrl.cfg.Mode != ModeAuto || (tp.winLargeBytes > 0 && tp.winLargeBytes*2 >= tp.winPayloadBytes) {
		inst := min(max((tp.winWireBytes*1000+tp.winPayloadBytes/2)/tp.winPayloadBytes, uint64(1000)), maxCap)
		var next uint64
		if prev := tp.actualRatioMilli.Load(); prev == 0 {
			next = inst
		} else if inst < prev {
			next = (prev + 3*inst) / 4
		} else {
			next = (prev + inst) / 2
		}
		tp.actualRatioMilli.Store(next)
		ctrl.actualRatioHint.Store(next)
		lastPay = tp.winPayloadBytes
	}
	tp.wireRatioWindow = wireRatioWindow{winStart: now, lastWinPay: lastPay}
}

type txBucket struct {
	groupID                             uint32
	plannedD, plannedP                  int
	count, maxLen, xorLen, parityBudget int
	startedAt                           time.Time
	xorMode, hasDeferred                bool
	xorBuf                              *[]byte
	shards                              [MaxDataShards]*[]byte
	rawSegs                             [MaxDataShards][]byte
	lens                                [MaxDataShards]int
}

func (b *txBucket) release() {
	releaseXORBuf(&b.xorBuf)
	releaseShardSlice(b.shards[:], b.lens[:], b.count)
	if b.hasDeferred {
		clear(b.rawSegs[:b.count])
	}
	b.count, b.maxLen, b.xorLen, b.xorMode, b.hasDeferred = 0, 0, 0, false, false
}

func (b *txBucket) addXOR(seg []byte) { b.addShard(seg, true) }
func (b *txBucket) addRS(seg []byte)  { b.addShard(seg, false) }

func (b *txBucket) addDeferred(seg []byte, xor bool) {
	b.xorMode, b.hasDeferred = xor, true
	b.rawSegs[b.count] = seg
	b.maxLen = max(b.maxLen, 2+len(seg))
	b.count++
}

func (b *txBucket) materializeDeferredLocked() {
	if !b.hasDeferred || b.count == 0 {
		return
	}
	if b.xorMode {
		if b.xorBuf == nil {
			b.xorBuf = shardPool.get(MaxShardBufSize)
			b.xorLen = 0
		}
		for i := range b.count {
			if seg := b.rawSegs[i]; seg != nil {
				xorFold(&b.xorBuf, &b.xorLen, seg, true)
				b.rawSegs[i] = nil
			}
		}
		b.maxLen = max(b.maxLen, b.xorLen)
	} else {
		for i := range b.count {
			if seg := b.rawSegs[i]; seg != nil {
				sb := shardPool.get(MaxShardBufSize)
				slen := encodeDataShard(*sb, seg)
				b.shards[i], b.lens[i] = sb, slen
				b.maxLen = max(b.maxLen, slen)
				b.rawSegs[i] = nil
			}
		}
	}
	b.hasDeferred = false
}

func (b *txBucket) addShard(seg []byte, xor bool) {
	b.xorMode = xor
	if xor {
		if b.xorBuf == nil {
			b.xorBuf = shardPool.get(MaxShardBufSize)
			b.xorLen = 0
		}
		xorFold(&b.xorBuf, &b.xorLen, seg, true)
		b.maxLen = max(b.maxLen, b.xorLen)
	} else {
		sb := shardPool.get(MaxShardBufSize)
		slen := encodeDataShard(*sb, seg)
		b.shards[b.count], b.lens[b.count] = sb, slen
		b.maxLen = max(b.maxLen, slen)
	}
	b.count++
}

func advanceGroupID(gid uint32) uint32 {
	nextLow := ((gid & ^smallBucketBit) + 1) & ^smallBucketBit
	if nextLow == 0 {
		nextLow = 1
	}
	return (gid & smallBucketBit) | nextLow
}

func (b *txBucket) detachLocked(
	sessionID uint32, addr net.Addr, flags uint8,
	enforceCap bool, maxOHPct, boostSmallP int, allowExtremeTriple bool,
) (detachedParityGroup, bool) {
	actualD := b.count
	if actualD == 0 {
		return detachedParityGroup{}, false
	}
	isXOR, actualP := b.xorMode, 1
	if !isXOR {
		actualP = scaledFlushParity(actualD, b.plannedD, b.plannedP)
		if boostSmallP > actualP && actualD <= 6 {
			actualP = max(actualP, scaledFlushParity(actualD, min(max(b.plannedD, actualD), 6), boostSmallP))
		}
		if allowExtremeTriple && actualD == 1 && actualP < 2 {
			actualP = 2
		}
	}
	if enforceCap {
		switch {
		case maxOHPct <= 0:
			actualP = 0
		case actualD >= b.plannedD:
			actualP = min(actualP, maxParityFor(actualD, maxOHPct))
			b.parityBudget += actualD*maxOHPct - actualP*100
		default:
			b.parityBudget += actualD * maxOHPct
			actualP = min(actualP, max(b.parityBudget/100, 0))
			b.parityBudget -= actualP * 100
		}
		b.parityBudget = clampInt(b.parityBudget, 0, max(100, b.plannedD*maxOHPct))
	}
	if isXOR {
		actualP = min(actualP, 1)
		flags |= flagXOROnly
	}
	shardSize, gid := b.maxLen, b.groupID
	b.groupID = advanceGroupID(gid)
	if actualP <= 0 || shardSize <= 0 {
		b.release()
		return detachedParityGroup{}, false
	}
	out := detachedParityGroup{
		sessionID: sessionID, groupID: gid, addr: addr, flags: flags,
		actualD: actualD, actualP: actualP, shardSize: shardSize, xorLen: b.xorLen,
		xorMode: isXOR, hasDeferred: b.hasDeferred,
	}
	if isXOR {
		out.xorBuf, b.xorBuf = b.xorBuf, nil
		if b.hasDeferred {
			for i := range actualD {
				out.rawSegs[i], b.rawSegs[i] = b.rawSegs[i], nil
			}
		}
	} else {
		for i := range actualD {
			out.shards[i], out.lens[i] = b.shards[i], b.lens[i]
			b.shards[i], b.lens[i] = nil, 0
			if b.hasDeferred {
				out.rawSegs[i], b.rawSegs[i] = b.rawSegs[i], nil
			}
		}
	}
	b.count, b.maxLen, b.xorLen, b.xorMode, b.hasDeferred = 0, 0, 0, false, false
	return out, true
}

var rxGroupPool = sync.Pool{New: func() any { return &rxGroup{} }}

type rxGroupMeta struct {
	createdAt                               time.Time
	actualD, actualP, parityLen, maxDataLen int
	highestSlot, receivedCount              int
	reportedDataLost, reportedParityLost    int
	reportedUnrec, xorCount, xorLen         int
	receivedMask, deliveredMask             uint64
	lossWindowSeq, unrecWindowSeq           uint64
	done, lossAccounted, unrecAccounted     bool
	xorMode, xorBroken, heldFromAuth        bool
	xorBuf                                  *[]byte
	heldBytes                               int64
}

type rxGroup struct {
	rxGroupMeta
	shards [MaxTotalShards]*[]byte
	lens   [MaxTotalShards]int
}

const rxPeerLocalShardCache = 16

func (g *rxGroup) tryFinish(budget *rxShardBudget) bool {
	return g.tryFinishPeer(budget, nil)
}

func (g *rxGroup) tryFinishPeer(budget *rxShardBudget, rp *rxPeer) bool {
	if g.actualD > 0 {
		if full := (uint64(1) << uint(g.actualD)) - 1; (g.deliveredMask & full) == full {
			g.done = true
			g.releaseShardsPeer(budget, rp)
			return true
		}
	}
	return false
}

func (g *rxGroup) ingestShard(idx int, payload []byte, isData, isXOR bool, budget *rxShardBudget, auth bool) bool {
	return g.ingestShardPeer(idx, payload, isData, isXOR, budget, auth, nil)
}

func (g *rxGroup) ingestShardPeer(
	idx int, payload []byte, isData, isXOR bool, budget *rxShardBudget, auth bool, rp *rxPeer,
) bool {
	if g.done || g.tryFinishPeer(budget, rp) {
		return false
	}
	if g.xorMode {
		if (isData && !isXOR) || g.xorBroken {
			g.xorBroken = true
			return false
		}
		if isData {
			g.maxDataLen = max(g.maxDataLen, 2+len(payload))
		}
		if g.xorBuf == nil {
			if !budget.tryReserve(MaxShardBufSize, auth) {
				g.xorBroken = true
				return false
			}
			g.xorBuf, g.heldBytes, g.heldFromAuth = rp.allocShard(MaxShardBufSize), g.heldBytes+MaxShardBufSize, auth
		}
		xorFold(&g.xorBuf, &g.xorLen, payload, isData)
		g.xorCount++
		return g.actualD > 0
	}
	useAuth := auth
	if g.heldBytes > 0 {
		useAuth = g.heldFromAuth
	}
	charge := int64(MaxShardBufSize)
	if !isData {
		charge = int64(max(len(payload), MaxShardBufSize))
	}
	if !budget.tryReserve(charge, useAuth) {
		return false
	}
	sb, slen := rp.allocShard(int(charge)), len(payload)
	if isData {
		slen = encodeDataShard(*sb, payload)
		g.maxDataLen = max(g.maxDataLen, slen)
	} else {
		copy((*sb)[:slen], payload)
	}
	g.shards[idx], g.lens[idx] = sb, slen
	g.heldBytes, g.heldFromAuth, g.highestSlot = g.heldBytes+charge, useAuth, max(g.highestSlot, idx+1)
	return g.actualD > 0
}

func (g *rxGroup) releaseShards(budget *rxShardBudget) {
	g.releaseShardsPeer(budget, nil)
}

func (g *rxGroup) releaseShardsPeer(budget *rxShardBudget, rp *rxPeer) {
	if g.xorBuf != nil {
		rp.freeShard(g.xorBuf)
		g.xorBuf = nil
	}
	g.xorLen = 0
	n := min(g.highestSlot, MaxTotalShards)
	for i := range n {
		if g.shards[i] != nil {
			rp.freeShard(g.shards[i])
			g.shards[i] = nil
		}
		g.lens[i] = 0
	}
	g.highestSlot = 0
	if g.heldBytes > 0 {
		budget.release(g.heldBytes, g.heldFromAuth)
		g.heldBytes = 0
	}
}

type rxPeer struct {
	mu                        sync.Mutex
	sessionID, lastGID        uint32
	sourceIP                  netip.Addr
	authenticated, fbDirty    bool
	alive, authAtom, dirtyAtm atomic.Bool
	lastAddr                  net.Addr
	lastSeen, lastFBAt, fbDue time.Time
	lastSeenNs                atomic.Int64
	groups                    map[uint32]*rxGroup
	lastGroup                 *rxGroup
	freeShards                [rxPeerLocalShardCache]*[]byte
	freeCnt                   int
	ring                      [MaxGroupsPerPeer]uint32
	ringHead, ringLen         int
	unsettledOff              int
	loss                      lossTracker
	owd                       owdTracker
}

func (rp *rxPeer) allocShard(n int) *[]byte {
	if rp != nil && n <= MaxShardBufSize && rp.freeCnt > 0 {
		rp.freeCnt--
		sb := rp.freeShards[rp.freeCnt]
		rp.freeShards[rp.freeCnt] = nil
		*sb = (*sb)[:n]
		return sb
	}
	return shardPool.get(n)
}

func (rp *rxPeer) freeShard(sb *[]byte) {
	if sb == nil {
		return
	}
	if rp != nil && cap(*sb) == MaxShardBufSize && rp.freeCnt < len(rp.freeShards) {
		*sb = (*sb)[:MaxShardBufSize]
		rp.freeShards[rp.freeCnt] = sb
		rp.freeCnt++
		return
	}
	shardPool.put(sb)
}

func (rp *rxPeer) drainFreeShards() {
	if rp == nil {
		return
	}
	for i := range rp.freeCnt {
		shardPool.put(rp.freeShards[i])
		rp.freeShards[i] = nil
	}
	rp.freeCnt = 0
}

func newRXPeer(sessionID uint32, addr net.Addr, auth bool, now time.Time) *rxPeer {
	initCap := UnauthMaxGroupsPerPeer
	if auth {
		initCap = 16
	}
	rp := &rxPeer{
		sessionID: sessionID, sourceIP: makePeerIPKey(addr), authenticated: auth,
		lastAddr: addr, lastSeen: now, groups: make(map[uint32]*rxGroup, initCap), lastFBAt: now,
	}
	rp.alive.Store(true)
	rp.authAtom.Store(auth)
	rp.lastSeenNs.Store(now.UnixNano())
	return rp
}

func (rp *rxPeer) isAuthenticated() bool {
	return rp.authAtom.Load()
}

func (rp *rxPeer) release(budget *rxShardBudget) {
	for _, g := range rp.groups {
		g.releaseShardsPeer(budget, rp)
		rxGroupPool.Put(g)
	}
	rp.drainFreeShards()
	rp.groups, rp.lastGroup, rp.ringHead, rp.ringLen, rp.unsettledOff = nil, nil, 0, 0, 0
}

func (rp *rxPeer) evictGroup(gid uint32, g *rxGroup, unrecCounter *atomic.Uint64, budget *rxShardBudget) {
	rp.finalizeGroupLoss(g, unrecCounter)
	delete(rp.groups, gid)
	if rp.lastGroup == g {
		rp.lastGroup = nil
	}
	g.releaseShardsPeer(budget, rp)
	rxGroupPool.Put(g)
}

func (rp *rxPeer) getOrCreateGroup(
	gid uint32, now time.Time, unrecCounter *atomic.Uint64, budget *rxShardBudget,
) *rxGroup {
	if rp.lastGroup != nil && rp.lastGID == gid {
		return rp.lastGroup
	}
	if g, ok := rp.groups[gid]; ok {
		rp.lastGID, rp.lastGroup = gid, g
		return g
	}
	capGroups := UnauthMaxGroupsPerPeer
	if rp.isAuthenticated() {
		capGroups = MaxGroupsPerPeer
	}
	for rp.ringLen >= capGroups {
		oldID := rp.ring[rp.ringHead]
		rp.ringHead = (rp.ringHead + 1) % MaxGroupsPerPeer
		rp.ringLen--
		if rp.unsettledOff > 0 {
			rp.unsettledOff--
		}
		if og, ok := rp.groups[oldID]; ok {
			rp.evictGroup(oldID, og, unrecCounter, budget)
		}
	}
	g := rxGroupPool.Get().(*rxGroup)
	g.rxGroupMeta = rxGroupMeta{createdAt: now}
	rp.groups[gid] = g
	rp.ring[(rp.ringHead+rp.ringLen)%MaxGroupsPerPeer] = gid
	rp.ringLen++
	rp.lastGID, rp.lastGroup = gid, g
	return g
}

func (rp *rxPeer) evictExpiredGroups(now time.Time, unrecCounter *atomic.Uint64, budget *rxShardBudget) {
	kept := 0
	for i := range rp.ringLen {
		gid := rp.ring[(rp.ringHead+i)%MaxGroupsPerPeer]
		if g := rp.groups[gid]; g != nil {
			if now.Sub(g.createdAt) >= groupIdleTimeout {
				rp.evictGroup(gid, g, unrecCounter, budget)
			} else {
				rp.ring[(rp.ringHead+kept)%MaxGroupsPerPeer] = gid
				kept++
			}
		}
	}
	rp.ringLen = kept
	rp.unsettledOff = 0
	if kept == 0 {
		rp.drainFreeShards()
	}
}

func countMissingMask(mask uint64, limit int) (lost, maxRun, runs int) {
	if limit <= 0 {
		return 0, 0, 0
	}
	missing := ((uint64(1) << uint(limit)) - 1) &^ mask
	if lost = bits.OnesCount64(missing); lost <= 1 {
		return lost, lost, lost
	}
	for missing != 0 {
		missing >>= uint(bits.TrailingZeros64(missing))
		run := bits.TrailingZeros64(^missing)
		maxRun = max(maxRun, run)
		runs++
		missing >>= uint(run)
	}
	return lost, maxRun, runs
}

func (rp *rxPeer) recordGroupUnrec(g *rxGroup, n int, unrecCounter *atomic.Uint64, spike bool) {
	g.unrecAccounted, g.reportedUnrec, g.unrecWindowSeq = true, n, rp.loss.fbWindowSeq
	if n > 0 {
		rp.loss.unrecovered += n
		if unrecCounter != nil {
			unrecCounter.Add(uint64(n))
		}
		if spike {
			rp.loss.lossSpike = true
		}
	}
}

func (rp *rxPeer) settleGroupUnrecovered(g *rxGroup, unrecCounter *atomic.Uint64) {
	if !g.unrecAccounted && !g.done && g.actualD > 0 {
		missingData, _, _ := countMissingMask(g.deliveredMask, g.actualD)
		rp.recordGroupUnrec(g, missingData, unrecCounter, true)
	}
}

func (rp *rxPeer) recordGroupDataLoss(g *rxGroup, rxAdd, dataLost, parityLost, maxRun, runs int) {
	g.lossAccounted, g.lossWindowSeq = true, rp.loss.fbWindowSeq
	g.reportedDataLost, g.reportedParityLost = dataLost, parityLost
	rp.loss.rxTotal += rxAdd
	rp.loss.lostTotal += parityLost
	rp.loss.cumGroupDataLost += uint64(dataLost)
	rp.loss.maxBurst = max(rp.loss.maxBurst, maxRun)
	rp.loss.lossRuns += runs
}

func (rp *rxPeer) accountFullGroupLoss(g *rxGroup) int {
	lost, maxRun, runs := countMissingMask(g.receivedMask, g.actualD+g.actualP)
	dataLost, _, _ := countMissingMask(g.receivedMask, g.actualD)
	rp.recordGroupDataLoss(g, g.receivedCount, dataLost, lost-dataLost, maxRun, runs)
	return lost
}

func (rp *rxPeer) finalizeGroupLoss(g *rxGroup, unrecCounter *atomic.Uint64) {
	if g.actualD > 0 {
		if !g.lossAccounted {
			rp.loss.checkSpike(rp.accountFullGroupLoss(g))
		}
		rp.settleGroupUnrecovered(g, unrecCounter)
		return
	}
	if g.lossAccounted || g.receivedMask == 0 {
		g.lossAccounted = true
		return
	}
	highest := 63 - bits.LeadingZeros64(g.receivedMask&((uint64(1)<<MaxDataShards)-1))
	lost, maxRun, runs := countMissingMask(g.receivedMask, highest+1)
	rp.recordGroupDataLoss(g, g.receivedCount, lost, 0, maxRun, runs)
	if !g.unrecAccounted {
		rp.recordGroupUnrec(g, lost, unrecCounter, false)
	}
	rp.loss.checkSpike(lost)
}

func groupSettled(g *rxGroup) bool {
	return g == nil || (g.actualD > 0 && g.lossAccounted && (g.done || g.unrecAccounted))
}

func (rp *rxPeer) nextUnsettledDue(now time.Time) (minRem time.Duration) {
	settleAge, earlyDoneAge := rp.loss.effectiveSettleAge(), rp.loss.effectiveEarlyDoneAge()
	for i := rp.unsettledOff; i < rp.ringLen; i++ {
		g := rp.groups[rp.ring[(rp.ringHead+i)%MaxGroupsPerPeer]]
		if i == rp.unsettledOff && groupSettled(g) {
			rp.unsettledOff++
			continue
		}
		if g == nil {
			continue
		}
		var rem time.Duration
		if g.actualD > 0 && !g.done && !g.unrecAccounted {
			rem = settleAge - now.Sub(g.createdAt)
		} else if g.actualD > 0 && g.done && !g.lossAccounted {
			rem = earlyDoneAge - now.Sub(g.createdAt)
		}
		if rem > 0 && (minRem == 0 || rem < minRem) {
			minRem = rem
		}
	}
	return
}

func (rp *rxPeer) maybeBuildFeedback(now time.Time, force bool, unrecCounter *atomic.Uint64) *feedbackMsg {
	urgentReady := (rp.loss.unrecovered > 0 || rp.loss.lossSpike) && now.Sub(rp.lastFBAt) >= feedbackUrgentMinGap
	periodicReady := now.Sub(rp.lastFBAt) >= feedbackInterval
	if !force && !urgentReady && !periodicReady {
		return nil
	}
	settleAge, earlyDoneAge := rp.loss.effectiveSettleAge(), rp.loss.effectiveEarlyDoneAge()
	if periodicReady || force {
		keepTail := 2
		lastSeenNs := rp.lastSeenNs.Load()
		if !force && rp.loss.isHeavilyReordered() && lastSeenNs > 0 && now.UnixNano()-lastSeenNs < int64(settleAge) {
			keepTail = rp.loss.effectiveReorderWindow()
		}
		rp.loss.flushAgedRawSeq(uint32(keepTail))
		rp.loss.flushAgedDataSeq(uint16(keepTail))
	}
	for i := rp.unsettledOff; i < rp.ringLen; i++ {
		g := rp.groups[rp.ring[(rp.ringHead+i)%MaxGroupsPerPeer]]
		if i == rp.unsettledOff && groupSettled(g) {
			rp.unsettledOff++
			continue
		}
		if g == nil || g.actualD == 0 || (g.lossAccounted && (g.done || g.unrecAccounted)) {
			continue
		}
		allArrived, age := g.receivedCount >= g.actualD+g.actualP, now.Sub(g.createdAt)
		if !allArrived && age < settleAge && (!g.done || age < earlyDoneAge) {
			continue
		}
		if !g.lossAccounted {
			if allArrived || age >= settleAge {
				rp.accountFullGroupLoss(g)
			} else {
				dataLost, maxRun, runs := countMissingMask(g.receivedMask, g.actualD)
				rp.recordGroupDataLoss(g, g.actualD-dataLost, dataLost, 0, maxRun, runs)
			}
		}
		if age >= settleAge && !g.done && !g.unrecAccounted {
			rp.settleGroupUnrecovered(g, unrecCounter)
		}
		if i == rp.unsettledOff && groupSettled(g) {
			rp.unsettledOff++
		}
	}

	rx := max(rp.loss.rxTotal, rp.loss.dataSeqRx+rp.loss.wireParityRx)
	targetDataLost := max(rp.loss.cumGroupDataLost, rp.loss.cumDataSeqLost)
	lost := rp.loss.lostTotal + rp.loss.unbilledDataLost()
	maxBurst := max(rp.loss.maxBurst, rp.loss.dataSeqMaxBurst)
	lossRuns := rp.loss.lossRuns
	if rp.loss.dataSeqLossRuns > 0 && rp.loss.dataSeqLost > 0 {
		// Wire-order dataSeq runs are immune to block-interleaving de-correlation (where an
		// I-way interleaved burst of B packets gets split into I separate 1-pkt group runs).
		// Scale wire-order run count proportionally to total window losses to preserve true meanBurst.
		lossRuns = (lost*rp.loss.dataSeqLossRuns + rp.loss.dataSeqLost/2) / rp.loss.dataSeqLost
	}
	if rp.loss.lateReordered > 0 && rp.loss.lateReordered > lost*2 {
		maxBurst, lossRuns = 0, 0
	} else if lost > 0 {
		lossRuns = clampInt(lossRuns, 1, lost)
	} else {
		lossRuns = 0
	}
	total := rx + lost
	if !force && total < 4 && rp.loss.unrecovered == 0 && (!urgentReady || lost == 0) {
		return nil
	}
	rp.loss.cumDataLostBilled = targetDataLost
	var bps uint16
	if total > 0 {
		bps = uint16(min((uint64(lost)*10000)/uint64(total), uint64(10000)))
	}
	winDur, fbFlags := max(now.Sub(rp.lastFBAt), time.Millisecond), uint8(0)
	if rp.loss.isHeavilyReordered() {
		fbFlags = fbFlagHeavilyReordered
	}
	wireBytes := rp.loss.rxWireBytes
	if wireBytes == 0 {
		wireBytes = rp.loss.rxBytes
	}
	fb := &feedbackMsg{
		sessionID: rp.sessionID, windowMs: uint16(min(int(winDur/time.Millisecond), 0xFFFF)),
		rawLossBps: bps, maxBurst: uint8(min(maxBurst, 255)), flags: fbFlags,
		rxTotal: uint16(min(rx, 0xFFFF)), lostTotal: uint16(min(lost, 0xFFFF)),
		recovered: uint16(min(rp.loss.recovered, 0xFFFF)), unrecovered: uint16(min(rp.loss.unrecovered, 0xFFFF)),
		rxWireBytes:  uint32(min(wireBytes, uint64(0xFFFFFFFF))),
		deliveryBps:  rp.loss.computeDeliveryBps(winDur),
		reorderPkts:  uint16(min(rp.loss.observedReorderPkts, 0xFFFF)),
		reorderAgeMs: uint16(min(int(rp.loss.observedReorderAge/time.Millisecond), 0xFFFF)),
		owdDeltaMs:   rp.owd.current(now), lossRuns: uint16(min(lossRuns, 0xFFFF)),
		rxBytesKB: uint32(rp.loss.rxBytes / 1024),
	}
	rp.loss.lastWindowHadLoss = lost > 0 || rp.loss.unrecovered > 0 ||
		(rp.loss.recovered > 0 && !rp.loss.isHeavilyReordered())
	rp.loss.lastWindowLossBps = bps
	if rp.loss.lateReordered > 0 {
		rp.loss.lastReorderAt = now
	} else {
		rp.loss.decayReorder(now)
	}
	rp.loss.resetWindow()
	rp.lastFBAt, rp.fbDirty, rp.fbDue = now, false, time.Time{}
	rp.dirtyAtm.Store(false)
	return fb
}

func (rp *rxPeer) schedulePendingFeedback(now time.Time) (bool, time.Time) {
	urgent := rp.loss.unrecovered > 0 || rp.loss.lossSpike
	if !urgent {
		if rp.fbDirty {
			return false, rp.fbDue
		}
		hasWork := rp.loss.rxTotal > 0 || rp.loss.lostTotal > 0 || rp.loss.recovered > 0 ||
			rp.loss.dataSeqRx > 0 || rp.loss.dataSeqLost > 0 ||
			max(rp.loss.cumGroupDataLost, rp.loss.cumDataSeqLost) > rp.loss.cumDataLostBilled
		if !hasWork {
			for i := rp.unsettledOff; i < rp.ringLen; i++ {
				g := rp.groups[rp.ring[(rp.ringHead+i)%MaxGroupsPerPeer]]
				if i == rp.unsettledOff && groupSettled(g) {
					rp.unsettledOff++
					continue
				}
				if g != nil && g.actualD > 0 && (!g.lossAccounted || (!g.done && !g.unrecAccounted)) {
					hasWork = true
					break
				}
			}
		}
		if !hasWork {
			return false, rp.fbDue
		}
	}
	gap := feedbackInterval
	if urgent {
		gap = feedbackUrgentMinGap
	}
	due := rp.lastFBAt.Add(gap)
	if due.Before(now) {
		due = now
	}
	needWake := !rp.fbDirty || rp.fbDue.IsZero() || due.Before(rp.fbDue)
	rp.fbDirty, rp.fbDue = true, due
	rp.dirtyAtm.Store(true)
	return needWake, due
}

// seqWindow tracks 16-bit dataSeq or 32-bit rawSeq loss and out-of-order arrivals.
type seqWindow struct {
	init               bool
	highest, accounted uint32
	bitmap             seqBitmap256
	curRun             int
}

func seqDiff(a, b uint32, is16 bool) int32 {
	if is16 {
		return int32(int16(a - b))
	}
	return int32(a - b)
}

func maskSeq(v uint32, is16 bool) uint32 {
	if is16 {
		return v & 0xFFFF
	}
	return v
}

func (w *seqWindow) commitUpTo(limit uint32, is16 bool, onLost func(int)) {
	for w.init && seqDiff(limit, w.accounted, is16) > 0 {
		s := maskSeq(w.accounted+1, is16)
		if ago := uint32(seqDiff(w.highest, s, is16)); ago < seqBitmapBits && w.bitmap.has(ago) {
			w.curRun = 0
		} else {
			w.curRun++
			onLost(w.curRun)
		}
		w.accounted = s
	}
}

func (w *seqWindow) flushAged(keepTail uint32, is16 bool, onLost func(int)) {
	if w.init && seqDiff(w.highest, w.accounted, is16) > int32(keepTail) {
		w.commitUpTo(maskSeq(w.highest-keepTail, is16), is16, onLost)
	}
}

func (w *seqWindow) record(
	seq uint32, is16 bool, win int, onLost func(int),
) (dup, jumped, late, refunded bool, ago int) {
	seq = maskSeq(seq, is16)
	if !w.init {
		w.init, w.highest, w.accounted = true, seq, maskSeq(seq-1, is16)
		w.bitmap.resetOne()
		return
	}
	diff := seqDiff(seq, w.highest, is16)
	if diff == 0 {
		return true, false, false, false, 0
	}
	if diff < 0 {
		a := uint32(-diff)
		if a >= seqBitmapBits || w.bitmap.has(a) {
			return true, false, false, false, 0
		}
		w.bitmap.set(a)
		return false, false, true, seqDiff(w.accounted, seq, is16) >= 0, int(a)
	}
	switch shift := uint32(diff); {
	case shift > maxSeqJump:
		w.highest, w.accounted, w.curRun = seq, maskSeq(seq-1, is16), 0
		w.bitmap.resetOne()
		return false, true, false, false, 0
	case shift >= seqBitmapBits:
		w.commitUpTo(w.highest, is16, onLost)
		w.bitmap.resetOne()
	default:
		if edge := maskSeq(seq-seqBitmapBits, is16); seqDiff(edge, w.accounted, is16) > 0 {
			w.commitUpTo(edge, is16, onLost)
		}
		w.bitmap.shiftLeft(shift)
		w.bitmap.set(0)
	}
	w.highest = seq
	if seqDiff(w.highest, w.accounted, is16) > int32(win) {
		w.commitUpTo(maskSeq(w.highest-uint32(win), is16), is16, onLost)
	}
	return
}

// lossWindow holds per-feedback-interval counters reset cleanly as a unit in resetWindow.
type lossWindow struct {
	dataSeqRx, dataSeqLost, dataSeqMaxBurst, dataSeqLossRuns int
	wireParityRx                                             int
	rxTotal, lostTotal, lateReordered, lossRuns              int
	maxBurst, recovered, unrecovered                         int
	rxSpanPkts                                               int
	rxSpanFirst, rxSpanLast                                  time.Time
	rxBytes, rxWireBytes                                     uint64
	rxSpanFirstBytes, rxSpanBytes                            uint64
	lossSpike                                                bool
}

const (
	delivRateRingSlots    = 8
	delivRateSliceDur     = 40 * time.Millisecond
	delivRateFastAge      = 160 * time.Millisecond
	delivRateSlowAge      = 300 * time.Millisecond
	delivRateIdleResetAge = 250 * time.Millisecond
)

type rxRateBucket struct {
	first, last       time.Time
	firstBytes, bytes uint64
	pkts              int
}

type lossTracker struct {
	lossWindow
	delivRing                                           [delivRateRingSlots]rxRateBucket
	delivPos                                            int
	rawWin, dataWin                                     seqWindow
	observedReorderPkts                                 int
	observedReorderAge                                  time.Duration
	lastReorderAt                                       time.Time
	cumGroupDataLost, cumDataSeqLost, cumDataLostBilled uint64
	fbWindowSeq                                         uint64
	lastWindowHadLoss                                   bool
	lastWindowLossBps                                   uint16
}

func (l *lossTracker) unbilledDataLost() int {
	target := max(l.cumGroupDataLost, l.cumDataSeqLost)
	return int(max(target, l.cumDataLostBilled) - l.cumDataLostBilled)
}

func (l *lossTracker) recordWireArrival(wireBytes int, now time.Time) {
	if wireBytes <= 0 {
		return
	}
	wb := uint64(wireBytes)
	l.rxWireBytes += wb
	if l.rxSpanPkts == 0 {
		l.rxSpanFirst, l.rxSpanLast = now, now
		l.rxSpanFirstBytes, l.rxSpanBytes, l.rxSpanPkts = wb, wb, 1
	} else {
		if now.After(l.rxSpanLast) {
			l.rxSpanLast = now
		}
		l.rxSpanBytes += wb
		l.rxSpanPkts++
	}
	cur := &l.delivRing[l.delivPos]
	if cur.pkts > 0 && now.Sub(cur.last) >= delivRateIdleResetAge {
		clear(l.delivRing[:])
		l.delivPos = 0
		cur = &l.delivRing[0]
	}
	if cur.pkts == 0 {
		*cur = rxRateBucket{first: now, last: now, firstBytes: wb, bytes: wb, pkts: 1}
		return
	}
	if now.Sub(cur.first) >= delivRateSliceDur {
		l.delivPos = (l.delivPos + 1) % delivRateRingSlots
		l.delivRing[l.delivPos] = rxRateBucket{first: now, last: now, firstBytes: wb, bytes: wb, pkts: 1}
		return
	}
	if now.After(cur.last) {
		cur.last = now
	}
	cur.bytes += wb
	cur.pkts++
}

func (l *lossTracker) computeDeliveryBps(winDur time.Duration) uint64 {
	span := l.rxSpanLast.Sub(l.rxSpanFirst)
	if l.rxSpanPkts >= 8 && l.rxSpanBytes > l.rxSpanFirstBytes && l.rxSpanBytes >= 8*1024 &&
		(span >= 70*time.Millisecond || (span >= 35*time.Millisecond && l.rxSpanPkts >= 14)) {
		rate := float64(l.rxSpanBytes-l.rxSpanFirstBytes) / span.Seconds()
		if span < 70*time.Millisecond && winDur >= 60*time.Millisecond {
			rate = min(rate, (float64(l.rxWireBytes)/winDur.Seconds())*1.5)
		}
		return uint64(max(0.0, rate))
	}
	// Aggregate across the decoupled rolling delivery ring so urgent 20ms feedback bursts
	// AND low-bandwidth links (<600 Kbps, down to ~32 Kbps) both maintain continuous rate visibility.
	refLast := l.rxSpanLast
	if refLast.IsZero() {
		refLast = l.delivRing[l.delivPos].last
	}
	if refLast.IsZero() {
		return 0
	}
	aggWindow := func(maxAge time.Duration) (uint64, time.Duration, int) {
		var earliest, latest time.Time
		var earliestFirstBytes, aggBytes uint64
		var aggPkts int
		for i := range l.delivRing {
			b := &l.delivRing[i]
			if b.pkts == 0 || refLast.Sub(b.last) > maxAge {
				continue
			}
			if earliest.IsZero() || b.first.Before(earliest) {
				earliest, earliestFirstBytes = b.first, b.firstBytes
			}
			if latest.IsZero() || b.last.After(latest) {
				latest = b.last
			}
			aggBytes += b.bytes
			aggPkts += b.pkts
		}
		if aggBytes <= earliestFirstBytes {
			return 0, 0, aggPkts
		}
		return aggBytes - earliestFirstBytes, latest.Sub(earliest), aggPkts
	}
	// Fast sub-window (<=160ms): crisp response for normal & high-speed flows under 20ms urgent feedbacks.
	if bytesDelta, aggSpan, aggPkts := aggWindow(delivRateFastAge); aggPkts >= 8 && bytesDelta >= 6*1024 &&
		(aggSpan >= 70*time.Millisecond || (aggSpan >= 35*time.Millisecond && aggPkts >= 14)) {
		return uint64(max(0.0, float64(bytesDelta)/aggSpan.Seconds()))
	}
	// Continuous weak-link fallback (<=300ms, ~200-600 Kbps): requires >=5 packets and >=4 KiB
	// with <250ms inter-packet gaps so sparse web/chat pauses never synthesize bogus low rates.
	if bytesDelta, aggSpan, aggPkts := aggWindow(delivRateSlowAge); aggPkts >= 5 && bytesDelta >= 4*1024 &&
		aggSpan >= 140*time.Millisecond {
		return uint64(max(0.0, float64(bytesDelta)/aggSpan.Seconds()))
	}
	return 0
}

func (l *lossTracker) resetWindow() {
	l.fbWindowSeq++
	l.lossWindow = lossWindow{}
}

func (l *lossTracker) checkSpike(newlyLost int) {
	if newlyLost <= 0 || l.lossSpike {
		return
	}
	if !l.lastWindowHadLoss {
		l.lossSpike = true
		return
	}
	lost := l.lostTotal + l.unbilledDataLost()
	if tot := max(l.rxTotal, l.dataSeqRx) + lost; tot >= 16 {
		curBps, prev := (uint64(lost)*10000)/uint64(tot), uint64(l.lastWindowLossBps)
		if curBps >= prev+150 && (prev == 0 || curBps*10 >= prev*25) {
			l.lossSpike = true
		}
	}
}

func (l *lossTracker) recordReorderAge(age time.Duration, now time.Time) {
	if age > 0 {
		l.observedReorderAge = max(l.observedReorderAge, min(age, maxAdaptiveReorderAge))
		l.lastReorderAt = now
	}
}

func (l *lossTracker) isHeavilyReordered() bool {
	return l.observedReorderAge >= 15*time.Millisecond || l.observedReorderPkts >= 8
}

func (l *lossTracker) effectiveReorderWindow() int {
	if l.observedReorderPkts < 8 {
		return rawReorderWindow
	}
	return clampInt(l.observedReorderPkts+24, rawReorderWindow, maxAdaptiveReorderWindow)
}

func (l *lossTracker) reorderAgeBound(minObs, pad, base, capAge time.Duration) time.Duration {
	if l.observedReorderAge < minObs {
		return base
	}
	return clampVal(l.observedReorderAge+pad, base, capAge)
}

func (l *lossTracker) effectiveEarlyDoneAge() time.Duration {
	return l.reorderAgeBound(10*time.Millisecond, 25*time.Millisecond, earlyDoneBaseAge, 200*time.Millisecond)
}

func (l *lossTracker) effectiveSettleAge() time.Duration {
	return l.reorderAgeBound(15*time.Millisecond, 35*time.Millisecond, groupSettleAge, 220*time.Millisecond)
}

func (l *lossTracker) decayReorder(now time.Time) {
	if l.observedReorderPkts == 0 && l.observedReorderAge == 0 {
		return
	}
	if l.lastReorderAt.IsZero() {
		l.lastReorderAt = now
		return
	}
	if now.Sub(l.lastReorderAt) < reorderDecayInterval {
		return
	}
	if l.observedReorderPkts = (l.observedReorderPkts * 3) / 4; l.observedReorderPkts < 8 {
		l.observedReorderPkts = 0
	}
	if l.observedReorderAge = (l.observedReorderAge * 3) / 4; l.observedReorderAge < 10*time.Millisecond {
		l.observedReorderAge = 0
	}
	l.lastReorderAt = now
}

func (l *lossTracker) onDataSeqLost(run int) {
	l.dataSeqLost++
	l.cumDataSeqLost++
	l.dataSeqMaxBurst = max(l.dataSeqMaxBurst, run)
	if run == 1 {
		l.dataSeqLossRuns++
	}
	l.checkSpike(1)
}

func (l *lossTracker) onRawSeqLost(run int) {
	l.lostTotal++
	l.maxBurst = max(l.maxBurst, run)
	if run == 1 {
		l.lossRuns++
	}
	l.checkSpike(1)
}

func (l *lossTracker) flushAgedDataSeq(keepTail uint16) {
	l.dataWin.flushAged(uint32(keepTail), true, l.onDataSeqLost)
}

func (l *lossTracker) flushAgedRawSeq(keepTail uint32) {
	l.rawWin.flushAged(keepTail, false, l.onRawSeqLost)
}

func (l *lossTracker) recordLate(ago int, refunded bool, loss *int, cum *uint64) {
	l.lateReordered++
	l.observedReorderPkts = max(l.observedReorderPkts, min(ago, maxAdaptiveReorderPkts))
	if refunded {
		*loss = max(0, *loss-1)
		if cum != nil && *cum > 0 {
			*cum--
		}
	}
}

func (l *lossTracker) recordDataSeq(seq uint16) {
	dup, jumped, late, refunded, ago := l.dataWin.record(uint32(seq), true, l.effectiveReorderWindow(), l.onDataSeqLost)
	if dup {
		return
	}
	if jumped {
		l.cumDataSeqLost = max(l.cumDataSeqLost, l.cumGroupDataLost)
	}
	l.dataSeqRx++
	if late {
		l.recordLate(ago, refunded, &l.dataSeqLost, &l.cumDataSeqLost)
	}
}

func (l *lossTracker) recordRawSeq(seq uint32, payloadLen int) bool {
	dup, _, late, refunded, ago := l.rawWin.record(seq, false, l.effectiveReorderWindow(), l.onRawSeqLost)
	if dup {
		return true
	}
	l.rxTotal++
	l.rxBytes += uint64(payloadLen)
	if late {
		l.recordLate(ago, refunded, &l.lostTotal, nil)
	}
	return false
}
