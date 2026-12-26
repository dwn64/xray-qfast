package fec

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

func storeFn[T any](p *atomic.Pointer[T], v T) { p.Store(&v) }

const rxUDPAddrCacheSize = 64

var zeroOwdTail [owdFrameSize - HeaderSize]byte

type udpAddrCacheEntry struct {
	ap   netip.AddrPort
	addr *net.UDPAddr
}

// PacketConn wraps a UDP net.PacketConn with adaptive dual-bucket XOR/RS FEC,
// closed-loop loss/OWD feedback, and Linux batch/GSO acceleration.
// Lock ordering when acquiring multiple locks: txMu -> tp.mu -> activeMu; rxMu is independent.
type PacketConn struct {
	raw            net.PacketConn
	rawUDP         *net.UDPConn
	rawRemoteAddr  net.Addr
	rawConnected   bool
	batch          *platformBatchIO
	rxUDPAddrCache [rxUDPAddrCacheSize]atomic.Pointer[udpAddrCacheEntry]
	cfg            Config
	localSessionID uint32
	lastRXSess     uint32
	initRatioMilli uint64

	ratioMilli, deliveryBps                     atomic.Uint64
	currentD, currentP, currentTier, rxQueueLen atomic.Int32
	rawLossBps, reorderPkts                     atomic.Uint32
	reorderAgeMs, owdDeltaMs                    atomic.Uint32

	txData, txParity, txDup, txRawSeq, txFeedback              atomic.Uint64
	rxData, rxParity, rxDupDropped, rxRecovered, rxUnrecovered atomic.Uint64
	rxFeedback, rxPassthrough                                  atomic.Uint64

	paramsFn   atomic.Pointer[func(int, int, time.Duration, uint64)]
	rttStatsFn atomic.Pointer[func() (time.Duration, time.Duration, time.Duration)]
	rxBudget   rxShardBudget

	rxQueueMu                 sync.Mutex
	rxQueue                   []deliveredPacket
	rxQueueHead, rxQueueCount int

	txMu           sync.Mutex
	clientTX       *txPeer
	lastTXPeer     *txPeer
	lastTXKey      peerAddrKey
	serverTXByAddr map[peerAddrKey]*txPeer
	serverTXBySess map[uint32]*txPeer

	activeMu    sync.Mutex
	activePeers map[*txPeer]struct{}

	rxMu         sync.Mutex
	lastRXPeer   *rxPeer
	rxBySess     map[uint32]*rxPeer
	dirtyRXPeers map[*rxPeer]struct{}
	authAddrs    map[peerAddrKey]time.Time
	unauthByIP   map[netip.Addr]int
	unauthPeers  int

	flushWake, closed chan struct{}
	closeOnce         sync.Once
	readBuf           []byte
}

func randSessionID() uint32 {
	var sb [4]byte
	_, _ = rand.Read(sb[:])
	return max(binary.BigEndian.Uint32(sb[:]), uint32(1))
}

// Wrap wraps raw with a QFast FEC PacketConn and starts its background flush/GC loop.
func Wrap(raw net.PacketConn, cfg Config) *PacketConn {
	ncfg, sessID := cfg.normalized(), randSessionID()
	rawUDP, _ := raw.(*net.UDPConn)
	var rawRemote net.Addr
	if rawUDP != nil {
		rawRemote = rawUDP.RemoteAddr()
	}
	pc := &PacketConn{
		raw: raw, rawUDP: rawUDP, rawRemoteAddr: rawRemote, rawConnected: rawRemote != nil,
		batch: newPlatformBatchIO(raw), cfg: ncfg, localSessionID: sessID,
		rxBudget:       rxShardBudget{authMax: ncfg.MaxRXShardBytes, unauthMax: ncfg.UnauthRXShardBytes},
		serverTXByAddr: make(map[peerAddrKey]*txPeer), serverTXBySess: make(map[uint32]*txPeer),
		activePeers: make(map[*txPeer]struct{}), rxBySess: make(map[uint32]*rxPeer),
		dirtyRXPeers: make(map[*rxPeer]struct{}), authAddrs: make(map[peerAddrKey]time.Time),
		unauthByIP: make(map[netip.Addr]int), flushWake: make(chan struct{}, 1),
		closed: make(chan struct{}), readBuf: make([]byte, HeaderSize+MaxShardBufSize+64),
	}
	storeFn(&pc.paramsFn, ncfg.OnParamsChanged)
	storeFn(&pc.rttStatsFn, ncfg.RTTStatsProvider)
	pc.cfg.RTTStatsProvider = func() (time.Duration, time.Duration, time.Duration) {
		if p := pc.rttStatsFn.Load(); p != nil && *p != nil {
			return (*p)()
		}
		return 0, 0, 0
	}
	_ = pc.SetReadBuffer(DefaultSocketBufBytes)
	_ = pc.SetWriteBuffer(DefaultSocketBufBytes)
	pc.owdDeltaMs.Store(uint32(OWDUnavailable))

	ctrl := newAdaptiveController(pc.cfg)
	if !ncfg.IsServer {
		pc.clientTX = newTXPeer(sessID, nil, pc.cfg)
		storeFn(&pc.clientTX.feedbackFn, ncfg.OnLinkFeedback)
		ctrl = pc.clientTX.controller()
	}
	d, p, ratio, _ := ctrl.current()
	pc.initRatioMilli = ratio
	pc.publishParams(nil, d, p, ctrl.currentTier(), ctrl.effectiveFlushInterval(), ratio)
	go pc.flushLoop()
	return pc
}

func (pc *PacketConn) SupportsGSO() bool                  { return pc.batch.supportsBatchWrite() }
func (pc *PacketConn) LocalAddr() net.Addr                { return pc.raw.LocalAddr() }
func (pc *PacketConn) SetDeadline(t time.Time) error      { return pc.raw.SetDeadline(t) }
func (pc *PacketConn) SetReadDeadline(t time.Time) error  { return pc.raw.SetReadDeadline(t) }
func (pc *PacketConn) SetWriteDeadline(t time.Time) error { return pc.raw.SetWriteDeadline(t) }
func (pc *PacketConn) SetOnLinkFeedback(fn func(LinkFeedback)) {
	pc.BindPeerFeedback(nil, fn)
}
func (pc *PacketConn) SetRTTStatsProvider(fn func() (time.Duration, time.Duration, time.Duration)) {
	storeFn(&pc.rttStatsFn, fn)
}
func (pc *PacketConn) RXShardBytesUsed() (int64, int64) {
	return pc.rxBudget.authUsed.Load(), pc.rxBudget.unauthUsed.Load()
}

// WriteRawUnwrapped transmits p directly on the underlying socket without FEC framing.
func (pc *PacketConn) WriteRawUnwrapped(p []byte, addr net.Addr) (int, error) {
	if pc.rawConnected {
		return pc.rawUDP.Write(p)
	}
	if pc.rawUDP != nil {
		if ua, ok := addr.(*net.UDPAddr); ok {
			if ap := ua.AddrPort(); ap.IsValid() {
				if ip := ap.Addr(); ip.Is4In6() {
					ap = netip.AddrPortFrom(ip.Unmap(), ap.Port())
				}
				return pc.rawUDP.WriteToUDPAddrPort(p, ap)
			}
			return pc.rawUDP.WriteToUDP(p, ua)
		}
	}
	return pc.raw.WriteTo(p, addr)
}

func (pc *PacketConn) SetReadBuffer(n int) error {
	if s, ok := pc.raw.(interface{ SetReadBuffer(int) error }); ok {
		return s.SetReadBuffer(n)
	}
	return nil
}

func (pc *PacketConn) SetWriteBuffer(n int) error {
	if s, ok := pc.raw.(interface{ SetWriteBuffer(int) error }); ok {
		return s.SetWriteBuffer(n)
	}
	return nil
}

func (pc *PacketConn) signalFlush() {
	select {
	case pc.flushWake <- struct{}{}:
	default:
	}
}

func (pc *PacketConn) lookupOrCreateTXPeer(addr net.Addr) *txPeer { return pc.txPeerFor(addr, true) }

func (pc *PacketConn) txPeerFor(addr net.Addr, create bool) *txPeer {
	if !pc.cfg.IsServer {
		return pc.clientTX
	}
	if addr == nil {
		return nil
	}
	pc.txMu.Lock()
	defer pc.txMu.Unlock()
	if create {
		return pc.getOrCreateTXPeerLocked(addr)
	}
	return pc.serverTXByAddr[makePeerAddrKey(addr)]
}

func (pc *PacketConn) decUnauthLocked(rp *rxPeer) {
	pc.unauthPeers = max(0, pc.unauthPeers-1)
	if rp.sourceIP.IsValid() {
		if c := pc.unauthByIP[rp.sourceIP]; c <= 1 {
			delete(pc.unauthByIP, rp.sourceIP)
		} else {
			pc.unauthByIP[rp.sourceIP] = c - 1
		}
	}
}

// MarkPeerAuthenticated promotes addr (and any existing unauthenticated RX sessions from addr)
// out of the anti-DoS unauthenticated budget.
func (pc *PacketConn) MarkPeerAuthenticated(addr net.Addr) {
	if !pc.cfg.IsServer || addr == nil {
		return
	}
	key, now := makePeerAddrKey(addr), time.Now()
	pc.rxMu.Lock()
	if pc.authAddrs != nil {
		pc.authAddrs[key] = now
		for _, rp := range pc.rxBySess {
			if !rp.authenticated && makePeerAddrKey(rp.lastAddr) == key {
				rp.authenticated = true
				rp.authAtom.Store(true)
				pc.decUnauthLocked(rp)
			}
		}
	}
	pc.rxMu.Unlock()
}

// BindPeerHooks attaches per-peer RTT and parameter-change callbacks on server sockets.
func (pc *PacketConn) BindPeerHooks(
	addr net.Addr, rttFn func() (time.Duration, time.Duration, time.Duration),
	paramsFn func(int, int, time.Duration, uint64),
) {
	if tp := pc.lookupOrCreateTXPeer(addr); addr != nil && pc.cfg.IsServer && tp != nil {
		ctrl := tp.controller()
		ctrl.setPeerHooks(rttFn, paramsFn)
		if paramsFn != nil {
			d, p, ratio, _ := ctrl.current()
			paramsFn(d, p, ctrl.effectiveFlushInterval(), ratio)
		}
	}
}

// ConfigurePeerTX updates a server peer's FEC settings dynamically from its control profile.
func (pc *PacketConn) ConfigurePeerTX(addr net.Addr, peerCfg Config) {
	if addr == nil || !pc.cfg.IsServer {
		return
	}
	ncfg := peerCfg.normalized()
	ncfg.IsServer, ncfg.RTTStatsProvider = true, pc.cfg.RTTStatsProvider
	if pc.cfg.MaxPayload > 0 && (ncfg.MaxPayload <= 0 || ncfg.MaxPayload > pc.cfg.MaxPayload) {
		ncfg.MaxPayload = pc.cfg.MaxPayload
	}
	tp := pc.lockLiveTXPeer(addr)
	if tp == nil {
		return
	}
	if sameTXConfig(tp.cfg, ncfg) {
		tp.mu.Unlock()
		return
	}
	tp.releaseBucketsLocked()
	tp.nextLargeGID = advanceGroupID(tp.nextLargeGID)
	tp.small.groupID = advanceGroupID(tp.small.groupID)
	pc.setPeerActiveLocked(tp, false)

	oldCtrl, nextCtrl := tp.controller(), newAdaptiveController(ncfg)
	nextCtrl.peerRTTStatsFn.Store(oldCtrl.peerRTTStatsFn.Load())
	nextCtrl.peerParamsFn.Store(oldCtrl.peerParamsFn.Load())
	nextCtrl.queueExcessFn.Store(oldCtrl.queueExcessFn.Load())
	nextCtrl.setLinkRateBps(oldCtrl.linkRateBps.Load())
	tp.cfg, tp.burstRemaining = ncfg, 0
	tp.ctrlPtr.Store(nextCtrl)
	if ncfg.Mode != ModeOff && ncfg.FirstPktDup {
		tp.burstRemaining = firstPktDupBurstCount
	}
	tp.resetWireRatioLocked(time.Now())
	d, p, ratio, _ := nextCtrl.current()
	tier, flush := nextCtrl.currentTier(), nextCtrl.effectiveFlushInterval()
	tp.mu.Unlock()
	pc.publishParams(tp, d, p, tier, flush, ratio)
}

// PeerTXConfig reports a server peer's active FEC mode, (D, P), and wire ratio.
func (pc *PacketConn) PeerTXConfig(addr net.Addr) (string, int, int, uint64, bool) {
	if tp := pc.txPeerFor(addr, false); pc.cfg.IsServer && tp != nil {
		ctrl := tp.controller()
		d, p, _, _ := ctrl.current()
		return ctrl.cfg.Mode, d, p, tp.effectiveRatioMilli(), true
	}
	return "", 0, 0, 1000, false
}

// SeedAdaptiveState pre-warms a peer's adaptive FEC controller from persisted link telemetry.
func (pc *PacketConn) SeedAdaptiveState(addr net.Addr, snap AdaptiveSnapshot) {
	if pc == nil || (snap.PhysLossBps == 0 && snap.RawLossBps == 0 && snap.BurstLenX100 <= 100) {
		return
	}
	if tp := pc.lookupOrCreateTXPeer(addr); tp != nil {
		ctrl := tp.controller()
		if d, p, ratio, changed := ctrl.seedAdaptiveState(snap, time.Now()); changed {
			pc.publishParams(tp, d, p, ctrl.currentTier(), ctrl.effectiveFlushInterval(), ratio)
		}
	}
}

// PeerAdaptiveSnapshot returns the live adaptive FEC snapshot for addr (nil on client side).
func (pc *PacketConn) PeerAdaptiveSnapshot(addr net.Addr) (AdaptiveSnapshot, bool) {
	if pc != nil {
		if tp := pc.txPeerFor(addr, false); tp != nil {
			return tp.controller().snapshotState(), true
		}
	}
	return AdaptiveSnapshot{}, false
}

func (pc *PacketConn) UnbindPeerHooks(addr net.Addr) {
	if tp := pc.txPeerFor(addr, false); addr != nil && pc.cfg.IsServer && tp != nil {
		tp.controller().setPeerHooks(nil, nil)
		tp.feedbackFn.Store(nil)
		tp.fastOwdFn.Store(nil)
	}
}

func (pc *PacketConn) BindPeerFeedback(addr net.Addr, fn func(LinkFeedback)) {
	if tp := pc.txPeerFor(addr, addr != nil && pc.cfg.IsServer); tp != nil {
		storeFn(&tp.feedbackFn, fn)
	}
}

func (pc *PacketConn) SetPeerFastOWDFn(addr net.Addr, fn func() bool) {
	if pc != nil {
		if tp := pc.lookupOrCreateTXPeer(addr); tp != nil {
			storeFn(&tp.fastOwdFn, fn)
		}
	}
}

func (pc *PacketConn) SetPeerLinkRate(addr net.Addr, wireBps uint64) {
	if pc != nil {
		if tp := pc.txPeerFor(addr, false); tp != nil {
			tp.controller().setLinkRateBps(wireBps)
		}
	}
}

func (pc *PacketConn) SetPeerQueueExcessFn(addr net.Addr, fn func() float64) {
	if pc != nil {
		if tp := pc.lookupOrCreateTXPeer(addr); tp != nil {
			tp.controller().setQueueExcessFn(fn)
		}
	}
}

func (pc *PacketConn) ConsumeFreshRawLossBpsFor(addr net.Addr) (uint16, bool) {
	if tp := pc.txPeerFor(addr, false); tp != nil {
		return tp.controller().consumeFreshRawLossBps()
	}
	return 0, false
}

func (pc *PacketConn) retireTXPeerLocked(key peerAddrKey, tp *txPeer, lockPeer bool) {
	tp.alive.Store(false)
	delete(pc.serverTXByAddr, key)
	delete(pc.serverTXBySess, tp.sessionID)
	if pc.lastTXPeer == tp {
		pc.lastTXPeer = nil
	}
	if lockPeer {
		tp.mu.Lock()
	}
	tp.inActiveSet = true
	pc.setPeerActiveLocked(tp, false)
	tp.releaseBucketsLocked()
	if lockPeer {
		tp.mu.Unlock()
	}
}

// MigrateTXPeer re-indexes a server peer's TX state after client NAT/IP migration.
func (pc *PacketConn) MigrateTXPeer(oldAddr, newAddr net.Addr) {
	if !pc.cfg.IsServer || oldAddr == nil || newAddr == nil {
		return
	}
	oldKey, newKey := makePeerAddrKey(oldAddr), makePeerAddrKey(newAddr)
	if oldKey == newKey {
		return
	}
	pc.MarkPeerAuthenticated(newAddr)
	pc.txMu.Lock()
	defer pc.txMu.Unlock()
	tp := pc.serverTXByAddr[oldKey]
	if tp == nil {
		return
	}
	if existing := pc.serverTXByAddr[newKey]; existing != nil && existing != tp {
		pc.retireTXPeerLocked(newKey, existing, true)
	}
	delete(pc.serverTXByAddr, oldKey)
	pc.serverTXByAddr[newKey] = tp
	tp.mu.Lock()
	tp.addr = newAddr
	tp.mu.Unlock()
	if pc.lastTXPeer == tp || pc.lastTXPeer == nil {
		pc.lastTXKey, pc.lastTXPeer = newKey, tp
	}
}

func (pc *PacketConn) publishParams(tp *txPeer, d, p, tier int, flush time.Duration, ratioMilli uint64) {
	if flush <= 0 {
		flush = pc.cfg.FlushInterval
	}
	pc.currentD.Store(int32(d))
	pc.currentP.Store(int32(p))
	pc.currentTier.Store(int32(tier))
	pc.ratioMilli.Store(ratioMilli)
	if (tp != nil && tp.controller().notifyPeerParams(d, p, flush, ratioMilli)) || (pc.cfg.IsServer && tp != nil) {
		return
	}
	if fn := pc.paramsFn.Load(); fn != nil && *fn != nil {
		(*fn)(d, p, flush, ratioMilli)
	}
}

func (pc *PacketConn) SetOnParamsChanged(fn func(int, int, time.Duration, uint64)) {
	storeFn(&pc.paramsFn, fn)
	if fn != nil {
		fn(int(pc.currentD.Load()), int(pc.currentP.Load()), pc.cfg.FlushInterval, pc.RatioMilli())
	}
}

func (pc *PacketConn) RatioMilli() uint64 {
	if !pc.cfg.IsServer && pc.clientTX != nil {
		return pc.clientTX.effectiveRatioMilli()
	}
	return max(pc.ratioMilli.Load(), uint64(1000))
}

func (pc *PacketConn) RatioMilliFor(addr net.Addr) uint64 {
	if !pc.cfg.IsServer || addr == nil {
		return pc.RatioMilli()
	}
	if tp := pc.txPeerFor(addr, false); tp != nil {
		return tp.effectiveRatioMilli()
	}
	return max(pc.initRatioMilli, uint64(1000))
}

// CurrentInterleaveFor returns the active sender block-interleaving depth (1..4) for addr.
func (pc *PacketConn) CurrentInterleaveFor(addr net.Addr) int {
	if tp := pc.txPeerFor(addr, false); tp != nil {
		return tp.controller().interleaveDepth()
	}
	return 1
}

// RatioFuncFor returns a low-overhead closure querying the FEC wire-to-payload ratio for remoteAddrFn.
func (pc *PacketConn) RatioFuncFor(remoteAddrFn func() net.Addr) func() uint64 {
	if !pc.cfg.IsServer && pc.cfg.Mode == ModeOff {
		return nil
	}
	if !pc.cfg.IsServer || remoteAddrFn == nil {
		return pc.RatioMilli
	}
	type cachedEntry struct {
		addr net.Addr
		key  peerAddrKey
		tp   *txPeer
	}
	var cache atomic.Pointer[cachedEntry]
	initR := max(pc.initRatioMilli, uint64(1000))
	return func() uint64 {
		addr := remoteAddrFn()
		if addr == nil {
			return initR
		}
		if ce := cache.Load(); ce != nil && ce.tp.alive.Load() && (ce.addr == addr || ce.key == makePeerAddrKey(addr)) {
			return ce.tp.effectiveRatioMilli()
		}
		if tp := pc.txPeerFor(addr, false); tp != nil {
			cache.Store(&cachedEntry{addr: addr, key: makePeerAddrKey(addr), tp: tp})
			return tp.effectiveRatioMilli()
		}
		return initR
	}
}

func (pc *PacketConn) Stats() Stats {
	return Stats{
		TxData: pc.txData.Load(), TxParity: pc.txParity.Load(), TxDup: pc.txDup.Load(),
		TxRawSeq: pc.txRawSeq.Load(), TxFeedback: pc.txFeedback.Load(),
		RxData: pc.rxData.Load(), RxParity: pc.rxParity.Load(), RxDupDropped: pc.rxDupDropped.Load(),
		RxRecovered: pc.rxRecovered.Load(), RxUnrecovered: pc.rxUnrecovered.Load(),
		RxFeedback: pc.rxFeedback.Load(), RxPassthrough: pc.rxPassthrough.Load(),
		CurrentD: int(pc.currentD.Load()), CurrentP: int(pc.currentP.Load()), CurrentTier: int(pc.currentTier.Load()),
		RatioMilli: pc.RatioMilli(), RawLossBps: uint16(pc.rawLossBps.Load()), DeliveryBps: pc.deliveryBps.Load(),
		ReorderPkts: uint16(pc.reorderPkts.Load()), ReorderAgeMs: uint16(pc.reorderAgeMs.Load()),
		OWDDeltaMs: uint16(pc.owdDeltaMs.Load()),
	}
}

func (pc *PacketConn) Close() error {
	pc.closeOnce.Do(func() {
		close(pc.closed)
		pc.txMu.Lock()
		for _, tp := range pc.serverTXByAddr {
			tp.alive.Store(false)
			tp.release()
		}
		if pc.clientTX != nil {
			pc.clientTX.alive.Store(false)
			pc.clientTX.release()
		}
		pc.serverTXByAddr, pc.serverTXBySess, pc.lastTXPeer = nil, nil, nil
		pc.txMu.Unlock()

		pc.activeMu.Lock()
		pc.activePeers = nil
		pc.activeMu.Unlock()

		pc.rxMu.Lock()
		for _, rp := range pc.rxBySess {
			rp.alive.Store(false)
			rp.mu.Lock()
			rp.release(&pc.rxBudget)
			rp.mu.Unlock()
		}
		pc.rxBySess, pc.dirtyRXPeers, pc.authAddrs, pc.unauthByIP, pc.lastRXPeer = nil, nil, nil, nil, nil
		pc.rxMu.Unlock()

		pc.rxQueueMu.Lock()
		for i := range pc.rxQueueCount {
			shardPool.put(pc.rxQueue[(pc.rxQueueHead+i)%len(pc.rxQueue)].buf)
		}
		pc.rxQueue, pc.rxQueueHead, pc.rxQueueCount = nil, 0, 0
		pc.rxQueueLen.Store(0)
		pc.rxQueueMu.Unlock()
		for i := range pc.rxUDPAddrCache {
			pc.rxUDPAddrCache[i].Store(nil)
		}
	})
	return pc.raw.Close()
}

func (pc *PacketConn) setPeerActiveLocked(tp *txPeer, on bool) bool {
	if tp.inActiveSet == on {
		return false
	}
	tp.inActiveSet = on
	pc.activeMu.Lock()
	if pc.activePeers != nil {
		if on {
			pc.activePeers[tp] = struct{}{}
		} else {
			delete(pc.activePeers, tp)
		}
	}
	pc.activeMu.Unlock()
	return on
}

func (pc *PacketConn) getOrCreateTXPeerLocked(addr net.Addr) *txPeer {
	if !pc.cfg.IsServer {
		return pc.clientTX
	}
	if pc.serverTXByAddr == nil {
		return nil
	}
	key := makePeerAddrKey(addr)
	if pc.lastTXPeer != nil && pc.lastTXKey == key && pc.lastTXPeer.alive.Load() {
		return pc.lastTXPeer
	}
	tp := pc.serverTXByAddr[key]
	if tp == nil {
		if len(pc.serverTXByAddr) >= MaxPeerStates {
			// O(1) Redis-style sampled LRU over lock-free lastTXNs (avoids locking 4096 peer mutexes).
			var oldKey peerAddrKey
			var oldTP *txPeer
			var oldTS int64
			const sampleLimit = 16
			sampled := 0
			for k, cand := range pc.serverTXByAddr {
				ts := cand.lastTXNs.Load()
				if oldTP == nil || ts < oldTS {
					oldTP, oldKey, oldTS = cand, k, ts
				}
				if sampled++; sampled >= sampleLimit {
					break
				}
			}
			if oldTP != nil {
				pc.retireTXPeerLocked(oldKey, oldTP, true)
			}
		}
		sid := randSessionID()
		for i := 0; pc.serverTXBySess[sid] != nil; i++ {
			if i < 16 {
				sid = randSessionID()
			} else if sid++; sid == 0 {
				sid = 1
			}
		}
		tp = newTXPeer(sid, addr, pc.cfg)
		pc.serverTXByAddr[key], pc.serverTXBySess[sid] = tp, tp
	}
	pc.lastTXKey, pc.lastTXPeer = key, tp
	return tp
}

func (pc *PacketConn) lockLiveTXPeer(addr net.Addr) *txPeer {
	if !pc.cfg.IsServer {
		if tp := pc.clientTX; tp != nil {
			tp.mu.Lock()
			if tp.alive.Load() {
				tp.addr = addr
				return tp
			}
			tp.mu.Unlock()
		}
		return nil
	}
	key := makePeerAddrKey(addr)
	for range 8 {
		pc.txMu.Lock()
		tp := pc.getOrCreateTXPeerLocked(addr)
		if tp == nil {
			pc.txMu.Unlock()
			return nil
		}
		tp.mu.Lock()
		stillMapped := pc.serverTXByAddr[key] == tp
		pc.txMu.Unlock()
		if tp.alive.Load() && stillMapped {
			tp.addr = addr
			return tp
		}
		tp.mu.Unlock()
	}
	return nil
}

type idleResumeInfo struct {
	changed    bool
	d, p, tier int
	flush      time.Duration
	ratio      uint64
}

func (tp *txPeer) checkFirstPktDupLocked(now time.Time, consume bool) bool {
	if tp.burstRemaining > 0 {
		if consume {
			tp.burstRemaining--
		}
		return true
	}
	return !tp.lastActive.IsZero() && now.Sub(tp.lastActive) >= firstPktDupIdleWindow
}

func (tp *txPeer) checkLargeResumeLocked(ctrl *adaptiveController, now time.Time) (res idleResumeInfo) {
	if tp.lastLargeActive.IsZero() || now.Sub(tp.lastLargeActive) >= tierIdleResetWindow {
		res.d, res.p, res.ratio, res.changed = ctrl.onIdleResume(now)
		res.tier, res.flush = ctrl.currentTier(), ctrl.effectiveFlushInterval()
		tp.resetWireRatioLocked(now)
	}
	tp.lastLargeActive = now
	return
}

func (tp *txPeer) appendBucketShardLocked(
	bkt *txBucket, seg []byte, d, parity int, now time.Time, baseFlags uint8, deferCopy bool,
) (gid uint32, idx int, dseq uint16, flags uint8) {
	if bkt.count == 0 {
		if baseFlags&flagSmallBucket == 0 {
			bkt.groupID = tp.allocLargeGroupIDLocked()
		}
		bkt.plannedD, bkt.plannedP, bkt.startedAt = d, parity, now
		bkt.maxLen, bkt.xorLen, bkt.xorMode, bkt.hasDeferred = 0, 0, parity == 1 && d >= 2, false
	}
	gid, idx, dseq, flags = bkt.groupID, bkt.count, tp.dataSeq, baseFlags
	tp.dataSeq++
	if bkt.xorMode {
		flags |= flagXOROnly
	}
	if deferCopy {
		bkt.addDeferred(seg, bkt.xorMode)
	} else if bkt.xorMode {
		bkt.addXOR(seg)
	} else {
		bkt.addRS(seg)
	}
	return
}

func (pc *PacketConn) postTX(
	tp *txPeer, ctrl *adaptiveController, res idleResumeInfo,
	addr net.Addr, pkts, bytes int, now time.Time, promote, emitOwd bool,
) {
	if res.changed {
		pc.publishParams(tp, res.d, res.p, res.tier, res.flush, res.ratio)
	}
	if pkts > 0 {
		ctrl.recordTx(pkts, bytes)
		if promote {
			if pd, pp, pt, pf, pr, ok := ctrl.maybePromoteTX(now); ok {
				tp.clampRatioOnPromote(pr)
				pc.publishParams(tp, pd, pp, pt, pf, pr)
			}
		}
		if emitOwd {
			pc.maybeSendOwdSample(tp, addr, now)
		}
	}
}

func writeRet(n int, err error) (int, error) {
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (pc *PacketConn) writeIovs(pkts []txPacketIov, addr net.Addr) error {
	if pc.batch != nil {
		return pc.batch.writeIovBatch(pkts, addr)
	}
	for i := range pkts {
		if err := pc.emitWire(pkts[i].hdr[:], pkts[i].payload, addr, false); err != nil {
			return err
		}
	}
	return nil
}

// WritePacketGSO transmits a coalesced QUIC GSO buffer using UDP_SEGMENT (P==0) or sendmmsg (P>0).
func (pc *PacketConn) WritePacketGSO(b []byte, addr net.Addr, gsoSize uint16) (int, error) {
	segSz, totalLen := int(gsoSize), len(b)
	if totalLen == 0 {
		return 0, nil
	}
	if segSz <= 0 || totalLen <= segSz || pc.batch == nil {
		return pc.WriteTo(b, addr)
	}
	if !pc.cfg.IsServer && pc.cfg.Mode == ModeOff {
		return writeRet(totalLen, pc.batch.writeSegmented(b, segSz, addr, true))
	}
	if segSz > MaxPayloadSize {
		return pc.writeSplitSingle(b, segSz, addr)
	}
	now, tp := time.Now(), pc.lockLiveTXPeer(addr)
	if tp == nil {
		return 0, net.ErrClosed
	}
	tpCfg, ctrl := tp.cfg, tp.controller()
	if tpCfg.Mode == ModeOff {
		tp.mu.Unlock()
		return writeRet(totalLen, pc.batch.writeSegmented(b, segSz, addr, true))
	}
	if segSz <= tpCfg.SmallThreshold || (tpCfg.FirstPktDup && tp.checkFirstPktDupLocked(now, false)) {
		tp.mu.Unlock()
		return pc.writeSplitSingle(b, segSz, addr)
	}
	res := tp.checkLargeResumeLocked(ctrl, now)
	tp.lastTX, tp.lastActive = now, now
	tp.lastTXNs.Store(now.UnixNano())
	d, parity, _, rawLossBps := ctrl.current()
	if parity == 0 {
		return pc.writeGSORawSeqLocked(tp, tpCfg, ctrl, res, b, segSz, totalLen, addr, now, rawLossBps)
	}
	return pc.writeGSOFECLocked(tp, tpCfg, ctrl, res, b, segSz, totalLen, d, parity, addr, now)
}

func (pc *PacketConn) writeGSORawSeqLocked(
	tp *txPeer, tpCfg Config, ctrl *adaptiveController, res idleResumeInfo,
	b []byte, segSz, totalLen int, addr net.Addr, now time.Time, rawLossBps uint16,
) (int, error) {
	sessID, segCount, baseSeq := tp.sessionID, (len(b)+segSz-1)/segSz, tp.rawSeq
	tp.rawSeq += uint32(segCount)
	tp.recordWireBytesKindLocked(uint64(len(b)), uint64(len(b)+segCount*HeaderSize), true, now)
	tp.mu.Unlock()

	gb := gsoPool.get(segCount*HeaderSize + len(b))
	out := (*gb)[:0]
	largeCount, largeBytes := 0, 0
	for i, rem := 0, b; len(rem) > 0; i++ {
		l, flags := min(len(rem), segSz), uint8(0)
		if l <= tpCfg.SmallThreshold {
			flags = flagSmallBucket
		} else {
			largeCount++
			largeBytes += l
		}
		off := len(out)
		out = out[:off+HeaderSize+l]
		encodeHeader(out[off:], frameRawSeq, flags, 0, 0, 0, sessID, baseSeq+uint32(i))
		copy(out[off+HeaderSize:], rem[:l])
		rem = rem[l:]
	}
	err := pc.batch.writeSegmented(out, HeaderSize+segSz, addr, rawLossBps < 50)
	gsoPool.put(gb)
	pc.postTX(tp, ctrl, res, addr, largeCount, largeBytes, now, true, true)
	pc.txRawSeq.Add(uint64(segCount))
	return writeRet(totalLen, err)
}

func (pc *PacketConn) writeGSOFECLocked(
	tp *txPeer, tpCfg Config, ctrl *adaptiveController, res idleResumeInfo,
	b []byte, segSz, totalLen, d, parity int, addr net.Addr, now time.Time,
) (int, error) {
	var tail []byte
	if last := len(b) % segSz; last > 0 && last <= tpCfg.SmallThreshold {
		tail, b = b[len(b)-last:], b[:len(b)-last]
	}
	sessID, segCount := tp.sessionID, (len(b)+segSz-1)/segSz
	pktBuf := txPktsPool.Get().(*[maxTXPktBatch]txPacketIov)
	pkts := pktBuf[:0]
	type paritySlot struct {
		dg       detachedParityGroup
		insertAt int
	}
	var slotsArr [48]paritySlot
	slots := slotsArr[:0]
	enforceCap, maxOHPct := tpCfg.Mode == ModeAuto, ctrl.effectiveMaxOHPct(false)
	useMedium := tpCfg.Mode == ModeAuto && segSz <= tpCfg.mediumThreshold()
	interleave := 1
	if tpCfg.Mode == ModeAuto && !useMedium {
		interleave = ctrl.interleaveDepth()
	}
	var prechargedParity uint64

	for rem := b; len(rem) > 0; {
		l := min(len(rem), segSz)
		seg := rem[:l]
		rem = rem[l:]
		var bkt *txBucket
		if useMedium {
			bkt = &tp.medium
		} else {
			bkt = &tp.large[tp.interleaveCur%uint32(interleave)]
			tp.interleaveCur++
		}
		gid, idx, dseq, flags := tp.appendBucketShardLocked(bkt, seg, d, parity, now, flagDataSeq, true)
		var item txPacketIov
		encodeHeader(item.hdr[:], frameData, flags, uint8(dseq>>8), uint8(dseq), uint8(idx), sessID, gid)
		item.payload = seg
		pkts = append(pkts, item)
		if bkt.count >= bkt.plannedD {
			if dg, ok := bkt.detachLocked(sessID, addr, 0, enforceCap, maxOHPct, 0, false); ok {
				slots = append(slots, paritySlot{dg: dg, insertAt: len(pkts)})
				prechargedParity += dg.wireBytes()
				for range dg.actualP {
					pkts = append(pkts, txPacketIov{})
				}
			}
		}
	}
	// Materialize only the partial (< plannedD) leftover open buckets before unlocking;
	// all completed groups detached above encode directly from b outside tp.mu with zero pool copies!
	tp.materializeOpenBucketsLocked()
	needSignalFlush := tp.hasOpenBucketsLocked() && pc.setPeerActiveLocked(tp, true)
	tp.recordWireBytesKindLocked(uint64(len(b)), uint64(len(b)+segCount*HeaderSize)+prechargedParity, true, now)
	tp.mu.Unlock()

	if needSignalFlush {
		pc.signalFlush()
	}

	var borrowedArr [48]*[]byte
	borrowed, anyFailed := borrowedArr[:0], false
	var parityCount, parityWireBytes uint64
	for si := range slots {
		dg, base := &slots[si].dg, slots[si].insertAt
		if parBuf, cnt, wb, ok := fillParityIovs(dg, pkts[base:base+dg.actualP]); ok {
			if parBuf != nil {
				borrowed = append(borrowed, parBuf)
			}
			parityCount += cnt
			parityWireBytes += wb
		} else {
			anyFailed = true
		}
	}
	validPkts := pkts
	if anyFailed {
		n := 0
		for i := range pkts {
			if pkts[i].hdr[0] != 0 {
				pkts[n], n = pkts[i], n+1
			}
		}
		validPkts = pkts[:n]
	}
	// Co-batch periodic OWD timestamp probe right behind the data/parity sendmmsg burst
	// to avoid an extra syscall and prevent fq_codel sparse-flow queue bypass distortion.
	coBatchedOwd := false
	if len(validPkts) < len(pktBuf) {
		if pkt, ok := tp.tryClaimOwdFrame(now); ok {
			var item txPacketIov
			copy(item.hdr[:], pkt[:HeaderSize])
			item.payload = zeroOwdTail[:]
			validPkts = append(validPkts, item)
			coBatchedOwd = true
		}
	}
	err := pc.writeIovs(validPkts, addr)
	putTXPkts(pktBuf, len(validPkts))
	for _, bp := range borrowed {
		putParityBuf(bp)
	}
	for si := range slots {
		slots[si].dg.releaseShards()
	}
	pc.postTX(tp, ctrl, res, addr, segCount, len(b), now, true, !coBatchedOwd)
	pc.txData.Add(uint64(segCount))
	if parityCount > 0 {
		pc.txParity.Add(parityCount)
	}
	if parityWireBytes < prechargedParity {
		tp.refundParityWireBytes(prechargedParity - parityWireBytes)
	}
	if err == nil && len(tail) > 0 {
		_, err = pc.WriteTo(tail, addr)
	}
	return writeRet(totalLen, err)
}

func putTXPkts(pktBuf *[maxTXPktBatch]txPacketIov, n int) {
	for i := range min(n, len(pktBuf)) {
		pktBuf[i].payload = nil
	}
	txPktsPool.Put(pktBuf)
}

func padShards(dst [][]byte, src []*[]byte, lens []int, n, shardSize int) {
	for i := range n {
		if src[i] != nil {
			buf := (*src[i])[:shardSize]
			clear(buf[lens[i]:shardSize])
			dst[i] = buf
		}
	}
}

func fillParityIovs(dg *detachedParityGroup, dst []txPacketIov) (*[]byte, uint64, uint64, bool) {
	if dg.xorMode && dg.actualP == 1 {
		if dg.hasDeferred {
			if dg.xorBuf == nil {
				dg.xorBuf = shardPool.get(MaxShardBufSize)
				dg.xorLen = 0
			}
			for i := range dg.actualD {
				if seg := dg.rawSegs[i]; seg != nil {
					xorFold(&dg.xorBuf, &dg.xorLen, seg, true)
					dg.rawSegs[i] = nil
				}
			}
			dg.hasDeferred = false
			dg.shardSize = max(dg.shardSize, dg.xorLen)
		}
		if dg.xorBuf != nil {
			encodeHeader(dst[0].hdr[:], frameParity, dg.flags, uint8(dg.actualD), 1, uint8(dg.actualD), dg.sessionID, dg.groupID)
			dst[0].payload = (*dg.xorBuf)[:dg.shardSize]
			return nil, 1, uint64(HeaderSize + dg.shardSize), true
		}
	}
	need := dg.actualP * dg.shardSize
	parBuf := getParityBuf(need)
	pSlice := (*parBuf)[:need]
	if dg.hasDeferred && dg.actualP <= 3 {
		if err := encodeParityIncremental(dg, pSlice); err != nil {
			putParityBuf(parBuf)
			return nil, 0, 0, false
		}
	} else {
		if dg.hasDeferred {
			for i := range dg.actualD {
				if seg := dg.rawSegs[i]; seg != nil {
					sb := shardPool.get(MaxShardBufSize)
					slen := encodeDataShard(*sb, seg)
					dg.shards[i], dg.lens[i] = sb, slen
					dg.rawSegs[i] = nil
				}
			}
			dg.hasDeferred = false
		}
		work := rsWorkPool.Get().(*[MaxTotalShards][]byte)
		padShards(work[:], dg.shards[:], dg.lens[:], dg.actualD, dg.shardSize)
		for i := range dg.actualP {
			work[dg.actualD+i] = pSlice[i*dg.shardSize : (i+1)*dg.shardSize]
		}
		err := encodeParity(work[:dg.actualD+dg.actualP], dg.actualD, dg.actualP, dg.shardSize)
		clear(work[:dg.actualD+dg.actualP])
		rsWorkPool.Put(work)
		if err != nil {
			putParityBuf(parBuf)
			return nil, 0, 0, false
		}
	}
	for i := range dg.actualP {
		encodeHeader(
			dst[i].hdr[:], frameParity, dg.flags,
			uint8(dg.actualD), uint8(dg.actualP), uint8(dg.actualD+i), dg.sessionID, dg.groupID,
		)
		dst[i].payload = pSlice[i*dg.shardSize : (i+1)*dg.shardSize]
	}
	return parBuf, uint64(dg.actualP), dg.wireBytes(), true
}

func getParityBuf(need int) *[]byte {
	if need <= HeaderSize+MaxShardBufSize {
		return wirePool.get(need)
	}
	return gsoPool.get(need)
}

func putParityBuf(bp *[]byte) {
	if cap(*bp) >= gsoPoolCap {
		gsoPool.put(bp)
		return
	}
	wirePool.put(bp)
}

func (pc *PacketConn) writeSplitSingle(b []byte, segSz int, addr net.Addr) (int, error) {
	for total := len(b); len(b) > 0; {
		l := min(len(b), segSz)
		if _, err := pc.WriteTo(b[:l], addr); err != nil {
			return 0, err
		}
		if b = b[l:]; len(b) == 0 {
			return total, nil
		}
	}
	return 0, nil
}

func (pc *PacketConn) emitWire(hdr, p []byte, addr net.Addr, dup bool) error {
	wb := wirePool.get(HeaderSize + len(p))
	pkt := (*wb)[:HeaderSize+len(p)]
	copy(pkt[:HeaderSize], hdr)
	copy(pkt[HeaderSize:], p)
	_, err := pc.WriteRawUnwrapped(pkt, addr)
	if err == nil && dup {
		pkt[0] |= flagDup
		_, _ = pc.WriteRawUnwrapped(pkt, addr)
		pc.txDup.Add(1)
	}
	wirePool.put(wb)
	return err
}

func (pc *PacketConn) emitSingleOrDup(hdr [HeaderSize]byte, p []byte, addr net.Addr, dup bool) error {
	if pc.batch == nil {
		return pc.emitWire(hdr[:], p, addr, dup)
	}
	dupSent, err := pc.batch.writeSingleOrDup(hdr, p, addr, dup)
	if dupSent {
		pc.txDup.Add(1)
	}
	return err
}

func (pc *PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if (!pc.cfg.IsServer && pc.cfg.Mode == ModeOff) || len(p) == 0 || len(p) > MaxPayloadSize {
		return pc.WriteRawUnwrapped(p, addr)
	}
	now, tp := time.Now(), pc.lockLiveTXPeer(addr)
	if tp == nil {
		return 0, net.ErrClosed
	}
	tpCfg, ctrl := tp.cfg, tp.controller()
	if tpCfg.Mode == ModeOff {
		tp.mu.Unlock()
		return pc.WriteRawUnwrapped(p, addr)
	}
	isSmall := len(p) <= tpCfg.SmallThreshold
	shouldDup := tpCfg.FirstPktDup && tp.checkFirstPktDupLocked(now, true)
	tp.lastTX = now
	tp.lastTXNs.Store(now.UnixNano())
	var res idleResumeInfo
	largePkts, largeBytes := 0, 0
	if !isSmall {
		res = tp.checkLargeResumeLocked(ctrl, now)
		largePkts, largeBytes = 1, len(p)
	}
	tp.lastActive = now
	if isSmall && !shouldDup && tpCfg.Mode == ModeAuto && tpCfg.Profile != ProfileExtreme &&
		!isFECFrame(p) && tp.shouldBypassTinyACKLocked(len(p), now) {
		tp.mu.Unlock()
		return pc.WriteRawUnwrapped(p, addr)
	}
	d, parity, _, _ := ctrl.current()
	if isSmall && parity > 0 {
		d, parity = ctrl.smallParity()
	}
	sessID, wBytes := tp.sessionID, uint64(HeaderSize+len(p))
	if shouldDup && tpCfg.Mode != ModeAuto {
		wBytes *= 2
	}
	var hdr [HeaderSize]byte
	if parity == 0 {
		seq := tp.rawSeq
		tp.rawSeq++
		tp.recordWireBytesKindLocked(uint64(len(p)), wBytes, !isSmall, now)
		tp.mu.Unlock()
		pc.postTX(tp, ctrl, res, addr, largePkts, largeBytes, now, false, true)
		var flags uint8
		if isSmall {
			flags = flagSmallBucket
		}
		encodeHeader(hdr[:], frameRawSeq, flags, 0, 0, 0, sessID, seq)
		err := pc.emitSingleOrDup(hdr, p, addr, shouldDup)
		pc.txRawSeq.Add(1)
		return writeRet(len(p), err)
	}

	var bkt *txBucket
	baseFlags := flagDataSeq
	if isSmall {
		bkt, baseFlags = &tp.small, flagDataSeq|flagSmallBucket
	} else if tpCfg.Mode == ModeAuto && len(p) <= tpCfg.mediumThreshold() {
		bkt = &tp.medium
	} else {
		interleave := 1
		if tpCfg.Mode == ModeAuto {
			interleave = ctrl.interleaveDepth()
		}
		bkt = &tp.large[tp.interleaveCur%uint32(interleave)]
		tp.interleaveCur++
	}
	gid, idx, dseq, flags := tp.appendBucketShardLocked(bkt, p, d, parity, now, baseFlags, false)
	var detached detachedParityGroup
	var hasDetached, needSignalFlush bool
	var prechargedParity uint64
	if bkt.count >= bkt.plannedD {
		maxOH := ctrl.effectiveMaxOHPct(isSmall)
		detached, hasDetached = bkt.detachLocked(
			sessID, addr, flags&flagSmallBucket, tpCfg.Mode == ModeAuto, maxOH, 0, false,
		)
		if hasDetached {
			prechargedParity = detached.wireBytes()
		}
	} else {
		needSignalFlush = pc.setPeerActiveLocked(tp, true)
	}
	tp.recordWireBytesKindLocked(uint64(len(p)), wBytes+prechargedParity, !isSmall, now)
	tp.mu.Unlock()

	if needSignalFlush {
		pc.signalFlush()
	}
	encodeHeader(hdr[:], frameData, flags, uint8(dseq>>8), uint8(dseq), uint8(idx), sessID, gid)
	if pc.batch != nil && hasDetached && (detached.addr == addr || makePeerAddrKey(detached.addr) == makePeerAddrKey(addr)) {
		pktBuf := txPktsPool.Get().(*[maxTXPktBatch]txPacketIov)
		pktBuf[0] = txPacketIov{hdr: hdr, payload: p}
		dataCnt := 1
		if shouldDup {
			dupHdr := hdr
			dupHdr[0] |= flagDup
			pktBuf[1] = txPacketIov{hdr: dupHdr, payload: p}
			dataCnt = 2
		}
		cnt := dataCnt
		var parBuf *[]byte
		var parCnt, sentWB uint64
		if detached.actualD > 0 && detached.actualP > 0 && detached.shardSize > 0 {
			if pb, c, wb, ok := fillParityIovs(&detached, pktBuf[cnt:cnt+detached.actualP]); ok {
				parBuf, parCnt, sentWB = pb, c, wb
				cnt += detached.actualP
			}
		}
		coBatchedOwd := false
		if !isSmall && cnt < len(pktBuf) {
			if pkt, ok := tp.tryClaimOwdFrame(now); ok {
				copy(pktBuf[cnt].hdr[:], pkt[:HeaderSize])
				pktBuf[cnt].payload = zeroOwdTail[:]
				cnt++
				coBatchedOwd = true
			}
		}
		sentCnt, batchErr := pc.batch.writeIovBatchCount(pktBuf[:cnt], addr)
		putTXPkts(pktBuf, cnt)
		if parBuf != nil {
			putParityBuf(parBuf)
		}
		detached.releaseShards()
		pc.postTX(tp, ctrl, res, addr, largePkts, largeBytes, now, true, !coBatchedOwd)
		var err error
		if sentCnt == 0 {
			err = batchErr
		}
		if shouldDup && sentCnt >= 2 {
			pc.txDup.Add(1)
		}
		pc.txData.Add(1)
		sentParity := min(uint64(max(0, sentCnt-dataCnt)), parCnt)
		if sentParity > 0 {
			pc.txParity.Add(sentParity)
		}
		var actualParityWB uint64
		if sentParity == parCnt {
			actualParityWB = sentWB
		} else {
			actualParityWB = sentParity * uint64(HeaderSize+detached.shardSize)
		}
		if actualParityWB < prechargedParity {
			tp.refundParityWireBytes(prechargedParity - actualParityWB)
		}
		return writeRet(len(p), err)
	}
	pc.postTX(tp, ctrl, res, addr, largePkts, largeBytes, now, true, true)
	err := pc.emitSingleOrDup(hdr, p, addr, shouldDup)
	pc.txData.Add(1)
	if hasDetached {
		pc.sendDetachedParity(tp, &detached, prechargedParity)
	}
	return writeRet(len(p), err)
}

func (pc *PacketConn) sendDetachedParity(tp *txPeer, g *detachedParityGroup, precharged uint64) {
	defer g.releaseShards()
	var wb uint64
	if g.actualD > 0 && g.actualP > 0 && g.shardSize > 0 {
		pktBuf := txPktsPool.Get().(*[maxTXPktBatch]txPacketIov)
		if parBuf, cnt, sentWB, ok := fillParityIovs(g, pktBuf[:g.actualP]); ok {
			_ = pc.writeIovs(pktBuf[:g.actualP], g.addr)
			pc.txParity.Add(cnt)
			wb = sentWB
			if parBuf != nil {
				putParityBuf(parBuf)
			}
		}
		putTXPkts(pktBuf, g.actualP)
	}
	if wb < precharged {
		tp.refundParityWireBytes(precharged - wb)
	}
}

type pendingParity struct {
	tp *txPeer
	dg detachedParityGroup
}

type pendingFB struct {
	fb   feedbackMsg
	addr net.Addr
}

type rxSnapItem struct {
	rp   *rxPeer
	addr net.Addr
}

func (pc *PacketConn) flushLoop() {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()

	var gcCh <-chan time.Time
	var gcTicker *time.Ticker
	var gcTimer *time.Timer
	var gcArmed bool
	if pc.cfg.IsServer {
		gcTicker = time.NewTicker(15 * time.Second)
		defer gcTicker.Stop()
		gcCh = gcTicker.C
	} else {
		// Client connections only ever talk to one server: avoid unconditional 15s CPU wakeups
		// when idle, and only arm a one-shot GC timer while buffered RX shards exist.
		gcTimer = time.NewTimer(time.Hour)
		gcTimer.Stop()
		defer gcTimer.Stop()
	}

	var txSnap []*txPeer
	var pending []pendingParity
	var pendingFBs []pendingFB
	var rxSnap []rxSnapItem
	var rxClean []*rxPeer
	for {
		if !pc.cfg.IsServer {
			if gcArmed {
				gcCh = gcTimer.C
			} else {
				gcCh = nil
			}
		}
		select {
		case <-pc.closed:
			return
		case <-pc.flushWake:
		case <-timer.C:
		case <-gcCh:
			if !pc.cfg.IsServer {
				gcArmed = false
			}
			pc.gcIdlePeers(time.Now())
		}
		now := time.Now()
		var nextDue time.Duration
		updateDue := func(rem time.Duration) {
			if rem = max(rem, time.Millisecond); nextDue == 0 || rem < nextDue {
				nextDue = rem
			}
		}
		txSnap, pending = pc.flushActiveTXPeers(now, txSnap[:0], pending[:0], updateDue)
		clear(txSnap)
		rxSnap, rxClean, pendingFBs = pc.flushDirtyRXPeers(now, rxSnap[:0], rxClean[:0], pendingFBs[:0], updateDue)
		clear(rxSnap)
		clear(rxClean)
		for i := range pending {
			pc.sendDetachedParity(pending[i].tp, &pending[i].dg, pending[i].dg.wireBytes())
		}
		clear(pending)
		for i := range pendingFBs {
			pc.sendFeedback(pendingFBs[i].fb, pendingFBs[i].addr)
		}
		clear(pendingFBs)
		if nextDue > 0 {
			timer.Reset(nextDue)
		}
		if !pc.cfg.IsServer {
			hasShards := pc.rxBudget.authUsed.Load()+pc.rxBudget.unauthUsed.Load() > 0
			if hasShards && !gcArmed {
				gcTimer.Reset(15 * time.Second)
				gcArmed = true
			} else if !hasShards && gcArmed {
				gcTimer.Stop()
				gcArmed = false
			}
		}
	}
}

func (pc *PacketConn) flushActiveTXPeers(
	now time.Time, txSnap []*txPeer, pending []pendingParity, updateDue func(time.Duration),
) ([]*txPeer, []pendingParity) {
	if pc.cfg.IsServer || pc.cfg.Mode != ModeOff {
		pc.activeMu.Lock()
		for tp := range pc.activePeers {
			txSnap = append(txSnap, tp)
		}
		pc.activeMu.Unlock()
	}
	for _, tp := range txSnap {
		tp.mu.Lock()
		if !tp.alive.Load() || tp.addr == nil || tp.cfg.Mode == ModeOff {
			pc.setPeerActiveLocked(tp, false)
			tp.mu.Unlock()
			continue
		}
		tpCfg, ctrl := tp.cfg, tp.controller()
		buckets := [...]struct {
			b *txBucket
			f uint8
		}{
			{&tp.large[0], 0}, {&tp.large[1], 0}, {&tp.large[2], 0}, {&tp.large[3], 0},
			{&tp.medium, 0}, {&tp.small, flagSmallBucket},
		}
		for _, bk := range buckets {
			if bk.b.count == 0 {
				continue
			}
			if rem := ctrl.effectiveFlushInterval() - now.Sub(bk.b.startedAt); rem > 0 {
				updateDue(rem)
				continue
			}
			boostSP, allowTriple := 0, false
			if tpCfg.Mode == ModeAuto && !bk.b.xorMode && bk.b.count <= 6 && !ctrl.isCongested() {
				_, boostSP = ctrl.smallParity()
				if tpCfg.Profile == ProfileExtreme && bk.b.count == 1 && !tpCfg.explicitMaxOverhead {
					_, _, _, lossBps := ctrl.current()
					allowTriple = lossBps >= 500
				}
			}
			dg, ok := bk.b.detachLocked(
				tp.sessionID, tp.addr, bk.f, tpCfg.Mode == ModeAuto,
				ctrl.effectiveMaxOHPct(bk.f != 0), boostSP, allowTriple,
			)
			if ok {
				tp.recordWireBytesKindLocked(0, dg.wireBytes(), bk.f == 0, now)
				pending = append(pending, pendingParity{tp: tp, dg: dg})
			}
		}
		if !tp.hasOpenBucketsLocked() {
			pc.setPeerActiveLocked(tp, false)
		}
		tp.mu.Unlock()
	}
	return txSnap, pending
}

func (pc *PacketConn) flushDirtyRXPeers(
	now time.Time, snap []rxSnapItem, clean []*rxPeer, pendingFBs []pendingFB, updateDue func(time.Duration),
) ([]rxSnapItem, []*rxPeer, []pendingFB) {
	pc.rxMu.Lock()
	for rp := range pc.dirtyRXPeers {
		if rp.lastAddr == nil || !rp.alive.Load() {
			delete(pc.dirtyRXPeers, rp)
			continue
		}
		snap = append(snap, rxSnapItem{rp: rp, addr: rp.lastAddr})
	}
	pc.rxMu.Unlock()

	for _, it := range snap {
		rp := it.rp
		rp.mu.Lock()
		if !rp.alive.Load() || !rp.fbDirty {
			rp.mu.Unlock()
			clean = append(clean, rp)
			continue
		}
		if now.Before(rp.fbDue) {
			updateDue(rp.fbDue.Sub(now))
			rp.mu.Unlock()
			continue
		}
		if fb := rp.maybeBuildFeedback(now, false, &pc.rxUnrecovered); fb != nil {
			pendingFBs = append(pendingFBs, pendingFB{fb: *fb, addr: it.addr})
			if _, due := rp.schedulePendingFeedback(now); rp.fbDirty {
				updateDue(due.Sub(now))
			} else {
				clean = append(clean, rp)
			}
		} else if minRem := rp.nextUnsettledDue(now); minRem > 0 {
			rp.fbDirty, rp.fbDue = true, now.Add(minRem)
			rp.dirtyAtm.Store(true)
			updateDue(minRem)
		} else {
			rp.fbDirty, rp.fbDue = false, time.Time{}
			rp.dirtyAtm.Store(false)
			clean = append(clean, rp)
		}
		rp.mu.Unlock()
	}
	if len(clean) > 0 {
		pc.rxMu.Lock()
		for _, rp := range clean {
			if !rp.dirtyAtm.Load() {
				delete(pc.dirtyRXPeers, rp)
			}
		}
		pc.rxMu.Unlock()
	}
	return snap, clean, pendingFBs
}

func (pc *PacketConn) gcIdlePeers(now time.Time) {
	if pc.cfg.IsServer {
		pc.txMu.Lock()
		for k, tp := range pc.serverTXByAddr {
			tp.mu.Lock()
			if now.Sub(tp.lastTX) >= peerIdleTimeout {
				pc.retireTXPeerLocked(k, tp, false)
			}
			tp.mu.Unlock()
		}
		pc.txMu.Unlock()
	}
	var live []*rxPeer
	pc.rxMu.Lock()
	for sid, rp := range pc.rxBySess {
		ttl := peerIdleTimeout
		if !rp.authenticated {
			ttl = unauthPeerIdleTimeout
		}
		if now.Sub(rp.lastSeen) >= ttl {
			pc.deleteRXPeerLocked(sid, rp)
		} else {
			live = append(live, rp)
		}
	}
	for k, ts := range pc.authAddrs {
		if now.Sub(ts) >= peerIdleTimeout*2 {
			delete(pc.authAddrs, k)
		}
	}
	pc.rxMu.Unlock()
	for _, rp := range live {
		rp.mu.Lock()
		if rp.alive.Load() {
			rp.evictExpiredGroups(now, &pc.rxUnrecovered, &pc.rxBudget)
		}
		rp.mu.Unlock()
	}
}

func (pc *PacketConn) deleteRXPeerLocked(sid uint32, rp *rxPeer) {
	rp.alive.Store(false)
	if !rp.authenticated {
		pc.decUnauthLocked(rp)
	}
	delete(pc.dirtyRXPeers, rp)
	rp.mu.Lock()
	rp.release(&pc.rxBudget)
	rp.mu.Unlock()
	delete(pc.rxBySess, sid)
	if pc.lastRXPeer == rp {
		pc.lastRXPeer, pc.lastRXSess = nil, 0
	}
}

func (pc *PacketConn) popQueuedPacket(dst []byte) (int, net.Addr, bool) {
	if pc.rxQueueLen.Load() == 0 {
		return 0, nil, false
	}
	pc.rxQueueMu.Lock()
	if pc.rxQueueCount == 0 {
		pc.rxQueueLen.Store(0)
		pc.rxQueueMu.Unlock()
		return 0, nil, false
	}
	pkt := pc.rxQueue[pc.rxQueueHead]
	pc.rxQueue[pc.rxQueueHead] = deliveredPacket{}
	pc.rxQueueHead = (pc.rxQueueHead + 1) % len(pc.rxQueue)
	pc.rxQueueCount--
	pc.rxQueueLen.Store(int32(pc.rxQueueCount))
	pc.rxQueueMu.Unlock()
	n := copy(dst, pkt.data)
	shardPool.put(pkt.buf)
	return n, pkt.addr, true
}

func (pc *PacketConn) enqueueRecovered(payload []byte, addr net.Addr) {
	sb := shardPool.get(len(payload))
	copy((*sb)[:len(payload)], payload)
	pc.rxQueueMu.Lock()
	if pc.rxQueueCount == len(pc.rxQueue) {
		nb := make([]deliveredPacket, max(len(pc.rxQueue)*2, 64))
		n := copy(nb, pc.rxQueue[pc.rxQueueHead:])
		copy(nb[n:], pc.rxQueue[:pc.rxQueueHead])
		pc.rxQueue, pc.rxQueueHead = nb, 0
	}
	pc.rxQueue[(pc.rxQueueHead+pc.rxQueueCount)%len(pc.rxQueue)] = deliveredPacket{
		data: (*sb)[:len(payload)], buf: sb, addr: addr,
	}
	pc.rxQueueCount++
	pc.rxQueueLen.Store(int32(pc.rxQueueCount))
	pc.rxQueueMu.Unlock()
}

func (pc *PacketConn) resolveUDPAddr(ap netip.AddrPort) net.Addr {
	if !ap.IsValid() {
		return pc.rawRemoteAddr
	}
	a16 := ap.Addr().As16()
	h := uint32(ap.Port())*2654435761 ^
		binary.LittleEndian.Uint32(a16[0:4])*2246822519 ^
		binary.LittleEndian.Uint32(a16[12:16])*3266489917
	slot := &pc.rxUDPAddrCache[h&(rxUDPAddrCacheSize-1)]
	if ce := slot.Load(); ce != nil && ce.ap == ap {
		return ce.addr
	}
	ip := ap.Addr().Unmap()
	var ua *net.UDPAddr
	if !ip.Is4() && ip.Zone() != "" {
		ua = &net.UDPAddr{IP: net.IP(ip.AsSlice()), Port: int(ap.Port()), Zone: ip.Zone()}
	} else {
		ua = net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, ap.Port()))
	}
	slot.Store(&udpAddrCacheEntry{ap: ap, addr: ua})
	return ua
}

func (pc *PacketConn) readWireRaw() ([]byte, net.Addr, time.Time, error) {
	if pc.batch != nil {
		return pc.batch.readNext()
	}
	if pc.rawUDP != nil {
		n, ap, err := pc.rawUDP.ReadFromUDPAddrPort(pc.readBuf)
		if err != nil {
			return nil, nil, time.Time{}, err
		}
		return pc.readBuf[:n], pc.resolveUDPAddr(ap), time.Now(), nil
	}
	n, a, err := pc.raw.ReadFrom(pc.readBuf)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	return pc.readBuf[:n], a, time.Now(), nil
}

func (pc *PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if n, addr, ok := pc.popQueuedPacket(p); ok {
		return n, addr, nil
	}
	for {
		raw, addr, now, err := pc.readWireRaw()
		if err != nil {
			return 0, nil, err
		}
		if !isFECFrame(raw) {
			pc.rxPassthrough.Add(1)
			return copy(p, raw), addr, nil
		}
		if len(raw) < HeaderSize {
			continue
		}
		ftype, flags := (raw[0]>>frameTypeShift)&frameTypeMask, raw[0]&0x0F
		sid, gid := binary.BigEndian.Uint32(raw[4:8]), binary.BigEndian.Uint32(raw[8:12])
		payload := raw[HeaderSize:]
		if ftype == frameFeedback {
			if flags == fbSubOwd {
				pc.handleRXOwd(raw, addr, now)
			} else if fb, ok := decodeFeedback(raw); ok {
				pc.rxFeedback.Add(1)
				pc.handleFeedback(fb, now)
			}
			continue
		}
		var fb *feedbackMsg
		var wake, dup bool
		directN := 0
		switch ftype {
		case frameRawSeq:
			if len(payload) == 0 || len(payload) > MaxPayloadSize {
				continue
			}
			pc.rxMu.Lock()
			rp := pc.getOrCreateRXPeerLocked(sid, addr, now)
			pc.rxMu.Unlock()
			if rp != nil {
				var syncDirty int8
				rp.mu.Lock()
				if rp.alive.Load() {
					if dup = rp.loss.recordRawSeq(gid, len(payload)); !dup {
						rp.loss.recordWireArrival(HeaderSize+len(payload), now)
						fb, wake, syncDirty = pc.finishRXFeedbackPeerLocked(rp, now)
					}
				}
				rp.mu.Unlock()
				pc.syncDirtyRXPeer(rp, syncDirty)
			}
		case frameData:
			idx := int(raw[3])
			if idx >= MaxDataShards || len(payload) == 0 || len(payload) > MaxPayloadSize {
				continue
			}
			hasDataSeq := flags&flagDataSeq != 0 && flags&flagDup == 0
			dup, fb, wake = pc.handleRXData(
				sid, gid, idx, flags&flagXOROnly != 0, hasDataSeq, binary.BigEndian.Uint16(raw[1:3]), payload, addr, now,
			)
		case frameParity:
			d, par, idx := int(raw[1]), int(raw[2]), int(raw[3])
			if d < 1 || d > MaxDataShards || par < 1 || par > MaxParityShards ||
				d+par > MaxTotalShards || idx < d || idx >= d+par ||
				len(payload) < 3 || len(payload) > MaxShardBufSize {
				continue
			}
			pc.rxParity.Add(1)
			isXOR := flags&flagXOROnly != 0 && par == 1
			directN, fb, wake = pc.handleRXParity(sid, gid, d, par, idx, isXOR, payload, addr, now, p)
		}
		if fb != nil {
			pc.sendFeedback(*fb, addr)
		} else if wake {
			pc.signalFlush()
		}
		if ftype == frameParity {
			if directN > 0 {
				return directN, addr, nil
			}
			if rn, raddr, ok := pc.popQueuedPacket(p); ok {
				return rn, raddr, nil
			}
			continue
		}
		if dup {
			pc.rxDupDropped.Add(1)
			continue
		}
		pc.rxData.Add(1)
		return copy(p, payload), addr, nil
	}
}

func (pc *PacketConn) acceptShardPeerLocked(
	rp *rxPeer, g *rxGroup, idx int, bit uint64, payload []byte,
	isData, isXOR bool, addr net.Addr, now time.Time, directDst []byte,
) (int, *feedbackMsg, bool, int8) {
	g.receivedMask |= bit
	g.receivedCount++
	rp.loss.rxBytes += uint64(len(payload))
	rp.loss.recordWireArrival(HeaderSize+len(payload), now)
	refundLateLoss(rp, g, now, isData, false)
	directN := 0
	if g.ingestShardPeer(idx, payload, isData, isXOR, &pc.rxBudget, rp.isAuthenticated(), rp) {
		directN = pc.tryRecoverLocked(rp, g, addr, directDst)
	}
	fb, wake, syncDirty := pc.finishRXFeedbackPeerLocked(rp, now)
	return directN, fb, wake, syncDirty
}

func (pc *PacketConn) handleRXData(
	sessID, gid uint32, idx int, isXOR, hasDataSeq bool, dataSeq uint16,
	payload []byte, addr net.Addr, now time.Time,
) (dup bool, fb *feedbackMsg, wake bool) {
	pc.rxMu.Lock()
	rp := pc.getOrCreateRXPeerLocked(sessID, addr, now)
	pc.rxMu.Unlock()
	if rp == nil {
		return
	}
	var syncDirty int8
	rp.mu.Lock()
	if rp.alive.Load() {
		if hasDataSeq {
			rp.loss.recordDataSeq(dataSeq)
		}
		g, bit := rp.getOrCreateGroup(gid, now, &pc.rxUnrecovered, &pc.rxBudget), uint64(1)<<uint(idx)
		switch {
		case (g.actualD > 0 && idx >= g.actualD) || g.receivedMask&bit != 0:
			dup = true
		case g.deliveredMask&bit != 0:
			g.receivedMask |= bit
			g.receivedCount++
			dup = true
			rp.loss.recordWireArrival(HeaderSize+len(payload), now)
			refundLateLoss(rp, g, now, true, true)
		default:
			if g.receivedCount == 0 && isXOR {
				g.xorMode = true
			}
			g.deliveredMask |= bit
			refundUnrec(rp, g, 1, &pc.rxUnrecovered)
			_, fb, wake, syncDirty = pc.acceptShardPeerLocked(rp, g, idx, bit, payload, true, isXOR, addr, now, nil)
		}
	}
	rp.mu.Unlock()
	pc.syncDirtyRXPeer(rp, syncDirty)
	return
}

func (pc *PacketConn) handleRXParity(
	sessID, gid uint32, actualD, actualP, idx int, isXOR bool,
	payload []byte, addr net.Addr, now time.Time, directDst []byte,
) (directN int, fb *feedbackMsg, wake bool) {
	pc.rxMu.Lock()
	rp := pc.getOrCreateRXPeerLocked(sessID, addr, now)
	pc.rxMu.Unlock()
	if rp == nil {
		return
	}
	var syncDirty int8
	rp.mu.Lock()
	if rp.alive.Load() {
		g, bit := rp.getOrCreateGroup(gid, now, &pc.rxUnrecovered, &pc.rxBudget), uint64(1)<<uint(idx)
		if g.actualD == 0 {
			g.actualD, g.actualP, g.parityLen = actualD, actualP, len(payload)
			if g.receivedCount == 0 && isXOR {
				g.xorMode = true
			}
		}
		if g.actualD == actualD && g.actualP == actualP && g.parityLen == len(payload) &&
			(!g.xorMode || actualP == 1) && g.receivedMask&bit == 0 {
			rp.loss.wireParityRx++
			directN, fb, wake, syncDirty = pc.acceptShardPeerLocked(rp, g, idx, bit, payload, false, isXOR, addr, now, directDst)
		}
	}
	rp.mu.Unlock()
	pc.syncDirtyRXPeer(rp, syncDirty)
	return
}

func (pc *PacketConn) sendFeedback(fb feedbackMsg, addr net.Addr) {
	var buf [FeedbackSize]byte
	encodeFeedback(buf[:], fb)
	_, _ = pc.WriteRawUnwrapped(buf[:], addr)
	pc.txFeedback.Add(1)
}

func (pc *PacketConn) handleFeedback(fb feedbackMsg, now time.Time) {
	var tp *txPeer
	if !pc.cfg.IsServer {
		if pc.clientTX != nil && pc.clientTX.sessionID == fb.sessionID {
			tp = pc.clientTX
		}
	} else {
		pc.txMu.Lock()
		tp = pc.serverTXBySess[fb.sessionID]
		pc.txMu.Unlock()
	}
	if tp == nil {
		return
	}
	pc.rawLossBps.Store(uint32(fb.rawLossBps))
	if fb.deliveryBps > 0 {
		pc.deliveryBps.Store(uint64(fb.deliveryBps))
	}
	pc.reorderPkts.Store(uint32(fb.reorderPkts))
	pc.reorderAgeMs.Store(uint32(fb.reorderAgeMs))
	if fb.owdDeltaMs != OWDUnavailable {
		pc.owdDeltaMs.Store(uint32(fb.owdDeltaMs))
	}
	// Notify CC and reorderSyncer BEFORE solving FEC so ctrl.onFeedback observes the
	// current window's QueueExcessFrac() and linkRateBps instead of a 100ms-stale value.
	if fnPtr := tp.feedbackFn.Load(); fnPtr != nil && *fnPtr != nil {
		(*fnPtr)(fb.toLinkFeedback())
	}
	ctrl := tp.controller()
	if d, p, ratio, changed := ctrl.onFeedback(fb, now); changed {
		pc.publishParams(tp, d, p, ctrl.currentTier(), ctrl.effectiveFlushInterval(), ratio)
	}
}

func (pc *PacketConn) evictRXPeerLocked(unauthOnly bool) bool {
	var oldSID uint32
	var oldRP *rxPeer
	var oldTS int64
	// For full 4096-peer authenticated eviction, sample 16 entries in O(1) instead of scanning all 4096.
	sampleCap := 0
	if !unauthOnly && len(pc.rxBySess) > UnauthMaxTotalPeers {
		sampleCap = 16
	}
	sampled := 0
	for s, c := range pc.rxBySess {
		if unauthOnly && c.authenticated {
			continue
		}
		ts := c.lastSeenNs.Load()
		preferUnauth := !unauthOnly && !c.authenticated && oldRP != nil && oldRP.authenticated
		olderSameTier := oldRP != nil && c.authenticated == oldRP.authenticated && ts < oldTS
		if oldRP == nil || preferUnauth || olderSameTier {
			oldSID, oldRP, oldTS = s, c, ts
		}
		if sampleCap > 0 {
			if sampled++; sampled >= sampleCap {
				break
			}
		}
	}
	if oldRP == nil {
		return false
	}
	pc.deleteRXPeerLocked(oldSID, oldRP)
	return true
}

func (pc *PacketConn) isAuthAddrLocked(addr net.Addr) bool {
	return addr != nil && len(pc.authAddrs) > 0 && !pc.authAddrs[makePeerAddrKey(addr)].IsZero()
}

func (pc *PacketConn) getOrCreateRXPeerLocked(sessID uint32, addr net.Addr, now time.Time) *rxPeer {
	if pc.rxBySess == nil {
		return nil
	}
	// Check cached lastRXPeer first, then share the authentication-upgrade path.
	rp := pc.lastRXPeer
	if rp == nil || pc.lastRXSess != sessID {
		rp = pc.rxBySess[sessID]
	}
	if rp != nil {
		rp.lastAddr, rp.lastSeen = addr, now
		rp.lastSeenNs.Store(now.UnixNano())
		if !rp.authenticated && pc.isAuthAddrLocked(addr) {
			rp.authenticated = true
			rp.authAtom.Store(true)
			pc.decUnauthLocked(rp)
		}
		pc.lastRXSess, pc.lastRXPeer = sessID, rp
		return rp
	}

	auth := !pc.cfg.IsServer || pc.isAuthAddrLocked(addr)
	if !auth {
		srcIP := makePeerIPKey(addr)
		// Check per-IP cap first so a flooding IP cannot evict other IPs' unauth peers.
		if srcIP.IsValid() && pc.unauthByIP[srcIP] >= UnauthMaxPeersPerIP {
			return nil
		}
		if pc.unauthPeers >= UnauthMaxTotalPeers && !pc.evictRXPeerLocked(true) {
			return nil
		}
		pc.unauthPeers++
		if srcIP.IsValid() {
			pc.unauthByIP[srcIP]++
		}
	} else if len(pc.rxBySess) >= MaxPeerStates {
		pc.evictRXPeerLocked(false)
	}
	rp = newRXPeer(sessID, addr, auth, now)
	pc.rxBySess[sessID] = rp
	pc.lastRXSess, pc.lastRXPeer = sessID, rp
	return rp
}

func (pc *PacketConn) finishRXFeedbackPeerLocked(rp *rxPeer, now time.Time) (*feedbackMsg, bool, int8) {
	if fb := rp.maybeBuildFeedback(now, false, &pc.rxUnrecovered); fb != nil {
		return fb, false, -1
	}
	needWake, _ := rp.schedulePendingFeedback(now)
	if rp.fbDirty {
		return nil, needWake, 1
	}
	return nil, needWake, 0
}

func (pc *PacketConn) syncDirtyRXPeer(rp *rxPeer, dir int8) {
	if dir == 0 || rp == nil {
		return
	}
	pc.rxMu.Lock()
	if pc.dirtyRXPeers != nil {
		if dir > 0 && rp.alive.Load() && rp.dirtyAtm.Load() {
			pc.dirtyRXPeers[rp] = struct{}{}
		} else if dir < 0 && !rp.dirtyAtm.Load() {
			delete(pc.dirtyRXPeers, rp)
		}
	}
	pc.rxMu.Unlock()
}

func refundUnrec(rp *rxPeer, g *rxGroup, count int, counter *atomic.Uint64) {
	if g.unrecAccounted && g.reportedUnrec > 0 {
		r := min(count, g.reportedUnrec)
		g.reportedUnrec -= r
		if g.unrecWindowSeq == rp.loss.fbWindowSeq {
			rp.loss.unrecovered = max(0, rp.loss.unrecovered-r)
		}
		for counter != nil && r > 0 {
			if cur := counter.Load(); cur == 0 || counter.CompareAndSwap(cur, cur-min(cur, uint64(r))) {
				return
			}
		}
	}
}

func refundLateLoss(rp *rxPeer, g *rxGroup, now time.Time, isData, alwaysReorder bool) {
	if alwaysReorder {
		rp.loss.lateReordered++
		rp.loss.recordReorderAge(now.Sub(g.createdAt), now)
	}
	if !g.lossAccounted {
		return
	}
	switch {
	case isData && g.reportedDataLost > 0:
		g.reportedDataLost--
		if rp.loss.cumGroupDataLost > 0 {
			rp.loss.cumGroupDataLost--
		}
	case !isData && g.reportedParityLost > 0:
		g.reportedParityLost--
		if g.lossWindowSeq == rp.loss.fbWindowSeq {
			rp.loss.lostTotal = max(0, rp.loss.lostTotal-1)
		}
	default:
		return
	}
	rp.loss.rxTotal++
	if !alwaysReorder {
		rp.loss.lateReordered++
		rp.loss.recordReorderAge(now.Sub(g.createdAt), now)
	}
}

func (pc *PacketConn) tryRecoverLocked(rp *rxPeer, g *rxGroup, addr net.Addr, directDst []byte) int {
	d, p := g.actualD, g.actualP
	if d <= 0 || g.done || g.tryFinishPeer(&pc.rxBudget, rp) || g.receivedCount < d ||
		g.parityLen < 3 || g.maxDataLen > g.parityLen {
		return 0
	}
	fullDataMask, shardSize := (uint64(1)<<uint(d))-1, g.parityLen
	directN, recovered := 0, 0
	deliver := func(rec []byte, bit uint64) {
		if len(rec) < 3 {
			return
		}
		origLen := int(binary.BigEndian.Uint16(rec[:2]))
		if origLen > 0 && origLen <= shardSize-2 && origLen <= MaxPayloadSize {
			if directDst != nil && directN == 0 {
				directN = copy(directDst, rec[2:2+origLen])
			} else {
				pc.enqueueRecovered(rec[2:2+origLen], addr)
			}
			g.deliveredMask |= bit
			recovered++
		}
	}
	if g.xorMode {
		if p != 1 || g.xorBroken || g.xorBuf == nil || g.xorCount != d || g.receivedCount != d {
			return 0
		}
		missingMask := fullDataMask &^ g.deliveredMask
		if missingMask == 0 || missingMask&(missingMask-1) != 0 {
			g.tryFinishPeer(&pc.rxBudget, rp)
			return 0
		}
		deliver((*g.xorBuf)[:shardSize], missingMask)
	} else {
		work := rsWorkPool.Get().(*[MaxTotalShards][]byte)
		padShards(work[:], g.shards[:], g.lens[:], d+p, shardSize)
		var pooled [MaxDataShards]*[]byte
		nPooled, err := reconstructDataPooled(work[:d+p], d, p, shardSize, &pooled)
		for i := 0; err == nil && i < d; i++ {
			if bit := uint64(1) << uint(i); g.deliveredMask&bit == 0 {
				deliver(work[i], bit)
			}
		}
		for k := range nPooled {
			rp.freeShard(pooled[k])
		}
		clear(work[:d+p])
		rsWorkPool.Put(work)
		if err != nil {
			return 0
		}
	}
	if recovered > 0 {
		pc.rxRecovered.Add(uint64(recovered))
		rp.loss.recovered += recovered
		refundUnrec(rp, g, recovered, &pc.rxUnrecovered)
		if !rp.loss.isHeavilyReordered() {
			rp.loss.checkSpike(recovered)
		}
	}
	g.tryFinishPeer(&pc.rxBudget, rp)
	return directN
}
