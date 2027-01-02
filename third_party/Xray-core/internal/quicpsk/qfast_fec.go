package quic

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/internal/ackhandler"
	"github.com/xtls/xray-core/internal/quicpsk/internal/fec"
	"github.com/xtls/xray-core/internal/quicpsk/internal/monotime"
	"github.com/xtls/xray-core/internal/quicpsk/internal/protocol"
	"github.com/xtls/xray-core/internal/quicpsk/internal/wire"
)

// QFastPriority selects the top-level QFAST V2 optimization tendency.
type QFastPriority = fec.Priority

const (
	QFastPriorityZeroRetx  = fec.PriorityZeroRetx
	QFastPriorityBandwidth = fec.PriorityBandwidth
)

// QFastFECConfig configures native In-QUIC sliding-window FEC on a QFAST V2 connection.
type QFastFECConfig struct {
	Enabled        bool
	Priority       QFastPriority
	MaxOverheadPct int // 0 = priority default
}

// QFastFECStats exposes thread-safe live telemetry from the native In-QUIC FEC engine.
type QFastFECStats struct {
	TxSources           uint64
	TxRepairs           uint64
	RxRecovered         uint64
	RxDupDropped        uint64
	StreamRedundancyBps uint16
	DgramRedundancyBps  uint16
	PhysLossBps         uint16
	BurstLenX100        uint16
	PeerOWDDeltaMs      uint32
	LocalOWDDeltaMs     uint32
}

const (
	owdFastSpacing   = 25 * time.Millisecond
	owdSlowSpacing   = 50 * time.Millisecond
	fbMinSpacing     = 25 * time.Millisecond
	safeRateMinSpace = 250 * time.Millisecond
	tailDelayStream  = 6 * time.Millisecond
	tailDelayDgram   = 8 * time.Millisecond
)

// qfastFECEngine lives inside a QFAST V2 Conn and coordinates dual-track sliding-window
// GF(2^8) encoding/decoding, OWD measurement, and exact FEC-aware loss detection.
// All hot-path methods execute on Conn.run(); cfgMu synchronizes external config changes.
type qfastFECEngine struct {
	cfgMu   sync.Mutex
	enabled atomic.Bool
	ctrl    *fec.Controller

	txEnc [fec.NumTracks]*fec.TrackEncoder
	rxDec [fec.NumTracks]*fec.TrackDecoder
	owd   fec.OWDTracker

	pendingRepairs [fec.NumTracks]int
	txRepairBuf    [fec.MaxSymbolSize]byte
	cachedProtect  [fec.NumTracks]struct {
		valid bool
		r     float64
		cold  bool
	}
	lastOWDSentAt      monotime.Time
	lastFBSentAt       monotime.Time
	lastSafeRateSentAt monotime.Time
	fbOWDDirty         bool
	fbRecDirty         bool
	txSources          atomic.Uint64
	txRepairs          atomic.Uint64
	rxRecovered        atomic.Uint64
	rxDupDropped       atomic.Uint64
	streamRedBps       atomic.Uint32
	dgramRedBps        atomic.Uint32
	physLossBps        atomic.Uint32
	burstX100          atomic.Uint32
	peerOWDMs          atomic.Uint32
	localOWDMs         atomic.Uint32

	inCongTailDropFn atomic.Pointer[func() bool]
	inFastProbeFn    atomic.Pointer[func() bool]
	onOWDFeedbackFn  atomic.Pointer[func(owdDeltaMs uint32)]
	getSafeRateFn    atomic.Pointer[func() uint64]
	onPeerSafeRateFn atomic.Pointer[func(safeBps uint64)]
}

var _ ackhandler.FECHooks = (*qfastFECEngine)(nil)

func newQFastFECEngine(cfg QFastFECConfig) *qfastFECEngine {
	e := &qfastFECEngine{
		ctrl: fec.NewController(fec.ControllerConfig{
			Enabled:        cfg.Enabled,
			Priority:       cfg.Priority,
			MaxOverheadPct: cfg.MaxOverheadPct,
		}),
	}
	for t := range fec.NumTracks {
		e.txEnc[t] = fec.NewTrackEncoder(uint8(t))
		e.rxDec[t] = fec.NewTrackDecoder(uint8(t))
	}
	e.enabled.Store(cfg.Enabled)
	e.peerOWDMs.Store(fec.OWDUnavailable)
	e.localOWDMs.Store(fec.OWDUnavailable)
	return e
}

func (e *qfastFECEngine) Configure(cfg QFastFECConfig) {
	e.cfgMu.Lock()
	e.ctrl.SetConfig(fec.ControllerConfig{
		Enabled:        cfg.Enabled,
		Priority:       cfg.Priority,
		MaxOverheadPct: cfg.MaxOverheadPct,
	})
	e.enabled.Store(cfg.Enabled)
	e.cfgMu.Unlock()
}

func (e *qfastFECEngine) SetCCHooks(
	inCongTailDrop func() bool,
	inFastProbe func() bool,
	onOWDFeedback func(owdDeltaMs uint32),
) {
	if inCongTailDrop != nil {
		e.inCongTailDropFn.Store(&inCongTailDrop)
	} else {
		e.inCongTailDropFn.Store(nil)
	}
	if inFastProbe != nil {
		e.inFastProbeFn.Store(&inFastProbe)
	} else {
		e.inFastProbeFn.Store(nil)
	}
	if onOWDFeedback != nil {
		e.onOWDFeedbackFn.Store(&onOWDFeedback)
	} else {
		e.onOWDFeedbackFn.Store(nil)
	}
}

func (e *qfastFECEngine) SetSafeRateHooks(getSafeRate func() uint64, onPeerSafeRate func(safeBps uint64)) {
	if getSafeRate != nil {
		e.getSafeRateFn.Store(&getSafeRate)
	} else {
		e.getSafeRateFn.Store(nil)
	}
	if onPeerSafeRate != nil {
		e.onPeerSafeRateFn.Store(&onPeerSafeRate)
	} else {
		e.onPeerSafeRateFn.Store(nil)
	}
}

func (e *qfastFECEngine) Enabled() bool {
	return e.enabled.Load()
}

func (e *qfastFECEngine) Stats() QFastFECStats {
	return QFastFECStats{
		TxSources:           e.txSources.Load(),
		TxRepairs:           e.txRepairs.Load(),
		RxRecovered:         e.rxRecovered.Load(),
		RxDupDropped:        e.rxDupDropped.Load(),
		StreamRedundancyBps: uint16(e.streamRedBps.Load()),
		DgramRedundancyBps:  uint16(e.dgramRedBps.Load()),
		PhysLossBps:         uint16(e.physLossBps.Load()),
		BurstLenX100:        uint16(e.burstX100.Load()),
		PeerOWDDeltaMs:      e.peerOWDMs.Load(),
		LocalOWDDeltaMs:     e.localOWDMs.Load(),
	}
}

// --- ackhandler.FECHooks ---

func (e *qfastFECEngine) OnWireOutcomes(now time.Time, acked, lost, lossRuns int, srtt time.Duration) {
	inCong := false
	if fn := e.inCongTailDropFn.Load(); fn != nil && *fn != nil {
		inCong = (*fn)()
	}
	e.cfgMu.Lock()
	e.ctrl.OnWireOutcomes(now, acked, lost, lossRuns, inCong, srtt)
	pEst, burst := e.ctrl.EstimatedLoss(now)
	e.cfgMu.Unlock()
	e.physLossBps.Store(uint32(min(int(pEst*10000+0.5), 10000)))
	e.burstX100.Store(uint32(min(int(burst*100+0.5), 1200)))
}

func (e *qfastFECEngine) MarkConfirmed(track uint8, symID uint64) {
	if int(track) < fec.NumTracks {
		e.txEnc[track].MarkConfirmed(symID)
	}
}

func (e *qfastFECEngine) MarkRepairOutcome(track uint8, pn uint64, acked bool) {
	if int(track) < fec.NumTracks {
		e.txEnc[track].MarkRepairOutcome(pn, acked)
	}
}

func (e *qfastFECEngine) CanStillRecover(
	track uint8, symID uint64, now time.Time, maxWait time.Duration, isMissingFn func(pn uint64) bool,
) (bool, time.Time) {
	if int(track) >= fec.NumTracks {
		return false, time.Time{}
	}
	return e.txEnc[track].CanStillRecover(symID, now, maxWait, isMissingFn)
}

// --- TX path helpers (called on Conn.run goroutine) ---

func (e *qfastFECEngine) ShouldProtectSource(track uint8, now time.Time) (protect bool, symID uint64) {
	if int(track) >= fec.NumTracks {
		return false, 0
	}
	enc := e.txEnc[track]
	e.cfgMu.Lock()
	r, _, _, cold := e.ctrl.Redundancy(track, now, enc.SinceIdleSources(now))
	e.cfgMu.Unlock()
	if track == fec.TrackStream {
		e.streamRedBps.Store(uint32(r * 10000))
	} else {
		e.dgramRedBps.Store(uint32(r * 10000))
	}
	if r <= 0 {
		e.cachedProtect[track].valid = false
		return false, 0
	}
	e.cachedProtect[track].valid = true
	e.cachedProtect[track].r = r
	e.cachedProtect[track].cold = cold
	return true, enc.NextSymID()
}

func (e *qfastFECEngine) TouchTraffic(track uint8, now time.Time) {
	if int(track) < fec.NumTracks {
		e.txEnc[track].TouchTraffic(now)
		if e.enabled.Load() {
			e.txSources.Add(1)
		}
	}
}

func (e *qfastFECEngine) OnSourcePacked(track uint8, pn uint64, protectedPayload []byte, now time.Time) uint64 {
	enc := e.txEnc[track]
	var r float64
	var cold bool
	if int(track) < fec.NumTracks && e.cachedProtect[track].valid {
		r = e.cachedProtect[track].r
		cold = e.cachedProtect[track].cold
		e.cachedProtect[track].valid = false
	} else {
		e.cfgMu.Lock()
		r, _, _, cold = e.ctrl.Redundancy(track, now, enc.SinceIdleSources(now))
		e.cfgMu.Unlock()
	}
	symID, due := enc.AddSource(pn, protectedPayload, now, r, cold)
	e.txSources.Add(1)
	if due > 0 {
		e.pendingRepairs[track] = min(e.pendingRepairs[track]+due, 16)
	}
	return symID
}

func (e *qfastFECEngine) HasPendingRepairs() bool {
	return e.pendingRepairs[fec.TrackDatagram] > 0 || e.pendingRepairs[fec.TrackStream] > 0
}

// PopPendingRepairTrack builds a pending repair frame for a specific track without discarding
// credit if maxPayload is temporarily shrunk by an ACK/feedback frame in the same packet.
func (e *qfastFECEngine) PopPendingRepairTrack(tr uint8, now time.Time, maxPayload int, strictFit bool) (*wire.FECRepairFrame, bool) {
	if int(tr) >= fec.NumTracks || e.pendingRepairs[tr] <= 0 {
		return nil, false
	}
	enc := e.txEnc[tr]
	if enc.ActiveWindowLen() == 0 {
		e.pendingRepairs[tr] = 0
		return nil, false
	}
	e.cfgMu.Lock()
	r, W, _, cold := e.ctrl.Redundancy(tr, now, enc.SinceIdleSources(now))
	_, meanBurst := e.ctrl.EstimatedLoss(now)
	layerW := e.ctrl.RepairWindowForLayer(tr, W, r, meanBurst, enc.RepairSeq(), cold)
	e.cfgMu.Unlock()
	rp, ok := enc.BuildRepairStrict(e.txRepairBuf[:], now, layerW, maxPayload, strictFit)
	if !ok {
		return nil, false
	}
	e.pendingRepairs[tr]--
	dataCopy := make([]byte, len(rp.Data))
	copy(dataCopy, rp.Data)
	return &wire.FECRepairFrame{
		Track:    rp.Track,
		FirstSym: rp.FirstSym,
		Count:    rp.Count,
		Seed:     rp.Seed,
		Data:     dataCopy,
	}, true
}

// PopPendingRepair builds the highest-priority pending repair frame (Datagram first, then Stream).
func (e *qfastFECEngine) PopPendingRepair(now time.Time, maxPayload int, strictFit bool) (*wire.FECRepairFrame, bool) {
	for _, tr := range [2]uint8{fec.TrackDatagram, fec.TrackStream} {
		if rep, ok := e.PopPendingRepairTrack(tr, now, maxPayload, strictFit); ok {
			return rep, true
		}
	}
	return nil, false
}

func (e *qfastFECEngine) OnRepairPacked(track uint8, pn, firstSym uint64, count uint8, now time.Time) {
	if int(track) < fec.NumTracks {
		e.txEnc[track].RecordRepairSent(pn, firstSym, count, now)
		e.txRepairs.Add(1)
	}
}

func (e *qfastFECEngine) OnQueueDrained(now time.Time) {
	e.cfgMu.Lock()
	en := e.ctrl.Enabled()
	e.cfgMu.Unlock()
	if !en {
		return
	}
	for _, tr := range [2]uint8{fec.TrackDatagram, fec.TrackStream} {
		enc := e.txEnc[tr]
		e.cfgMu.Lock()
		r, _, tailCnt, _ := e.ctrl.Redundancy(tr, now, enc.SinceIdleSources(now))
		e.cfgMu.Unlock()
		if r > 0 && tailCnt > 0 {
			delay := tailDelayStream
			if tr == fec.TrackDatagram {
				delay = tailDelayDgram
			}
			enc.ArmTailRepair(now, delay, tailCnt)
		}
	}
}

func (e *qfastFECEngine) NextTailDue() (monotime.Time, bool) {
	var earliest time.Time
	for t := range fec.NumTracks {
		if due, ok := e.txEnc[t].TailDue(); ok {
			if earliest.IsZero() || due.Before(earliest) {
				earliest = due
			}
		}
	}
	if earliest.IsZero() {
		return 0, false
	}
	now := monotime.Now()
	rem := time.Until(earliest)
	if rem <= 0 {
		return now, true
	}
	return now.Add(rem), true
}

func (e *qfastFECEngine) CheckTailRepairs(now time.Time) bool {
	any := false
	for t := range fec.NumTracks {
		if n := e.txEnc[t].ConsumeTailDue(now); n > 0 {
			e.pendingRepairs[t] = min(e.pendingRepairs[t]+n, 16)
			any = true
		}
	}
	return any
}

func (e *qfastFECEngine) NeedsOWDTS(now monotime.Time) bool {
	spacing := owdSlowSpacing
	if fn := e.inFastProbeFn.Load(); fn != nil && *fn != nil && (*fn)() {
		spacing = owdFastSpacing
	}
	return e.lastOWDSentAt.IsZero() || now.Sub(e.lastOWDSentAt) >= spacing
}

func (e *qfastFECEngine) MaybeBuildOWDTS(now monotime.Time) *wire.OWDTSFrame {
	if !e.NeedsOWDTS(now) {
		return nil
	}
	e.lastOWDSentAt = now
	return &wire.OWDTSFrame{SendMonoUs: fec.MonoMicros(now.ToTime())}
}

func (e *qfastFECEngine) buildFeedbackDraft(now monotime.Time) (wire.QFastFeedbackFrame, bool) {
	var safeRate uint64
	if fn := e.getSafeRateFn.Load(); fn != nil && *fn != nil {
		if e.lastSafeRateSentAt.IsZero() || now.Sub(e.lastSafeRateSentAt) >= safeRateMinSpace {
			safeRate = (*fn)()
		}
	}
	if !e.fbRecDirty && safeRate == 0 && (!e.fbOWDDirty || (!e.lastFBSentAt.IsZero() && now.Sub(e.lastFBSentAt) < fbMinSpacing)) {
		return wire.QFastFeedbackFrame{}, false
	}
	var fb wire.QFastFeedbackFrame
	if owd := e.owd.Current(now.ToTime()); owd != fec.OWDUnavailable {
		fb.HasOWD = true
		fb.OWDDeltaMs = owd
	}
	if base, mask, ok := e.rxDec[fec.TrackStream].PeekRecovered(); ok {
		fb.StreamRecValid = true
		fb.StreamRecBase = base
		fb.StreamRecMask = mask
	}
	if base, mask, ok := e.rxDec[fec.TrackDatagram].PeekRecovered(); ok {
		fb.DgramRecValid = true
		fb.DgramRecBase = base
		fb.DgramRecMask = mask
	}
	if safeRate > 0 {
		fb.HasSafeRate = true
		fb.SafeRateBps = safeRate
	}
	if !fb.HasOWD && !fb.StreamRecValid && !fb.DgramRecValid && !fb.HasSafeRate {
		return wire.QFastFeedbackFrame{}, false
	}
	return fb, true
}

func (e *qfastFECEngine) PeekFeedbackLen(now monotime.Time, v protocol.Version) protocol.ByteCount {
	fb, ok := e.buildFeedbackDraft(now)
	if !ok {
		return 0
	}
	return fb.Length(v)
}

func (e *qfastFECEngine) MaybeBuildFeedbackFit(now monotime.Time, maxLen protocol.ByteCount, v protocol.Version) *wire.QFastFeedbackFrame {
	fb, ok := e.buildFeedbackDraft(now)
	if !ok || fb.Length(v) > maxLen {
		return nil
	}
	if fb.StreamRecValid {
		e.rxDec[fec.TrackStream].DrainRecovered()
	}
	if fb.DgramRecValid {
		e.rxDec[fec.TrackDatagram].DrainRecovered()
	}
	if fb.HasSafeRate {
		e.lastSafeRateSentAt = now
	}
	// Preserve fbRecDirty while idempotent 3x recovery repeats remain so reverse-path loss
	// cannot silently drop recovery confirmations.
	e.fbRecDirty = e.rxDec[fec.TrackStream].HasPendingRecovered() || e.rxDec[fec.TrackDatagram].HasPendingRecovered()
	e.fbOWDDirty = false
	e.lastFBSentAt = now
	return &fb
}

func (e *qfastFECEngine) MaybeBuildFeedback(now monotime.Time) *wire.QFastFeedbackFrame {
	return e.MaybeBuildFeedbackFit(now, protocol.MaxByteCount, protocol.Version1)
}

// --- RX path helpers (called on Conn.run goroutine) ---

func (e *qfastFECEngine) OnOWDTimestamp(sendMonoUs uint32, now time.Time) {
	d := e.owd.Record(sendMonoUs, now)
	e.localOWDMs.Store(d)
	e.fbOWDDirty = true
}

func (e *qfastFECEngine) OnPeerFeedback(fb *wire.QFastFeedbackFrame) {
	if fb.HasOWD {
		e.peerOWDMs.Store(fb.OWDDeltaMs)
		if fn := e.onOWDFeedbackFn.Load(); fn != nil && *fn != nil {
			(*fn)(fb.OWDDeltaMs)
		}
	}
	if fb.HasSafeRate && fb.SafeRateBps > 0 {
		if fn := e.onPeerSafeRateFn.Load(); fn != nil && *fn != nil {
			(*fn)(fb.SafeRateBps)
		}
	}
}

func (e *qfastFECEngine) OnSourceReceived(track uint8, symID uint64, payload []byte) (bool, []fec.RecoveredSymbol) {
	if int(track) >= fec.NumTracks {
		return false, nil
	}
	dup, recs := e.rxDec[track].OnSourceReceived(symID, payload)
	if dup {
		e.rxDupDropped.Add(1)
		return true, nil
	}
	if len(recs) > 0 {
		e.rxRecovered.Add(uint64(len(recs)))
		e.fbRecDirty = true
	}
	return false, recs
}

func (e *qfastFECEngine) OnRepairReceived(
	track uint8, firstSym uint64, count uint8, seed uint16, repairData []byte,
) []fec.RecoveredSymbol {
	if int(track) >= fec.NumTracks {
		return nil
	}
	recs := e.rxDec[track].OnRepairReceived(firstSym, count, seed, repairData)
	if len(recs) > 0 {
		e.rxRecovered.Add(uint64(len(recs)))
		e.fbRecDirty = true
	}
	return recs
}
