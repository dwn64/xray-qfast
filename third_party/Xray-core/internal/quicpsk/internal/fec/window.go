package fec

import (
	"encoding/binary"
	"time"
)

const (
	TrackStream   uint8 = 0
	TrackDatagram uint8 = 1
	NumTracks           = 2

	MaxWindowSize      = 32
	DefaultWindowSize  = 24
	MaxSymbolSize      = 1500 // 2B origLen + up to 1498B QUIC plaintext payload
	RxSymbolRingSize   = 128  // power of 2; must be <= 128 for disjoint Extended-Cauchy x_i
	MaxActiveEquations = 32
	MaxEqSpan          = 64
	initTxMetaRingSize = 512   // initial per-track metadata ring (20 KB); grows dynamically on high BDP
	TxMetaRingSize     = 65536 // max power-of-2; tracks in-flight symbols up to ~4.8 Gbps @ 150ms RTT
	initTrackedRepairs = 256   // initial repair ring (12 KB); grows dynamically on high BDP
	MaxTrackedRepairs  = 32768 // max in-flight repairs (supports >2 Gbps @ 250ms RTT with heavy FEC)
	ringShrinkInterval = 10 * time.Second
)

// RepairPacket is a generated sliding-window GF(2^8) repair symbol.
type RepairPacket struct {
	Track    uint8
	FirstSym uint64
	Count    uint8
	Seed     uint16
	Data     []byte
}

// RecoveredSymbol is a reconstructed source symbol payload ready for QUIC frame dispatch.
type RecoveredSymbol struct {
	Track   uint8
	SymID   uint64
	Payload []byte
}

type txSymSlot struct {
	valid     bool
	confirmed bool
	symID     uint64
	pn        uint64
	sentAt    time.Time
	dataLen   int
	data      [MaxSymbolSize]byte
}

// txSymMeta tracks lightweight per-symbol in-flight state across full high-BDP flights
// (2048 symbols) independently of the 32-symbol GF(2^8) encoding ring.
type txSymMeta struct {
	valid     bool
	confirmed bool
	symID     uint64
	pn        uint64
	sentAt    time.Time
}

type txRepairRecord struct {
	valid    bool
	pn       uint64
	firstSym uint64
	count    uint8
	sentAt   time.Time
	acked    bool
	lost     bool
}

// TrackEncoder maintains a systematic sliding encoding window for one QFAST V2 track
// (TrackStream or TrackDatagram) and tracks emitted repair coverage for exact FEC-aware
// loss detection in the QUIC sent-packet handler.
type TrackEncoder struct {
	track        uint8
	nextSymID    uint64
	winStart     uint64 // oldest unconfirmed symbol ID in the active encoding window
	nextSeed     uint16
	slots        [MaxWindowSize]txSymSlot
	meta         []txSymMeta
	metaMask     uint64
	metaHighAt   time.Time
	repairs      []txRepairRecord
	repairHead   int
	repairHighAt time.Time

	credit           float64
	unrepairedCount  int
	repairSeq        uint64
	lastSourceSentAt time.Time
	lastRepairSentAt time.Time
	totalSourcesSent uint64
	sinceIdleSources uint64
	lastActiveAt     time.Time
	tailPending      bool
	tailDueAt        time.Time
	tailRemaining    int
}

func NewTrackEncoder(track uint8) *TrackEncoder {
	return &TrackEncoder{
		track:    track,
		meta:     make([]txSymMeta, initTxMetaRingSize),
		metaMask: initTxMetaRingSize - 1,
		repairs:  make([]txRepairRecord, initTrackedRepairs),
	}
}

func (e *TrackEncoder) ensureMetaInit() {
	if len(e.meta) == 0 {
		e.meta = make([]txSymMeta, initTxMetaRingSize)
		e.metaMask = initTxMetaRingSize - 1
	}
}

func (e *TrackEncoder) growMetaIfNeeded(symID uint64, now time.Time) {
	e.ensureMetaInit()
	old := &e.meta[symID&e.metaMask]
	if !old.valid || old.confirmed || old.symID == symID || len(e.meta) >= TxMetaRingSize {
		return
	}
	if now.Sub(old.sentAt) >= 2*time.Second {
		return
	}
	newSize := len(e.meta) * 2
	if newSize > TxMetaRingSize {
		newSize = TxMetaRingSize
	}
	newMask := uint64(newSize - 1)
	next := make([]txSymMeta, newSize)
	for i := range e.meta {
		m := e.meta[i]
		if m.valid {
			next[m.symID&newMask] = m
		}
	}
	e.meta = next
	e.metaMask = newMask
	e.metaHighAt = now
}

func (e *TrackEncoder) maybeShrinkMeta(now time.Time) {
	if len(e.meta) <= initTxMetaRingSize {
		return
	}
	if e.metaHighAt.IsZero() {
		e.metaHighAt = now
		return
	}
	if now.Sub(e.metaHighAt) < ringShrinkInterval {
		return
	}
	e.metaHighAt = now
	live := 0
	for i := range e.meta {
		m := &e.meta[i]
		if m.valid && !m.confirmed && now.Sub(m.sentAt) < 2*time.Second {
			live++
		}
	}
	if live > len(e.meta)/4 {
		return
	}
	newSize := initTxMetaRingSize
	for newSize < len(e.meta) && newSize < live*4 {
		newSize *= 2
	}
	for newSize < len(e.meta) {
		newMask := uint64(newSize - 1)
		next := make([]txSymMeta, newSize)
		collision := false
		for i := range e.meta {
			m := e.meta[i]
			if !m.valid || m.confirmed || now.Sub(m.sentAt) >= 2*time.Second {
				continue
			}
			idx := m.symID & newMask
			if next[idx].valid {
				collision = true
				break
			}
			next[idx] = m
		}
		if !collision {
			e.meta = next
			e.metaMask = newMask
			return
		}
		newSize *= 2
	}
}

func (e *TrackEncoder) maybeShrinkRepairs(now time.Time) {
	n := len(e.repairs)
	if n <= initTrackedRepairs {
		return
	}
	if e.repairHighAt.IsZero() {
		e.repairHighAt = now
		return
	}
	if now.Sub(e.repairHighAt) < ringShrinkInterval {
		return
	}
	e.repairHighAt = now
	keepCnt := 0
	for step := 1; step <= n; step++ {
		idx := (e.repairHead - step + n) % n
		r := &e.repairs[idx]
		if !r.valid || now.Sub(r.sentAt) >= 2*time.Second {
			break
		}
		keepCnt++
	}
	if keepCnt > n/4 {
		return
	}
	newLen := initTrackedRepairs
	for newLen < n && newLen < keepCnt*4 {
		newLen *= 2
	}
	if newLen >= n {
		return
	}
	next := make([]txRepairRecord, newLen)
	for i := range keepCnt {
		idx := (e.repairHead - keepCnt + i + n) % n
		next[i] = e.repairs[idx]
	}
	e.repairs = next
	e.repairHead = keepCnt % newLen
}

// NextSymID returns the next symbol ID to be assigned to a source packet on this track.
func (e *TrackEncoder) NextSymID() uint64 { return e.nextSymID }

// RepairSeq returns the number of repair packets emitted so far on this track (for dual-layer scheduling).
func (e *TrackEncoder) RepairSeq() uint64 { return e.repairSeq }

// ActiveWindowLen returns the number of symbols currently in the open encoding span.
func (e *TrackEncoder) ActiveWindowLen() int {
	if e.nextSymID <= e.winStart {
		return 0
	}
	return int(e.nextSymID - e.winStart)
}

// ActiveWindowLenAsSinceIdle exposes the number of source packets sent since the last >=2s idle gap.
func (e *TrackEncoder) ActiveWindowLenAsSinceIdle() uint64 { return e.sinceIdleSources }

// SinceIdleSources returns sources sent since the last >=2s idle gap at timestamp now.
func (e *TrackEncoder) SinceIdleSources(now time.Time) uint64 {
	if !e.lastActiveAt.IsZero() && now.Sub(e.lastActiveAt) >= 2*time.Second {
		return 0
	}
	return e.sinceIdleSources
}

// TouchTraffic updates the track's activity timestamp when an unprotected packet is sent so
// continuous clean traffic does not falsely re-trigger cold-start escort while real >=2s idle gaps do.
func (e *TrackEncoder) TouchTraffic(now time.Time) {
	if !e.lastActiveAt.IsZero() && now.Sub(e.lastActiveAt) >= 2*time.Second {
		e.sinceIdleSources = 0
		e.credit = 0
	}
	e.lastActiveAt = now
	e.maybeShrinkMeta(now)
	e.maybeShrinkRepairs(now)
}

// AddSource records a transmitted source packet into the sliding window and updates
// the fractional repair credit accumulator. Returns the assigned symID and whether
// one or more repair packets should be emitted immediately.
func (e *TrackEncoder) AddSource(
	pn uint64, payload []byte, now time.Time, redundancy float64, coldEscort bool,
) (symID uint64, repairsDue int) {
	if !e.lastActiveAt.IsZero() && now.Sub(e.lastActiveAt) >= 2*time.Second {
		e.sinceIdleSources = 0
		e.credit = 0
	}
	e.lastActiveAt = now
	e.lastSourceSentAt = now

	symID = e.nextSymID
	e.nextSymID++
	e.totalSourcesSent++
	e.sinceIdleSources++

	// Evict oldest symbol if window exceeds MaxWindowSize.
	if e.nextSymID-e.winStart > MaxWindowSize {
		e.winStart = e.nextSymID - MaxWindowSize
	}

	slot := &e.slots[symID&(MaxWindowSize-1)]
	slot.valid = true
	slot.confirmed = false
	slot.symID = symID
	slot.pn = pn
	slot.sentAt = now
	copyLen := min(len(payload), MaxSymbolSize-2)
	binary.BigEndian.PutUint16(slot.data[:2], uint16(copyLen))
	copy(slot.data[2:2+copyLen], payload[:copyLen])
	slot.dataLen = 2 + copyLen

	e.maybeShrinkMeta(now)
	e.growMetaIfNeeded(symID, now)
	e.meta[symID&e.metaMask] = txSymMeta{
		valid:  true,
		symID:  symID,
		pn:     pn,
		sentAt: now,
	}

	e.unrepairedCount++
	e.tailPending = false
	e.tailRemaining = 0

	if redundancy <= 0 {
		return symID, 0
	}
	// Cold-start escort: immediately protect packet #2 so the opening TLS/HTTP flight
	// never eats a 1-RTT stall on single-packet loss.
	if coldEscort && e.sinceIdleSources == 2 && e.unrepairedCount >= 2 {
		e.credit = max(0.0, e.credit-1.0)
		return symID, 1
	}
	e.credit += redundancy
	for e.credit >= 1.0 && repairsDue < 4 {
		e.credit -= 1.0
		repairsDue++
	}
	return symID, repairsDue
}

// ArmTailRepair schedules tail-packet protection when the sender queue drains with
// uncovered recent source packets.
func (e *TrackEncoder) ArmTailRepair(now time.Time, delay time.Duration, count int) {
	if e.unrepairedCount <= 0 || count <= 0 || e.ActiveWindowLen() == 0 {
		return
	}
	if !e.tailPending {
		e.tailPending = true
		e.tailDueAt = now.Add(delay)
		e.tailRemaining = count
	} else if count > e.tailRemaining {
		e.tailRemaining = count
	}
}

// TailDue returns whether a tail repair is armed and when it should fire.
func (e *TrackEncoder) TailDue() (time.Time, bool) {
	if !e.tailPending || e.tailRemaining <= 0 || e.unrepairedCount <= 0 {
		return time.Time{}, false
	}
	return e.tailDueAt, true
}

// ConsumeTailDue returns how many tail repairs are ready to emit at now.
func (e *TrackEncoder) ConsumeTailDue(now time.Time) int {
	if !e.tailPending || e.tailRemaining <= 0 || e.unrepairedCount <= 0 {
		return 0
	}
	if now.Before(e.tailDueAt) {
		return 0
	}
	n := e.tailRemaining
	e.tailPending = false
	e.tailRemaining = 0
	return n
}

// MarkConfirmed marks symID as delivered (either wire-ACKed or FEC-recovered) and
// slides winStart forward past contiguous confirmed symbols.
func (e *TrackEncoder) MarkConfirmed(symID uint64) {
	if symID >= e.nextSymID {
		return
	}
	if len(e.meta) > 0 {
		m := &e.meta[symID&e.metaMask]
		if m.valid && m.symID == symID {
			m.confirmed = true
		}
	}
	if symID < e.winStart {
		return
	}
	slot := &e.slots[symID&(MaxWindowSize-1)]
	if slot.valid && slot.symID == symID {
		slot.confirmed = true
	}
	for e.winStart < e.nextSymID {
		s := &e.slots[e.winStart&(MaxWindowSize-1)]
		if !s.valid || s.symID != e.winStart || s.confirmed {
			e.winStart++
		} else {
			break
		}
	}
}

// BuildRepair encodes a sliding-window GF(2^8) repair packet into dst (len >= MaxSymbolSize)
// covering up to targetW unconfirmed source symbols whose sizes fit within maxPayload.
func (e *TrackEncoder) BuildRepair(
	dst []byte, now time.Time, targetW int, maxPayload int,
) (RepairPacket, bool) {
	return e.BuildRepairStrict(dst, now, targetW, maxPayload, false)
}

// BuildRepairStrict encodes a sliding-window repair packet. When strictFit is true (e.g., an ACK
// frame temporarily shrank maxPayload), it refuses to skip oversized older symbols and returns
// false so the caller emits the ACK first and sends a full-window repair on the next clean packet.
func (e *TrackEncoder) BuildRepairStrict(
	dst []byte, now time.Time, targetW int, maxPayload int, strictFit bool,
) (RepairPacket, bool) {
	if e.nextSymID <= e.winStart || len(dst) == 0 || maxPayload < 3 {
		return RepairPacket{}, false
	}
	w := min(max(targetW, 1), MaxWindowSize)
	firstSym := e.winStart
	if e.nextSymID-firstSym > uint64(w) {
		firstSym = e.nextSymID - uint64(w)
	}
	// Ensure all symbols in [firstSym, nextSymID) exist in ring and fit within maxPayload.
	limit := min(maxPayload, len(dst))
	for firstSym < e.nextSymID {
		ok := true
		for sid := firstSym; sid < e.nextSymID; sid++ {
			s := &e.slots[sid&(MaxWindowSize-1)]
			if !s.valid || s.symID != sid {
				firstSym = sid + 1
				ok = false
				break
			}
			if s.dataLen > limit {
				if strictFit {
					return RepairPacket{}, false
				}
				firstSym = sid + 1
				ok = false
				break
			}
		}
		if ok {
			break
		}
	}
	if firstSym >= e.nextSymID {
		return RepairPacket{}, false
	}
	count := int(e.nextSymID - firstSym)
	if count > MaxWindowSize {
		firstSym = e.nextSymID - MaxWindowSize
		count = MaxWindowSize
	}

	maxLen := 0
	for i := range count {
		s := &e.slots[(firstSym+uint64(i))&(MaxWindowSize-1)]
		if s.dataLen > maxLen {
			maxLen = s.dataLen
		}
	}
	if maxLen <= 2 {
		return RepairPacket{}, false
	}

	seed := e.nextSeed
	e.nextSeed = (e.nextSeed + 1) & 0x7F
	out := dst[:maxLen]
	clear(out)
	for i := range count {
		sid := firstSym + uint64(i)
		s := &e.slots[sid&(MaxWindowSize-1)]
		c := coeffFor(seed, sid)
		gfMulAdd(out, s.data[:s.dataLen], c)
	}

	e.unrepairedCount = 0
	e.repairSeq++
	e.lastRepairSentAt = now
	return RepairPacket{
		Track:    e.track,
		FirstSym: firstSym,
		Count:    uint8(count),
		Seed:     seed,
		Data:     out,
	}, true
}

// RecordRepairSent associates a transmitted repair packet with its QUIC PN for
// FEC-aware loss detection.
func (e *TrackEncoder) RecordRepairSent(pn, firstSym uint64, count uint8, now time.Time) {
	e.maybeShrinkRepairs(now)
	if len(e.repairs) == 0 {
		e.repairs = make([]txRepairRecord, initTrackedRepairs)
		e.repairHead = 0
	} else if old := &e.repairs[e.repairHead]; old.valid && !old.acked && !old.lost && now.Sub(old.sentAt) < 2*time.Second && len(e.repairs) < MaxTrackedRepairs {
		// Grow chronologically so reverse-order scans retain monotonic PN & timestamp order.
		oldLen := len(e.repairs)
		newLen := min(oldLen*2, MaxTrackedRepairs)
		next := make([]txRepairRecord, newLen)
		n := copy(next, e.repairs[e.repairHead:])
		copy(next[n:], e.repairs[:e.repairHead])
		e.repairs = next
		e.repairHead = oldLen
		e.repairHighAt = now
	}
	e.repairs[e.repairHead] = txRepairRecord{
		valid:    true,
		pn:       pn,
		firstSym: firstSym,
		count:    count,
		sentAt:   now,
	}
	e.repairHead = (e.repairHead + 1) % len(e.repairs)
}

// MarkRepairOutcome records whether a previously sent repair packet was wire-ACKed or lost.
func (e *TrackEncoder) MarkRepairOutcome(pn uint64, acked bool) {
	n := len(e.repairs)
	if n == 0 {
		return
	}
	// Repairs are appended in strictly increasing QUIC packet number order; scan backwards
	// from the most recent entry so steady-state lookups finish in O(in-flight repairs).
	for step := 1; step <= n; step++ {
		idx := (e.repairHead - step + n) % n
		r := &e.repairs[idx]
		if !r.valid || r.pn < pn {
			return
		}
		if r.pn == pn {
			if acked {
				r.acked = true
			} else {
				r.lost = true
			}
			return
		}
	}
}

// CanStillRecover answers QUIC's sentPacketHandler whether a missing source symbol
// still has enough non-lost covering repair packets in flight (or an armed tail repair)
// to recover without triggering a spurious retransmission.
func (e *TrackEncoder) CanStillRecover(
	symID uint64, now time.Time, maxWait time.Duration, isMissingFn func(pn uint64) bool,
) (hold bool, deadline time.Time) {
	if symID >= e.nextSymID || len(e.meta) == 0 {
		return false, time.Time{}
	}
	meta := &e.meta[symID&e.metaMask]
	if !meta.valid || meta.symID != symID || meta.confirmed {
		return false, time.Time{}
	}

	// Collect only active non-lost repairs near symID ([bandLo, bandHi)) within maxWait.
	// Use decoder's MaxEqSpan as radius and prioritize direct repairs covering symID so high
	// redundancy never crowds out direct coverage in activeIdx.
	const (
		maxActiveRepairs = 256
		symBandRadius    = MaxEqSpan
	)
	var bandLo uint64
	if symID > symBandRadius {
		bandLo = symID - symBandRadius
	}
	bandHi := symID + symBandRadius

	var activeIdx [maxActiveRepairs]int
	activeCnt := 0
	hasDirect := false
	var latestRepairAt time.Time
	nRep := len(e.repairs)
	for step := 1; step <= nRep; step++ {
		idx := (e.repairHead - step + nRep) % nRep
		r := &e.repairs[idx]
		if !r.valid || now.Sub(r.sentAt) > maxWait {
			break
		}
		rEnd := r.firstSym + uint64(r.count)
		if r.firstSym+2*uint64(MaxWindowSize) <= bandLo {
			// Earlier repairs cannot reach bandLo even if an oversized symbol was skipped.
			break
		}
		if r.lost || (!r.acked && isMissingFn != nil && isMissingFn(r.pn)) || r.firstSym >= bandHi || rEnd <= bandLo {
			continue
		}
		isDirect := symID >= r.firstSym && symID < rEnd
		if isDirect {
			hasDirect = true
			if r.sentAt.After(latestRepairAt) {
				latestRepairAt = r.sentAt
			}
			if activeCnt < maxActiveRepairs {
				activeIdx[activeCnt] = idx
				activeCnt++
			} else {
				// Replace a non-direct slot so direct repairs covering symID are never dropped.
				for k := range activeCnt {
					ar := &e.repairs[activeIdx[k]]
					if symID < ar.firstSym || symID >= ar.firstSym+uint64(ar.count) {
						activeIdx[k] = idx
						break
					}
				}
			}
		} else if activeCnt < maxActiveRepairs {
			activeIdx[activeCnt] = idx
			activeCnt++
		}
	}

	// Account for an imminent tail repair or nearly-full credit accumulator.
	if !hasDirect {
		if symID >= e.winStart {
			if due, ok := e.TailDue(); ok && now.Before(due.Add(maxWait)) {
				return true, due.Add(maxWait)
			}
			if e.credit >= 0.5 && now.Sub(meta.sentAt) < 12*time.Millisecond {
				return true, meta.sentAt.Add(12*time.Millisecond + maxWait)
			}
		}
		return false, time.Time{}
	}

	// Connected-component evaluation over (missing symbols, active non-lost repairs):
	// only repairs linked through shared suspect-missing symbols contribute to solving symID.
	const maxCompMissing = 64
	var missing [maxCompMissing]uint64
	missing[0] = symID
	missingCnt := 1
	var usedRepair [maxActiveRepairs]bool
	compRepairs := 0

	addMissing := func(sid uint64) bool {
		for k := range missingCnt {
			if missing[k] == sid {
				return true
			}
		}
		if missingCnt >= maxCompMissing {
			return false
		}
		missing[missingCnt] = sid
		missingCnt++
		return true
	}

	for {
		expanded := false
		for i := range activeCnt {
			if usedRepair[i] {
				continue
			}
			r := &e.repairs[activeIdx[i]]
			rEnd := r.firstSym + uint64(r.count)
			touches := false
			for k := range missingCnt {
				if missing[k] >= r.firstSym && missing[k] < rEnd {
					touches = true
					break
				}
			}
			if !touches {
				continue
			}
			usedRepair[i] = true
			compRepairs++
			expanded = true
			if r.sentAt.After(latestRepairAt) {
				latestRepairAt = r.sentAt
			}
			for sid := r.firstSym; sid < rEnd; sid++ {
				if sid >= e.nextSymID {
					break
				}
				m := &e.meta[sid&e.metaMask]
				if !m.valid || m.symID != sid || m.confirmed {
					continue
				}
				if sid == symID || (isMissingFn != nil && isMissingFn(m.pn)) {
					if !addMissing(sid) {
						return false, time.Time{}
					}
				}
			}
		}
		if !expanded {
			break
		}
	}

	if compRepairs < missingCnt {
		return false, time.Time{}
	}
	dl := latestRepairAt.Add(maxWait)
	if !now.Before(dl) {
		return false, time.Time{}
	}
	return true, dl
}

// --- Decoder (Incremental RREF over GF(2^8)) ---

type rxSymSlot struct {
	valid     bool
	recovered bool
	symID     uint64
	dataLen   int
	data      [MaxSymbolSize]byte
}

type decodeEq struct {
	active      bool
	pivotSym    uint64 // smallest unknown symID (always has coeff == 1 in RREF)
	spanEnd     uint64 // exclusive upper bound of non-zero coefficients
	numUnknowns int
	coeffs      [MaxEqSpan]byte
	payloadLen  int
	payload     [MaxSymbolSize]byte
}

func (eq *decodeEq) coeffAt(symID uint64) byte {
	if symID < eq.pivotSym || symID >= eq.spanEnd {
		return 0
	}
	off := symID - eq.pivotSym
	if off >= MaxEqSpan {
		return 0
	}
	return eq.coeffs[off]
}

// rebasePivot shifts coeffs left so index 0 aligns with the smallest remaining non-zero unknown.
func (eq *decodeEq) rebasePivot() bool {
	if !eq.active {
		return false
	}
	span := int(min(eq.spanEnd-eq.pivotSym, uint64(MaxEqSpan)))
	firstNZ := -1
	lastNZ := -1
	cnt := 0
	for i := range span {
		if eq.coeffs[i] != 0 {
			if firstNZ < 0 {
				firstNZ = i
			}
			lastNZ = i
			cnt++
		}
	}
	if cnt == 0 {
		eq.active = false
		eq.numUnknowns = 0
		return false
	}
	if firstNZ > 0 {
		newSpan := lastNZ - firstNZ + 1
		copy(eq.coeffs[:newSpan], eq.coeffs[firstNZ:lastNZ+1])
		clear(eq.coeffs[newSpan:span])
		eq.pivotSym += uint64(firstNZ)
		eq.spanEnd = eq.pivotSym + uint64(newSpan)
	} else {
		eq.spanEnd = eq.pivotSym + uint64(lastNZ+1)
	}
	eq.numUnknowns = cnt
	return true
}

// normalize scales the equation so coeffs[0] == 1.
func (eq *decodeEq) normalize() {
	c := eq.coeffs[0]
	if c == 0 || c == 1 {
		return
	}
	inv := gfInv[c]
	span := int(min(eq.spanEnd-eq.pivotSym, uint64(MaxEqSpan)))
	gfScaleInPlace(eq.coeffs[:span], inv)
	gfScaleInPlace(eq.payload[:eq.payloadLen], inv)
}

type recWindow struct {
	base   uint64
	mask   uint64
	repeat int
}

// TrackDecoder performs incremental GF(2^8) RREF decoding for one QFAST V2 track.
type TrackDecoder struct {
	track       uint8
	highestSym  uint64
	hasSym      bool
	ring        [RxSymbolRingSize]rxSymSlot
	eqs         [MaxActiveEquations]decodeEq
	activeEqCnt int

	// Pending FEC-recovered symIDs to report via QFAST_FEEDBACK (repeated up to 3 times
	// so reverse-path packet loss cannot drop recovery confirmations). recQueue preserves
	// unsent windows at high PPS (>500 Mbps) when >64 symbols span between outgoing ACKs.
	recBase       uint64
	recMask       uint64
	recUnsentMask uint64
	recRepeatLeft int
	recQueue      [4]recWindow
	recQueueHead  int
	recQueueLen   int
}

func NewTrackDecoder(track uint8) *TrackDecoder {
	return &TrackDecoder{track: track}
}

func (d *TrackDecoder) getKnown(symID uint64) (*rxSymSlot, bool) {
	s := &d.ring[symID&(RxSymbolRingSize-1)]
	if s.valid && s.symID == symID {
		return s, true
	}
	return nil, false
}

func (d *TrackDecoder) storeKnown(symID uint64, framedData []byte, recovered bool) *rxSymSlot {
	if !d.hasSym || symID > d.highestSym {
		d.highestSym = symID
		d.hasSym = true
	}
	s := &d.ring[symID&(RxSymbolRingSize-1)]
	s.valid = true
	s.recovered = recovered
	s.symID = symID
	n := min(len(framedData), MaxSymbolSize)
	copy(s.data[:n], framedData[:n])
	s.dataLen = n
	return s
}

func (d *TrackDecoder) pushRecQueue(w recWindow) {
	if d.recQueueLen == len(d.recQueue) {
		// Evict oldest window when full.
		d.recQueueHead = (d.recQueueHead + 1) % len(d.recQueue)
		d.recQueueLen--
	}
	tail := (d.recQueueHead + d.recQueueLen) % len(d.recQueue)
	d.recQueue[tail] = w
	d.recQueueLen++
}

func (d *TrackDecoder) noteRecovered(symID uint64) {
	if d.recMask == 0 {
		d.recBase = symID
		d.recMask = 1
		d.recUnsentMask = 1
		d.recRepeatLeft = 3
		return
	}
	if symID >= d.recBase {
		diff := symID - d.recBase
		if diff < 64 {
			bit := uint64(1) << diff
			d.recMask |= bit
			d.recUnsentMask |= bit
			d.recRepeatLeft = 3
			return
		}
		shift := diff - 63
		if d.recUnsentMask != 0 && (shift >= 64 || (d.recUnsentMask&((uint64(1)<<shift)-1)) != 0) {
			// Preserve earlier recovery window containing unsent bits instead of shifting them
			// out on high-rate links where >64 symbols span between outgoing ACKs.
			d.pushRecQueue(recWindow{base: d.recBase, mask: d.recMask, repeat: 2})
			d.recBase = symID
			d.recMask = 1
			d.recUnsentMask = 1
			d.recRepeatLeft = 3
			return
		}
		d.recRepeatLeft = 3
		if shift >= 64 {
			d.recBase = symID
			d.recMask = 1
			d.recUnsentMask = 1
		} else {
			d.recMask >>= shift
			d.recUnsentMask >>= shift
			d.recBase += shift
			bit := uint64(1) << (symID - d.recBase)
			d.recMask |= bit
			d.recUnsentMask |= bit
		}
		return
	}
	// symID < d.recBase: shift active mask left if it fits within 64 bits; otherwise
	// merge into or append to recQueue so delayed out-of-order recoveries are never dropped.
	back := d.recBase - symID
	if back < 64 && (d.recMask>>(64-back)) == 0 {
		d.recMask = (d.recMask << back) | 1
		d.recUnsentMask = (d.recUnsentMask << back) | 1
		d.recBase = symID
		d.recRepeatLeft = 3
		return
	}
	for i := range d.recQueueLen {
		w := &d.recQueue[(d.recQueueHead+i)%len(d.recQueue)]
		if symID >= w.base && symID-w.base < 64 {
			w.mask |= uint64(1) << (symID - w.base)
			w.repeat = max(w.repeat, 2)
			return
		}
	}
	d.pushRecQueue(recWindow{base: symID, mask: 1, repeat: 2})
}

// HasPendingRecovered reports whether idempotent recovery bitmask repeats remain to be sent.
func (d *TrackDecoder) HasPendingRecovered() bool {
	return d.recQueueLen > 0 || (d.recRepeatLeft > 0 && d.recMask != 0)
}

// PeekRecovered inspects pending FEC-recovered symbol IDs without consuming repeat count.
func (d *TrackDecoder) PeekRecovered() (baseSym uint64, mask uint64, ok bool) {
	if d.recQueueLen > 0 {
		w := d.recQueue[d.recQueueHead]
		return w.base, w.mask, true
	}
	if d.recRepeatLeft <= 0 || d.recMask == 0 {
		return 0, 0, false
	}
	return d.recBase, d.recMask, true
}

// DrainRecovered returns pending FEC-recovered symbol IDs as (baseSym, bitmask).
// Repeats up to 3 times across outgoing ACKs so reverse-path packet loss does not cause
// spurious sender retransmissions; sender OnFECRecovered is idempotent.
func (d *TrackDecoder) DrainRecovered() (baseSym uint64, mask uint64, ok bool) {
	if d.recQueueLen > 0 {
		w := &d.recQueue[d.recQueueHead]
		baseSym, mask, ok = w.base, w.mask, true
		w.repeat--
		if w.repeat <= 0 {
			d.recQueueHead = (d.recQueueHead + 1) % len(d.recQueue)
			d.recQueueLen--
		}
		return baseSym, mask, ok
	}
	if d.recRepeatLeft <= 0 || d.recMask == 0 {
		return 0, 0, false
	}
	baseSym, mask, ok = d.recBase, d.recMask, true
	d.recUnsentMask = 0
	d.recRepeatLeft--
	if d.recRepeatLeft == 0 {
		d.recMask = 0
	}
	return baseSym, mask, ok
}

// OnSourceReceived ingests a normally received source packet payload.
// Returns isDuplicate=true if symID was already received or recovered by FEC.
func (d *TrackDecoder) OnSourceReceived(symID uint64, payload []byte) (isDuplicate bool, recovered []RecoveredSymbol) {
	if _, exists := d.getKnown(symID); exists {
		return true, nil
	}
	if d.hasSym && d.highestSym >= RxSymbolRingSize && symID <= d.highestSym-RxSymbolRingSize {
		// Too old for the 128-slot FEC ring (e.g. >128-pkt 5G/high-rate reordering): do NOT
		// overwrite newer ring slots, and NEVER report isDuplicate=true or QUIC would drop an
		// undelivered STREAM frame while ACKing its packet and permanently deadlock the stream!
		return false, nil
	}
	if !d.hasSym || symID > d.highestSym {
		d.highestSym = symID
		d.hasSym = true
	}
	s := &d.ring[symID&(RxSymbolRingSize-1)]
	s.valid = true
	s.recovered = false
	s.symID = symID
	n := min(len(payload), MaxSymbolSize-2)
	binary.BigEndian.PutUint16(s.data[:2], uint16(n))
	copy(s.data[2:2+n], payload[:n])
	s.dataLen = 2 + n
	if d.activeEqCnt == 0 {
		return false, nil
	}
	d.pruneOldEquations()
	recovered = d.substituteKnown(symID, s.data[:s.dataLen], nil)
	return false, recovered
}

// OnRepairReceived ingests a sliding-window repair packet and returns any newly
// reconstructed source symbols in recovery order.
func (d *TrackDecoder) OnRepairReceived(
	firstSym uint64, count uint8, seed uint16, repairData []byte,
) []RecoveredSymbol {
	if count == 0 || int(count) > MaxWindowSize || len(repairData) < 3 || len(repairData) > MaxSymbolSize {
		return nil
	}
	lastSym := firstSym + uint64(count) - 1
	if d.hasSym && d.highestSym >= RxSymbolRingSize && lastSym <= d.highestSym-RxSymbolRingSize {
		return nil
	}

	// Fast path: skip 1.6KB decodeEq zeroing and O(count*MTU) GF(2^8) work when all covered
	// source symbols are already known (the majority of repairs on clean/low-loss paths).
	hasUnknown := false
	for i := range int(count) {
		if _, ok := d.getKnown(firstSym + uint64(i)); !ok {
			hasUnknown = true
			break
		}
	}
	if !hasUnknown {
		return nil
	}

	var eq decodeEq
	eq.active = true
	eq.pivotSym = firstSym
	eq.spanEnd = firstSym + uint64(count)
	eq.payloadLen = len(repairData)
	copy(eq.payload[:eq.payloadLen], repairData)

	for i := range int(count) {
		sid := firstSym + uint64(i)
		c := coeffFor(seed, sid)
		if known, ok := d.getKnown(sid); ok {
			if known.dataLen > eq.payloadLen {
				clear(eq.payload[eq.payloadLen:known.dataLen])
				eq.payloadLen = known.dataLen
			}
			gfMulAdd(eq.payload[:known.dataLen], known.data[:known.dataLen], c)
		} else {
			eq.coeffs[i] = c
			eq.numUnknowns++
		}
	}
	if !eq.rebasePivot() {
		return nil
	}
	return d.insertEquation(&eq, nil)
}

func (d *TrackDecoder) pruneOldEquations() {
	if !d.hasSym || d.highestSym < RxSymbolRingSize-16 {
		return
	}
	cutoff := d.highestSym - (RxSymbolRingSize - 16)
	for i := range d.eqs {
		if d.eqs[i].active && d.eqs[i].pivotSym < cutoff {
			d.eqs[i].active = false
			d.activeEqCnt--
		}
	}
}

// combineInto computes dst ^= factor * src (where src.pivotSym >= dst.pivotSym or aligned).
// Returns false if the combined span would exceed MaxEqSpan.
func combineInto(dst, src *decodeEq, factor byte) bool {
	if factor == 0 {
		return true
	}
	newStart := min(dst.pivotSym, src.pivotSym)
	newEnd := max(dst.spanEnd, src.spanEnd)
	if newEnd-newStart > MaxEqSpan {
		return false
	}
	if newStart < dst.pivotSym {
		shift := int(dst.pivotSym - newStart)
		oldSpan := int(dst.spanEnd - dst.pivotSym)
		copy(dst.coeffs[shift:shift+oldSpan], dst.coeffs[:oldSpan])
		clear(dst.coeffs[:shift])
		dst.pivotSym = newStart
	}
	srcOff := int(src.pivotSym - dst.pivotSym)
	srcSpan := int(src.spanEnd - src.pivotSym)
	if newEnd > dst.spanEnd {
		clear(dst.coeffs[int(dst.spanEnd-dst.pivotSym):int(newEnd-dst.pivotSym)])
		dst.spanEnd = newEnd
	}
	gfMulAdd(dst.coeffs[srcOff:srcOff+srcSpan], src.coeffs[:srcSpan], factor)
	if src.payloadLen > dst.payloadLen {
		clear(dst.payload[dst.payloadLen:src.payloadLen])
		dst.payloadLen = src.payloadLen
	}
	gfMulAdd(dst.payload[:src.payloadLen], src.payload[:src.payloadLen], factor)
	return true
}

func (d *TrackDecoder) insertEquation(eq *decodeEq, out []RecoveredSymbol) []RecoveredSymbol {
	// Fast path: 1 unknown -> immediate solve without touching matrix.
	if eq.numUnknowns == 1 {
		eq.normalize()
		return d.deliverSolved(eq.pivotSym, eq.payload[:eq.payloadLen], out)
	}

	// Reduce new equation against existing RREF pivots (each active row used at most once).
	var used uint32
	for range MaxActiveEquations {
		reduced := false
		for i := range d.eqs {
			if used&(uint32(1)<<i) != 0 {
				continue
			}
			ex := &d.eqs[i]
			if !ex.active || ex.coeffs[0] == 0 {
				continue
			}
			if c := eq.coeffAt(ex.pivotSym); c != 0 {
				used |= uint32(1) << i
				factor := c
				if ex.coeffs[0] != 1 {
					factor = gfMul(c, gfInv[ex.coeffs[0]])
				}
				if !combineInto(eq, ex, factor) {
					return out
				}
				if !eq.rebasePivot() {
					return out // linearly dependent
				}
				if eq.numUnknowns == 1 {
					eq.normalize()
					return d.deliverSolved(eq.pivotSym, eq.payload[:eq.payloadLen], out)
				}
				reduced = true
				break
			}
		}
		if !reduced {
			break
		}
	}

	eq.normalize()

	// Allocate slot (evict oldest pivot if table is full).
	slotIdx := -1
	oldestIdx := 0
	for i := range d.eqs {
		if !d.eqs[i].active {
			slotIdx = i
			break
		}
		if d.eqs[i].pivotSym < d.eqs[oldestIdx].pivotSym {
			oldestIdx = i
		}
	}
	if slotIdx < 0 {
		slotIdx = oldestIdx
		d.activeEqCnt--
	}
	d.eqs[slotIdx] = *eq
	d.activeEqCnt++
	inserted := &d.eqs[slotIdx]

	// Back-substitute inserted pivot into all other active equations (maintaining RREF).
	type solvedItem struct {
		symID uint64
		data  [MaxSymbolSize]byte
		n     int
	}
	var solved []solvedItem
	var reinsert []decodeEq
	for i := range d.eqs {
		if i == slotIdx || !d.eqs[i].active {
			continue
		}
		other := &d.eqs[i]
		if c := other.coeffAt(inserted.pivotSym); c != 0 {
			oldPivot := other.pivotSym
			if !combineInto(other, inserted, c) {
				continue
			}
			if !other.rebasePivot() {
				d.activeEqCnt--
				continue
			}
			other.normalize()
			if other.numUnknowns == 1 {
				var it solvedItem
				it.symID = other.pivotSym
				it.n = other.payloadLen
				copy(it.data[:it.n], other.payload[:it.n])
				other.active = false
				d.activeEqCnt--
				solved = append(solved, it)
			} else if other.pivotSym != oldPivot {
				// Pivot shifted: pop and re-insert so colliding pivots reduce cleanly!
				cp := *other
				other.active = false
				d.activeEqCnt--
				reinsert = append(reinsert, cp)
			}
		}
	}
	for i := range solved {
		out = d.deliverSolved(solved[i].symID, solved[i].data[:solved[i].n], out)
	}
	for i := range reinsert {
		out = d.insertEquation(&reinsert[i], out)
	}
	return out
}

func (d *TrackDecoder) deliverSolved(symID uint64, framed []byte, out []RecoveredSymbol) []RecoveredSymbol {
	if _, exists := d.getKnown(symID); exists {
		return out
	}
	if len(framed) < 3 {
		return out
	}
	origLen := int(binary.BigEndian.Uint16(framed[:2]))
	if origLen <= 0 || 2+origLen > len(framed) {
		return out
	}
	s := d.storeKnown(symID, framed[:2+origLen], true)
	d.noteRecovered(symID)
	pay := make([]byte, origLen)
	copy(pay, s.data[2:2+origLen])
	out = append(out, RecoveredSymbol{Track: d.track, SymID: symID, Payload: pay})
	return d.substituteKnown(symID, s.data[:s.dataLen], out)
}

func (d *TrackDecoder) substituteKnown(symID uint64, framed []byte, out []RecoveredSymbol) []RecoveredSymbol {
	type solvedItem struct {
		symID uint64
		data  [MaxSymbolSize]byte
		n     int
	}
	var newlySolved []solvedItem
	var reinsert []decodeEq
	for i := range d.eqs {
		eq := &d.eqs[i]
		if !eq.active {
			continue
		}
		c := eq.coeffAt(symID)
		if c == 0 {
			continue
		}
		oldPivot := eq.pivotSym
		off := symID - eq.pivotSym
		eq.coeffs[off] = 0
		if len(framed) > eq.payloadLen {
			clear(eq.payload[eq.payloadLen:len(framed)])
			eq.payloadLen = len(framed)
		}
		gfMulAdd(eq.payload[:len(framed)], framed, c)
		if !eq.rebasePivot() {
			d.activeEqCnt--
			continue
		}
		eq.normalize()
		if eq.numUnknowns == 1 {
			var it solvedItem
			it.symID = eq.pivotSym
			it.n = eq.payloadLen
			copy(it.data[:it.n], eq.payload[:it.n])
			eq.active = false
			d.activeEqCnt--
			newlySolved = append(newlySolved, it)
		} else if eq.pivotSym != oldPivot {
			// Pivot shifted (e.g. due to jittered source arrival): pop and re-insert
			// through insertEquation so colliding pivots immediately eliminate and cascade!
			cp := *eq
			eq.active = false
			d.activeEqCnt--
			reinsert = append(reinsert, cp)
		}
	}
	for i := range newlySolved {
		out = d.deliverSolved(newlySolved[i].symID, newlySolved[i].data[:newlySolved[i].n], out)
	}
	for i := range reinsert {
		out = d.insertEquation(&reinsert[i], out)
	}
	return out
}
