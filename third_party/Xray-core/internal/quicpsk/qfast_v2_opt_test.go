package quic

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/internal/ackhandler"
	"github.com/xtls/xray-core/internal/quicpsk/internal/fec"
	"github.com/xtls/xray-core/internal/quicpsk/internal/monotime"
	"github.com/xtls/xray-core/internal/quicpsk/internal/protocol"
	"github.com/xtls/xray-core/internal/quicpsk/internal/utils"
	"github.com/xtls/xray-core/internal/quicpsk/internal/wire"
)

func TestMTUDiscovererWaitsForRTTBeforeProbing(t *testing.T) {
	rttStats := utils.NewRTTStats()
	d := newMTUDiscoverer(rttStats, 1200, 1452, nil)
	now := monotime.Now()
	d.Start(now)

	// In 0-RTT PSK mode, SmoothedRTT() is 0 at connection start: MUST NOT fire a >1200B
	// MTU probe before RTT #1 completes (and before server reads client's TLV MaxMTU cap).
	if d.ShouldSendProbe(now) {
		t.Fatal("ShouldSendProbe must return false before RTT #1 measurement")
	}
	if d.ShouldSendProbe(now.Add(5 * time.Second)) {
		t.Fatal("ShouldSendProbe must still return false while SmoothedRTT() == 0")
	}

	// Once RTT #1 arrives (20ms), probing starts cleanly after mtuProbeDelay * srtt.
	rttStats.UpdateRTT(20*time.Millisecond, 0)
	if d.ShouldSendProbe(now.Add(20 * time.Millisecond)) {
		t.Fatal("ShouldSendProbe fired earlier than mtuProbeDelay * srtt")
	}
	if !d.ShouldSendProbe(now.Add(45 * time.Millisecond)) {
		t.Fatal("ShouldSendProbe should return true after RTT measurement and mtuProbeDelay * srtt")
	}
}

func TestQFastFECEnginePeekSideEffectFreeAndCache(t *testing.T) {
	eng := newQFastFECEngine(QFastFECConfig{
		Enabled:  true,
		Priority: QFastPriorityZeroRetx,
	})
	now := monotime.Now()
	if !eng.NeedsOWDTS(now) {
		t.Fatal("initial NeedsOWDTS should be true")
	}
	// Repeated peeks must not consume OWD pacing state.
	if !eng.NeedsOWDTS(now) {
		t.Fatal("NeedsOWDTS must be side-effect-free")
	}
	if f := eng.MaybeBuildOWDTS(now); f == nil {
		t.Fatal("expected initial OWD_TS frame")
	}
	if eng.NeedsOWDTS(now.Add(5 * time.Millisecond)) {
		t.Fatal("NeedsOWDTS should be false immediately after sending OWD_TS")
	}

	// Verify PeekFeedbackLen does not consume SafeRate or recovered bitmask repeats.
	eng.SetSafeRateHooks(func() uint64 { return 5_000_000 }, nil)
	l1 := eng.PeekFeedbackLen(now, protocol.Version1)
	l2 := eng.PeekFeedbackLen(now, protocol.Version1)
	if l1 == 0 || l1 != l2 {
		t.Fatalf("expected consistent non-zero PeekFeedbackLen, got l1=%d l2=%d", l1, l2)
	}
	fb := eng.MaybeBuildFeedback(now)
	if fb == nil || !fb.HasSafeRate || fb.SafeRateBps != 5_000_000 {
		t.Fatalf("expected SafeRate feedback after peek, got %+v", fb)
	}
	if fb.Length(protocol.Version1) != l1 {
		t.Fatalf("PeekFeedbackLen mismatch: peek=%d actual=%d", l1, fb.Length(protocol.Version1))
	}
	if eng.PeekFeedbackLen(now.Add(10*time.Millisecond), protocol.Version1) != 0 {
		t.Fatal("PeekFeedbackLen should return 0 during safeRate cooldown")
	}

	// Verify ShouldProtectSource caches decision for OnSourcePacked.
	nowWall := now.ToTime()
	prot, nextID := eng.ShouldProtectSource(fec.TrackStream, nowWall)
	if !prot || nextID != 0 {
		t.Fatalf("expected cold-start protection on sym 0, got prot=%v nextID=%d", prot, nextID)
	}
	gotID := eng.OnSourcePacked(fec.TrackStream, 10, []byte("hello-qfastv2"), nowWall)
	if gotID != 0 {
		t.Fatalf("expected packed symID=0, got %d", gotID)
	}
}

func TestSentPacketHandlerFECRecoveredTailLossTimerFires(t *testing.T) {
	rttStats := utils.NewRTTStats()
	rttStats.UpdateRTT(20*time.Millisecond, 0)
	var stats utils.ConnectionStats
	sph := ackhandler.NewSentPacketHandler(
		0, 1200, rttStats, &stats, true, false,
		func(protocol.PacketNumber) {}, protocol.PerspectiveClient, false, nil, utils.DefaultLogger,
	)
	eng := newQFastFECEngine(QFastFECConfig{Enabled: true, Priority: QFastPriorityZeroRetx})
	sph.SetFECHooks(eng)

	now := monotime.Now()
	// Send source packet PN=1 (sym=0) and repair packet PN=2 covering sym=0.
	sph.SentPacket(now, 1, protocol.InvalidPacketNumber,
		[]ackhandler.StreamFrame{{Frame: &wire.StreamFrame{StreamID: 4, Data: []byte("abc")}}},
		nil, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	sph.TagPacketFEC(1, ackhandler.FECPacketMeta{Track: fec.TrackStream, SymID: 0, IsSource: true}, now)
	eng.OnSourcePacked(fec.TrackStream, 1, []byte("abc"), now.ToTime())

	sph.SentPacket(now.Add(time.Millisecond), 2, protocol.InvalidPacketNumber,
		nil, []ackhandler.Frame{{Frame: &wire.FECRepairFrame{Track: fec.TrackStream, FirstSym: 0, Count: 1, Data: []byte{0, 3, 'a', 'b', 'c'}}}},
		protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	sph.TagPacketFEC(2, ackhandler.FECPacketMeta{Track: fec.TrackStream, FirstSym: 0, Count: 1, IsRepair: true, IsRepairOnly: true}, now.Add(time.Millisecond))
	eng.OnRepairPacked(fec.TrackStream, 2, 0, 1, now.Add(time.Millisecond).ToTime())

	// Peer recovers sym=0 via repair PN=2, sending QFAST_FEEDBACK(StreamRec=0) + ACK(PN=2).
	rcv := now.Add(22 * time.Millisecond)
	sph.OnFECRecovered(fec.TrackStream, 0, 1, rcv)
	if _, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 2, Largest: 2}}}, protocol.Encryption1RTT, rcv); err != nil {
		t.Fatalf("ReceivedAck: %v", err)
	}

	// PN=1 is recovered (so numOutstanding == 0), yet still awaiting time-threshold wire-loss
	// accounting: loss detection timer MUST remain armed so bytesInFlight does not leak!
	dl := sph.GetLossDetectionTimeout()
	if dl.IsZero() {
		t.Fatal("loss detection timer was prematurely canceled while FEC-recovered tail packet had pending lossTime")
	}
	if err := sph.OnLossDetectionTimeout(dl.Add(time.Millisecond)); err != nil {
		t.Fatalf("OnLossDetectionTimeout: %v", err)
	}
	if stats.PacketsLost.Load() == 0 {
		t.Fatal("expected wire loss of PN=1 to be accounted when loss timer fires")
	}
	if after := sph.GetLossDetectionTimeout(); !after.IsZero() {
		t.Fatalf("expected loss timer to cancel cleanly after accounting PN=1, still set to %v", after)
	}
}

type stubCountingCC struct {
	sentCalls atomic.Int64
}

func (c *stubCountingCC) TimeUntilSend(congestion.ByteCount) monotime.Time { return 0 }
func (c *stubCountingCC) HasPacingBudget(monotime.Time) bool               { return true }
func (c *stubCountingCC) OnPacketSent(monotime.Time, congestion.ByteCount, congestion.PacketNumber, congestion.ByteCount, bool) {
	c.sentCalls.Add(1)
}
func (c *stubCountingCC) CanSend(congestion.ByteCount) bool { return true }
func (c *stubCountingCC) MaybeExitSlowStart()               {}
func (c *stubCountingCC) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime.Time) {
}
func (c *stubCountingCC) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
}
func (c *stubCountingCC) OnRetransmissionTimeout(bool)              {}
func (c *stubCountingCC) SetMaxDatagramSize(congestion.ByteCount)   {}
func (c *stubCountingCC) InSlowStart() bool                         { return false }
func (c *stubCountingCC) InRecovery() bool                          { return false }
func (c *stubCountingCC) GetCongestionWindow() congestion.ByteCount { return 100 * 1200 }
func (c *stubCountingCC) SetRTTStatsProvider(congestion.RTTStatsProvider) {
}

func TestResetDefaultCongestionControlSwitchesBackToReno(t *testing.T) {
	rttStats := utils.NewRTTStats()
	var stats utils.ConnectionStats
	sph := ackhandler.NewSentPacketHandler(
		0, 1200, rttStats, &stats, true, false,
		func(protocol.PacketNumber) {}, protocol.PerspectiveServer, false, nil, utils.DefaultLogger,
	)
	custom := &stubCountingCC{}
	sph.SetCongestionControl(custom)

	now := monotime.Now()
	sph.SentPacket(now, 1, protocol.InvalidPacketNumber, nil, []ackhandler.Frame{{Frame: &wire.PingFrame{}}},
		protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	if custom.sentCalls.Load() != 1 {
		t.Fatalf("expected custom CC to observe PN=1, got %d", custom.sentCalls.Load())
	}

	// Switching back to Reno MUST replace custom CC so subsequent packets are handled by Reno.
	sph.ResetDefaultCongestionControl()
	sph.SentPacket(now.Add(time.Millisecond), 2, protocol.InvalidPacketNumber, nil, []ackhandler.Frame{{Frame: &wire.PingFrame{}}},
		protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	if custom.sentCalls.Load() != 1 {
		t.Fatalf("custom CC still called after ResetDefaultCongestionControl: got %d calls", custom.sentCalls.Load())
	}
}

func TestFECColdStartResetsAfterIdleWithoutFalseTriggerOnContinuousTraffic(t *testing.T) {
	eng := newQFastFECEngine(QFastFECConfig{
		Enabled:  true,
		Priority: QFastPriorityZeroRetx,
	})
	base := time.Now()
	// Exhaust the initial 64-packet cold-start escort window on a clean link.
	for i := range 64 {
		ts := base.Add(time.Duration(i) * 10 * time.Millisecond)
		prot, _ := eng.ShouldProtectSource(fec.TrackStream, ts)
		if !prot {
			t.Fatalf("expected cold-start protection on packet %d", i)
		}
		eng.OnSourcePacked(fec.TrackStream, uint64(i+1), []byte("payload"), ts)
	}
	// Continuous clean traffic past 2.5s (with TouchTraffic on unprotected packets) MUST NOT re-trigger cold-start.
	cur := base.Add(640 * time.Millisecond)
	for step := range 30 {
		cur = cur.Add(100 * time.Millisecond)
		if prot, _ := eng.ShouldProtectSource(fec.TrackStream, cur); prot {
			t.Fatalf("continuous clean traffic falsely re-triggered cold-start escort at step %d", step)
		}
		eng.TouchTraffic(fec.TrackStream, cur)
	}
	// Real >= 2s idle gap MUST re-arm cold-start escort for the next webpage burst.
	afterIdle := cur.Add(2500 * time.Millisecond)
	if prot, _ := eng.ShouldProtectSource(fec.TrackStream, afterIdle); !prot {
		t.Fatal("expected cold-start escort to re-arm after >= 2s idle gap on persistent connection")
	}
}

func TestFECSourceFitsRepairAcrossPNLenTransition(t *testing.T) {
	// Verify that a max-size FEC-protected STREAM source packed at pnLen=1 (hdrLen=22)
	// still fits inside a single FECRepairFrame packed at pnLen=4 (hdrLen=25) at full MTU.
	const fullMTU = protocol.ByteCount(1452)
	const overhead = protocol.ByteCount(16)
	hdrPN1 := protocol.ByteCount(1 + PSKConnIDLen + 1) // 22B
	hdrPN4 := protocol.ByteCount(1 + PSKConnIDLen + 4) // 25B
	maxPayloadPN1 := fullMTU - hdrPN1 - overhead       // 1414B
	maxPayloadPN4 := fullMTU - hdrPN4 - overhead       // 1411B

	// Mirror packet_packer.go exact math: overhead = 17 + (4 - pnLen).
	maxProtectedPN1 := maxPayloadPN1 - (17 + protocol.ByteCount(protocol.PacketNumberLen4-protocol.PacketNumberLen1))
	enc := fec.NewTrackEncoder(fec.TrackStream)
	now := time.Now()
	payload := make([]byte, maxProtectedPN1)
	enc.AddSource(127, payload, now, 0.25, false)

	availPN4 := int(maxPayloadPN4) - 15
	var repairBuf [fec.MaxSymbolSize]byte
	rp, ok := enc.BuildRepairStrict(repairBuf[:], now, fec.DefaultWindowSize, availPN4, true)
	if !ok || rp.Count != 1 || rp.FirstSym != 0 {
		t.Fatalf("source packed at pnLen=1 (%dB) did not fit single repair at pnLen=4 (avail=%d): ok=%v rp=%+v",
			len(payload), availPN4, ok, rp)
	}
	f := &wire.FECRepairFrame{Track: rp.Track, FirstSym: rp.FirstSym, Count: rp.Count, Seed: rp.Seed, Data: rp.Data}
	if f.Length(protocol.Version1) > maxPayloadPN4 {
		t.Fatalf("FECRepairFrame length %d exceeds pnLen=4 maxPayload %d", f.Length(protocol.Version1), maxPayloadPN4)
	}
}

type recordingGSOPacketConn struct {
	pc              *net.UDPConn
	gsoCalls        atomic.Int64
	coalescedCalls  atomic.Int64
	maxSegsInBatch  atomic.Int64
	oversizedSegErr atomic.Bool
	fullSizeBatches atomic.Int64
	maxGSOSize      atomic.Int64
	minGSOSize      atomic.Int64
	pktCount        atomic.Int64
	dropStart       int64 // 1-indexed inclusive; 0 disables injected drops
	dropCount       int64
	injectedDrops   atomic.Int64
}

func (c *recordingGSOPacketConn) ReadFrom(p []byte) (int, net.Addr, error) { return c.pc.ReadFrom(p) }
func (c *recordingGSOPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return c.pc.WriteTo(p, addr)
}
func (c *recordingGSOPacketConn) Close() error                       { return c.pc.Close() }
func (c *recordingGSOPacketConn) LocalAddr() net.Addr                { return c.pc.LocalAddr() }
func (c *recordingGSOPacketConn) SetDeadline(t time.Time) error      { return c.pc.SetDeadline(t) }
func (c *recordingGSOPacketConn) SetReadDeadline(t time.Time) error  { return c.pc.SetReadDeadline(t) }
func (c *recordingGSOPacketConn) SetWriteDeadline(t time.Time) error { return c.pc.SetWriteDeadline(t) }
func (c *recordingGSOPacketConn) SupportsGSO() bool                  { return true }

func (c *recordingGSOPacketConn) WritePacketGSO(b []byte, addr net.Addr, gsoSize uint16) (int, error) {
	c.gsoCalls.Add(1)
	if gsoSize == 0 || len(b) <= int(gsoSize) {
		n := c.pktCount.Add(1)
		if c.dropStart > 0 && n >= c.dropStart && n < c.dropStart+c.dropCount {
			c.injectedDrops.Add(1)
			return len(b), nil
		}
		return c.pc.WriteTo(b, addr)
	}
	c.coalescedCalls.Add(1)
	if int64(gsoSize) > c.maxGSOSize.Load() {
		c.maxGSOSize.Store(int64(gsoSize))
	}
	if cur := c.minGSOSize.Load(); cur == 0 || int64(gsoSize) < cur {
		c.minGSOSize.Store(int64(gsoSize))
	}
	if gsoSize == 1200 || gsoSize == 1452 {
		c.fullSizeBatches.Add(1)
	}
	segs := int64(0)
	for off := 0; off < len(b); off += int(gsoSize) {
		end := min(off+int(gsoSize), len(b))
		if end-off > int(gsoSize) {
			c.oversizedSegErr.Store(true)
		}
		n := c.pktCount.Add(1)
		if c.dropStart > 0 && n >= c.dropStart && n < c.dropStart+c.dropCount {
			c.injectedDrops.Add(1)
			segs++
			continue
		}
		if _, err := c.pc.WriteTo(b[off:end], addr); err != nil {
			return off, err
		}
		segs++
	}
	for {
		cur := c.maxSegsInBatch.Load()
		if segs <= cur || c.maxSegsInBatch.CompareAndSwap(cur, segs) {
			break
		}
	}
	return len(b), nil
}

func TestGSOConnectionCoalescingAndDynamicMTUCapClamp(t *testing.T) {
	runMode := func(fecEnabled bool) {
		srvRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		cliRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			_ = srvRaw.Close()
			t.Fatal(err)
		}
		srvGSO := &recordingGSOPacketConn{pc: srvRaw}
		cliGSO := &recordingGSOPacketConn{pc: cliRaw}

		pskCfg := &PSKConfig{ProtocolVersion: 2, Key: []byte("gso-test-psk"), CipherSuite: tls.TLS_AES_128_GCM_SHA256}
		fecCfg := QFastFECConfig{Enabled: fecEnabled, Priority: QFastPriorityZeroRetx}
		qcfg := &Config{
			InitialPacketSize:              1200,
			MaxPacketSize:                  1452,
			EnableDatagrams:                true,
			MaxDatagramFrameSize:           1500,
			AssumePeerMaxDatagramFrameSize: 1500,
			QFastFEC:                       &fecCfg,
			MaxIdleTimeout:                 10 * time.Second,
		}
		srvTr := &Transport{Conn: srvGSO, ConnectionIDLength: PSKConnIDLen}
		cliTr := &Transport{Conn: cliGSO, ConnectionIDLength: PSKConnIDLen}
		ln, err := srvTr.ListenPSK(pskCfg, qcfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = ln.Close()
			_ = srvTr.Close()
			_ = cliTr.Close()
			_ = srvRaw.Close()
			_ = cliRaw.Close()
		}()

		srvConnCh := make(chan *Conn, 1)
		go func() {
			c, aerr := ln.Accept(context.Background())
			if aerr != nil {
				return
			}
			srvConnCh <- c
			st, serr := c.AcceptStream(c.Context())
			if serr != nil {
				return
			}
			defer st.Close()
			_, _ = st.Write(make([]byte, 512*1024))
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cliConn, err := cliTr.DialPSK(ctx, srvRaw.LocalAddr(), pskCfg, qcfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cliConn.CloseWithError(0, "") }()

		st, err := cliConn.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = st.Write([]byte("go"))
		n, err := io.Copy(io.Discard, st)
		if err != nil || n != 512*1024 {
			t.Fatalf("fecEnabled=%v: short read n=%d err=%v", fecEnabled, n, err)
		}
		srvConn := <-srvConnCh
		defer func() { _ = srvConn.CloseWithError(0, "") }()

		if srvGSO.coalescedCalls.Load() == 0 || srvGSO.maxSegsInBatch.Load() < 2 {
			t.Fatalf("fecEnabled=%v: expected multi-packet GSO coalescing, got gsoCalls=%d coalesced=%d maxSegs=%d",
				fecEnabled, srvGSO.gsoCalls.Load(), srvGSO.coalescedCalls.Load(), srvGSO.maxSegsInBatch.Load())
		}
		if srvGSO.oversizedSegErr.Load() {
			t.Fatalf("fecEnabled=%v: emitted oversized GSO segment", fecEnabled)
		}

		// Verify race-free PathMTU() + dynamic downward SetQFastMaxMTUCap clamping.
		beforeDgramMax := srvConn.MaxDatagramPayloadSize()
		srvConn.SetQFastMaxMTUCap(1200)
		afterMTU := srvConn.PathMTU()
		afterDgramMax := srvConn.MaxDatagramPayloadSize()
		if afterMTU > 1200 {
			t.Fatalf("fecEnabled=%v: PathMTU=%d exceeded dynamic cap 1200", fecEnabled, afterMTU)
		}
		if afterDgramMax > beforeDgramMax || afterDgramMax > int(estimateMaxPayloadSize(1200)) {
			t.Fatalf("fecEnabled=%v: MaxDatagramPayloadSize=%d did not clamp cleanly (before=%d)", fecEnabled, afterDgramMax, beforeDgramMax)
		}
		// Sending a max-size datagram at the newly clamped cap must succeed without error.
		if err := srvConn.SendDatagram(make([]byte, afterDgramMax)); err != nil {
			t.Fatalf("fecEnabled=%v: SendDatagram(%d) failed after downward MaxMTUCap clamp: %v", fecEnabled, afterDgramMax, err)
		}
	}

	runMode(false)
	runMode(true)
}

func TestMaybeBuildFeedbackFitPreventsOverflowAndPreservesState(t *testing.T) {
	eng := newQFastFECEngine(QFastFECConfig{Enabled: true, Priority: QFastPriorityZeroRetx})
	now := monotime.Now()
	// Trigger a recovered symbol (3 idempotent repeats) + large 8-byte varint SafeRate.
	eng.rxDec[fec.TrackStream].OnSourceReceived(0, []byte("pkt0"))
	var repairBuf [fec.MaxSymbolSize]byte
	enc := fec.NewTrackEncoder(fec.TrackStream)
	enc.AddSource(1, []byte("pkt0"), now.ToTime(), 0, false)
	enc.AddSource(2, []byte("pkt1"), now.ToTime(), 0, false)
	rp, ok := enc.BuildRepair(repairBuf[:], now.ToTime(), 2, fec.MaxSymbolSize)
	if !ok {
		t.Fatal("BuildRepair failed")
	}
	if recs := eng.OnRepairReceived(fec.TrackStream, rp.FirstSym, rp.Count, rp.Seed, rp.Data); len(recs) != 1 {
		t.Fatalf("expected 1 recovered symbol, got %d", len(recs))
	}
	var safeRate atomic.Uint64
	safeRate.Store(100_000_000) // 4-byte varint
	eng.SetSafeRateHooks(safeRate.Load, nil)

	needLen := eng.PeekFeedbackLen(now, protocol.Version1)
	if needLen == 0 {
		t.Fatal("expected non-zero PeekFeedbackLen")
	}
	// Simulate concurrent growth (or tight remaining budget): maxLen = needLen - 1 MUST return nil
	// AND must NOT consume recovery repeats or safeRate cooldown!
	if fb := eng.MaybeBuildFeedbackFit(now, needLen-1, protocol.Version1); fb != nil {
		t.Fatalf("MaybeBuildFeedbackFit returned oversized frame len=%d > maxLen=%d", fb.Length(protocol.Version1), needLen-1)
	}
	// Next call with sufficient room must still deliver all 3 recovery repeats + SafeRate.
	for attempt := range 3 {
		fb := eng.MaybeBuildFeedbackFit(now, needLen, protocol.Version1)
		if fb == nil || !fb.StreamRecValid {
			t.Fatalf("attempt %d: lost recovery feedback after rejected fit: %+v", attempt, fb)
		}
		if attempt == 0 && (!fb.HasSafeRate || fb.SafeRateBps != 100_000_000) {
			t.Fatalf("attempt 0: lost SafeRate after rejected fit: %+v", fb)
		}
	}
}

func TestTouchTrafficCountsUnprotectedSourcesForAccurateFECRatio(t *testing.T) {
	eng := newQFastFECEngine(QFastFECConfig{Enabled: true, Priority: QFastPriorityZeroRetx})
	base := time.Now()
	for i := range 64 {
		ts := base.Add(time.Duration(i) * time.Millisecond)
		eng.ShouldProtectSource(fec.TrackStream, ts)
		eng.OnSourcePacked(fec.TrackStream, uint64(i+1), []byte("data"), ts)
		if rep, ok := eng.PopPendingRepair(ts, 1200, false); ok {
			eng.OnRepairPacked(rep.Track, uint64(1000+i), rep.FirstSym, rep.Count, ts)
		}
	}
	// Simulate 1000 subsequent clean unprotected source packets after redundancy decays to 0%.
	for i := range 1000 {
		eng.TouchTraffic(fec.TrackStream, base.Add(time.Duration(64+i)*time.Millisecond))
	}
	st := eng.Stats()
	if st.TxSources != 1064 {
		t.Fatalf("expected TxSources=1064 (64 protected + 1000 unprotected), got %d", st.TxSources)
	}
	if ratio := float64(st.TxRepairs) / float64(st.TxSources); ratio > 0.02 {
		t.Fatalf("clean run FEC ratio skewed high: %d/%d = %.2f%%", st.TxRepairs, st.TxSources, ratio*100)
	}

	// Disabled engine must keep TxSources == 0.
	off := newQFastFECEngine(QFastFECConfig{Enabled: false})
	off.TouchTraffic(fec.TrackStream, base)
	if stOff := off.Stats(); stOff.TxSources != 0 {
		t.Fatalf("disabled FEC engine should keep TxSources=0, got %d", stOff.TxSources)
	}
}

type mockPacedSendConn struct {
	mu    chan struct{}
	done  chan struct{}
	want  int
	times []monotime.Time
	bytes []int
}

func (m *mockPacedSendConn) Write(p []byte, _ uint16, _ protocol.ECN) error {
	m.mu <- struct{}{}
	m.times = append(m.times, monotime.Now())
	m.bytes = append(m.bytes, len(p))
	n := len(m.times)
	<-m.mu
	if n == m.want && m.done != nil {
		close(m.done)
	}
	return nil
}
func (m *mockPacedSendConn) WriteTo([]byte, net.Addr, packetInfo) error { return nil }
func (m *mockPacedSendConn) Close() error                               { return nil }
func (m *mockPacedSendConn) LocalAddr() net.Addr                        { return nil }
func (m *mockPacedSendConn) RemoteAddr() net.Addr                       { return nil }
func (m *mockPacedSendConn) SetRemoteAddr(net.Addr)                     {}
func (m *mockPacedSendConn) ChangeRemoteAddr(net.Addr, packetInfo)      {}
func (m *mockPacedSendConn) capabilities() connCapabilities             { return connCapabilities{GSO: true} }

func TestSendQueueMicroPacingAndCleanClose(t *testing.T) {
	sc := &mockPacedSendConn{mu: make(chan struct{}, 1), done: make(chan struct{}), want: 4}
	sq := newSendQueue(sc)
	runDone := make(chan error, 1)
	go func() { runDone <- sq.Run() }()

	// Queue 4 × 35 KiB chunks paced at 100 MB/s (~350us per chunk -> >= 700us total span on Linux).
	for range 4 {
		b := getLargePacketBuffer()
		b.Data = b.Data[:35*1024]
		sq.SendPaced(b, 1436, protocol.ECNNon, 100_000_000)
	}
	select {
	case <-sc.done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for paced chunks to flush")
	}
	sq.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("sendQueue.Run returned error: %v", err)
	}
	if len(sc.times) != 4 {
		t.Fatalf("expected 4 written chunks, got %d", len(sc.times))
	}
	if runtime.GOOS == "linux" {
		span := sc.times[3].Sub(sc.times[0])
		if span < 700*time.Microsecond || span > 20*time.Millisecond {
			t.Fatalf("unexpected Linux sub-ms pacing span for 3×35KiB @ 100MB/s: got %v", span)
		}
	}
	totalBytes := 0
	for _, n := range sc.bytes {
		totalBytes += n
	}
	if totalBytes != 4*35*1024 {
		t.Fatalf("unexpected total written bytes: %d", totalBytes)
	}
}

func TestGSONonFECZeroRedundancyAndMidBatchTransitionNoCorruption(t *testing.T) {
	// Verify that when FEC is enabled at 0% redundancy (post-cold-start), non-FEC packets
	// do not latch a sub-maxSize gsoSize, and transitioning back to FEC mid-stream (triggered
	// by real wire drops) never mis-slices an in-progress GSO batch into corrupted packets.
	srvRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	cliRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = srvRaw.Close()
		t.Fatal(err)
	}
	_ = srvRaw.SetReadBuffer(4 * 1024 * 1024)
	_ = cliRaw.SetReadBuffer(4 * 1024 * 1024)
	srvGSO := &recordingGSOPacketConn{pc: srvRaw, dropStart: 400, dropCount: 2}
	cliGSO := &recordingGSOPacketConn{pc: cliRaw}

	pskCfg := &PSKConfig{ProtocolVersion: 2, Key: []byte("gso-midbatch-psk"), CipherSuite: tls.TLS_AES_128_GCM_SHA256}
	fecCfg := QFastFECConfig{Enabled: true, Priority: QFastPriorityZeroRetx}
	qcfg := &Config{
		InitialPacketSize:       1200,
		MaxPacketSize:           1200,
		DisablePathMTUDiscovery: true,
		QFastFEC:                &fecCfg,
		MaxIdleTimeout:          10 * time.Second,
	}
	srvTr := &Transport{Conn: srvGSO, ConnectionIDLength: PSKConnIDLen}
	cliTr := &Transport{Conn: cliGSO, ConnectionIDLength: PSKConnIDLen}
	ln, err := srvTr.ListenPSK(pskCfg, qcfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = ln.Close()
		_ = srvTr.Close()
		_ = cliTr.Close()
		_ = srvRaw.Close()
		_ = cliRaw.Close()
	}()

	srvConnCh := make(chan *Conn, 1)
	go func() {
		c, aerr := ln.Accept(context.Background())
		if aerr != nil {
			return
		}
		srvConnCh <- c
		st, serr := c.AcceptStream(c.Context())
		if serr != nil {
			return
		}
		defer st.Close()
		// Write >1 MiB (well past 64-pkt cold-start so FEC decays to 0%), then pause briefly
		// and write again, exercising GSO batches across both protected and 0%-FEC phases.
		chunk := make([]byte, 64*1024)
		for range 20 {
			if _, werr := st.Write(chunk); werr != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cliConn, err := cliTr.DialPSK(ctx, srvRaw.LocalAddr(), pskCfg, qcfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliConn.CloseWithError(0, "") }()

	st, err := cliConn.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write([]byte("go"))
	n, err := io.Copy(io.Discard, st)
	if err != nil || n != 20*64*1024 {
		t.Fatalf("short read across FEC->0%% GSO transition: n=%d err=%v", n, err)
	}
	srvConn := <-srvConnCh
	defer func() { _ = srvConn.CloseWithError(0, "") }()

	if srvGSO.coalescedCalls.Load() == 0 {
		t.Fatal("expected GSO coalescing during 1.25 MiB transfer")
	}
	if srvGSO.fullSizeBatches.Load() == 0 {
		t.Fatalf("expected full-MTU GSO batches after FEC decays to 0%% redundancy (pathMTU=%d, maxGSOSize=%d, minGSOSize=%d, coalesced=%d)",
			srvConn.PathMTU(), srvGSO.maxGSOSize.Load(), srvGSO.minGSOSize.Load(), srvGSO.coalescedCalls.Load())
	}
	if srvGSO.injectedDrops.Load() != 2 {
		t.Fatalf("expected 2 injected wire drops to trigger FEC off->on transition, got %d", srvGSO.injectedDrops.Load())
	}
	// A mis-sliced GSO batch corrupts ~10-44 packets at once; with the startLen==0 guard only
	// the 2 injected wire drops (plus at most a couple loopback jitter losses) may be lost.
	if lost := srvConn.ConnectionStats().PacketsLost; lost > 6 {
		t.Fatalf("excessive packet loss across FEC off->on GSO transition (possible GSO mis-slicing): lost=%d", lost)
	}
}

func TestSendQueuePreservesPacingDebtAndBoundedSleepConcurrency(t *testing.T) {
	// 1. Single non-GSO packets (1436B each @ 50 MB/s -> 28.7us/pkt < 60us Linux minSleep)
	// must accumulate pacing debt instead of resetting base=now, spacing 40 pkts over >= 800us.
	const nPkts = 40
	sc := &mockPacedSendConn{mu: make(chan struct{}, 1), done: make(chan struct{}), want: nPkts}
	sq := newSendQueue(sc)
	runDone := make(chan error, 1)
	go func() { runDone <- sq.Run() }()

	for range nPkts {
		for sq.WouldBlock() {
			<-sq.Available()
		}
		b := getPacketBuffer()
		b.Data = b.Data[:1436]
		sq.SendPaced(b, 0, protocol.ECNNon, 50_000_000)
	}
	select {
	case <-sc.done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for non-GSO paced packets to flush")
	}
	sq.Close()
	if err := <-runDone; err != nil {
		t.Fatalf("sendQueue.Run error: %v", err)
	}
	span := sc.times[nPkts-1].Sub(sc.times[0])
	if span < 700*time.Microsecond {
		t.Fatalf("non-GSO single-packet SendPaced lost pacing debt: 40x1436B @ 50MB/s spanned only %v (want >= 700us)", span)
	}

	// 2. High-concurrency sleepPrecise (>2*GOMAXPROCS callers) must complete cleanly without deadlock.
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 4 {
				sleepPrecise(250*time.Microsecond, 0)
			}
		}()
	}
	wg.Wait()
}

func TestOOBConnWritePacketBatchIPv4AndDualStack(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rxNet  string
		rxAddr string
		txNet  string
		txAddr string
		ecn    protocol.ECN
	}{
		{"ipv4", "udp4", "127.0.0.1:0", "udp4", "127.0.0.1:0", protocol.ECNUnsupported},
		{"dualstack_v6", "udp", "[::1]:0", "udp", "[::1]:0", protocol.ECNUnsupported},
		{"dualstack_v6_to_v4_ecn", "udp4", "127.0.0.1:0", "udp", ":0", protocol.ECT0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rx, err := net.ListenPacket(tc.rxNet, tc.rxAddr)
			if err != nil {
				t.Skipf("listen %s unavailable: %v", tc.rxNet, err)
			}
			defer rx.Close()
			txRaw, err := net.ListenPacket(tc.txNet, tc.txAddr)
			if err != nil {
				t.Skipf("tx listen %s unavailable: %v", tc.txNet, err)
			}
			defer txRaw.Close()

			rc, err := wrapConn(txRaw, false)
			if err != nil {
				t.Fatalf("wrapConn: %v", err)
			}
			bw, ok := rc.(batchPacketWriter)
			if !ok {
				t.Skip("platform does not use oobConn batchPacketWriter")
			}
			ecn := tc.ecn
			if ecn != protocol.ECNUnsupported && !rc.capabilities().ECN {
				ecn = protocol.ECNUnsupported
			}

			const segSize = 200
			const segs = 6
			payload := make([]byte, segSize*segs-37) // final segment shorter than segSize
			for i := range payload {
				payload[i] = byte(i*17 + 3)
			}
			n, err := bw.WritePacketBatch(payload, rx.LocalAddr(), nil, segSize, ecn)
			if err != nil {
				t.Fatalf("WritePacketBatch: %v", err)
			}
			if n != len(payload) {
				t.Fatalf("WritePacketBatch wrote %d bytes, want %d", n, len(payload))
			}

			_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
			var buf [512]byte
			gotBytes := 0
			for i := range segs {
				rn, _, rerr := rx.ReadFrom(buf[:])
				if rerr != nil {
					t.Fatalf("ReadFrom seg %d: %v", i, rerr)
				}
				wantLen := segSize
				if i == segs-1 {
					wantLen = segSize - 37
				}
				if rn != wantLen {
					t.Fatalf("seg %d len=%d want %d", i, rn, wantLen)
				}
				off := i * segSize
				for j := range rn {
					if buf[j] != payload[off+j] {
						t.Fatalf("seg %d byte %d mismatch", i, j)
					}
				}
				gotBytes += rn
			}
			if gotBytes != len(payload) {
				t.Fatalf("received %d bytes, want %d", gotBytes, len(payload))
			}
		})
	}
}
