package congestion

import (
	"sync/atomic"
	"testing"
	"time"

	qcong "github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
	"github.com/xtls/xray-core/transport/internet/qfast/congestion/bbr"
)

type spyCC struct {
	lastPriorInFlight qcong.ByteCount
	totalSentWire     qcong.ByteCount
	totalAckedWire    qcong.ByteCount
	totalLostWire     qcong.ByteCount
	minInFlightAfter  qcong.ByteCount
	lastAcked         []qcong.AckedPacketInfo
	lastLost          []qcong.LostPacketInfo
}

func (s *spyCC) TimeUntilSend(b qcong.ByteCount) monotime.Time { s.lastPriorInFlight = b; return 0 }
func (s *spyCC) HasPacingBudget(monotime.Time) bool            { return true }
func (s *spyCC) CanSend(b qcong.ByteCount) bool                { s.lastPriorInFlight = b; return true }
func (s *spyCC) GetCongestionWindow() qcong.ByteCount          { return 10 << 20 }
func (s *spyCC) SetRTTStatsProvider(qcong.RTTStatsProvider)    {}
func (s *spyCC) SetMaxDatagramSize(qcong.ByteCount)            {}
func (s *spyCC) InSlowStart() bool                             { return true }
func (s *spyCC) InRecovery() bool                              { return false }
func (s *spyCC) MaybeExitSlowStart()                           {}
func (s *spyCC) OnRetransmissionTimeout(bool)                  {}
func (s *spyCC) OnPacketSent(_ monotime.Time, prior qcong.ByteCount, _ qcong.PacketNumber, bytes qcong.ByteCount, retx bool) {
	s.lastPriorInFlight = prior
	if retx {
		s.totalSentWire += bytes
	}
}
func (s *spyCC) OnPacketAcked(_ qcong.PacketNumber, acked, prior qcong.ByteCount, _ monotime.Time) {
	s.lastPriorInFlight = prior
	s.totalAckedWire += acked
	if rem := prior - acked; rem < s.minInFlightAfter {
		s.minInFlightAfter = rem
	}
}
func (s *spyCC) OnCongestionEvent(_ qcong.PacketNumber, lost, prior qcong.ByteCount) {
	s.lastPriorInFlight = prior
	s.totalLostWire += lost
	if rem := prior - lost; rem < s.minInFlightAfter {
		s.minInFlightAfter = rem
	}
}
func (s *spyCC) OnCongestionEventEx(prior qcong.ByteCount, _ monotime.Time, acked []qcong.AckedPacketInfo, lost []qcong.LostPacketInfo) {
	s.lastPriorInFlight = prior
	s.lastAcked = append(s.lastAcked[:0], acked...)
	s.lastLost = append(s.lastLost[:0], lost...)
	rem := prior
	for _, a := range acked {
		s.totalAckedWire += a.BytesAcked
		rem -= a.BytesAcked
	}
	for _, l := range lost {
		s.totalLostWire += l.BytesLost
		rem -= l.BytesLost
	}
	if rem < s.minInFlightAfter {
		s.minInFlightAfter = rem
	}
}

func TestIssue27_SentRatioPreservedPastRingSizeWithAckOnlyAndOverflow(t *testing.T) {
	var curRatio atomic.Uint64
	curRatio.Store(2000)
	spy := &spyCC{}
	w := &wireBudgetSender{inner: spy, ratioFn: curRatio.Load}
	now := monotime.Now()

	// Send PN=0 at 2.0x (1200B -> 2400B wire).
	w.OnPacketSent(now, 0, 0, 1200, true)
	inFlight := qcong.ByteCount(1200)

	// Switch ratio to 1.0x and send > sentRatioRingSize packets (plus ACK-only non-retransmittable packets).
	curRatio.Store(1000)
	totalExtra := sentRatioRingSize + 600
	for i := 1; i <= totalExtra; i++ {
		if i%10 == 0 {
			// ACK-only packet (isRetransmittable=false) must not evict tracked retransmittable packets.
			w.OnPacketSent(now, inFlight, qcong.PacketNumber(i), 40, false)
			continue
		}
		w.OnPacketSent(now, inFlight, qcong.PacketNumber(i), 1200, true)
		inFlight += 1200
	}

	// ACK PN=0 (which spilled into overflow map): must retire exact 2400B, NOT 1200B!
	w.OnCongestionEventEx(inFlight, now, []qcong.AckedPacketInfo{{PacketNumber: 0, BytesAcked: 1200}}, nil)
	if len(spy.lastAcked) != 1 || spy.lastAcked[0].BytesAcked != 2400 {
		t.Fatalf("expected PN=0 ACKed wire bytes=2400, got %+v", spy.lastAcked)
	}
	inFlight -= 1200

	// Settle remaining half as ACK, half as loss and verify exact byte conservation.
	var acks []qcong.AckedPacketInfo
	var losses []qcong.LostPacketInfo
	for i := 1; i <= totalExtra; i++ {
		if i%10 == 0 {
			continue
		}
		if i%2 == 0 {
			acks = append(acks, qcong.AckedPacketInfo{PacketNumber: qcong.PacketNumber(i), BytesAcked: 1200})
		} else {
			losses = append(losses, qcong.LostPacketInfo{PacketNumber: qcong.PacketNumber(i), BytesLost: 1200})
		}
	}
	w.OnCongestionEventEx(inFlight, now, acks, losses)
	if spy.totalAckedWire+spy.totalLostWire != spy.totalSentWire {
		t.Fatalf("wire byte mismatch: sent=%d acked=%d lost=%d", spy.totalSentWire, spy.totalAckedWire, spy.totalLostWire)
	}
	if spy.minInFlightAfter < 0 {
		t.Fatalf("in-flight went negative: %d", spy.minInFlightAfter)
	}
}

func TestIssue28_WireInFlightConservedAcrossRatioDropsAndNeverNegative(t *testing.T) {
	var curRatio atomic.Uint64
	curRatio.Store(2000)
	spy := &spyCC{}
	w := &wireBudgetSender{inner: spy, ratioFn: curRatio.Load}
	now := monotime.Now()

	var inFlight qcong.ByteCount
	for pn := qcong.PacketNumber(0); pn < 128; pn++ {
		w.OnPacketSent(now, inFlight, pn, 1200, true)
		inFlight += 1200
	}
	// Drop ratio sharply 2.0x -> 1.0x.
	curRatio.Store(1000)

	// ACK first 64 packets: priorInFlight must be 307200B, leaving exact 153600B!
	half := make([]qcong.AckedPacketInfo, 64)
	for i := range half {
		half[i] = qcong.AckedPacketInfo{PacketNumber: qcong.PacketNumber(i), BytesAcked: 1200}
	}
	w.OnCongestionEventEx(inFlight, now, half, nil)
	if spy.lastPriorInFlight != 128*2400 {
		t.Fatalf("expected priorWire=%d, got %d", 128*2400, spy.lastPriorInFlight)
	}
	if w.wireInFlight != 64*2400 {
		t.Fatalf("expected remaining wireInFlight=%d, got %d", 64*2400, w.wireInFlight)
	}
	inFlight -= 64 * 1200

	// Raise ratio 1.0x -> 2.5x and send 10 more packets, then settle mixed ACK + loss.
	curRatio.Store(2500)
	for pn := qcong.PacketNumber(128); pn < 138; pn++ {
		w.OnPacketSent(now, inFlight, pn, 1200, true)
		inFlight += 1200
	}
	var restAck []qcong.AckedPacketInfo
	var restLoss []qcong.LostPacketInfo
	for pn := qcong.PacketNumber(64); pn < 138; pn++ {
		if pn%3 == 0 {
			restLoss = append(restLoss, qcong.LostPacketInfo{PacketNumber: pn, BytesLost: 1200})
		} else {
			restAck = append(restAck, qcong.AckedPacketInfo{PacketNumber: pn, BytesAcked: 1200})
		}
	}
	w.OnCongestionEventEx(inFlight, now, restAck, restLoss)
	if spy.minInFlightAfter < 0 {
		t.Fatalf("bytesInFlight went negative: %d", spy.minInFlightAfter)
	}
	if w.wireInFlight != 0 {
		t.Fatalf("expected wireInFlight=0 after all retired, got %d", w.wireInFlight)
	}
	if spy.totalAckedWire+spy.totalLostWire != spy.totalSentWire {
		t.Fatalf("conservation violation: sent=%d ack=%d loss=%d", spy.totalSentWire, spy.totalAckedWire, spy.totalLostWire)
	}
}

func TestIssue29_CarefulResumeSeedNeverExportedAfterRound2(t *testing.T) {
	clk := &fakeBBRClock{t: monotime.Now()}
	sender := bbr.NewBbrSender(clk, 1200, bbr.ProfileAggressive)
	sender.SetRTTStatsProvider(&stubRTTStats{})
	// Seed 10 MB/s -> seedBW = 8 MB/s in maxBandwidth (10-round window).
	sender.SeedBDP(10_000_000, 50*time.Millisecond)

	// Drive 4 full non-app-limited rounds at a real low link rate (~100 KB/s, clean 50ms RTT, zero loss).
	pn := qcong.PacketNumber(1)
	for round := 0; round < 5; round++ {
		sentAt := clk.t
		sender.OnPacketSent(sentAt, 0, pn, 1200, true)
		sender.OnPacketSent(sentAt+monotime.Time(12*time.Millisecond), 1200, pn+1, 1200, true)
		// Deliver over ~50ms RTT, ~12ms spacing -> ~100 KB/s real rate.
		ack1 := sentAt + monotime.Time(50*time.Millisecond)
		clk.t = ack1
		sender.OnCongestionEventEx(2400, ack1, []qcong.AckedPacketInfo{{PacketNumber: pn, BytesAcked: 1200}}, nil)
		ack2 := ack1 + monotime.Time(12*time.Millisecond)
		clk.t = ack2
		sender.OnCongestionEventEx(1200, ack2, []qcong.AckedPacketInfo{{PacketNumber: pn + 1, BytesAcked: 1200}}, nil)
		pn += 2

		if fresh := sender.ConsumeFreshBandwidthBps(); fresh > 1_000_000 {
			t.Fatalf("round %d leaked synthetic seedBW into ConsumeFreshBandwidthBps: got %d B/s", round, fresh)
		}
		// Second immediate call must return 0 (consumed once).
		if dup := sender.ConsumeFreshBandwidthBps(); dup != 0 {
			t.Fatalf("round %d double-consumed fresh bandwidth: %d", round, dup)
		}
	}
}

type fakeBBRClock struct{ t monotime.Time }

func (f *fakeBBRClock) Now() monotime.Time { return f.t }

func TestV5_AppLimitedBulkExportsWhileTinyRPCIgnored(t *testing.T) {
	clk := &fakeBBRClock{t: monotime.Now()}
	sender := bbr.NewBbrSender(clk, 1200, bbr.ProfileAggressive)
	sender.SetRTTStatsProvider(&stubRTTStats{})
	// Seed a high synthetic bandwidth so maybeAppLimited keeps marking samples app-limited.
	sender.SeedBDP(100_000_000, 100*time.Millisecond)

	// Prime maybeAppLimited() with one initial packet ACK so the sampler enters app-limited phase.
	t0 := clk.t
	sender.OnPacketSent(t0, 0, 1, 1200, true)
	clk.t = t0 + monotime.Time(100*time.Millisecond)
	sender.OnCongestionEventEx(1200, clk.t, []qcong.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}}, nil)
	_ = sender.ConsumeFreshBandwidthBps()

	// Tiny app-limited RPC (2 packets = 2400B << IW/2) arriving in an ACK-compressed 1ms blip:
	// must NOT export or inflate measuredMaxBandwidth / refresh cache TTL.
	t1 := clk.t
	sender.OnPacketSent(t1, 0, 2, 1200, true)
	sender.OnPacketSent(t1, 1200, 3, 1200, true)
	clk.t = t1 + monotime.Time(1*time.Millisecond)
	sender.OnCongestionEventEx(2400, clk.t, []qcong.AckedPacketInfo{
		{PacketNumber: 2, BytesAcked: 1200},
		{PacketNumber: 3, BytesAcked: 1200},
	}, nil)
	if got := sender.ConsumeFreshBandwidthBps(); got != 0 {
		t.Fatalf("tiny app-limited RPC must not export BW, got %d", got)
	}

	// Now push a substantial multi-packet bulk burst (>= 2*IW = 307,200B, >= IW/2 in-flight)
	// at ~10 MB/s (still well below 80 MB/s synthetic seed so maybeAppLimited stays active).
	pn := qcong.PacketNumber(10)
	const pktSz qcong.ByteCount = 1200
	const burstPkts = 140 // 168 KB in-flight > IW/2 (76.8 KB)
	for round := 0; round < 3; round++ {
		base := clk.t
		var inFlight qcong.ByteCount
		var acks []qcong.AckedPacketInfo
		for i := 0; i < burstPkts; i++ {
			st := base + monotime.Time(time.Duration(i)*120*time.Microsecond) // 1200B / 120us = 10 MB/s
			sender.OnPacketSent(st, inFlight, pn, pktSz, true)
			inFlight += pktSz
			acks = append(acks, qcong.AckedPacketInfo{PacketNumber: pn, BytesAcked: pktSz})
			pn++
		}
		ackT := base + monotime.Time(100*time.Millisecond) + monotime.Time(time.Duration(burstPkts)*120*time.Microsecond)
		clk.t = ackT
		sender.OnCongestionEventEx(inFlight, ackT, acks, nil)
	}
	got := sender.ConsumeFreshBandwidthBps()
	if got == 0 {
		t.Fatal("expected substantial app-limited bulk flow to export genuine measured BW")
	}
	if got > 30_000_000 {
		t.Fatalf("exported BW leaked synthetic 80 MB/s seed: got %d B/s", got)
	}
}
