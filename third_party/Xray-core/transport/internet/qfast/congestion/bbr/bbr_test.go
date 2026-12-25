package bbr

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
)

type fakeRTT struct {
	minRTT, srtt, latest time.Duration
}

func (f *fakeRTT) MinRTT() time.Duration                  { return f.minRTT }
func (f *fakeRTT) LatestRTT() time.Duration               { return f.latest }
func (f *fakeRTT) SmoothedRTT() time.Duration             { return f.srtt }
func (f *fakeRTT) MeanDeviation() time.Duration           { return 0 }
func (f *fakeRTT) MaxAckDelay() time.Duration             { return 0 }
func (f *fakeRTT) PTO(bool) time.Duration                 { return 2 * f.srtt }
func (f *fakeRTT) UpdateRTT(time.Duration, time.Duration) {}
func (f *fakeRTT) SetMaxAckDelay(time.Duration)           {}
func (f *fakeRTT) SetInitialRTT(time.Duration)            {}

type fakeClock struct{ now monotime.Time }

func (c *fakeClock) Now() monotime.Time { return c.now }

func TestProfileConservativeDrainToTarget(t *testing.T) {
	clk := &fakeClock{now: monotime.Time(time.Second)}
	b := NewBbrSender(clk, 1200, ProfileConservative)
	rtt := &fakeRTT{minRTT: 50 * time.Millisecond, srtt: 50 * time.Millisecond, latest: 50 * time.Millisecond}
	b.SetRTTStatsProvider(rtt)

	// Force PROBE_BW in low-gain drain phase (0.75) with inFlight well above 1*BDP.
	bw := Bandwidth(10_000_000) * BytesPerSecond // 10 MB/s -> BDP at 50ms = 500 KB
	b.maxBW.update(bw, uint64(bw), 1)
	b.minRtt, b.minRttAt = 50*time.Millisecond, clk.now
	b.atFullBW = true
	b.mode = modeProbeBw
	b.cycleOffset = 1 // 0.75
	b.pacingGain = pacingGainCycle[1]
	b.lastCycleAt = clk.now

	// Advance > 1 minRTT with bytesInFlight (800 KB) still > BDP (500 KB).
	clk.now = clk.now.Add(60 * time.Millisecond)
	b.OnPacketSent(clk.now, 800_000, 1, 1200, true)
	b.OnCongestionEventEx(801_200, clk.now.Add(50*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}}, nil)

	// Conservative profile has drainToTarget=true: MUST stay at 0.75 until inFlight <= BDP.
	if b.pacingGain != 0.75 {
		t.Fatalf("ProfileConservative drainToTarget broken: pacingGain became %.2f while inFlight=%d > target=%d",
			b.pacingGain, b.inFlight, b.targetCWND(1))
	}
}

func TestProfileConservativeDetectOvershooting(t *testing.T) {
	clk := &fakeClock{now: monotime.Time(time.Second)}
	b := NewBbrSender(clk, 1200, ProfileConservative)
	rtt := &fakeRTT{minRTT: 50 * time.Millisecond, srtt: 50 * time.Millisecond, latest: 50 * time.Millisecond}
	b.SetRTTStatsProvider(rtt)

	// Set high initial pacingRate (e.g. 50 MB/s), then observe a non-app-limited sample at 5 MB/s with loss.
	b.pacingRate = Bandwidth(50_000_000) * BytesPerSecond
	t0 := clk.now
	// Send enough packets so priorInFlight >= targetCWND(1) (non-app-limited).
	const pktSz = congestion.ByteCount(1200)
	var inFlight congestion.ByteCount
	for pn := congestion.PacketNumber(1); pn <= 60; pn++ {
		b.OnPacketSent(t0.Add(time.Duration(pn)*time.Millisecond), inFlight, pn, pktSz, true)
		inFlight += pktSz
	}
	// First ACK establishes lastAckAt/lastAckSent.
	b.OnCongestionEventEx(inFlight, t0.Add(60*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: pktSz}}, nil)
	inFlight -= pktSz
	// Send packet 61 non-app-limited, then ack it slowly (1 MB/s) while losing 40 packets (> initCWND).
	b.OnPacketSent(t0.Add(65*time.Millisecond), inFlight, 61, pktSz, true)
	inFlight += pktSz
	var lost []congestion.LostPacketInfo
	for pn := congestion.PacketNumber(2); pn <= 41; pn++ {
		lost = append(lost, congestion.LostPacketInfo{PacketNumber: pn, BytesLost: pktSz})
	}
	beforeRate := b.pacingRate
	b.OnCongestionEventEx(inFlight, t0.Add(165*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 61, BytesAcked: pktSz}}, lost)

	// Conservative profile has detectOvershooting=true: pacingRate MUST drop below beforeRate!
	if b.pacingRate >= beforeRate {
		t.Fatalf("ProfileConservative detectOvershooting broken: pacingRate stayed %d (before=%d)", b.pacingRate, beforeRate)
	}
}

func TestProfileConservativeOverestimateAvoidanceAndReduceAckHeight(t *testing.T) {
	clk := &fakeClock{now: monotime.Time(time.Second)}
	b := NewBbrSender(clk, 1200, ProfileConservative)
	rtt := &fakeRTT{minRTT: 50 * time.Millisecond, srtt: 50 * time.Millisecond, latest: 50 * time.Millisecond}
	b.SetRTTStatsProvider(rtt)

	// Establish a low BW (1 MB/s) and accumulate an ackHeight event of 50 KB in 10ms (expected 10 KB -> extra 40 KB).
	t0 := clk.now
	b.OnPacketSent(t0, 0, 1, 1200, true)
	b.OnPacketSent(t0.Add(10*time.Millisecond), 1200, 2, 50_000, true)
	// First ack starts aggregation epoch at t0+50ms (1200 bytes).
	b.OnCongestionEventEx(51200, t0.Add(50*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}}, nil)
	// Set modest maxBW = 1 MB/s, then ack 50KB 1ms later (expected 1KB).
	// Under overestimateAvoidance (threshold=2.0), 1200 <= 2*1000=2000 resets epoch (extra=0);
	// under standard (threshold=1.0), 1200 > 1000 does NOT reset epoch (extra=50200).
	lowBW := Bandwidth(1_000_000) * BytesPerSecond
	b.maxBW.reset(lowBW, uint64(lowBW), b.round)
	b.OnCongestionEventEx(50000, t0.Add(51*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 2, BytesAcked: 50_000}}, nil)

	// With overestimateAvoidance (ackAggregationBandwidthThreshold = 2.0):
	// expected = 1ms * 1MB/s = 1000B, threshold*expected = 2000B >= aggBytes(1200B), so epoch resets and ackHeight == 0!
	if h := b.ackHeight.best().extra; h != 0 {
		t.Fatalf("ProfileConservative overestimateAvoidance broken: expected ackHeight=0 (threshold=2.0), got %d", h)
	}

	// Verify reduceExtraAckedOnBandwidthIncrease recalculates stored ackHeight when a new maxBW arrives.
	b.ackHeight.update(ackHeightEvt{extra: 40_000, acked: 50_000, dt: 10 * time.Millisecond}, 40_000, b.round)
	if got := b.ackHeight.best().extra; got != 40_000 {
		t.Fatalf("expected seeded ackHeight=40000, got %d", got)
	}
	// Send & ack a fast packet from idle (inFlight=0 -> sendRate=inf, ackRate=20KB/2ms=10MB/s > lowBW=1MB/s):
	// expected bytes in 10ms at 10MB/s = 100KB > 50KB -> old extraAcked entry MUST shrink/clear!
	t1 := t0.Add(200 * time.Millisecond)
	b.OnPacketSent(t1, 0, 3, 20_000, true)
	b.OnCongestionEventEx(20_000, t1.Add(2*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 3, BytesAcked: 20_000}}, nil)
	if got := b.ackHeight.best().extra; got >= 40_000 {
		t.Fatalf("reduceExtraAckedOnBandwidthIncrease broken: ackHeight stayed %d after bandwidth jump", got)
	}

	// Verify nil rttStats does not panic.
	bNil := NewBbrSender(clk, 1200, ProfileStandard)
	bNil.OnPacketSent(t0, 0, 1, 1200, true)
	bNil.OnCongestionEventEx(1200, t0.Add(10*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}}, nil)
	_ = bNil.PacingRate()
}

func TestBBRRecoveryProbeRTTAndRingWrap(t *testing.T) {
	clk := &fakeClock{now: monotime.Time(time.Second)}
	b := NewBbrSender(clk, 1200, ProfileAggressive)
	rtt := &fakeRTT{minRTT: 40 * time.Millisecond, srtt: 40 * time.Millisecond, latest: 40 * time.Millisecond}
	b.SetRTTStatsProvider(rtt)

	// Exercise pktRing growth, gaps, and wraparound across 600 packets.
	const sz = congestion.ByteCount(1200)
	t0 := clk.now
	for pn := congestion.PacketNumber(1); pn <= 600; pn += 2 { // gaps at every odd->even
		b.OnPacketSent(t0.Add(time.Duration(pn)*time.Millisecond), 100*sz, pn, sz, true)
		if pn >= 20 {
			b.OnCongestionEventEx(100*sz, t0.Add(time.Duration(pn+40)*time.Millisecond),
				[]congestion.AckedPacketInfo{{PacketNumber: pn - 18, BytesAcked: sz}}, nil)
		}
	}
	if b.maxBW.best() == 0 {
		t.Fatal("expected non-zero maxBW after sustained traffic")
	}

	// Force full bandwidth and verify recConservation -> recGrowth -> recNone.
	b.atFullBW = true
	b.mode = modeProbeBw
	b.OnPacketSent(t0.Add(time.Second), 50*sz, 700, sz, true)
	b.OnCongestionEventEx(51*sz, t0.Add(1040*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 599, BytesAcked: sz}},
		[]congestion.LostPacketInfo{{PacketNumber: 597, BytesLost: sz}})
	if !b.InRecovery() || b.recState != recConservation {
		t.Fatalf("expected recConservation after loss, got state=%d", b.recState)
	}
	// Next round with ongoing loss advances Conservation -> Growth.
	b.OnPacketSent(t0.Add(1050*time.Millisecond), 50*sz, 701, sz, true)
	b.OnCongestionEventEx(51*sz, t0.Add(1090*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 701, BytesAcked: sz}},
		[]congestion.LostPacketInfo{{PacketNumber: 700, BytesLost: sz}})
	if b.recState != recGrowth {
		t.Fatalf("expected recGrowth on next round, got state=%d", b.recState)
	}
	// Clean ack past endRecPN exits recovery.
	b.OnPacketSent(t0.Add(1100*time.Millisecond), 50*sz, 702, sz, true)
	b.OnCongestionEventEx(51*sz, t0.Add(1140*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 702, BytesAcked: sz}}, nil)
	if b.InRecovery() {
		t.Fatalf("expected exit from recovery, got state=%d", b.recState)
	}

	// ProbeRTT entry after 10s minRttExpiry and exit after 200ms + 1 round.
	tExp := b.minRttAt.Add(minRttExpiry + time.Second)
	b.OnPacketSent(tExp, 2*sz, 800, sz, true)
	b.OnCongestionEventEx(3*sz, tExp.Add(45*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 800, BytesAcked: sz}}, nil)
	if b.mode != modeProbeRtt {
		t.Fatalf("expected modeProbeRtt after minRttExpiry, got mode=%d", b.mode)
	}
	if b.GetCongestionWindow() != b.minCWND {
		t.Fatalf("expected minCWND during ProbeRTT, got %d want %d", b.GetCongestionWindow(), b.minCWND)
	}
	tExit := tExp.Add(45*time.Millisecond + probeRttTime + 10*time.Millisecond)
	b.OnPacketSent(tExit, sz, 801, sz, true)
	b.OnCongestionEventEx(2*sz, tExit.Add(40*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 801, BytesAcked: sz}}, nil)
	if b.mode != modeProbeBw {
		t.Fatalf("expected exit from ProbeRTT to ProbeBW, got mode=%d", b.mode)
	}
}

func TestBBRCarefulResumeAbortPaths(t *testing.T) {
	t.Run("AbortOnSeverePureRTTBloatWithoutLoss", func(t *testing.T) {
		clk := &fakeClock{now: monotime.Time(time.Second)}
		b := NewBbrSender(clk, 1200, ProfileStandard)
		b.SeedBDP(50_000_000, 20*time.Millisecond)
		if !b.carefulResume || b.cwnd <= b.initCWND {
			t.Fatalf("SeedBDP failed to arm carefulResume: cr=%v cwnd=%d init=%d", b.carefulResume, b.cwnd, b.initCWND)
		}
		t0 := clk.now
		b.OnPacketSent(t0, 0, 1, 1200, true)
		b.OnPacketSent(t0.Add(time.Millisecond), 1200, 2, 1200, true)
		// Ack pkt 1 establishes lastAckAt; pkt 2 sees 80ms RTT (> 2*20ms + 10ms) with ZERO loss -> must abort!
		b.OnCongestionEventEx(2400, t0.Add(20*time.Millisecond),
			[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}}, nil)
		b.OnCongestionEventEx(1200, t0.Add(81*time.Millisecond),
			[]congestion.AckedPacketInfo{{PacketNumber: 2, BytesAcked: 1200}}, nil)
		if b.carefulResume || b.maxBW.best() != 0 || b.cwnd > b.initCWND+1200 {
			t.Fatalf("severe RTT bloat did not abort carefulResume: cr=%v maxBW=%d cwnd=%d init=%d",
				b.carefulResume, b.maxBW.best(), b.cwnd, b.initCWND)
		}
	})

	t.Run("AbortOnInflatedRTTPlusLoss", func(t *testing.T) {
		clk := &fakeClock{now: monotime.Time(time.Second)}
		b := NewBbrSender(clk, 1200, ProfileStandard)
		b.SeedBDP(50_000_000, 40*time.Millisecond)
		t0 := clk.now
		b.OnPacketSent(t0, 0, 1, 1200, true)
		b.OnPacketSent(t0.Add(time.Millisecond), 1200, 2, 1200, true)
		b.OnPacketSent(t0.Add(2*time.Millisecond), 2400, 3, 1200, true)
		b.OnCongestionEventEx(3600, t0.Add(40*time.Millisecond),
			[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}}, nil)
		// 70ms RTT (> 1.5*40ms, < 2*40ms) plus packet 2 lost -> must abort!
		b.OnCongestionEventEx(2400, t0.Add(72*time.Millisecond),
			[]congestion.AckedPacketInfo{{PacketNumber: 3, BytesAcked: 1200}},
			[]congestion.LostPacketInfo{{PacketNumber: 2, BytesLost: 1200}})
		if b.carefulResume || b.cwnd > b.initCWND+1200 {
			t.Fatalf("inflated RTT+loss did not abort carefulResume: cr=%v cwnd=%d init=%d",
				b.carefulResume, b.cwnd, b.initCWND)
		}
	})
}

func TestBandwidthFromDeltaEdgeCases(t *testing.T) {
	if got := BandwidthFromDelta(1200, 0); got != 0 {
		t.Fatalf("expected 0 for zero delta, got %d", got)
	}
	if got := BandwidthFromDelta(1200, -10*time.Millisecond); got != 0 {
		t.Fatalf("expected 0 for negative delta, got %d", got)
	}
	if got := BandwidthFromDelta(0, 10*time.Millisecond); got != 0 {
		t.Fatalf("expected 0 for zero bytes, got %d", got)
	}
	if got := BandwidthFromDelta(-100, 10*time.Millisecond); got != 0 {
		t.Fatalf("expected 0 for negative bytes, got %d", got)
	}
	// 100 GiB over 10s = 10 GiB/s = 80 Gib/s (would overflow uint64 if bytes*1e9*8 were done in 64-bit).
	const hundredGiB = congestion.ByteCount(100) << 30
	want := Bandwidth(10<<30) * BytesPerSecond
	if got := BandwidthFromDelta(hundredGiB, 10*time.Second); got != want {
		t.Fatalf("large BandwidthFromDelta overflowed: got %d want %d", got, want)
	}
	// Extreme byte count over 1ns saturates cleanly to infBandwidth.
	if got := BandwidthFromDelta(congestion.ByteCount(1)<<60, time.Nanosecond); got != infBandwidth {
		t.Fatalf("expected infBandwidth saturation, got %d", got)
	}
}

func TestPktRingHugePNJumpAnd32BitWrapSafety(t *testing.T) {
	r := pktRing{buf: make([]sentPkt, 64), firstPN: invalidPN}
	r.emplace(10, sentPkt{size: 1200})
	if r.get(10) == nil {
		t.Fatal("expected packet 10 in ring")
	}
	// Querying firstPN + 2^31 must not alias slot 0 on 32-bit int platforms.
	if sp := r.get(10 + (1 << 31)); sp != nil {
		t.Fatalf("unexpected 32-bit wraparound alias: %+v", sp)
	}
	// Jumping PN ahead by 1 trillion (e.g. after long pure-ACK stream) must bound ring growth in O(1).
	const hugePN = congestion.PacketNumber(1_000_000_000_000)
	r.emplace(hugePN, sentPkt{size: 1350})
	if r.count != 1 || r.firstPN != hugePN {
		t.Fatalf("expected ring reset to hugePN with count=1, got count=%d firstPN=%d", r.count, r.firstPN)
	}
	if len(r.buf) > maxTrackedPNSpan*2 {
		t.Fatalf("ring buffer grew unbounded: len=%d", len(r.buf))
	}
	if sp := r.get(hugePN); sp == nil || sp.size != 1350 {
		t.Fatalf("expected packet at hugePN, got %+v", sp)
	}
	if r.get(10) != nil {
		t.Fatal("stale packet 10 should have been pruned")
	}
}

func TestBBRInfBandwidthScalingAndStartupExit(t *testing.T) {
	if got := scaleBandwidth(infBandwidth, 3.0); got != infBandwidth {
		t.Fatalf("scaleBandwidth(infBandwidth, 3.0) wrapped: got %d want %d", got, infBandwidth)
	}
	if got := scaleBandwidth(infBandwidth, startupGrowth); got != infBandwidth {
		t.Fatalf("scaleBandwidth(infBandwidth, startupGrowth) wrapped: got %d want %d", got, infBandwidth)
	}

	b := NewBbrSender(DefaultClock{}, 1200, ProfileAggressive)
	b.minRtt = 20 * time.Millisecond
	b.maxBW.update(infBandwidth, uint64(infBandwidth), 1)
	if cwnd := b.targetCWND(16.0); cwnd <= 0 {
		t.Fatalf("targetCWND overflowed signed int64 ByteCount: %d", cwnd)
	}

	now := monotime.Now()
	var pn congestion.PacketNumber = 1
	// Simulate 6 non-app-limited RTT rounds at saturated infBandwidth; BBR must exit Startup cleanly.
	for round := range 6 {
		inFlight := b.targetCWND(1)
		b.OnPacketSent(now, inFlight, pn, 1200, true)
		b.appLimited = false
		if sp := b.ring.get(pn); sp != nil {
			sp.appLimited = false
		}
		now = now.Add(20 * time.Millisecond)
		b.OnCongestionEventEx(
			inFlight+1200,
			now,
			[]congestion.AckedPacketInfo{{PacketNumber: pn, BytesAcked: 1200}},
			nil,
		)
		if b.PacingRate() == 1<<63 {
			t.Fatalf("round %d: PacingRate wrapped to 0x8000000000000000", round)
		}
		if !b.HasPacingBudget(now) || b.pacer.Budget(now) <= 10*b.mds {
			t.Fatalf("round %d: pacer budget overflowed at infBandwidth: budget=%d", round, b.pacer.Budget(now))
		}
		pn++
	}
	if !b.atFullBW || b.mode == modeStartup {
		t.Fatalf("BBR trapped in Startup at infBandwidth: atFullBW=%v mode=%v fullBWRounds=%d", b.atFullBW, b.mode, b.fullBWRounds)
	}
}

func TestBBRDynamicReorderRingRetention(t *testing.T) {
	clk := &fakeClock{now: monotime.Time(time.Second)}
	b := NewBbrSender(clk, 1200, ProfileAggressive)
	b.SetReorderWindow(200) // e.g. 5G/ECMP heavy reordering
	const sz = congestion.ByteCount(1200)
	t0 := clk.now

	// Send packets 1..220; packet 20 is heavily reordered and arrives AFTER packet 210 is acked.
	for pn := congestion.PacketNumber(1); pn <= 220; pn++ {
		b.OnPacketSent(t0.Add(time.Duration(pn)*time.Millisecond), 10*sz, pn, sz, true)
	}
	// Ack packet 210: previously hardcoded leastUnacked = 210 - 112 = 98 would evict packet 20!
	b.OnCongestionEventEx(10*sz, t0.Add(250*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 210, BytesAcked: sz}}, nil)
	if sp := b.ring.get(20); sp == nil {
		t.Fatal("packet 20 was prematurely evicted from BBR pktRing despite reorderWindow=200")
	}
}
