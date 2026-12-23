package adaptive

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/qfast/fec"
)

type stubRTT struct {
	min, smoothed, latest time.Duration
	has                   bool
}

func (r *stubRTT) MinRTT() time.Duration        { return r.min }
func (r *stubRTT) LatestRTT() time.Duration     { return r.latest }
func (r *stubRTT) SmoothedRTT() time.Duration   { return r.smoothed }
func (r *stubRTT) MeanDeviation() time.Duration { return 8 * time.Millisecond }
func (r *stubRTT) MaxAckDelay() time.Duration   { return 25 * time.Millisecond }
func (r *stubRTT) PTO(bool) time.Duration       { return 350 * time.Millisecond }
func (r *stubRTT) HasMeasurement() bool                      { return r.has }
func (r *stubRTT) UpdateRTT(sendDelta, ackDelay time.Duration) {}
func (r *stubRTT) SetMaxAckDelay(time.Duration)              {}
func (r *stubRTT) SetInitialRTT(time.Duration)               {}

func simulateFeedback(s *Sender, now time.Time, dt time.Duration, linkCapBps uint64, extraLossBps uint16, queueBufBytes *float64, isPolicer bool) {
	sendBps := s.TargetWireBps()
	sent := uint64(float64(sendBps) * dt.Seconds())
	s.sentWireBytes.Add(sent)

	var delivBps uint64
	var owdMs uint16
	lossBps := extraLossBps

	if isPolicer {
		if sendBps > linkCapBps {
			delivBps = linkCapBps
			dropFrac := float64(sendBps-linkCapBps) / float64(sendBps)
			lossBps = uint16(dropFrac * 10000)
		} else {
			delivBps = uint64(float64(sendBps) * (1.0 - float64(extraLossBps)/10000.0))
		}
		owdMs = 6
	} else {
		capBytes := float64(linkCapBps) * dt.Seconds()
		*queueBufBytes += float64(sent) - capBytes
		if *queueBufBytes < 0 {
			*queueBufBytes = 0
		}
		delivered := float64(sent)
		if float64(sent)+*queueBufBytes > capBytes && sendBps > linkCapBps {
			delivered = capBytes
		} else if *queueBufBytes > 0 {
			delivered = capBytes
		}
		delivered *= 1.0 - float64(extraLossBps)/10000.0
		delivBps = uint64(delivered / dt.Seconds())
		if linkCapBps > 0 {
			owdMs = uint16((*queueBufBytes / float64(linkCapBps)) * 1000.0)
		}
	}

	s.onFeedbackAt(fec.LinkFeedback{
		WindowMs:    uint16(dt / time.Millisecond),
		RawLossBps:  lossBps,
		RxTotal:     100,
		RxWireBytes: uint32(float64(delivBps) * dt.Seconds()),
		DeliveryBps: delivBps,
		OWDDeltaMs:  owdMs,
	}, now, true)
}

func TestAdaptiveAutoDiscovers5GUplinkWithoutConfig(t *testing.T) {
	// Zero config (maxWireBps=0) AND wildly oversized ceiling (500 Mbps) on a 16 Mbps 5G uplink.
	for _, maxCap := range []uint64{0, 62_500_000} {
		s := NewSender(0, maxCap, false, nil)
		s.SetRTTStatsProvider(&stubRTT{min: 175 * time.Millisecond, smoothed: 185 * time.Millisecond, latest: 185 * time.Millisecond, has: true})

		const cap16M = uint64(2_000_000) // 16 Mbps wire
		var q float64
		now := time.Now()
		s.lastSampleAt = now
		dt := 100 * time.Millisecond
		for i := 0; i < 60; i++ {
			now = now.Add(dt)
			simulateFeedback(s, now, dt, cap16M, 0, &q, false)
		}
		st := s.Snapshot()
		mbps := float64(st.CruiseWireBps) * 8 / 1e6
		if !st.Calibrated || mbps < 12.5 || mbps > 16.5 {
			t.Fatalf("cap=%d: expected auto-discovered 5G uplink in [12.5..16.5] Mbps, got %.2f Mbps (state=%s q=%dms)", maxCap, mbps, st.State, st.QueueMs)
		}
		if st.QueueMs > 90 {
			t.Fatalf("cap=%d: expected drained queue <= 90ms after convergence, got %dms", maxCap, st.QueueMs)
		}
	}
}

func TestAdaptiveRampsTo220MbpsAndTracksCapacityGrowth(t *testing.T) {
	s := NewSender(0, 0, true, nil) // server cold start at 120 Mbps, unlimited ceiling
	s.SetRTTStatsProvider(&stubRTT{min: 175 * time.Millisecond, smoothed: 180 * time.Millisecond, latest: 180 * time.Millisecond, has: true})

	var q float64
	now := time.Now()
	s.lastSampleAt = now
	dt := 100 * time.Millisecond

	// Phase 1: 220 Mbps evening peak link.
	const cap220M = uint64(27_500_000)
	for i := 0; i < 40; i++ {
		now = now.Add(dt)
		simulateFeedback(s, now, dt, cap220M, 0, &q, false)
	}
	mbps1 := float64(s.Snapshot().CruiseWireBps) * 8 / 1e6
	if mbps1 < 185 || mbps1 > 235 {
		t.Fatalf("phase 1: expected convergence near 220 Mbps [185..235], got %.1f Mbps (%+v)", mbps1, s.Snapshot())
	}

	// Phase 2: link opens up to 340 Mbps off-peak -> ProbeUp discovers headroom!
	const cap340M = uint64(42_500_000)
	for i := 0; i < 160; i++ {
		now = now.Add(dt)
		simulateFeedback(s, now, dt, cap340M, 0, &q, false)
	}
	mbps2 := float64(s.Snapshot().CruiseWireBps) * 8 / 1e6
	if mbps2 < 275 {
		t.Fatalf("phase 2: expected ProbeUp to track capacity growth >= 275 Mbps, got %.1f Mbps (%+v)", mbps2, s.Snapshot())
	}
}

func TestAdaptiveRandomLossImmunityVsHardPolicer(t *testing.T) {
	// 1. 10% non-congestive random transit loss (flat queue = 8ms) must NOT collapse Cruise rate!
	const seed200M = uint64(25_000_000)
	sRand := NewSender(seed200M, 0, true, nil)
	sRand.SetRTTStatsProvider(&stubRTT{min: 150 * time.Millisecond, smoothed: 155 * time.Millisecond, latest: 155 * time.Millisecond, has: true})
	var q float64
	now := time.Now()
	sRand.lastSampleAt = now
	for i := 0; i < 30; i++ {
		now = now.Add(100 * time.Millisecond)
		simulateFeedback(sRand, now, 100*time.Millisecond, 35_000_000, 1000, &q, false)
	}
	gotMbps := float64(sRand.Snapshot().CruiseWireBps) * 8 / 1e6
	if gotMbps < 180 {
		t.Fatalf("random 10%% non-congestive loss collapsed rate: got %.1f Mbps (want >= 180)", gotMbps)
	}

	// 2. Hard zero-buffer ISP policer at 15 Mbps (overshot by seeded 30 Mbps -> 50% drops, 6ms flat queue).
	sPol := NewSender(3_750_000, 0, false, nil)
	sPol.SetRTTStatsProvider(&stubRTT{min: 150 * time.Millisecond, smoothed: 156 * time.Millisecond, latest: 156 * time.Millisecond, has: true})
	now = time.Now()
	sPol.lastSampleAt = now
	for i := 0; i < 20; i++ {
		now = now.Add(100 * time.Millisecond)
		simulateFeedback(sPol, now, 100*time.Millisecond, 1_875_000, 0, &q, true)
	}
	polMbps := float64(sPol.Snapshot().CruiseWireBps) * 8 / 1e6
	if polMbps > 16.5 || polMbps < 11.5 {
		t.Fatalf("expected hard policer backoff near 15 Mbps [11.5..16.5], got %.1f Mbps", polMbps)
	}
}

func TestAdaptiveNetworkReset(t *testing.T) {
	s := NewSender(5_000_000, 0, false, nil)
	if s.Snapshot().State != "cruise" || !s.Snapshot().Calibrated {
		t.Fatalf("expected seeded cruise state before reset, got %+v", s.Snapshot())
	}
	s.ResetForNetworkChange(0)
	if s.Snapshot().State != "startup" || s.Snapshot().Calibrated {
		t.Fatalf("expected clean startup state after network change, got %+v", s.Snapshot())
	}
}

func TestAdaptiveWarmResumeSurvivesSingleHARQStall(t *testing.T) {
	// Seed server at 230 Mbps (warm 0-RTT resume -> ~218.5 Mbps Cruise).
	seed := uint64(28_750_000)
	s := NewSender(seed, 0, true, nil)
	s.SetRTTStatsProvider(&stubRTT{min: 170 * time.Millisecond, smoothed: 185 * time.Millisecond, latest: 185 * time.Millisecond, has: true})
	now := time.Now()
	s.lastSampleAt = now
	startCruise := s.Snapshot().CruiseWireBps

	// Single wake-up OWD spike (280ms) while delivery sample is tiny (16 Mbps) MUST NOT cut cruise.
	now = now.Add(100 * time.Millisecond)
	s.sentWireBytes.Add(2_400_000)
	s.onFeedbackAt(fec.LinkFeedback{DeliveryBps: 2_000_000, OWDDeltaMs: 280, WindowMs: 100}, now, true)
	if got := s.Snapshot().CruiseWireBps; got != startCruise {
		t.Fatalf("single HARQ stall cut warm cruise from %d to %d", startCruise, got)
	}

	// Even two consecutive severe spikes with tiny delivery sample must be bounded to >=75% per step.
	now = now.Add(100 * time.Millisecond)
	s.sentWireBytes.Add(2_400_000)
	s.onFeedbackAt(fec.LinkFeedback{DeliveryBps: 2_000_000, OWDDeltaMs: 290, WindowMs: 100}, now, true)
	got := s.Snapshot().CruiseWireBps
	if got < (startCruise*74)/100 || got > (startCruise*91)/100 {
		t.Fatalf("expected bounded severe backoff [74%%..91%%] of %d, got %d", startCruise, got)
	}
}

func TestAdaptiveDownloadACKsDoNotCrushUploadCruise(t *testing.T) {
	// Client calibrated at 15 Mbps upload with active FEC (ratioFn != nil).
	seed := uint64(1_875_000)
	s := NewSender(seed, 0, false, func() uint64 { return 1050 })
	// Simulate elevated RTT caused by a concurrent 200 Mbps download (+180ms reverse jitter).
	s.SetRTTStatsProvider(&stubRTT{min: 170 * time.Millisecond, smoothed: 350 * time.Millisecond, latest: 380 * time.Millisecond, has: true})
	now := time.Now()
	s.lastSampleAt = now
	startCruise := s.Snapshot().CruiseWireBps

	// Emit thousands of 45B pure ACKs (isRetransmittable=false) and 60B MAX_DATA frames (<=128B)
	// plus stale feedback silence: upload cruiseBps MUST remain completely untouched.
	for i := 0; i < 10; i++ {
		for j := 0; j < 200; j++ {
			s.OnPacketSent(0, 0, 0, 45, false)
		}
		for j := 0; j < 40; j++ {
			s.OnPacketSent(0, 0, 0, 60, true)
			s.OnPacketAcked(0, 60, 0, 0)
		}
		now = now.Add(100 * time.Millisecond)
		s.onFeedbackAt(fec.LinkFeedback{DeliveryBps: 500_000, OWDDeltaMs: 220, WindowMs: 100}, now, true)
	}
	if got := s.Snapshot().CruiseWireBps; got != startCruise {
		t.Fatalf("download ACKs/control frames corrupted upload cruiseBps: want %d, got %d", startCruise, got)
	}
}

func TestBandwidthModeFasterRampAndHigherUtilizationThanZeroRetx(t *testing.T) {
	// Cold server start on an unknown 400 Mbps 175ms WAN link with zero manual Mbps cap.
	const cap400M = uint64(50_000_000) // 400 Mbps
	dt := 100 * time.Millisecond

	run := func(mode Mode, ticks int) (avgDelivMbps, finalCruiseMbps float64, maxQ uint16) {
		s := NewSenderWithMode(0, 0, true, mode, nil)
		s.SetRTTStatsProvider(&stubRTT{min: 175 * time.Millisecond, smoothed: 180 * time.Millisecond, latest: 180 * time.Millisecond, has: true})
		var q float64
		now := time.Now()
		s.lastSampleAt = now
		var sumDeliv float64
		for i := 0; i < ticks; i++ {
			now = now.Add(dt)
			simulateFeedback(s, now, dt, cap400M, 0, &q, false)
			st := s.Snapshot()
			sumDeliv += float64(st.DeliveryBps) * 8 / 1e6
			if st.QueueMs > maxQ {
				maxQ = st.QueueMs
			}
		}
		st := s.Snapshot()
		return sumDeliv / float64(ticks), float64(st.CruiseWireBps) * 8 / 1e6, maxQ
	}

	zrAvg, zrCruise, zrMaxQ := run(ModeZeroRetx, 40) // 4.0s window
	bwAvg, bwCruise, bwMaxQ := run(ModeBandwidth, 40)
	t.Logf("400M cold 4s: zero-retx avg=%.1fM cruise=%.1fM maxQ=%dms | bandwidth avg=%.1fM cruise=%.1fM maxQ=%dms",
		zrAvg, zrCruise, zrMaxQ, bwAvg, bwCruise, bwMaxQ)
	if bwAvg <= zrAvg {
		t.Fatalf("expected bandwidth mode faster cold 4s avg delivery than zero-retx: bw=%.1fM vs zr=%.1fM", bwAvg, zrAvg)
	}
	if bwCruise < 370 || bwCruise > 430 {
		t.Fatalf("expected bandwidth cruise near 400 Mbps [370..430], got %.1fM", bwCruise)
	}
	if bwMaxQ > 420 {
		t.Fatalf("expected bandwidth mode max queue bounded <= 420ms, got %dms", bwMaxQ)
	}
	if zrMaxQ > 190 {
		t.Fatalf("expected zero-retx mode tight queue <= 190ms, got %dms", zrMaxQ)
	}
}

func TestBandwidthModeAutoDiscovers5GUplinkAndBoundsBloat(t *testing.T) {
	const cap16M = uint64(2_000_000) // 16 Mbps 5G uplink
	dt := 100 * time.Millisecond
	for _, maxCap := range []uint64{0, 62_500_000} {
		s := NewSenderWithMode(0, maxCap, false, ModeBandwidth, nil)
		s.SetRTTStatsProvider(&stubRTT{min: 175 * time.Millisecond, smoothed: 190 * time.Millisecond, latest: 190 * time.Millisecond, has: true})
		var q float64
		now := time.Now()
		s.lastSampleAt = now
		var steadyDeliv float64
		steadyTicks := 0
		var maxSteadyQ uint16
		for i := 0; i < 80; i++ {
			now = now.Add(dt)
			simulateFeedback(s, now, dt, cap16M, 0, &q, false)
			if i >= 20 {
				st := s.Snapshot()
				steadyDeliv += float64(st.DeliveryBps) * 8 / 1e6
				steadyTicks++
				if st.QueueMs > maxSteadyQ {
					maxSteadyQ = st.QueueMs
				}
			}
		}
		avgMbps := steadyDeliv / float64(steadyTicks)
		st := s.Snapshot()
		t.Logf("16M 5G cap=%d: avgDeliv=%.2fM cruise=%.2fM state=%s q=%dms maxSteadyQ=%dms",
			maxCap, avgMbps, float64(st.CruiseWireBps)*8/1e6, st.State, st.QueueMs, maxSteadyQ)
		if avgMbps < 15.0 {
			t.Fatalf("cap=%d: expected bandwidth mode near-full 16M utilization >= 15.0M, got %.2fM", maxCap, avgMbps)
		}
		if maxSteadyQ > 420 {
			t.Fatalf("cap=%d: expected bounded queue <= 420ms, got %dms", maxCap, maxSteadyQ)
		}
	}
}

func TestBandwidthModeResistsSharedQueueCompetition(t *testing.T) {
	// Competing flows hold standing bottleneck queue at ~100ms on a 150ms path.
	// ModeZeroRetx politely backs off to protect latency; ModeBandwidth holds firm like Brutal.
	seed := uint64(25_000_000) // 200 Mbps
	runStandingQ := func(mode Mode) float64 {
		s := NewSenderWithMode(seed, 0, true, mode, nil)
		s.SetRTTStatsProvider(&stubRTT{min: 150 * time.Millisecond, smoothed: 250 * time.Millisecond, latest: 250 * time.Millisecond, has: true})
		now := time.Now()
		s.lastSampleAt = now
		for i := 0; i < 20; i++ {
			now = now.Add(100 * time.Millisecond)
			tx := s.TargetWireBps()
			s.sentWireBytes.Add(tx / 10)
			deliv := min(tx, uint64(25_000_000))
			s.onFeedbackAt(fec.LinkFeedback{
				WindowMs:    100,
				RxTotal:     120,
				RxWireBytes: uint32(deliv / 10),
				DeliveryBps: deliv,
				OWDDeltaMs:  105, // between zero-retx qHigh (~68ms) and bandwidth qHigh (~153ms)
			}, now, true)
		}
		return float64(s.Snapshot().CruiseWireBps) * 8 / 1e6
	}
	zr := runStandingQ(ModeZeroRetx)
	bw := runStandingQ(ModeBandwidth)
	t.Logf("105ms shared queue: zero-retx=%.1fM vs bandwidth=%.1fM", zr, bw)
	if bw < 195 {
		t.Fatalf("bandwidth mode yielded on 105ms shared queue: %.1fM (want >= 195M)", bw)
	}
	if zr >= bw {
		t.Fatalf("expected zero-retx (%.1fM) to stay more polite than bandwidth (%.1fM) at 105ms queue", zr, bw)
	}
}

func TestBandwidthModeSelfVerifyingLossCompensation(t *testing.T) {
	// Case A: Sudden 12% random non-congestive transit loss on a 320 Mbps link seeded at 200 Mbps.
	// ModeBandwidth must immediately boost pacing (>200M) without waiting for ProbeUp cooldown.
	sRand := NewSenderWithMode(25_000_000, 0, true, ModeBandwidth, nil)
	sRand.SetRTTStatsProvider(&stubRTT{min: 150 * time.Millisecond, smoothed: 155 * time.Millisecond, latest: 155 * time.Millisecond, has: true})
	now := time.Now()
	sRand.lastSampleAt = now
	sRand.probeCooldown = 10 * time.Second // isolate Cruise loss compensation from ProbeUp
	var q float64
	for i := 0; i < 8; i++ {
		now = now.Add(100 * time.Millisecond)
		simulateFeedback(sRand, now, 100*time.Millisecond, 40_000_000, 1200, &q, false)
	}
	boostedMbps := float64(sRand.TargetWireBps()) * 8 / 1e6
	if boostedMbps < 218 || boostedMbps > 255 {
		t.Fatalf("expected bounded random-loss compensation in [218..255] Mbps, got %.1fM", boostedMbps)
	}

	// Case B: Hard zero-buffer policer capped at 180 Mbps while seeded at 200 Mbps (10% drop).
	// Boosting send rate fails to increase delivered throughput -> auto-suppresses compensation!
	sPol := NewSenderWithMode(25_000_000, 0, true, ModeBandwidth, nil)
	sPol.SetRTTStatsProvider(&stubRTT{min: 150 * time.Millisecond, smoothed: 155 * time.Millisecond, latest: 155 * time.Millisecond, has: true})
	now = time.Now()
	sPol.lastSampleAt = now
	sPol.probeCooldown = 10 * time.Second
	for i := 0; i < 10; i++ {
		now = now.Add(100 * time.Millisecond)
		simulateFeedback(sPol, now, 100*time.Millisecond, 22_500_000, 0, &q, true)
	}
	if !sPol.lossCompSuppressed {
		t.Fatalf("expected loss compensation auto-suppression against zero-buffer policer")
	}
	if got := sPol.TargetWireBps(); got > sPol.Snapshot().CruiseWireBps {
		t.Fatalf("policer compensation should be disabled: target=%d > cruise=%d", got, sPol.Snapshot().CruiseWireBps)
	}
}

func TestBandwidthModeRecoversFromSuddenCapacityDrop(t *testing.T) {
	// Warm 360 Mbps link suddenly drops to 100 Mbps (e.g. moving indoors / peak throttle).
	s := NewSenderWithMode(45_000_000, 0, true, ModeBandwidth, nil)
	s.SetRTTStatsProvider(&stubRTT{min: 160 * time.Millisecond, smoothed: 170 * time.Millisecond, latest: 170 * time.Millisecond, has: true})
	now := time.Now()
	s.lastSampleAt = now
	var q float64
	// Establish 1s steady flow at 360 Mbps.
	for i := 0; i < 10; i++ {
		now = now.Add(100 * time.Millisecond)
		simulateFeedback(s, now, 100*time.Millisecond, 45_000_000, 0, &q, false)
	}
	// Sudden drop to 100 Mbps for 5s.
	for i := 0; i < 50; i++ {
		now = now.Add(100 * time.Millisecond)
		simulateFeedback(s, now, 100*time.Millisecond, 12_500_000, 0, &q, false)
	}
	st := s.Snapshot()
	cruiseMbps := float64(st.CruiseWireBps) * 8 / 1e6
	t.Logf("360->100M drop after 5s: cruise=%.1fM q=%dms state=%s", cruiseMbps, st.QueueMs, st.State)
	if cruiseMbps > 125 || cruiseMbps < 80 {
		t.Fatalf("expected convergence near 100 Mbps [80..125], got %.1fM", cruiseMbps)
	}

	// Single wake-up HARQ spike must STILL never cut warm cruise.
	s2 := NewSenderWithMode(45_000_000, 0, true, ModeBandwidth, nil)
	s2.SetRTTStatsProvider(&stubRTT{min: 160 * time.Millisecond, smoothed: 175 * time.Millisecond, latest: 175 * time.Millisecond, has: true})
	now = time.Now()
	s2.lastSampleAt = now
	start := s2.Snapshot().CruiseWireBps
	now = now.Add(100 * time.Millisecond)
	s2.sentWireBytes.Add(4_500_000)
	s2.onFeedbackAt(fec.LinkFeedback{DeliveryBps: 2_000_000, OWDDeltaMs: 420, WindowMs: 100}, now, true)
	if got := s2.Snapshot().CruiseWireBps; got != start {
		t.Fatalf("single HARQ stall cut bandwidth warm cruise: %d -> %d", start, got)
	}
}

func TestProbeUpAcceptsRealGrowthWithMildQueue(t *testing.T) {
	// Regression test: when ProbeUp lifts real delivery from 200 -> 250 Mbps while causing
	// only mild queuing (qHigh <= queueMs < qSevere), both modes must keep the growth
	// instead of discarding it back to preProbeDeliv!
	for _, tc := range []struct {
		mode  Mode
		mildQ uint16
	}{
		{ModeZeroRetx, 85},   // qHigh~72, qSevere~142
		{ModeBandwidth, 175}, // qHigh~155, qSevere~285
	} {
		s := NewSenderWithMode(25_000_000, 0, true, tc.mode, nil)
		startMbps := float64(s.Snapshot().CruiseWireBps) * 8 / 1e6
		s.SetRTTStatsProvider(&stubRTT{min: 160 * time.Millisecond, smoothed: 165 * time.Millisecond, latest: 165 * time.Millisecond, has: true})
		now := time.Now()
		s.lastSampleAt = now
		s.lastProbeAt = now.Add(-10 * time.Second)
		// Trigger entry into StateProbeUp.
		now = now.Add(100 * time.Millisecond)
		s.sentWireBytes.Add(s.TargetWireBps() / 10)
		s.onFeedbackAt(fec.LinkFeedback{WindowMs: 100, RxTotal: 100, DeliveryBps: 24_000_000, OWDDeltaMs: 12}, now, true)
		if s.Snapshot().State != "probe_up" {
			t.Fatalf("mode=%s: expected probe_up, got %s", tc.mode, s.Snapshot().State)
		}
		// Feed 6 post-entry ticks with genuinely higher delivery matching probeTarget and mild queuing.
		for i := 0; i < 6; i++ {
			now = now.Add(100 * time.Millisecond)
			tx := s.TargetWireBps()
			s.sentWireBytes.Add(tx / 10)
			s.onFeedbackAt(fec.LinkFeedback{
				WindowMs:    100,
				RxTotal:     120,
				RxWireBytes: uint32(tx / 10),
				DeliveryBps: tx,
				OWDDeltaMs:  tc.mildQ,
			}, now, true)
		}
		gotMbps := float64(s.Snapshot().CruiseWireBps) * 8 / 1e6
		wantMin := startMbps * 1.07
		if gotMbps < wantMin {
			t.Fatalf("mode=%s: ProbeUp threw away real growth under mildQ=%dms: start=%.1fM got=%.1fM want>=%.1fM", tc.mode, tc.mildQ, startMbps, gotMbps, wantMin)
		}
	}
}

func TestZeroRetxExternalQueueFloor(t *testing.T) {
	// Standing external +105ms cross-traffic queue (does not drop during drain while
	// delivery stays steady) should be recognized in ExtQueueMs so zero-retx holds most
	// of its 160 Mbps fair share instead of draining downward indefinitely.
	const share160M = uint64(20_000_000)
	s := NewSenderWithMode(share160M, 0, true, ModeZeroRetx, nil)
	s.SetRTTStatsProvider(&stubRTT{min: 160 * time.Millisecond, smoothed: 165 * time.Millisecond, latest: 165 * time.Millisecond, has: true})
	now := time.Now()
	s.lastSampleAt = now
	for i := 0; i < 60; i++ {
		now = now.Add(100 * time.Millisecond)
		tx := s.TargetWireBps()
		deliv := min(tx, share160M)
		s.sentWireBytes.Add(tx / 10)
		s.onFeedbackAt(fec.LinkFeedback{
			WindowMs:    100,
			RxTotal:     120,
			RxWireBytes: uint32(deliv / 10),
			DeliveryBps: deliv,
			OWDDeltaMs:  105, // external standing queue unchanged by our flow
		}, now, true)
	}
	fin := s.Snapshot()
	cruiseMbps := float64(fin.CruiseWireBps) * 8 / 1e6
	if cruiseMbps < 120 {
		t.Fatalf("zero-retx surrendered shared queue too far: cruise=%.1fM extQ=%dms want>=120M", cruiseMbps, fin.ExtQueueMs)
	}
	if s.QueueExcessFrac() > 0.7 {
		t.Fatalf("expected QueueExcessFrac damped by external floor, got %.2f (extQ=%dms)", s.QueueExcessFrac(), fin.ExtQueueMs)
	}
}

func TestMultiScaleWeakNetToTenGigAndHighRTT(t *testing.T) {
	// 1. Cold uncalibrated server caps pre-RTT CWND <= 144 KiB so unknown 1-5 Mbps links aren't blasted;
	//    warm cached server retains multi-MiB initial flight for 0-RTT Gigabit resume.
	sCold := NewSenderWithMode(0, 0, true, ModeZeroRetx, nil)
	if cwnd := sCold.GetCongestionWindow(); cwnd > 144*1024 {
		t.Fatalf("cold uncalibrated server pre-RTT cwnd too large: got %d want <= %d", cwnd, 144*1024)
	}
	sWarm := NewSenderWithMode(125_000_000, 0, true, ModeBandwidth, nil) // seeded 1 Gbps
	if cwnd := sWarm.GetCongestionWindow(); cwnd < 4*1024*1024 {
		t.Fatalf("warm seeded 1G server pre-RTT cwnd too small: got %d want >= 4MiB", cwnd)
	}

	// 2. Multi-scale convergence matrix: 1M, 5M, 1G, 2.5G, 10G across 20ms..350ms RTT.
	for _, tc := range []struct {
		name    string
		capMbps float64
		rttMs   int
		server  bool
		mode    Mode
		ticks   int
		minFrac float64
	}{
		{"1M-edge-dl", 1.0, 120, true, ModeZeroRetx, 120, 0.72},
		{"5M-cell-dl", 5.0, 100, true, ModeZeroRetx, 60, 0.78},
		{"5M-cell-bw", 5.0, 100, true, ModeBandwidth, 60, 0.80},
		{"1G-fiber-dl", 1000, 20, true, ModeBandwidth, 40, 0.88},
		{"1G-fiber-ul", 1000, 30, false, ModeZeroRetx, 45, 0.85},
		{"2.5G-wan-dl", 2500, 60, true, ModeBandwidth, 45, 0.88},
		{"10G-dc-dl", 10000, 20, true, ModeBandwidth, 50, 0.88},
		{"300M-sat-350ms", 300, 350, true, ModeBandwidth, 80, 0.82},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capBps := uint64(tc.capMbps * 1e6 / 8.0)
			s := NewSenderWithMode(0, 0, tc.server, tc.mode, nil)
			rtt := time.Duration(tc.rttMs) * time.Millisecond
			s.SetRTTStatsProvider(&stubRTT{min: rtt, smoothed: rtt + 4*time.Millisecond, latest: rtt + 4*time.Millisecond, has: true})
			var q float64
			now := time.Now()
			s.lastSampleAt = now
			dt := 100 * time.Millisecond
			for i := 0; i < tc.ticks; i++ {
				now = now.Add(dt)
				simulateFeedback(s, now, dt, capBps, 0, &q, false)
				// Bound simulated router FIFO to a realistic 500ms tail-drop buffer.
				if maxQBytes := float64(capBps) * 0.5; q > maxQBytes {
					q = maxQBytes
				}
			}
			st := s.Snapshot()
			gotMbps := float64(st.CruiseWireBps) * 8 / 1e6
			t.Logf("%s: cruise=%.2fM state=%s q=%dms", tc.name, gotMbps, st.State, st.QueueMs)
			if gotMbps < tc.capMbps*tc.minFrac || gotMbps > tc.capMbps*1.12 {
				t.Fatalf("%s: expected cruise in [%.1f..%.1f]M, got %.2fM (state=%s q=%dms)",
					tc.name, tc.capMbps*tc.minFrac, tc.capMbps*1.12, gotMbps, st.State, st.QueueMs)
			}
		})
	}

	// 4. Abrupt 800M -> 150M capacity collapse snaps cruise down within 300ms (no 1.2s packet storm).
	t.Run("collapse-800M-to-150M", func(t *testing.T) {
		for _, mode := range []Mode{ModeZeroRetx, ModeBandwidth} {
			s := NewSenderWithMode(100_000_000, 0, true, mode, nil) // 800 Mbps warm cruise
			s.SetRTTStatsProvider(&stubRTT{min: 80 * time.Millisecond, smoothed: 85 * time.Millisecond, latest: 85 * time.Millisecond, has: true})
			now := time.Now()
			s.lastSampleAt = now
			// Two 100ms ticks of severe queued collapse (150M delivered out of 800M sent, 81% loss, 380ms queue).
			for i := 0; i < 3; i++ {
				now = now.Add(100 * time.Millisecond)
				tx := s.TargetWireBps()
				s.sentWireBytes.Add(tx / 10)
				deliv := min(tx, uint64(18_750_000)) // 150 Mbps
				lossBps := uint16(0)
				if tx > deliv {
					lossBps = uint16(((tx - deliv) * 10000) / tx)
				}
				s.onFeedbackAt(fec.LinkFeedback{
					WindowMs:    100,
					RawLossBps:  lossBps,
					RxTotal:     120,
					RxWireBytes: uint32(deliv / 10),
					DeliveryBps: deliv,
					OWDDeltaMs:  380,
				}, now, true)
			}
			gotMbps := float64(s.Snapshot().CruiseWireBps) * 8 / 1e6
			if gotMbps > 165 || gotMbps < 120 {
				t.Fatalf("mode=%s: expected fast collapse snap to [120..165]M in 300ms, got %.1fM", mode, gotMbps)
			}
		}
	})

	// 5. Cold Startup under 10% unqueued random loss must NOT step downward and must reach 200M.
	t.Run("lossy-startup-10pct-200M", func(t *testing.T) {
		s := NewSenderWithMode(0, 0, true, ModeBandwidth, nil)
		s.SetRTTStatsProvider(&stubRTT{min: 160 * time.Millisecond, smoothed: 162 * time.Millisecond, latest: 162 * time.Millisecond, has: true})
		var q float64
		now := time.Now()
		s.lastSampleAt = now
		const cap200M = uint64(25_000_000)
		for i := 0; i < 40; i++ {
			now = now.Add(100 * time.Millisecond)
			simulateFeedback(s, now, 100*time.Millisecond, cap200M, 1000, &q, false)
		}
		gotMbps := float64(s.Snapshot().CruiseWireBps) * 8 / 1e6
		if gotMbps < 170 {
			t.Fatalf("bandwidth stalled during 10%% unqueued random loss startup: got %.1fM want >=170M", gotMbps)
		}
	})

	// 6. Extreme 20% unqueued random loss must NOT be misclassified as a hard policer.
	t.Run("extreme-20pct-random-loss-100M", func(t *testing.T) {
		for _, mode := range []Mode{ModeZeroRetx, ModeBandwidth} {
			s := NewSenderWithMode(0, 0, true, mode, nil)
			s.SetRTTStatsProvider(&stubRTT{min: 150 * time.Millisecond, smoothed: 152 * time.Millisecond, latest: 152 * time.Millisecond, has: true})
			var q float64
			now := time.Now()
			s.lastSampleAt = now
			const cap100M = uint64(12_500_000)
			for i := 0; i < 45; i++ {
				now = now.Add(100 * time.Millisecond)
				simulateFeedback(s, now, 100*time.Millisecond, cap100M, 2000, &q, false)
			}
			gotMbps := float64(s.Snapshot().CruiseWireBps) * 8 / 1e6
			if gotMbps < 65 {
				t.Fatalf("mode=%s: 20%% unqueued random loss misclassified as policer: cruise=%.1fM want >=65M", mode, gotMbps)
			}
		}
	})
}

// simulateDelayedTicks models realistic intercontinental RTT feedback lag: packets sent
// during tick i traverse the bottleneck and their receiver feedback only returns to the
// sender after lagTicks (~RTT + feedback window).
func simulateDelayedTicks(s *Sender, start time.Time, ticks, lagTicks int, linkCapBps uint64, extraLossBps uint16) (finalNow time.Time, maxQ uint16) {
	dt := 100 * time.Millisecond
	var q float64
	pipe := make([]fec.LinkFeedback, 0, ticks+lagTicks)
	now := start
	for i := 0; i < ticks; i++ {
		now = now.Add(dt)
		sendBps := s.TargetWireBps()
		sent := uint64(float64(sendBps) * dt.Seconds())
		s.sentWireBytes.Add(sent)

		capBytes := float64(linkCapBps) * dt.Seconds()
		q += float64(sent) - capBytes
		if q < 0 {
			q = 0
		}
		if maxQBytes := float64(linkCapBps) * 0.4; q > maxQBytes {
			q = maxQBytes
		}
		delivered := float64(sent)
		if float64(sent)+q > capBytes && sendBps > linkCapBps {
			delivered = capBytes
		} else if q > 0 {
			delivered = capBytes
		}
		delivered *= 1.0 - float64(extraLossBps)/10000.0
		delivBps := uint64(delivered / dt.Seconds())
		owdMs := uint16(0)
		if linkCapBps > 0 {
			owdMs = uint16((q / float64(linkCapBps)) * 1000.0)
		}
		pipe = append(pipe, fec.LinkFeedback{
			WindowMs:    100,
			RawLossBps:  extraLossBps,
			RxTotal:     120,
			RxWireBytes: uint32(delivered),
			DeliveryBps: delivBps,
			OWDDeltaMs:  owdMs,
		})
		if i >= lagTicks {
			fb := pipe[i-lagTicks]
			s.onFeedbackAt(fb, now, true)
			if st := s.Snapshot(); st.QueueMs > maxQ {
				maxQ = st.QueueMs
			}
		} else {
			// Still advance lastSampleAt while initial packets are in flight (no feedback yet).
			s.sentWireBytes.Swap(0)
			s.lastSampleAt = now
		}
	}
	return now, maxQ
}

func TestHighRTTDelayedStartupWarmEscalationAndAppLimitProtection(t *testing.T) {
	// 1. Cold start on 500 Mbps with realistic 180ms and 240ms RTT feedback lag (no stale-echo premature exit).
	for _, rttMs := range []int{180, 240} {
		lagTicks := (rttMs + 80) / 100 // 180ms -> 2 ticks (200ms), 240ms -> 3 ticks (300ms)
		for _, mode := range []Mode{ModeZeroRetx, ModeBandwidth} {
			s := NewSenderWithMode(0, 0, true, mode, nil)
			rtt := time.Duration(rttMs) * time.Millisecond
			s.SetRTTStatsProvider(&stubRTT{min: rtt, smoothed: rtt + 5*time.Millisecond, latest: rtt + 5*time.Millisecond, has: true})
			now := time.Now()
			s.lastSampleAt = now
			s.startupRaisedAt = now
			const cap500M = uint64(62_500_000)
			// Check speed reached at 1.6s (180ms RTT) / 2.0s (240ms RTT)
			ticks := 16
			if rttMs >= 240 {
				ticks = 20
			}
			_, maxQ := simulateDelayedTicks(s, now, ticks, lagTicks, cap500M, 0)
			st := s.Snapshot()
			targetMbps := float64(st.TargetWireBps) * 8 / 1e6
			cruiseMbps := float64(st.CruiseWireBps) * 8 / 1e6
			t.Logf("cold 500M rtt=%dms mode=%s @%.1fs: target=%.1fM cruise=%.1fM state=%s maxQ=%dms",
				rttMs, mode, float64(ticks)*0.1, targetMbps, cruiseMbps, st.State, maxQ)
			if max(targetMbps, cruiseMbps) < 420 {
				t.Fatalf("cold 500M rtt=%dms mode=%s stalled under RTT echo: target=%.1fM cruise=%.1fM state=%s",
					rttMs, mode, targetMbps, cruiseMbps, st.State)
			}
		}
	}

	// 2. Depressed warm cache (1.15 Mbps and 32 Mbps) on 300 Mbps, 180ms RTT -> Fast-Track Escalation!
	for _, seedMbps := range []float64{1.15, 32.0} {
		for _, mode := range []Mode{ModeZeroRetx, ModeBandwidth} {
			seedBps := uint64(seedMbps * 1e6 / 8.0)
			s := NewSenderWithMode(seedBps, 0, true, mode, nil)
			s.SetRTTStatsProvider(&stubRTT{min: 180 * time.Millisecond, smoothed: 185 * time.Millisecond, latest: 185 * time.Millisecond, has: true})
			now := time.Now()
			s.lastSampleAt = now
			const cap300M = uint64(37_500_000)
			_, maxQ := simulateDelayedTicks(s, now, 22, 2, cap300M, 0) // 2.2s
			st := s.Snapshot()
			gotMbps := max(float64(st.TargetWireBps), float64(st.CruiseWireBps)) * 8 / 1e6
			t.Logf("warm %.2fM->300M rtt=180ms mode=%s @2.2s: target=%.1fM cruise=%.1fM state=%s maxQ=%dms",
				seedMbps, mode, float64(st.TargetWireBps)*8/1e6, float64(st.CruiseWireBps)*8/1e6, st.State, maxQ)
			if gotMbps < 240 {
				t.Fatalf("depressed warm seed=%.2fM mode=%s failed to escalate to 300M in 2.2s: got %.1fM (state=%s)",
					seedMbps, mode, gotMbps, st.State)
			}
		}
	}

	// 3. Long-lived connection resuming after 5s idle from depressed 40 Mbps Cruise -> rapid escape!
	for _, mode := range []Mode{ModeZeroRetx, ModeBandwidth} {
		s := NewSenderWithMode(5_000_000, 0, true, mode, nil) // 40 Mbps
		s.SetRTTStatsProvider(&stubRTT{min: 180 * time.Millisecond, smoothed: 185 * time.Millisecond, latest: 185 * time.Millisecond, has: true})
		now := time.Now()
		s.lastSampleAt = now
		// Simulate previous active flow 5s ago that left probeCooldown stretched.
		s.lastActiveAt = now.Add(-5 * time.Second)
		s.lastProbeAt = now.Add(-5 * time.Second)
		s.probeCooldown = 2800 * time.Millisecond
		const cap300M = uint64(37_500_000)
		_, _ = simulateDelayedTicks(s, now, 22, 2, cap300M, 0)
		st := s.Snapshot()
		gotMbps := max(float64(st.TargetWireBps), float64(st.CruiseWireBps)) * 8 / 1e6
		t.Logf("idle-resume 40M->300M rtt=180ms mode=%s @2.2s: target=%.1fM cruise=%.1fM state=%s",
			mode, float64(st.TargetWireBps)*8/1e6, float64(st.CruiseWireBps)*8/1e6, st.State)
		if gotMbps < 240 {
			t.Fatalf("idle-resume mode=%s failed to re-accelerate in 2.2s: got %.1fM (state=%s)", mode, gotMbps, st.State)
		}
	}

	// 4. Post-RTT app-limited trickle (5 Mbps web traffic) during Startup must NOT calibrate or lower target,
	//    and an unverified chirp alone must NOT mark CalibratedWireBps() > 0.
	sApp := NewSenderWithMode(0, 0, true, ModeBandwidth, nil)
	sApp.SetRTTStatsProvider(&stubRTT{min: 180 * time.Millisecond, smoothed: 185 * time.Millisecond, latest: 185 * time.Millisecond, has: true})
	startTarget := sApp.TargetWireBps()
	now := time.Now()
	sApp.lastSampleAt = now
	for i := 0; i < 6; i++ {
		now = now.Add(100 * time.Millisecond)
		sApp.sentWireBytes.Add(62_500) // 5 Mbps app-limited trickle (< 68% of 75 Mbps target)
		sApp.onFeedbackAt(fec.LinkFeedback{
			WindowMs:    100,
			RxTotal:     50,
			RxWireBytes: 62_500,
			DeliveryBps: 625_000,
			OWDDeltaMs:  5,
		}, now, true)
	}
	if sApp.TargetWireBps() != startTarget || sApp.CalibratedWireBps() != 0 {
		t.Fatalf("app-limited trickle corrupted Startup: target=%d (want %d) calibrated=%d (want 0)",
			sApp.TargetWireBps(), startTarget, sApp.CalibratedWireBps())
	}
}

// simulateFeedbackWithCWND models a real QUIC sender whose wire send rate is bounded by BOTH
// pacing (TargetWireBps) and flight window (GetCongestionWindow / actualRTT).
func simulateFeedbackWithCWND(
	s *Sender, rtt *stubRTT, now time.Time, dt time.Duration,
	linkCapBps uint64, extraLossBps uint16, queueBufBytes *float64,
) {
	actualRTT := max(rtt.smoothed, max(rtt.latest, rtt.min))
	if actualRTT <= 0 {
		actualRTT = 120 * time.Millisecond
	}
	cwndWireBps := uint64((float64(s.GetCongestionWindow()) * float64(s.ratioMilli()) / 1000.0) / actualRTT.Seconds())
	sendBps := min(s.TargetWireBps(), cwndWireBps)
	sent := uint64(float64(sendBps) * dt.Seconds())
	s.sentWireBytes.Add(sent)

	capBytes := float64(linkCapBps) * dt.Seconds()
	*queueBufBytes += float64(sent) - capBytes
	if *queueBufBytes < 0 {
		*queueBufBytes = 0
	}
	if maxQBytes := float64(linkCapBps) * 0.5; *queueBufBytes > maxQBytes {
		*queueBufBytes = maxQBytes
	}
	delivered := float64(sent)
	if float64(sent)+*queueBufBytes > capBytes && sendBps > linkCapBps {
		delivered = capBytes
	} else if *queueBufBytes > 0 {
		delivered = capBytes
	}
	delivered *= 1.0 - float64(extraLossBps)/10000.0
	delivBps := uint64(delivered / dt.Seconds())
	var owdMs uint16
	if linkCapBps > 0 {
		owdMs = uint16((*queueBufBytes / float64(linkCapBps)) * 1000.0)
	}
	s.onFeedbackAt(fec.LinkFeedback{
		WindowMs:    uint16(dt / time.Millisecond),
		RawLossBps:  extraLossBps,
		RxTotal:     120,
		RxWireBytes: uint32(delivered),
		DeliveryBps: delivBps,
		OWDDeltaMs:  owdMs,
	}, now, true)
}

func TestZeroRetxStartupNoCWNDDeadlockOr5MbpsLock(t *testing.T) {
	const cap200M = uint64(25_000_000) // 200 Mbps wire
	dt := 100 * time.Millisecond

	// Case 1: High-RTT (260ms) clean link with CWND enforced.
	// Previously, Startup set target = 2.30*deliv (active threshold 1.564*deliv) while
	// GetCongestionWindow capped flight at ~1.43*deliv -> permanent isActive=false deadlock!
	t.Run("HighRTT260msCleanCWNDEnforced", func(t *testing.T) {
		for _, mode := range []Mode{ModeZeroRetx, ModeBandwidth} {
			s := NewSenderWithMode(0, 0, true, mode, func() uint64 { return 1250 })
			rtt := &stubRTT{min: 260 * time.Millisecond, smoothed: 265 * time.Millisecond, latest: 265 * time.Millisecond, has: true}
			s.SetRTTStatsProvider(rtt)
			var q float64
			now := time.Now()
			s.lastSampleAt = now
			for range 60 {
				now = now.Add(dt)
				simulateFeedbackWithCWND(s, rtt, now, dt, cap200M, 0, &q)
			}
			st := s.Snapshot()
			gotMbps := float64(st.DeliveryBps) * 8 / 1e6
			t.Logf("mode=%s 260ms clean: state=%s target=%.1fM cruise=%.1fM deliv=%.1fM q=%dms",
				mode, st.State, float64(st.TargetWireBps)*8/1e6, float64(st.CruiseWireBps)*8/1e6, gotMbps, st.QueueMs)
			if gotMbps < 150 {
				t.Fatalf("mode=%s deadlocked on 260ms RTT with CWND enforced: deliv=%.1fM want >=150M (state=%s target=%.1fM)",
					mode, gotMbps, st.State, float64(st.TargetWireBps)*8/1e6)
			}
		}
	})

	// Case 2: Cellular reverse-path ACK jitter (minRTT=220ms, srtt/latest=350ms = 1.59x minRTT,
	// forward OWD queue = 0ms). Previously preFBCap (168 KiB / 350ms ≈ 4.8 Mbps) + minRTT-based
	// effActiveTarget + cwndRTT=minRTT+15ms locked zero-retx permanently at ~5 Mbps!
	t.Run("CellularReverseJitterNo5MbpsLock", func(t *testing.T) {
		for _, mode := range []Mode{ModeZeroRetx, ModeBandwidth} {
			s := NewSenderWithMode(0, 0, true, mode, func() uint64 { return 1250 })
			rtt := &stubRTT{min: 220 * time.Millisecond, smoothed: 350 * time.Millisecond, latest: 360 * time.Millisecond, has: true}
			s.SetRTTStatsProvider(rtt)
			var q float64
			now := time.Now()
			s.lastSampleAt = now
			for range 70 {
				now = now.Add(dt)
				simulateFeedbackWithCWND(s, rtt, now, dt, cap200M, 0, &q)
			}
			st := s.Snapshot()
			gotMbps := float64(st.DeliveryBps) * 8 / 1e6
			t.Logf("mode=%s 220/350ms rev-jitter: state=%s target=%.1fM cruise=%.1fM deliv=%.1fM q=%dms",
				mode, st.State, float64(st.TargetWireBps)*8/1e6, float64(st.CruiseWireBps)*8/1e6, gotMbps, st.QueueMs)
			if gotMbps < 150 {
				t.Fatalf("mode=%s locked at low rate under 5G reverse jitter: deliv=%.1fM want >=150M (state=%s target=%.1fM)",
					mode, gotMbps, st.State, float64(st.TargetWireBps)*8/1e6)
			}
		}
	})

	// Case 3: ProbeUp -> Startup escalation from 5 Mbps on 250ms RTT with CWND enforced.
	// Previously boost gain (2.55x -> 1.73x active threshold) exceeded Startup CWND (1.45x) and deadlocked!
	t.Run("ProbeUpEscalationFrom5MbpsNoDeadlock", func(t *testing.T) {
		s := NewSenderWithMode(625_000, 0, true, ModeZeroRetx, func() uint64 { return 1250 }) // seeded 5 Mbps
		rtt := &stubRTT{min: 250 * time.Millisecond, smoothed: 260 * time.Millisecond, latest: 260 * time.Millisecond, has: true}
		s.SetRTTStatsProvider(rtt)
		var q float64
		now := time.Now()
		s.lastSampleAt = now
		for range 80 {
			now = now.Add(dt)
			simulateFeedbackWithCWND(s, rtt, now, dt, cap200M, 0, &q)
		}
		st := s.Snapshot()
		gotMbps := float64(st.DeliveryBps) * 8 / 1e6
		t.Logf("5M->200M escalation 250ms: state=%s target=%.1fM cruise=%.1fM deliv=%.1fM q=%dms",
			st.State, float64(st.TargetWireBps)*8/1e6, float64(st.CruiseWireBps)*8/1e6, gotMbps, st.QueueMs)
		if gotMbps < 150 {
			t.Fatalf("zero-retx deadlocked after 5M->200M ProbeUp escalation: deliv=%.1fM want >=150M (state=%s target=%.1fM)",
				gotMbps, st.State, float64(st.TargetWireBps)*8/1e6)
		}
	})

	// Case 4: PreFBCap latches startupBestDelivAtom at ~5 Mbps on initial jitter spike, then jitter clears.
	// Must never deadlock with curTarget=50 Mbps and must ramp cleanly to >=150 Mbps!
	t.Run("PreFBCapLatchedThenJitterClears", func(t *testing.T) {
		s := NewSenderWithMode(0, 0, true, ModeZeroRetx, func() uint64 { return 1250 })
		rtt := &stubRTT{min: 250 * time.Millisecond, smoothed: 310 * time.Millisecond, latest: 320 * time.Millisecond, has: true}
		s.SetRTTStatsProvider(rtt)
		var q float64
		now := time.Now()
		s.lastSampleAt = now
		// First 3 ticks: initial jitter spike + mild 30ms OWD holds preFBCap (~5.5 Mbps) until startupBestDelivAtom latches.
		for range 3 {
			now = now.Add(dt)
			actualRTT := max(rtt.smoothed, rtt.latest)
			cwndWireBps := uint64((float64(s.GetCongestionWindow()) * float64(s.ratioMilli()) / 1000.0) / actualRTT.Seconds())
			sendBps := min(s.TargetWireBps(), cwndWireBps)
			sent := uint64(float64(sendBps) * dt.Seconds())
			s.sentWireBytes.Add(sent)
			s.onFeedbackAt(fec.LinkFeedback{
				WindowMs: 100, RxTotal: 60, RxWireBytes: uint32(sent), DeliveryBps: sendBps, OWDDeltaMs: 30,
			}, now, true)
		}
		// Jitter clears; link has 200 Mbps capacity.
		rtt.smoothed, rtt.latest = 255*time.Millisecond, 255*time.Millisecond
		for range 70 {
			now = now.Add(dt)
			simulateFeedbackWithCWND(s, rtt, now, dt, cap200M, 0, &q)
		}
		st := s.Snapshot()
		gotMbps := float64(st.DeliveryBps) * 8 / 1e6
		t.Logf("preFBCap latched->cleared: state=%s target=%.1fM cruise=%.1fM deliv=%.1fM q=%dms",
			st.State, float64(st.TargetWireBps)*8/1e6, float64(st.CruiseWireBps)*8/1e6, gotMbps, st.QueueMs)
		if gotMbps < 150 {
			t.Fatalf("zero-retx stayed trapped after preFBCap latched: deliv=%.1fM want >=150M (state=%s target=%.1fM)",
				gotMbps, st.State, float64(st.TargetWireBps)*8/1e6)
		}
	})

	// Case 5: App-limited 5 Mbps trickle during clean ModeZeroRetx Startup must still NOT calibrate or corrupt target.
	t.Run("AppLimitedTrickleZeroRetxProtected", func(t *testing.T) {
		s := NewSenderWithMode(0, 0, true, ModeZeroRetx, func() uint64 { return 1250 })
		s.SetRTTStatsProvider(&stubRTT{min: 220 * time.Millisecond, smoothed: 225 * time.Millisecond, latest: 225 * time.Millisecond, has: true})
		startTarget := s.TargetWireBps()
		now := time.Now()
		s.lastSampleAt = now
		for range 8 {
			_ = s.GetCongestionWindow()
			now = now.Add(dt)
			s.sentWireBytes.Add(62_500) // 5 Mbps app-limited trickle
			s.onFeedbackAt(fec.LinkFeedback{
				WindowMs: 100, RxTotal: 50, RxWireBytes: 62_500, DeliveryBps: 625_000, OWDDeltaMs: 4,
			}, now, true)
		}
		if s.TargetWireBps() != startTarget || s.CalibratedWireBps() != 0 {
			t.Fatalf("app-limited trickle corrupted ModeZeroRetx Startup: target=%d (want %d) calibrated=%d (want 0)",
				s.TargetWireBps(), startTarget, s.CalibratedWireBps())
		}
	})

	// Case 6: Weak 1 Mbps and 5 Mbps links with CWND enforced must still converge cleanly without runaway bloat.
	for _, tc := range []struct {
		name    string
		capMbps float64
		rttMs   int
	}{
		{"WeakLink1Mbps120ms", 1.0, 120},
		{"WeakLink5Mbps250ms", 5.0, 250},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capBps := uint64(tc.capMbps * 1e6 / 8.0)
			s := NewSenderWithMode(0, 0, true, ModeZeroRetx, func() uint64 { return 1250 })
			baseRTT := time.Duration(tc.rttMs) * time.Millisecond
			rtt := &stubRTT{min: baseRTT, smoothed: baseRTT, latest: baseRTT, has: true}
			s.SetRTTStatsProvider(rtt)
			var q float64
			now := time.Now()
			s.lastSampleAt = now
			for range 80 {
				now = now.Add(dt)
				// Model forward queue inflating RTT on the weak link.
				qDur := time.Duration((q/float64(capBps))*1000.0) * time.Millisecond
				rtt.latest = baseRTT + qDur
				rtt.smoothed = (rtt.smoothed*7 + rtt.latest) / 8
				simulateFeedbackWithCWND(s, rtt, now, dt, capBps, 0, &q)
			}
			st := s.Snapshot()
			gotMbps := float64(st.CruiseWireBps) * 8 / 1e6
			t.Logf("%s: state=%s cruise=%.2fM deliv=%.2fM q=%dms",
				tc.name, st.State, gotMbps, float64(st.DeliveryBps)*8/1e6, st.QueueMs)
			if gotMbps < tc.capMbps*0.72 || gotMbps > tc.capMbps*1.15 {
				t.Fatalf("%s: expected cruise in [%.2f..%.2f]M, got %.2fM (state=%s q=%dms)",
					tc.name, tc.capMbps*0.72, tc.capMbps*1.15, gotMbps, st.State, st.QueueMs)
			}
		})
	}
}
