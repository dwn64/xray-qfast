package adaptive

import (
	"math"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/qfast/fec"
)

func TestContinuousTimeEWMAResists20msUrgentFeedbackCascade(t *testing.T) {
	// 1. Continuous-time EWMA equivalence: five 20ms steps == one 100ms step.
	v100 := ewmaDt(0.0, 1.0, 0.35, 100*time.Millisecond)
	v20 := 0.0
	for range 5 {
		v20 = ewmaDt(v20, 1.0, 0.35, 20*time.Millisecond)
	}
	if math.Abs(v100-v20) > 1e-9 {
		t.Fatalf("ewmaDt 5x20ms (%.9f) != 1x100ms (%.9f)", v20, v100)
	}

	// 2. Five urgent 20ms feedback packets (100ms total < 180ms RTT) with high queue must NOT
	//    trigger cascading severeQ backoffs that previously fired after just 40ms (2 urgent ticks).
	s := NewSenderWithMode(25_000_000, 0, true, ModeZeroRetx, nil)
	s.SetRTTStatsProvider(&stubRTT{min: 180 * time.Millisecond, smoothed: 185 * time.Millisecond, latest: 185 * time.Millisecond, has: true})
	now := time.Now()
	s.lastSampleAt = now
	startCruise := s.Snapshot().CruiseWireBps

	for range 5 {
		now = now.Add(20 * time.Millisecond)
		s.sentWireBytes.Add(500_000) // 25 MB/s over 20ms
		s.onFeedbackAt(fec.LinkFeedback{
			WindowMs:    20,
			RawLossBps:  200,
			RxTotal:     100,
			RxWireBytes: 400_000,
			DeliveryBps: 20_000_000,
			OWDDeltaMs:  260,
		}, now, true)
	}
	if got := s.Snapshot().CruiseWireBps; got != startCruise {
		t.Fatalf("20ms urgent feedback burst triggered premature severeQ backoff within 100ms (<180ms RTT): %d -> %d", startCruise, got)
	}
}

func TestRTTAlignedSentBpsPreventsFalsePolicerOnDelayedStartup(t *testing.T) {
	// On a 200ms RTT link during Startup, local sentBps jumps from 10 MB/s to 25 MB/s while
	// feedback still reports the 10 MB/s flight from 200ms ago. alignedSentBps must resolve
	// ~10 MB/s so ratio ~= 1.0 and policerDur stays 0.
	s := NewSenderWithMode(0, 0, true, ModeBandwidth, nil)
	s.SetRTTStatsProvider(&stubRTT{min: 200 * time.Millisecond, smoothed: 200 * time.Millisecond, latest: 200 * time.Millisecond, has: true})
	now := time.Now()
	s.lastSampleAt = now

	// Seed 300ms of history: [0..200ms] sent at 10 MB/s, [200..300ms] ramped to 25 MB/s.
	for i := range 3 {
		now = now.Add(100 * time.Millisecond)
		rate := uint64(10_000_000)
		if i == 2 {
			rate = 25_000_000
		}
		s.sentWireBytes.Add(rate / 10)
		s.onFeedbackAt(fec.LinkFeedback{
			WindowMs:    100,
			RawLossBps:  1500, // 15% non-congestive transit loss
			RxTotal:     100,
			RxWireBytes: uint32(850_000),
			DeliveryBps: 8_500_000, // 85% of the 10 MB/s sent 200ms ago!
			OWDDeltaMs:  5,
		}, now, true)
	}
	s.mu.Lock()
	polDur := s.policerDur
	aligned := s.alignedSentBpsLocked(now, 200*time.Millisecond, 100*time.Millisecond, 25_000_000)
	s.mu.Unlock()
	if aligned < 9_000_000 || aligned > 11_000_000 {
		t.Fatalf("expected RTT-aligned sentBps ~10 MB/s, got %d", aligned)
	}
	if polDur != 0 {
		t.Fatalf("false policerDur (%v) triggered by 1-RTT delivery lag during Startup ramp", polDur)
	}
}

func TestOWDBaselineDriftPeriodicMicroDrain(t *testing.T) {
	s := NewSenderWithMode(20_000_000, 0, true, ModeBandwidth, nil)
	s.SetRTTStatsProvider(&stubRTT{min: 100 * time.Millisecond, smoothed: 120 * time.Millisecond, latest: 120 * time.Millisecond, has: true})
	now := time.Now()
	s.lastSampleAt = now
	s.lastLowQueueAt = now.Add(-21 * time.Second) // >=20s without dipping <= qLow
	s.probeCooldown = time.Hour                   // isolate baseline-drift check from ProbeUp

	// Feed a mild standing queue above qLow (~30ms) but well below qHigh (~105ms).
	now = now.Add(100 * time.Millisecond)
	s.sentWireBytes.Add(2_000_000)
	s.onFeedbackAt(fec.LinkFeedback{
		WindowMs:    100,
		RxTotal:     120,
		RxWireBytes: 2_000_000,
		DeliveryBps: 20_000_000,
		OWDDeltaMs:  55,
	}, now, true)

	if st := s.Snapshot().State; st != "drain" {
		t.Fatalf("expected 20s OWD baseline-drift guard to trigger diagnostic drain, got state=%s", st)
	}
}

func TestUrgentShortWindowLegacyZeroDeliverySynthesizesRateAndDetectsPolicer(t *testing.T) {
	// Simulate a 25 MB/s Cruise sender hitting a 10 MB/s shallow policer (55% hard drop, 0ms OWD)
	// while talking to a legacy receiver whose 20ms urgent feedbacks report DeliveryBps == 0.
	s := NewSenderWithMode(25_000_000, 0, true, ModeZeroRetx, nil)
	s.SetRTTStatsProvider(&stubRTT{min: 100 * time.Millisecond, smoothed: 105 * time.Millisecond, latest: 105 * time.Millisecond, has: true})
	now := time.Now()
	s.lastSampleAt = now
	startCruise := s.Snapshot().CruiseWireBps

	for range 22 {
		now = now.Add(20 * time.Millisecond)
		s.sentWireBytes.Add(500_000) // 25 MB/s sent
		s.onFeedbackAt(fec.LinkFeedback{
			WindowMs:    20,
			RawLossBps:  5500, // 55% policer drop
			RxTotal:     45,
			LostTotal:   55,
			Unrecovered: 40,
			RxWireBytes: 200_000, // 10 MB/s delivered, but legacy peer sets DeliveryBps = 0 on 20ms window
			DeliveryBps: 0,
			OWDDeltaMs:  2,
		}, now, true)
	}

	gotCruise := s.Snapshot().CruiseWireBps
	if gotCruise >= (startCruise*70)/100 {
		t.Fatalf("expected sender to synthesize urgent delivery rate and back off under 55%% policer: start=%d got=%d",
			startCruise, gotCruise)
	}
}
