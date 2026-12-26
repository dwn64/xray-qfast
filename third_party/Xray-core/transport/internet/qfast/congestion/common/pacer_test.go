package common

import (
	"math"
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/congestion"
	"github.com/xtls/xray-core/internal/quicpsk/monotime"
)

func TestPacerNegativeElapsedOverflowAndZeroBW(t *testing.T) {
	bw := congestion.ByteCount(1_250_000_000) // 10 Gbps
	p := NewPacer(func() congestion.ByteCount { return bw })
	t0 := monotime.Time(10 * time.Second)

	// Drain initial burst down to 0.
	p.SentPacket(t0, p.Budget(t0))
	if got := p.Budget(t0); got != 0 {
		t.Fatalf("expected 0 budget right after draining burst, got %d", got)
	}

	// 1. Backwards timestamp (negative elapsed) MUST NOT grant maxBurst.
	if got := p.Budget(t0.Add(-5 * time.Millisecond)); got != 0 {
		t.Fatalf("negative elapsed granted budget %d (want 0)", got)
	}

	// 2. Huge elapsed where bw*elapsedNs overflows int64 (~14.7s wraps to small positive mod 2^64).
	maxB := p.Budget(t0.Add(time.Second))
	for _, dt := range []time.Duration{10 * time.Second, 15 * time.Second, 20 * time.Second, time.Hour} {
		if got := p.Budget(t0.Add(dt)); got != maxB {
			t.Fatalf("huge elapsed %v overflowed budget: got %d want maxBurst %d", dt, got, maxB)
		}
	}

	// 3. Zero and negative bandwidth MUST NOT divide-by-zero panic in Budget or TimeUntilSend.
	for _, nonPosBW := range []congestion.ByteCount{0, -1, math.MinInt64} {
		bw = nonPosBW
		if got := p.Budget(t0.Add(time.Second)); got != 0 {
			t.Fatalf("bw=%d Budget expected 0, got %d", nonPosBW, got)
		}
		if ts := p.TimeUntilSend(); ts <= t0 {
			t.Fatalf("bw=%d TimeUntilSend expected > t0, got %v", nonPosBW, ts)
		}
	}
}

func TestPacerSaturatedBandwidthAndAdditionOverflow(t *testing.T) {
	// BBR infBandwidth / BytesPerSecond = 0x1FFFFFFFFFFFFFFF, plus threshold & MaxInt64 boundaries.
	burstNs := congestion.ByteCount((maxBurstPacingDelayMultiplier * congestion.MinPacingDelay).Nanoseconds())
	overflowThreshold := math.MaxInt64/burstNs + 1

	for _, bw := range []congestion.ByteCount{
		overflowThreshold,
		0x1FFFFFFFFFFFFFFF, // BBR infBandwidth / 8
		math.MaxInt64,
	} {
		curBW := bw
		p := NewPacer(func() congestion.ByteCount { return curBW })
		t0 := monotime.Time(10 * time.Second)

		// Initial maxBurst must reflect scaled burstNs*bw/1e9 without signed int64 overflow.
		wantBurst := congestion.ByteCount((float64(curBW) * float64(burstNs)) / 1e9)
		gotInit := p.Budget(t0)
		if gotInit <= maxBurstPackets*congestion.InitialPacketSize {
			t.Fatalf("bw=%d: maxBurst collapsed due to burstNs*bw overflow: got %d (<= %d)",
				curBW, gotInit, maxBurstPackets*congestion.InitialPacketSize)
		}
		// Exact integer check within 1024 bytes of float64 estimate.
		if diff := gotInit - wantBurst; diff < -1024 || diff > 1024 {
			t.Fatalf("bw=%d: unexpected maxBurst: got %d, approx want %d", curBW, gotInit, wantBurst)
		}

		// Deduct one packet so budgetAtLastSent is huge (> 0), then advance by tiny and large deltas
		// to exercise both 128-bit (bw*elapsed)/1e9 and budgetAtLastSent + added saturation.
		p.SentPacket(t0, 1200)
		for _, dt := range []time.Duration{
			time.Nanosecond,
			4 * time.Nanosecond,
			time.Microsecond,
			time.Millisecond,
			10 * time.Second,
			24 * time.Hour,
		} {
			got := p.Budget(t0.Add(dt))
			if got <= 0 || got > gotInit {
				t.Fatalf("bw=%d dt=%v: Budget overflowed or invalid: got %d (maxBurst=%d)",
					curBW, dt, got, gotInit)
			}
		}

		// Force budgetAtLastSent near MaxInt64 to directly test budgetAtLastSent + added signed overflow.
		p.budgetAtLastSent = math.MaxInt64 - 500
		if got := p.Budget(t0.Add(time.Nanosecond)); got != gotInit {
			t.Fatalf("bw=%d: near-MaxInt64 budgetAtLastSent + added overflowed: got %d want %d",
				curBW, got, gotInit)
		}

		// Drain completely and check TimeUntilSend at saturated bandwidth.
		p.SentPacket(t0, p.Budget(t0))
		if ts := p.TimeUntilSend(); ts != t0.Add(congestion.MinPacingDelay) {
			t.Fatalf("bw=%d: TimeUntilSend after drain got %v, want %v",
				curBW, ts, t0.Add(congestion.MinPacingDelay))
		}
	}

	// Also verify TimeUntilSend saturates monotime.Time cleanly when deficit is huge and bw is tiny.
	tinyPacer := NewPacer(func() congestion.ByteCount { return 1 })
	tinyPacer.SetMaxDatagramSize(-100) // non-positive MDS updates must be ignored
	tinyPacer.SetMaxDatagramSize(math.MaxInt64)
	tinyPacer.SentPacket(monotime.Time(100*time.Second), math.MaxInt64)
	if ts := tinyPacer.TimeUntilSend(); ts != monotime.Time(math.MaxInt64) {
		t.Fatalf("huge deficit TimeUntilSend overflowed: got %d want MaxInt64", ts)
	}
}

func TestPacerRateAdaptiveLowBurstAndCap(t *testing.T) {
	// 1. Weak 5 Mbps link (625 KB/s) gets compact 3-pkt burst floor (~3.6 KB, ~6ms) instead of 10 pkts (~20ms).
	bw := congestion.ByteCount(625_000)
	p := NewPacer(func() congestion.ByteCount { return bw })
	p.SetMaxDatagramSize(1200)
	t0 := monotime.Time(10 * time.Second)
	gotLow := p.Budget(t0)
	if gotLow < 2*1200 || gotLow > 4*1200 {
		t.Fatalf("expected compact low-rate burst in [2400..4800] at 5 Mbps, got %d", gotLow)
	}

	// 2. High-rate 500 Mbps link with SetMaxBurstBytes(48 KiB) + SetMinPacingDelay(500µs) bounds microbursts.
	bw = 62_500_000
	p.SetMinPacingDelay(500 * time.Microsecond)
	p.SetMaxBurstBytes(48 * 1024)
	if gotHigh := p.Budget(t0); gotHigh != 48*1024 {
		t.Fatalf("expected capped high-rate burst 49152, got %d", gotHigh)
	}
	p.SentPacket(t0, p.Budget(t0))
	if ts := p.TimeUntilSend(); ts != t0.Add(500*time.Microsecond) {
		t.Fatalf("expected 500µs min pacing delay, got %v", ts.Sub(t0))
	}
}

func TestPacerTimeProportionalBurstNo160MbpsPolicerLockAndCoarseTimer(t *testing.T) {
	// Simulate real QUIC pacing loops at 500 Mbps, 1 Gbps, and 10 Gbps under both
	// normal (2ms) and policer (1ms tightFloor) modes with coarse 1.5ms OS timer wakeups.
	// Previously, hardcoded 20 KiB / 48 KiB byte caps locked throughput at ~160 / ~390 Mbps!
	const mds congestion.ByteCount = 1220
	for _, tc := range []struct {
		name      string
		rateBps   congestion.ByteCount
		burstDur  time.Duration
		tight     bool
		wakeEvery time.Duration
	}{
		{"500M-policer-coarse1.5ms", 62_500_000, time.Millisecond, true, 1500 * time.Microsecond},
		{"1G-policer-coarse1.5ms", 125_000_000, time.Millisecond, true, 1500 * time.Microsecond},
		{"1G-normal-coarse1.5ms", 125_000_000, 2 * time.Millisecond, false, 1500 * time.Microsecond},
		{"10G-normal-500us", 1_250_000_000, 2 * time.Millisecond, false, 500 * time.Microsecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewPacer(func() congestion.ByteCount { return tc.rateBps })
			p.SetMaxDatagramSize(mds)
			p.SetMinPacingDelay(500 * time.Microsecond)
			p.SetBurstDuration(tc.burstDur, tc.tight)

			now := monotime.Time(time.Second)
			end := now.Add(200 * time.Millisecond)
			var totalSent congestion.ByteCount
			for now < end {
				for p.Budget(now) >= mds {
					p.SentPacket(now, mds)
					totalSent += mds
				}
				wake := p.TimeUntilSend()
				if wake == 0 {
					now = now.Add(tc.wakeEvery)
					continue
				}
				// Quantize wakeup to coarse OS timer ticks (at least wakeEvery after last send).
				step := max(wake.Sub(now), tc.wakeEvery)
				now = now.Add(step)
			}
			gotBps := float64(totalSent) / 0.200
			wantMin := float64(tc.rateBps) * 0.92
			if gotBps < wantMin {
				t.Fatalf("%s throttled by pacer burst cap: got %.1f Mbps, want >= %.1f Mbps (target %.1f Mbps)",
					tc.name, gotBps*8/1e6, wantMin*8/1e6, float64(tc.rateBps)*8/1e6)
			}
		})
	}

	// Weak 200 Kbps link must stay compact at 2*MDS (no 10-packet burst).
	weak := NewPacer(func() congestion.ByteCount { return 25_000 })
	weak.SetMaxDatagramSize(mds)
	weak.SetBurstDuration(2*time.Millisecond, false)
	if got := weak.Budget(monotime.Time(time.Second)); got != 2*mds {
		t.Fatalf("expected 200 Kbps burst == 2*MDS (%d), got %d", 2*mds, got)
	}
}

func TestPacerWakeupEWMADecaysAndIgnoresAppPauses(t *testing.T) {
	const (
		mds     congestion.ByteCount = 1220
		rateBps congestion.ByteCount = 125_000_000 // 1 Gbps
	)
	p := NewPacer(func() congestion.ByteCount { return rateBps })
	p.SetMaxDatagramSize(mds)
	p.SetMinPacingDelay(500 * time.Microsecond)
	p.SetBurstDuration(time.Millisecond, true) // 1ms policer smoothing = 125 KiB

	now := monotime.Time(time.Second)

	// 1. Isolated 6ms and 10ms application pauses after draining MUST NOT ratchet wakeupEWMA
	//    or blow up the 1ms policer burst budget.
	for _, pause := range []time.Duration{6 * time.Millisecond, 10 * time.Millisecond} {
		p.SentPacket(now, p.Budget(now))
		_ = p.TimeUntilSend()
		now = now.Add(pause)
		p.SentPacket(now, mds)
		if p.wakeupEWMA != 0 {
			t.Fatalf("app pause %v polluted wakeupEWMA to %v (want 0)", pause, p.wakeupEWMA)
		}
		if b := p.Budget(now.Add(10 * time.Millisecond)); b != 125_000 {
			t.Fatalf("app pause %v inflated 1ms policer maxBurst to %d (want 125000)", pause, b)
		}
	}

	// 2. Sustained 1.5ms coarse OS wakeups adapt wakeupEWMA smoothly (bounded <= 3ms).
	for range 30 {
		p.SentPacket(now, p.Budget(now))
		_ = p.TimeUntilSend()
		now = now.Add(1500 * time.Microsecond)
		p.SentPacket(now, mds)
	}
	if p.wakeupEWMA < 1200*time.Microsecond || p.wakeupEWMA > maxObservedWakeup {
		t.Fatalf("expected wakeupEWMA ~1.5ms under sustained coarse ticks, got %v", p.wakeupEWMA)
	}

	// 3. Once timely 500µs wakeups resume, wakeupEWMA MUST decay back to 0 and restore 1ms policer bursts.
	for range 40 {
		p.SentPacket(now, p.Budget(now))
		wake := p.TimeUntilSend()
		now = wake
		p.SentPacket(now, mds)
	}
	if p.wakeupEWMA != 0 {
		t.Fatalf("wakeupEWMA failed to decay back to 0 on timely wakeups: got %v", p.wakeupEWMA)
	}
	if got := p.Budget(now.Add(10 * time.Millisecond)); got != 125_000 {
		t.Fatalf("policer maxBurst failed to recover to 125000 after timely wakeups: got %d", got)
	}
}
