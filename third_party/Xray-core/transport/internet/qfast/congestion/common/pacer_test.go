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
