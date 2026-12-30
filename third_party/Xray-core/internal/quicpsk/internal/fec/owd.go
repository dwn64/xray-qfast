package fec

import "time"

const (
	OWDUnavailable uint32 = 0xFFFFFFFF

	owdBucketCount    = 6
	owdBucketDuration = 2500 * time.Millisecond // 15s total window, refreshed every 10s by BBR ProbeRTT
	owdMaxJumpUs      = 10_000_000
	owdIdleResetAge   = 60 * time.Second
	owdStaleAge       = 5 * time.Second
)

var monoEpoch = time.Now()

// MonoMicros returns a monotonic 32-bit microsecond timestamp relative to process start.
func MonoMicros(now time.Time) uint32 {
	return uint32(now.Sub(monoEpoch).Microseconds())
}

type owdBucket struct {
	set      bool
	started  time.Time
	minOffUs int32
}

// OWDTracker estimates relative one-way queuing delay (in ms) over a 15s windowed
// minimum baseline with a 3-sample median jitter filter. Synchronized naturally with
// BBRv3's 10s ProbeRTT drain so standing queues never poison the baseline.
type OWDTracker struct {
	init, valid            bool
	lastAt                 time.Time
	buckets                [owdBucketCount]owdBucket
	curIdx, recCnt, recPos int
	recent                 [3]uint32
}

func (o *OWDTracker) Record(sendMonoUs uint32, now time.Time) uint32 {
	offUs := int32(MonoMicros(now) - sendMonoUs)
	minOff, found := o.minOffset(now)
	diff := int32(offUs - minOff)
	if !o.init || !found || now.Sub(o.lastAt) >= owdIdleResetAge || diff > owdMaxJumpUs || diff < -owdMaxJumpUs {
		*o = OWDTracker{init: true, valid: true, lastAt: now, recCnt: 1, recPos: 1}
		o.buckets[0] = owdBucket{set: true, started: now, minOffUs: offUs}
		return 0
	}
	o.lastAt = now
	if b := &o.buckets[o.curIdx]; !b.set || now.Sub(b.started) >= owdBucketDuration {
		o.curIdx = (o.curIdx + 1) % owdBucketCount
		o.buckets[o.curIdx] = owdBucket{set: true, started: now, minOffUs: offUs}
	} else if int32(offUs-b.minOffUs) < 0 {
		b.minOffUs = offUs
	}
	minOff, _ = o.minOffset(now)
	deltaUs := max(int32(0), int32(offUs-minOff))
	o.recent[o.recPos] = min(uint32(deltaUs)/1000, 60000)
	o.recPos = (o.recPos + 1) % 3
	o.recCnt = min(o.recCnt+1, 3)
	o.valid = true
	return o.median()
}

func (o *OWDTracker) minOffset(now time.Time) (best int32, found bool) {
	maxAge := owdBucketCount * owdBucketDuration
	for i := range o.buckets {
		b := &o.buckets[i]
		if !b.set || now.Sub(b.started) > maxAge {
			b.set = false
			continue
		}
		if !found || int32(b.minOffUs-best) < 0 {
			best, found = b.minOffUs, true
		}
	}
	return
}

func (o *OWDTracker) median() uint32 {
	switch {
	case !o.valid || o.recCnt == 0:
		return OWDUnavailable
	case o.recCnt == 1:
		return o.recent[0]
	case o.recCnt == 2:
		return (o.recent[0] + o.recent[1]) / 2
	default:
		a, b, c := o.recent[0], o.recent[1], o.recent[2]
		return a + b + c - min(a, b, c) - max(a, b, c)
	}
}

func (o *OWDTracker) Current(now time.Time) uint32 {
	if !o.valid || (!o.lastAt.IsZero() && now.Sub(o.lastAt) > owdStaleAge) {
		return OWDUnavailable
	}
	return o.median()
}
