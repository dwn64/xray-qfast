//go:build linux

package quic

import (
	"runtime"
	"sync/atomic"
	"syscall"
	"time"
)

var activeNanosleeps atomic.Int32

func sleepPrecise(d time.Duration, minSleep time.Duration) bool {
	if d <= 0 || d < minSleep {
		return false
	}
	maxConcurrent := int32(max(runtime.GOMAXPROCS(0)*2, 16))
	if activeNanosleeps.Add(1) > maxConcurrent {
		activeNanosleeps.Add(-1)
		if d >= time.Millisecond {
			time.Sleep(d)
			return true
		}
		return false
	}
	defer activeNanosleeps.Add(-1)
	ts := syscall.NsecToTimespec(d.Nanoseconds())
	var rem syscall.Timespec
	for {
		err := syscall.Nanosleep(&ts, &rem)
		if err != syscall.EINTR {
			return true
		}
		ts = rem
	}
}
