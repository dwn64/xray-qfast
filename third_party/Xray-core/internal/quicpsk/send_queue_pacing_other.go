//go:build !linux

package quic

import "time"

func sleepPrecise(d, _ time.Duration) bool {
	if d >= time.Millisecond {
		time.Sleep(d)
		return true
	}
	return false
}
