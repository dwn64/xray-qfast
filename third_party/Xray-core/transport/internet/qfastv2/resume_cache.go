package qfastv2

import (
	"net"
	"sync"
	"time"
)

const (
	resumeCacheTTL        = 5 * time.Minute
	resumeCacheMaxEntries = 64
)

type resumeEntry struct {
	upSafeBps   uint64
	downSafeBps uint64
	minRTT      time.Duration
	localPrefix string
	updatedAt   time.Time
}

// resumeCache stores pure in-memory, 5-minute TTL Careful Resume bandwidth hints keyed
// by server endpoint. Never persisted to disk and automatically invalidated whenever the
// client's local network prefix changes (e.g. WiFi <-> 5G handoff).
type resumeCache struct {
	mu      sync.Mutex
	entries map[string]resumeEntry
}

func newResumeCache() *resumeCache {
	return &resumeCache{entries: make(map[string]resumeEntry, 8)}
}

func (c *resumeCache) Get(serverKey, localPrefix string, now time.Time) (upBps, downBps uint64, minRTT time.Duration, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, exists := c.entries[serverKey]
	if !exists {
		return 0, 0, 0, false
	}
	if now.Sub(e.updatedAt) > resumeCacheTTL || (localPrefix != "" && e.localPrefix != "" && e.localPrefix != localPrefix) {
		delete(c.entries, serverKey)
		return 0, 0, 0, false
	}
	return e.upSafeBps, e.downSafeBps, e.minRTT, true
}

func (c *resumeCache) UpdateUplink(serverKey, localPrefix string, safeBps uint64, minRTT time.Duration, now time.Time) {
	if safeBps == 0 || minRTT <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.evictLocked(now)
	e := c.entries[serverKey]
	if e.localPrefix != "" && localPrefix != "" && e.localPrefix != localPrefix {
		e = resumeEntry{}
	}
	e.upSafeBps = safeBps
	e.minRTT = minRTT
	e.localPrefix = localPrefix
	e.updatedAt = now
	c.entries[serverKey] = e
}

func (c *resumeCache) UpdateDownlink(serverKey, localPrefix string, downBps uint64, minRTT time.Duration, now time.Time) {
	if downBps == 0 || minRTT <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.evictLocked(now)
	e := c.entries[serverKey]
	if e.localPrefix != "" && localPrefix != "" && e.localPrefix != localPrefix {
		e = resumeEntry{}
	}
	e.downSafeBps = downBps
	if minRTT > 0 {
		e.minRTT = minRTT
	}
	e.localPrefix = localPrefix
	e.updatedAt = now
	c.entries[serverKey] = e
}

func (c *resumeCache) evictLocked(now time.Time) {
	if len(c.entries) < resumeCacheMaxEntries {
		return
	}
	var oldestK string
	var oldestT time.Time
	for k, e := range c.entries {
		if now.Sub(e.updatedAt) > resumeCacheTTL {
			delete(c.entries, k)
			continue
		}
		if oldestK == "" || e.updatedAt.Before(oldestT) {
			oldestK, oldestT = k, e.updatedAt
		}
	}
	if len(c.entries) >= resumeCacheMaxEntries && oldestK != "" {
		delete(c.entries, oldestK)
	}
}

func localAddrPrefix(addr net.Addr) string {
	return netPrefixFingerprint(addr)
}
