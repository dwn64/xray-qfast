package qfastv2

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	resumeCacheTTL        = 15 * time.Minute
	resumeCacheMaxEntries = 64

	serverResumeCacheTTL        = 30 * time.Minute
	serverResumeCacheMaxEntries = 4096
	minResumeRTT                = time.Millisecond
	maxResumeRTT                = 5 * time.Second
)

type resumeEntry struct {
	upSafeBps   uint64
	downSafeBps uint64
	minRTT      time.Duration
	localPrefix string
	updatedAt   time.Time
}

// resumeCache stores pure in-memory Careful Resume bandwidth hints on the client keyed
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
	if safeBps == 0 || minRTT <= 0 || minRTT > maxResumeRTT {
		return
	}
	minRTT = max(minRTT, minResumeRTT)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.evictLocked(now)
	e := c.entries[serverKey]
	if e.localPrefix != "" && localPrefix != "" && e.localPrefix != localPrefix {
		e = resumeEntry{}
	}
	e.upSafeBps = min(safeBps, maxClientDownBps)
	e.minRTT = minRTT
	e.localPrefix = localPrefix
	e.updatedAt = now
	c.entries[serverKey] = e
}

func (c *resumeCache) UpdateDownlink(serverKey, localPrefix string, downBps uint64, minRTT time.Duration, now time.Time) {
	if downBps == 0 || minRTT <= 0 || minRTT > maxResumeRTT {
		return
	}
	minRTT = max(minRTT, minResumeRTT)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.evictLocked(now)
	e := c.entries[serverKey]
	if e.localPrefix != "" && localPrefix != "" && e.localPrefix != localPrefix {
		e = resumeEntry{}
	}
	e.downSafeBps = min(downBps, maxClientDownBps)
	e.minRTT = minRTT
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

type serverResumeKey struct {
	userID   string
	clientIP string
}

type serverResumeEntry struct {
	safeBps   uint64
	minRTT    time.Duration
	updatedAt time.Time
}

// serverResumeCache stores in-memory server-side Careful Resume hints keyed by
// (userID, clientIP) so clients survive restarts / VPN toggles / ephemeral speedtests
// without cross-contaminating different devices sharing the same node credential
// (e.g. a phone on cellular IP vs a desktop on home broadband IP).
type serverResumeCache struct {
	mu      sync.Mutex
	entries map[serverResumeKey]serverResumeEntry
}

func newServerResumeCache() *serverResumeCache {
	return &serverResumeCache{entries: make(map[serverResumeKey]serverResumeEntry, 32)}
}

func (c *serverResumeCache) Get(userID, clientIP string, now time.Time) (safeBps uint64, minRTT time.Duration, ok bool) {
	if c == nil || clientIP == "" {
		return 0, 0, false
	}
	key := serverResumeKey{userID: userID, clientIP: clientIP}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, exists := c.entries[key]
	if !exists {
		return 0, 0, false
	}
	if now.Sub(e.updatedAt) > serverResumeCacheTTL || e.safeBps == 0 || e.minRTT < minResumeRTT || e.minRTT > maxResumeRTT {
		delete(c.entries, key)
		return 0, 0, false
	}
	return e.safeBps, e.minRTT, true
}

func (c *serverResumeCache) Update(userID, clientIP string, safeBps uint64, minRTT time.Duration, now time.Time) {
	if c == nil || clientIP == "" || safeBps == 0 || minRTT <= 0 || minRTT > maxResumeRTT {
		return
	}
	minRTT = max(minRTT, minResumeRTT)
	key := serverResumeKey{userID: userID, clientIP: clientIP}
	clampedBps := min(safeBps, maxClientDownBps)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; !exists && len(c.entries) >= serverResumeCacheMaxEntries {
		c.evictLocked(now)
	}
	c.entries[key] = serverResumeEntry{
		safeBps:   clampedBps,
		minRTT:    minRTT,
		updatedAt: now,
	}
}

func (c *serverResumeCache) evictLocked(now time.Time) {
	var oldestK serverResumeKey
	var oldestT time.Time
	hasOldest := false
	for k, e := range c.entries {
		if now.Sub(e.updatedAt) > serverResumeCacheTTL {
			delete(c.entries, k)
			continue
		}
		if !hasOldest || e.updatedAt.Before(oldestT) {
			oldestK, oldestT, hasOldest = k, e.updatedAt, true
		}
	}
	if len(c.entries) >= serverResumeCacheMaxEntries && hasOldest {
		delete(c.entries, oldestK)
	}
}

// clientIPFingerprint extracts a stable per-endpoint IP identity for server-side
// Careful Resume caching: exact IPv4 (/32) to isolate cellular vs broadband clients,
// and /64 prefix for non-loopback IPv6 (absorbs RFC 4941 privacy address rotation).
func clientIPFingerprint(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	var ip netip.Addr
	if ua, ok := addr.(*net.UDPAddr); ok {
		ip = ua.AddrPort().Addr().Unmap()
	} else if host, _, err := net.SplitHostPort(addr.String()); err == nil {
		if parsed, perr := netip.ParseAddr(host); perr == nil {
			ip = parsed.Unmap()
		}
	}
	if !ip.IsValid() || ip.IsUnspecified() {
		return ""
	}
	if ip.Is4() || ip.IsLoopback() {
		return ip.String()
	}
	return netip.PrefixFrom(ip, 64).Masked().String()
}
