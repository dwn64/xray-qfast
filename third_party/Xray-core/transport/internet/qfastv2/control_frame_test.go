package qfastv2

import (
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/quicpsk/quicvarint"
)

func TestControlStreamTLVV2RoundTripAndForwardCompat(t *testing.T) {
	in := clientProfile{
		Priority:       PriorityBandwidth,
		Congestion:     CongestionBrutal,
		DownBps:        25_000_000,
		BrutalLossComp: true,
		FECMode:        FECModeAuto,
		FECMaxOverhead: 45,
		MaxMTU:         1380,
		HintDownBps:    18_000_000,
		HintMinRTT:     85 * time.Millisecond,
		Caps:           defaultV2Caps,
	}
	wire := encodeClientProfile(in)

	// Append two unknown future TLV types (0x3F and 0x77) to verify forward compatibility!
	wire = quicvarint.Append(wire, 0x3F)
	wire = quicvarint.Append(wire, 4)
	wire = append(wire, 0xDE, 0xAD, 0xBE, 0xEF)
	wire = quicvarint.Append(wire, 0x77)
	wire = quicvarint.Append(wire, 0)

	got, err := decodeClientProfile(wire)
	if err != nil {
		t.Fatalf("decodeClientProfile with unknown TLVs failed: %v", err)
	}
	if got != in {
		t.Fatalf("TLV v2 roundtrip mismatch:\ngot:  %+v\nwant: %+v", got, in)
	}

	// Truncated TLV value/header must fail cleanly.
	if _, err := decodeClientProfile(wire[:len(wire)-1]); err == nil {
		t.Fatal("expected error on truncated TLV frame (missing len)")
	}
	if _, err := decodeClientProfile(wire[:len(wire)-5]); err == nil {
		t.Fatal("expected error on truncated TLV value")
	}
}

func TestResumeCacheTTLAndPrefixInvalidation(t *testing.T) {
	rc := newResumeCache()
	t0 := time.Now()
	rc.UpdateUplink("1.2.3.4:443", "192.168.1.0/24", 5_000_000, 90*time.Millisecond, t0)
	rc.UpdateDownlink("1.2.3.4:443", "192.168.1.0/24", 20_000_000, 88*time.Millisecond, t0)

	up, down, rtt, ok := rc.Get("1.2.3.4:443", "192.168.1.0/24", t0.Add(2*time.Minute))
	if !ok || up != 5_000_000 || down != 20_000_000 || rtt != 88*time.Millisecond {
		t.Fatalf("expected warm hit, got up=%d down=%d rtt=%v ok=%v", up, down, rtt, ok)
	}

	// Network switch (WiFi -> 5G prefix change) immediately invalidates cache!
	if _, _, _, ok := rc.Get("1.2.3.4:443", "10.20.30.0/24", t0.Add(2*time.Minute)); ok {
		t.Fatal("expected cache invalidation on local network prefix change")
	}

	// Expired (> resumeCacheTTL) invalidates cache!
	rc.UpdateDownlink("5.6.7.8:443", "192.168.1.0/24", 10_000_000, 60*time.Millisecond, t0)
	if _, _, _, ok := rc.Get("5.6.7.8:443", "192.168.1.0/24", t0.Add(resumeCacheTTL+time.Minute)); ok {
		t.Fatal("expected cache expiry after TTL")
	}
}

func TestServerResumeCacheUserAndIPIsolationAndTTL(t *testing.T) {
	// Nil safety for test-constructed Listener literals.
	var nilCache *serverResumeCache
	if _, _, ok := nilCache.Get("alice", "203.0.113.10", time.Now()); ok {
		t.Fatal("nil serverResumeCache.Get must return false")
	}
	nilCache.Update("alice", "203.0.113.10", 10_000_000, 50*time.Millisecond, time.Now())

	sc := newServerResumeCache()
	t0 := time.Now()
	pcIP := clientIPFingerprint(&net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 51000})
	phoneIP := clientIPFingerprint(&net.UDPAddr{IP: net.ParseIP("198.51.100.88"), Port: 52000})
	mappedPCIP := clientIPFingerprint(&net.UDPAddr{IP: net.ParseIP("::ffff:203.0.113.10"), Port: 53000})
	if pcIP != "203.0.113.10" || mappedPCIP != "203.0.113.10" {
		t.Fatalf("expected exact IPv4 / unmapped IPv4 fingerprint, got %q / %q", pcIP, mappedPCIP)
	}

	// Same user on PC broadband vs Phone 5G must be strictly isolated by IP!
	sc.Update("alice", pcIP, 50_000_000, 80*time.Millisecond, t0)
	sc.Update("alice", phoneIP, 6_000_000, 140*time.Millisecond, t0)

	if bps, rtt, ok := sc.Get("alice", mappedPCIP, t0.Add(5*time.Minute)); !ok || bps != 50_000_000 || rtt != 80*time.Millisecond {
		t.Fatalf("expected PC hit, got bps=%d rtt=%v ok=%v", bps, rtt, ok)
	}
	if bps, rtt, ok := sc.Get("alice", phoneIP, t0.Add(5*time.Minute)); !ok || bps != 6_000_000 || rtt != 140*time.Millisecond {
		t.Fatalf("expected Phone hit, got bps=%d rtt=%v ok=%v", bps, rtt, ok)
	}

	// Different user sharing the same office NAT IP must NOT inherit alice's memory!
	if _, _, ok := sc.Get("bob", pcIP, t0.Add(5*time.Minute)); ok {
		t.Fatal("different user on same IP must not share server resume memory")
	}

	// IPv6 privacy extensions within same /64 share memory; different /64 is isolated.
	v6a := clientIPFingerprint(&net.UDPAddr{IP: net.ParseIP("2001:db8:1:2::1111"), Port: 40000})
	v6b := clientIPFingerprint(&net.UDPAddr{IP: net.ParseIP("2001:db8:1:2::9999"), Port: 40001})
	v6other := clientIPFingerprint(&net.UDPAddr{IP: net.ParseIP("2001:db8:1:3::1111"), Port: 40002})
	if v6a != v6b || v6a == v6other {
		t.Fatalf("unexpected IPv6 /64 fingerprints: a=%q b=%q other=%q", v6a, v6b, v6other)
	}
	sc.Update("alice", v6a, 30_000_000, 70*time.Millisecond, t0)
	if bps, _, ok := sc.Get("alice", v6b, t0.Add(10*time.Minute)); !ok || bps != 30_000_000 {
		t.Fatalf("expected IPv6 same-/64 warm hit, got bps=%d ok=%v", bps, ok)
	}
	if _, _, ok := sc.Get("alice", v6other, t0.Add(10*time.Minute)); ok {
		t.Fatal("different IPv6 /64 must not share server resume memory")
	}

	// Expiry after serverResumeCacheTTL.
	if _, _, ok := sc.Get("alice", pcIP, t0.Add(serverResumeCacheTTL+time.Minute)); ok {
		t.Fatal("expected server resume cache entry to expire after TTL")
	}
}
