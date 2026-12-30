package qfastv2

import (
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

	// Expired (>5m TTL) invalidates cache!
	rc.UpdateDownlink("5.6.7.8:443", "192.168.1.0/24", 10_000_000, 60*time.Millisecond, t0)
	if _, _, _, ok := rc.Get("5.6.7.8:443", "192.168.1.0/24", t0.Add(6*time.Minute)); ok {
		t.Fatal("expected cache expiry after 5m TTL")
	}
}
