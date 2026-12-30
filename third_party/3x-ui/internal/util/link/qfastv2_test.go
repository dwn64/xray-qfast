package link

import (
	"testing"
)

func TestParseQFastV2Link(t *testing.T) {
	t.Run("minimal default", func(t *testing.T) {
		res, err := ParseLink("qfastv2://my%20pass@example.com:443#Node%20V2")
		if err != nil {
			t.Fatalf("ParseLink: %v", err)
		}
		if res.Outbound["protocol"] != "qfastv2" || res.Outbound["tag"] != "Node V2" {
			t.Fatalf("unexpected outbound header: %#v", res.Outbound)
		}
		settings := res.Outbound["settings"].(map[string]any)
		if settings["address"] != "example.com" || settings["port"] != 443 || settings["psk"] != "my pass" {
			t.Fatalf("unexpected settings: %#v", settings)
		}
		stream := res.Outbound["streamSettings"].(map[string]any)
		if stream["network"] != "qfastv2" || stream["security"] != "none" {
			t.Fatalf("unexpected stream: %#v", stream)
		}
		qs := stream["qfastv2Settings"].(map[string]any)
		if qs["cipher"] != "aegis-128l" || qs["priority"] != "zero-retx" {
			t.Fatalf("unexpected qfastv2Settings: %#v", qs)
		}
	})

	t.Run("full custom parameters", func(t *testing.T) {
		raw := "qfastv2://sec%2Bret@[2001:db8::1]:8443?cipher=aes-128-gcm&priority=bandwidth&cc=brutal&up=50&down=200&loss_comp=1&fec=auto&fec_max=40&max_mtu=1360&rw=0&keepalive=0&idle=60&udp_idle=120&swin=32&cwin=64#FullV2"
		res, err := ParseLink(raw)
		if err != nil {
			t.Fatalf("ParseLink: %v", err)
		}
		settings := res.Outbound["settings"].(map[string]any)
		if settings["address"] != "2001:db8::1" || settings["port"] != 8443 || settings["psk"] != "sec+ret" {
			t.Fatalf("unexpected settings: %#v", settings)
		}
		qs := res.Outbound["streamSettings"].(map[string]any)["qfastv2Settings"].(map[string]any)
		if qs["cipher"] != "aes-128-gcm" || qs["priority"] != "bandwidth" || qs["congestion"] != "brutal" || qs["upMbps"] != uint64(50) || qs["downMbps"] != uint64(200) {
			t.Fatalf("unexpected cc settings: %#v", qs)
		}
		if qs["brutalLossComp"] != true || qs["maxMTU"] != uint64(1360) || qs["replayWindowSec"] != int64(0) || qs["keepAliveSec"] != uint64(0) {
			t.Fatalf("unexpected transport settings: %#v", qs)
		}
		if qs["streamReceiveWindow"] != uint64(32<<20) || qs["connReceiveWindow"] != uint64(64<<20) {
			t.Fatalf("unexpected receive windows: %#v", qs)
		}
		fec := qs["fec"].(map[string]any)
		if fec["mode"] != "auto" || fec["maxOverhead"] != uint64(40) {
			t.Fatalf("unexpected fec settings: %#v", fec)
		}
	})

	t.Run("unencoded colon in psk is preserved", func(t *testing.T) {
		res, err := ParseOutboundImport("qfastv2://user:pass@example.com:443#ColonV2")
		if err != nil {
			t.Fatalf("ParseOutboundImport: %v", err)
		}
		settings := res.Outbound["settings"].(map[string]any)
		if settings["psk"] != "user:pass" || res.Outbound["tag"] != "ColonV2" {
			t.Fatalf("unexpected outbound: %#v", res.Outbound)
		}
	})

	t.Run("strict V1/V2 isolation", func(t *testing.T) {
		v1, err := ParseLink("qfast://p@example.com:443?mtu=1400#V1")
		if err != nil {
			t.Fatalf("ParseLink(v1): %v", err)
		}
		if v1.Outbound["protocol"] != "qfast" {
			t.Fatalf("v1 protocol = %v, want qfast", v1.Outbound["protocol"])
		}

		v2, err := ParseLink("qfastv2://p@example.com:443?max_mtu=1360#V2")
		if err != nil {
			t.Fatalf("ParseLink(v2): %v", err)
		}
		if v2.Outbound["protocol"] != "qfastv2" {
			t.Fatalf("v2 protocol = %v, want qfastv2", v2.Outbound["protocol"])
		}
		if v1.Identity == v2.Identity {
			t.Fatalf("v1 and v2 identities must be distinct")
		}
	})

	t.Run("strips brutalLossComp when cc != brutal and fec_max when fec == off", func(t *testing.T) {
		for _, raw := range []string{
			"qfastv2://p@example.com:443?loss_comp=1&fec=off&fec_max=30#AutoOff",
			"qfastv2://p@example.com:443?cc=auto&loss_comp=true&fec=off&fec_max=40#AutoExplicitOff",
			"qfastv2://p@example.com:443?cc=reno&loss_comp=1&fec=off&fec_max=25#RenoOff",
		} {
			res, err := ParseLink(raw)
			if err != nil {
				t.Fatalf("ParseLink(%q): %v", raw, err)
			}
			qs := res.Outbound["streamSettings"].(map[string]any)["qfastv2Settings"].(map[string]any)
			if _, ok := qs["brutalLossComp"]; ok {
				t.Fatalf("%q: brutalLossComp must be omitted when cc != brutal, got %#v", raw, qs)
			}
			fec := qs["fec"].(map[string]any)
			if fec["mode"] != "off" {
				t.Fatalf("%q: expected fec.mode=off, got %#v", raw, fec)
			}
			if _, ok := fec["maxOverhead"]; ok {
				t.Fatalf("%q: fec.maxOverhead must be omitted when fec=off, got %#v", raw, fec)
			}
		}
	})

	t.Run("rejects invalid and legacy V1 parameters on qfastv2", func(t *testing.T) {
		badLinks := []string{
			"qfastv2://example.com:443#NoPSK",
			"qfastv2://p@example.com:443?mtu=1400",
			"qfastv2://p@example.com:443?bbr=aggressive",
			"qfastv2://p@example.com:443?fec_profile=balanced",
			"qfastv2://p@example.com:443?flush=6",
			"qfastv2://p@example.com:443?small=192",
			"qfastv2://p@example.com:443?dup=0",
			"qfastv2://p@example.com:443?fec=8:2",
			"qfastv2://p@example.com:443?cc=bbr",
			"qfastv2://p@example.com:443?cc=auto-bandwidth",
			"qfastv2://p@example.com:443?max_mtu=1199",
			"qfastv2://p@example.com:443?max_mtu=1453",
			"qfastv2://p@example.com:443?fec_max=101",
			"qfastv2://p@example.com:443?cipher=rc4",
		}
		for _, raw := range badLinks {
			if _, err := ParseLink(raw); err == nil {
				t.Fatalf("expected error for invalid qfastv2 link %q", raw)
			}
		}
	})
}
