package link

import (
	"testing"
)

func TestParseQFastLink(t *testing.T) {
	t.Run("minimal default", func(t *testing.T) {
		res, err := ParseLink("qfast://my%20pass@example.com:443#Node%20A")
		if err != nil {
			t.Fatalf("ParseLink: %v", err)
		}
		if res.Outbound["protocol"] != "qfast" || res.Outbound["tag"] != "Node A" {
			t.Fatalf("unexpected outbound header: %#v", res.Outbound)
		}
		settings := res.Outbound["settings"].(map[string]any)
		if settings["address"] != "example.com" || settings["port"] != 443 || settings["psk"] != "my pass" {
			t.Fatalf("unexpected settings: %#v", settings)
		}
		stream := res.Outbound["streamSettings"].(map[string]any)
		if stream["network"] != "qfast" || stream["security"] != "none" {
			t.Fatalf("unexpected stream: %#v", stream)
		}
		qs := stream["qfastSettings"].(map[string]any)
		if qs["cipher"] != "aegis-128l" || qs["priority"] != "zero-retx" {
			t.Fatalf("unexpected qfastSettings: %#v", qs)
		}
	})

	t.Run("full custom parameters", func(t *testing.T) {
		raw := "qfast://sec%2Bret@[2001:db8::1]:8443?cipher=aes-128-gcm&cc=brutal&up=50&down=200&loss_comp=1&fec=8:2&fec_max=40&flush=6&small=192&dup=0&mtu=1400&rw=0&keepalive=0&idle=60&udp_idle=120&swin=32&cwin=64#Full"
		res, err := ParseLink(raw)
		if err != nil {
			t.Fatalf("ParseLink: %v", err)
		}
		settings := res.Outbound["settings"].(map[string]any)
		if settings["address"] != "2001:db8::1" || settings["port"] != 8443 || settings["psk"] != "sec+ret" {
			t.Fatalf("unexpected settings: %#v", settings)
		}
		qs := res.Outbound["streamSettings"].(map[string]any)["qfastSettings"].(map[string]any)
		if qs["cipher"] != "aes-128-gcm" || qs["congestion"] != "brutal" || qs["upMbps"] != uint64(50) || qs["downMbps"] != uint64(200) {
			t.Fatalf("unexpected cc settings: %#v", qs)
		}
		if qs["brutalLossComp"] != true || qs["mtu"] != uint64(1400) || qs["replayWindowSec"] != int64(0) || qs["keepAliveSec"] != uint64(0) {
			t.Fatalf("unexpected transport settings: %#v", qs)
		}
		if qs["streamReceiveWindow"] != uint64(32<<20) || qs["connReceiveWindow"] != uint64(64<<20) {
			t.Fatalf("unexpected receive windows: %#v", qs)
		}
		fec := qs["fec"].(map[string]any)
		if fec["mode"] != "fixed" || fec["dataShards"] != uint64(8) || fec["parityShards"] != uint64(2) || fec["firstPktDup"] != false {
			t.Fatalf("unexpected fec settings: %#v", fec)
		}
	})

	t.Run("unencoded colon in psk is preserved", func(t *testing.T) {
		res, err := ParseOutboundImport("qfast://user:pass@example.com:443#Colon")
		if err != nil {
			t.Fatalf("ParseOutboundImport: %v", err)
		}
		settings := res.Outbound["settings"].(map[string]any)
		if settings["psk"] != "user:pass" || res.Outbound["tag"] != "Colon" {
			t.Fatalf("unexpected outbound: %#v", res.Outbound)
		}
	})

	t.Run("missing psk fails", func(t *testing.T) {
		if _, err := ParseLink("qfast://example.com:443#NoPSK"); err == nil {
			t.Fatal("expected error for qfast link without psk")
		}
	})
}
