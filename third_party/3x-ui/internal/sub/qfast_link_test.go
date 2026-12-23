package sub

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestBuildQFastURI(t *testing.T) {
	cases := []struct {
		name   string
		psk    string
		host   string
		port   int
		qs     map[string]any
		remark string
		want   string
	}{
		{
			name:   "concise default omits default params",
			psk:    "my pass",
			host:   "example.com",
			port:   443,
			qs:     map[string]any{"cipher": "aegis-128l", "priority": "zero-retx", "mtu": float64(0)},
			remark: "HK QFast",
			want:   "qfast://my%20pass@example.com:443#HK%20QFast",
		},
		{
			name:   "bandwidth preset omits redundant cc and fec",
			psk:    "secret+key/1=",
			host:   "2001:db8::1",
			port:   8443,
			qs:     map[string]any{"cipher": "aegis-128l", "priority": "bandwidth"},
			remark: "BW",
			want:   "qfast://secret%2Bkey%2F1%3D@[2001:db8::1]:8443?priority=bandwidth#BW",
		},
		{
			name: "full custom brutal + auto extreme fec + timeouts + windows",
			psk:  "p1",
			host: "node.example.com",
			port: 443,
			qs: map[string]any{
				"cipher":              "aes-128-gcm",
				"congestion":          "brutal",
				"upMbps":              float64(50),
				"downMbps":            float64(200),
				"brutalLossComp":      true,
				"mtu":                 float64(1180),
				"replayWindowSec":     float64(120),
				"keepAliveSec":        float64(0),
				"idleTimeoutSec":      float64(60),
				"udpIdleTimeoutSec":   float64(120),
				"streamReceiveWindow": float64(32 * 1024 * 1024),
				"connReceiveWindow":   float64(64 * 1024 * 1024),
				"fec": map[string]any{
					"mode":           "auto",
					"profile":        "extreme",
					"maxOverhead":    float64(40),
					"flushMs":        float64(6),
					"smallThreshold": float64(192),
					"firstPktDup":    false,
				},
			},
			remark: "Custom",
			want:   "qfast://p1@node.example.com:443?cipher=aes-128-gcm&cc=brutal&up=50&down=200&loss_comp=1&fec=auto&fec_profile=extreme&fec_max=40&flush=6&small=192&dup=0&mtu=1180&rw=120&keepalive=0&idle=60&udp_idle=120&swin=32&cwin=64#Custom",
		},
		{
			name: "bbr conservative + fixed fec 8:2 + disabled replay window",
			psk:  "k2",
			host: "198.51.100.10",
			port: 9000,
			qs: map[string]any{
				"cipher":          "chacha20-poly1305",
				"congestion":      "bbr",
				"bbrProfile":      "conservative",
				"replayWindowSec": float64(0),
				"fec": map[string]any{
					"mode":         "fixed",
					"dataShards":   float64(8),
					"parityShards": float64(2),
				},
			},
			remark: "Fixed",
			want:   "qfast://k2@198.51.100.10:9000?cipher=chacha20-poly1305&cc=bbr&bbr=conservative&fec=8:2&rw=0#Fixed",
		},
		{
			name: "fec off",
			psk:  "k3",
			host: "198.51.100.10",
			port: 443,
			qs: map[string]any{
				"fec": map[string]any{"mode": "off"},
			},
			want: "qfast://k3@198.51.100.10:443?fec=off",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := BuildQFastURI(tc.psk, tc.host, tc.port, tc.qs, tc.remark)
			if got != tc.want {
				t.Fatalf("BuildQFastURI() =\n  %s\nwant:\n  %s", got, tc.want)
			}
		})
	}
}

func TestQFastInboundLinksAndSubscription(t *testing.T) {
	initSubDB(t)
	db := database.GetDB()

	seedSubProtocolInbound(t, "alice-sub", "alice@example.test", 1443, 1, `{"network":"tcp","security":"none"}`, model.VLESS)

	qfastPublic := &model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "203.0.113.5",
		Port:           8443,
		Protocol:       model.QFast,
		Remark:         "QFast-Edge",
		Tag:            "in-8443-udp",
		SubSortIndex:   2,
		ExcludeFromSub: false,
		Settings:       `{"psk":"top-secret-psk"}`,
		StreamSettings: `{"network":"qfast","security":"none","qfastSettings":{"cipher":"aegis-128l","priority":"bandwidth","mtu":1400}}`,
	}
	if err := db.Create(qfastPublic).Error; err != nil {
		t.Fatalf("create public qfast inbound: %v", err)
	}

	qfastExcluded := &model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "203.0.113.5",
		Port:           8444,
		Protocol:       model.QFast,
		Remark:         "QFast-Private",
		Tag:            "in-8444-udp",
		SubSortIndex:   3,
		ExcludeFromSub: true,
		Settings:       `{"psk":"private-psk"}`,
		StreamSettings: `{"network":"qfast","security":"none","qfastSettings":{"cipher":"aegis-128l"}}`,
	}
	if err := db.Create(qfastExcluded).Error; err != nil {
		t.Fatalf("create excluded qfast inbound: %v", err)
	}

	// Single-PSK inbound export works without any clients in settings or DB.
	provider := NewLinkProvider()
	directLinks := provider.LinksForInbounds("panel.example.com", []*model.Inbound{qfastPublic})
	const wantDirect = "qfast://top-secret-psk@203.0.113.5:8443?priority=bandwidth&mtu=1400#QFast-Edge"
	if len(directLinks) != 1 || directLinks[0] != wantDirect {
		t.Fatalf("LinksForInbounds(qfast) = %v, want [%s]", directLinks, wantDirect)
	}

	// Valid subscriber receives the enabled non-excluded QFast inbound, not the excluded one.
	svc := NewSubService("")
	subs, _, _, _, err := svc.GetSubs("alice-sub", "panel.example.com")
	if err != nil {
		t.Fatalf("GetSubs: %v", err)
	}
	joined := strings.Join(subs, "\n")
	if !strings.Contains(joined, wantDirect) {
		t.Fatalf("GetSubs missing qfast URI %q; got:\n%s", wantDirect, joined)
	}
	if strings.Contains(joined, "private-psk") {
		t.Fatalf("GetSubs leaked excluded qfast inbound:\n%s", joined)
	}

	// Unknown subId must not leak QFast PSK.
	unknownSubs, _, _, _, err := svc.GetSubs("nonexistent-sub", "panel.example.com")
	if err != nil {
		t.Fatalf("GetSubs(unknown): %v", err)
	}
	if len(unknownSubs) != 0 {
		t.Fatalf("GetSubs(unknown) returned %v, want empty", unknownSubs)
	}

	// JSON subscription includes a clean Xray-core QFast client outbound.
	jsonSvc := NewSubJsonService("", "", "", "", svc)
	body, _, err := jsonSvc.GetJson("alice-sub", "panel.example.com", true)
	if err != nil {
		t.Fatalf("GetJson: %v", err)
	}
	var configs []map[string]any
	if err := json.Unmarshal([]byte(body), &configs); err != nil {
		t.Fatalf("unmarshal GetJson array: %v", err)
	}
	foundQFast := false
	for _, cfg := range configs {
		outbounds, _ := cfg["outbounds"].([]any)
		if len(outbounds) == 0 {
			continue
		}
		ob, _ := outbounds[0].(map[string]any)
		if ob["protocol"] != "qfast" {
			continue
		}
		foundQFast = true
		settings, _ := ob["settings"].(map[string]any)
		if settings["address"] != "203.0.113.5" || settings["port"] != float64(8443) || settings["psk"] != "top-secret-psk" {
			t.Fatalf("unexpected qfast outbound settings: %#v", settings)
		}
		stream, _ := ob["streamSettings"].(map[string]any)
		if stream["network"] != "qfast" || stream["security"] != "none" {
			t.Fatalf("unexpected qfast outbound streamSettings: %#v", stream)
		}
		qs, _ := stream["qfastSettings"].(map[string]any)
		if qs["priority"] != "bandwidth" || qs["mtu"] != float64(1400) {
			t.Fatalf("unexpected qfastSettings: %#v", qs)
		}
	}
	if !foundQFast {
		t.Fatalf("GetJson did not include a qfast outbound; body=%s", body)
	}
}

func TestQFastMultiUserPerClientSubscriptionAndIsolation(t *testing.T) {
	initSubDB(t)
	db := database.GetDB()

	// Create an unrelated VLESS subscriber "carol-sub" who is NOT attached to the multi-user QFast inbound.
	seedSubProtocolInbound(t, "carol-sub", "carol@example.test", 1444, 1, `{"network":"tcp","security":"none"}`, model.VLESS)

	// Create a multi-user QFast inbound with two distinct clients: alice and bob.
	qfastMulti := &model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "203.0.113.9",
		Port:           9443,
		Protocol:       model.QFast,
		Remark:         "QFast-Multi",
		Tag:            "in-9443-udp",
		SubSortIndex:   2,
		ExcludeFromSub: false,
		Settings:       `{"clients":[{"email":"alice@qf","password":"alice-only-psk","subId":"alice-sub","enable":true},{"email":"bob@qf","password":"bob-only-psk","subId":"bob-sub","enable":true}]}`,
		StreamSettings: `{"network":"qfast","security":"none","qfastSettings":{"cipher":"aegis-128l","mtu":1360}}`,
	}
	if err := db.Create(qfastMulti).Error; err != nil {
		t.Fatalf("create multi qfast inbound: %v", err)
	}
	for _, rec := range []*model.ClientRecord{
		{Email: "alice@qf", Password: "alice-only-psk", SubID: "alice-sub", Enable: true},
		{Email: "bob@qf", Password: "bob-only-psk", SubID: "bob-sub", Enable: true},
	} {
		if err := db.Create(rec).Error; err != nil {
			t.Fatalf("create client %s: %v", rec.Email, err)
		}
		if err := db.Create(&model.ClientInbound{ClientId: rec.Id, InboundId: qfastMulti.Id}).Error; err != nil {
			t.Fatalf("link client %s: %v", rec.Email, err)
		}
	}

	// 1. Alice gets ONLY her own PSK, never Bob's.
	svc := NewSubService("")
	aliceSubs, _, _, _, err := svc.GetSubs("alice-sub", "panel.example.com")
	if err != nil {
		t.Fatalf("GetSubs(alice): %v", err)
	}
	aliceJoined := strings.Join(aliceSubs, "\n")
	if !strings.Contains(aliceJoined, "qfast://alice-only-psk@203.0.113.9:9443?mtu=1360#") {
		t.Fatalf("alice missing her qfast link; got:\n%s", aliceJoined)
	}
	if strings.Contains(aliceJoined, "bob-only-psk") {
		t.Fatalf("alice leaked bob's qfast PSK:\n%s", aliceJoined)
	}

	// 2. Unattached subscriber Carol MUST NOT receive the multi-user QFast inbound!
	carolSubs, _, _, _, err := svc.GetSubs("carol-sub", "panel.example.com")
	if err != nil {
		t.Fatalf("GetSubs(carol): %v", err)
	}
	carolJoined := strings.Join(carolSubs, "\n")
	if strings.Contains(carolJoined, "qfast://") {
		t.Fatalf("unattached subscriber carol leaked multi-user qfast link:\n%s", carolJoined)
	}

	// 3. Export all inbound links emits both clients with their individual PSKs.
	provider := NewLinkProvider()
	allLinks := strings.Join(provider.LinksForInbounds("panel.example.com", []*model.Inbound{qfastMulti}), "\n")
	if !strings.Contains(allLinks, "qfast://alice-only-psk@203.0.113.9:9443?mtu=1360#") ||
		!strings.Contains(allLinks, "qfast://bob-only-psk@203.0.113.9:9443?mtu=1360#") {
		t.Fatalf("LinksForInbounds missing per-client qfast links:\n%s", allLinks)
	}

	// 4. JSON subscription for Alice emits her own PSK (not Bob's) and Carol gets no QFast outbound.
	jsonSvc := NewSubJsonService("", "", "", "", svc)
	aliceBody, _, err := jsonSvc.GetJson("alice-sub", "panel.example.com", true)
	if err != nil {
		t.Fatalf("GetJson(alice): %v", err)
	}
	if !strings.Contains(aliceBody, `"psk": "alice-only-psk"`) || strings.Contains(aliceBody, `"bob-only-psk"`) {
		t.Fatalf("unexpected GetJson(alice) body:\n%s", aliceBody)
	}
	carolBody, _, err := jsonSvc.GetJson("carol-sub", "panel.example.com", true)
	if err != nil {
		t.Fatalf("GetJson(carol): %v", err)
	}
	if strings.Contains(carolBody, `"protocol": "qfast"`) {
		t.Fatalf("GetJson(carol) leaked multi-user qfast outbound:\n%s", carolBody)
	}
}
