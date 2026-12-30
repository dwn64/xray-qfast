package sub

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestBuildQFastV2URI(t *testing.T) {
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
			qs:     map[string]any{"cipher": "aegis-128l", "priority": "zero-retx", "maxMTU": float64(1452), "congestion": "auto", "fec": map[string]any{"mode": "auto"}},
			remark: "HK QFAST V2",
			want:   "qfastv2://my%20pass@example.com:443#HK%20QFAST%20V2",
		},
		{
			name:   "bandwidth preset omits default cc and fec",
			psk:    "secret+key/1=",
			host:   "2001:db8::1",
			port:   8443,
			qs:     map[string]any{"cipher": "aegis-128l", "priority": "bandwidth"},
			remark: "BW",
			want:   "qfastv2://secret%2Bkey%2F1%3D@[2001:db8::1]:8443?priority=bandwidth#BW",
		},
		{
			name: "full custom brutal + fec maxOverhead + maxMTU + timeouts + windows",
			psk:  "p1",
			host: "node.example.com",
			port: 443,
			qs: map[string]any{
				"cipher":              "aes-128-gcm",
				"priority":            "bandwidth",
				"congestion":          "brutal",
				"upMbps":              float64(50),
				"downMbps":            float64(200),
				"brutalLossComp":      true,
				"maxMTU":              float64(1360),
				"replayWindowSec":     float64(120),
				"keepAliveSec":        float64(0),
				"idleTimeoutSec":      float64(60),
				"udpIdleTimeoutSec":   float64(120),
				"streamReceiveWindow": float64(32 * 1024 * 1024),
				"connReceiveWindow":   float64(64 * 1024 * 1024),
				"fec": map[string]any{
					"mode":        "auto",
					"maxOverhead": float64(40),
				},
			},
			remark: "Custom",
			want:   "qfastv2://p1@node.example.com:443?cipher=aes-128-gcm&priority=bandwidth&cc=brutal&up=50&down=200&loss_comp=1&fec_max=40&max_mtu=1360&rw=120&keepalive=0&idle=60&udp_idle=120&swin=32&cwin=64#Custom",
		},
		{
			name: "reno congestion + disabled replay window + min maxMTU",
			psk:  "k2",
			host: "198.51.100.10",
			port: 9000,
			qs: map[string]any{
				"cipher":          "chacha20-poly1305",
				"congestion":      "reno",
				"maxMTU":          float64(1200),
				"replayWindowSec": float64(0),
			},
			remark: "Reno",
			want:   "qfastv2://k2@198.51.100.10:9000?cipher=chacha20-poly1305&cc=reno&max_mtu=1200&rw=0#Reno",
		},
		{
			name: "fec off",
			psk:  "k3",
			host: "198.51.100.10",
			port: 443,
			qs: map[string]any{
				"fec": map[string]any{"mode": "off"},
			},
			want: "qfastv2://k3@198.51.100.10:443?fec=off",
		},
		{
			name: "brutalLossComp omitted when congestion is not brutal",
			psk:  "k4",
			host: "198.51.100.10",
			port: 443,
			qs: map[string]any{
				"congestion":     "auto",
				"brutalLossComp": true,
			},
			want: "qfastv2://k4@198.51.100.10:443",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := BuildQFastV2URI(tc.psk, tc.host, tc.port, tc.qs, tc.remark)
			if got != tc.want {
				t.Fatalf("BuildQFastV2URI() =\n  %s\nwant:\n  %s", got, tc.want)
			}
		})
	}
}

func TestQFastV2InboundLinksAndCoexistenceWithV1(t *testing.T) {
	initSubDB(t)
	db := database.GetDB()

	seedSubProtocolInbound(t, "alice-sub", "alice@example.test", 1443, 1, `{"network":"tcp","security":"none"}`, model.VLESS)

	qfastV1Public := &model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "203.0.113.5",
		Port:           8442,
		Protocol:       model.QFast,
		Remark:         "QFast-V1",
		Tag:            "in-8442-udp",
		SubSortIndex:   2,
		ExcludeFromSub: false,
		Settings:       `{"psk":"v1-secret-psk"}`,
		StreamSettings: `{"network":"qfast","security":"none","qfastSettings":{"cipher":"aegis-128l","priority":"bandwidth","mtu":1400}}`,
	}
	if err := db.Create(qfastV1Public).Error; err != nil {
		t.Fatalf("create public qfast v1 inbound: %v", err)
	}

	qfastV2Public := &model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "203.0.113.5",
		Port:           8443,
		Protocol:       model.QFastV2,
		Remark:         "QFast-V2",
		Tag:            "in-8443-udp",
		SubSortIndex:   3,
		ExcludeFromSub: false,
		Settings:       `{"psk":"v2-secret-psk"}`,
		StreamSettings: `{"network":"qfastv2","security":"none","qfastv2Settings":{"cipher":"aegis-128l","priority":"bandwidth","maxMTU":1360}}`,
	}
	if err := db.Create(qfastV2Public).Error; err != nil {
		t.Fatalf("create public qfastv2 inbound: %v", err)
	}

	qfastV2Excluded := &model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "203.0.113.5",
		Port:           8444,
		Protocol:       model.QFastV2,
		Remark:         "QFastV2-Private",
		Tag:            "in-8444-udp",
		SubSortIndex:   4,
		ExcludeFromSub: true,
		Settings:       `{"psk":"private-v2-psk"}`,
		StreamSettings: `{"network":"qfastv2","security":"none","qfastv2Settings":{"cipher":"aegis-128l"}}`,
	}
	if err := db.Create(qfastV2Excluded).Error; err != nil {
		t.Fatalf("create excluded qfastv2 inbound: %v", err)
	}

	provider := NewLinkProvider()
	const wantV1 = "qfast://v1-secret-psk@203.0.113.5:8442?priority=bandwidth&mtu=1400#QFast-V1"
	const wantV2 = "qfastv2://v2-secret-psk@203.0.113.5:8443?priority=bandwidth&max_mtu=1360#QFast-V2"
	directLinks := provider.LinksForInbounds("panel.example.com", []*model.Inbound{qfastV1Public, qfastV2Public})
	if len(directLinks) != 2 || directLinks[0] != wantV1 || directLinks[1] != wantV2 {
		t.Fatalf("LinksForInbounds(v1+v2) = %v, want [%s, %s]", directLinks, wantV1, wantV2)
	}

	svc := NewSubService("")
	subs, _, _, _, err := svc.GetSubs("alice-sub", "panel.example.com")
	if err != nil {
		t.Fatalf("GetSubs: %v", err)
	}
	joined := strings.Join(subs, "\n")
	if !strings.Contains(joined, wantV1) {
		t.Fatalf("GetSubs missing qfast V1 URI %q; got:\n%s", wantV1, joined)
	}
	if !strings.Contains(joined, wantV2) {
		t.Fatalf("GetSubs missing qfastv2 V2 URI %q; got:\n%s", wantV2, joined)
	}
	if strings.Contains(joined, "private-v2-psk") {
		t.Fatalf("GetSubs leaked excluded qfastv2 inbound:\n%s", joined)
	}

	// JSON subscription includes BOTH clean qfast (V1) and qfastv2 (V2) client outbounds.
	jsonSvc := NewSubJsonService("", "", "", "", svc)
	body, _, err := jsonSvc.GetJson("alice-sub", "panel.example.com", true)
	if err != nil {
		t.Fatalf("GetJson: %v", err)
	}
	var configs []map[string]any
	if err := json.Unmarshal([]byte(body), &configs); err != nil {
		t.Fatalf("unmarshal GetJson array: %v", err)
	}
	foundV1, foundV2 := false, false
	for _, cfg := range configs {
		outbounds, _ := cfg["outbounds"].([]any)
		if len(outbounds) == 0 {
			continue
		}
		ob, _ := outbounds[0].(map[string]any)
		switch ob["protocol"] {
		case "qfast":
			foundV1 = true
			stream, _ := ob["streamSettings"].(map[string]any)
			if stream["network"] != "qfast" || stream["qfastSettings"] == nil {
				t.Fatalf("unexpected v1 streamSettings: %#v", stream)
			}
		case "qfastv2":
			foundV2 = true
			settings, _ := ob["settings"].(map[string]any)
			if settings["address"] != "203.0.113.5" || settings["port"] != float64(8443) || settings["psk"] != "v2-secret-psk" {
				t.Fatalf("unexpected qfastv2 outbound settings: %#v", settings)
			}
			stream, _ := ob["streamSettings"].(map[string]any)
			if stream["network"] != "qfastv2" || stream["security"] != "none" {
				t.Fatalf("unexpected qfastv2 outbound streamSettings: %#v", stream)
			}
			qs, _ := stream["qfastv2Settings"].(map[string]any)
			if qs["priority"] != "bandwidth" || qs["maxMTU"] != float64(1360) {
				t.Fatalf("unexpected qfastv2Settings: %#v", qs)
			}
		}
	}
	if !foundV1 || !foundV2 {
		t.Fatalf("GetJson missing expected outbounds (foundV1=%v foundV2=%v); body=%s", foundV1, foundV2, body)
	}
}

func TestQFastV2MultiUserPerClientSubscriptionAndIsolation(t *testing.T) {
	initSubDB(t)
	db := database.GetDB()

	seedSubProtocolInbound(t, "carol-sub", "carol@example.test", 1444, 1, `{"network":"tcp","security":"none"}`, model.VLESS)

	qfastV2Multi := &model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "203.0.113.9",
		Port:           9443,
		Protocol:       model.QFastV2,
		Remark:         "QFastV2-Multi",
		Tag:            "in-9443-udp",
		SubSortIndex:   2,
		ExcludeFromSub: false,
		Settings:       `{"clients":[{"email":"alice@qf2","password":"alice-v2-psk","subId":"alice-sub","enable":true},{"email":"bob@qf2","password":"bob-v2-psk","subId":"bob-sub","enable":true}]}`,
		StreamSettings: `{"network":"qfastv2","security":"none","qfastv2Settings":{"cipher":"aegis-128l","maxMTU":1360}}`,
	}
	if err := db.Create(qfastV2Multi).Error; err != nil {
		t.Fatalf("create multi qfastv2 inbound: %v", err)
	}
	for _, rec := range []*model.ClientRecord{
		{Email: "alice@qf2", Password: "alice-v2-psk", SubID: "alice-sub", Enable: true},
		{Email: "bob@qf2", Password: "bob-v2-psk", SubID: "bob-sub", Enable: true},
	} {
		if err := db.Create(rec).Error; err != nil {
			t.Fatalf("create client %s: %v", rec.Email, err)
		}
		if err := db.Create(&model.ClientInbound{ClientId: rec.Id, InboundId: qfastV2Multi.Id}).Error; err != nil {
			t.Fatalf("link client %s: %v", rec.Email, err)
		}
	}

	svc := NewSubService("")
	aliceSubs, _, _, _, err := svc.GetSubs("alice-sub", "panel.example.com")
	if err != nil {
		t.Fatalf("GetSubs(alice): %v", err)
	}
	aliceJoined := strings.Join(aliceSubs, "\n")
	if !strings.Contains(aliceJoined, "qfastv2://alice-v2-psk@203.0.113.9:9443?max_mtu=1360#") {
		t.Fatalf("alice missing her qfastv2 link; got:\n%s", aliceJoined)
	}
	if strings.Contains(aliceJoined, "bob-v2-psk") {
		t.Fatalf("alice leaked bob's qfastv2 PSK:\n%s", aliceJoined)
	}

	carolSubs, _, _, _, err := svc.GetSubs("carol-sub", "panel.example.com")
	if err != nil {
		t.Fatalf("GetSubs(carol): %v", err)
	}
	if strings.Contains(strings.Join(carolSubs, "\n"), "qfastv2://") {
		t.Fatalf("unattached subscriber carol leaked multi-user qfastv2 link")
	}

	provider := NewLinkProvider()
	allLinks := strings.Join(provider.LinksForInbounds("panel.example.com", []*model.Inbound{qfastV2Multi}), "\n")
	if !strings.Contains(allLinks, "qfastv2://alice-v2-psk@203.0.113.9:9443?max_mtu=1360#") ||
		!strings.Contains(allLinks, "qfastv2://bob-v2-psk@203.0.113.9:9443?max_mtu=1360#") {
		t.Fatalf("LinksForInbounds missing per-client qfastv2 links:\n%s", allLinks)
	}

	jsonSvc := NewSubJsonService("", "", "", "", svc)
	aliceBody, _, err := jsonSvc.GetJson("alice-sub", "panel.example.com", true)
	if err != nil {
		t.Fatalf("GetJson(alice): %v", err)
	}
	if !strings.Contains(aliceBody, `"psk": "alice-v2-psk"`) || strings.Contains(aliceBody, `"bob-v2-psk"`) {
		t.Fatalf("unexpected GetJson(alice) body:\n%s", aliceBody)
	}
	carolBody, _, err := jsonSvc.GetJson("carol-sub", "panel.example.com", true)
	if err != nil {
		t.Fatalf("GetJson(carol): %v", err)
	}
	if strings.Contains(carolBody, `"protocol": "qfastv2"`) {
		t.Fatalf("GetJson(carol) leaked multi-user qfastv2 outbound:\n%s", carolBody)
	}
}

func TestGenQFastV2NormalizesBrutalLossCompAndFECOff(t *testing.T) {
	subSvc := NewSubService("")
	jsonSvc := NewSubJsonService("", "", "", "", subSvc)

	inbound := &model.Inbound{
		Listen:   "203.0.113.10",
		Port:     443,
		Protocol: model.QFastV2,
		Settings: `{"psk":"secret"}`,
	}
	client := model.Client{Password: "secret", Email: "u@test"}

	// Case 1: congestion != brutal + fec.mode == off -> strips brutalLossComp and fec.maxOverhead.
	rawOff := jsonSvc.genQFastV2(subSvc.ForRequest("example.com"), inbound, map[string]any{
		"qfastv2Settings": map[string]any{
			"cipher":         "aegis-128l",
			"congestion":     "reno",
			"brutalLossComp": true,
			"maxMTU":         float64(0),
			"fec": map[string]any{
				"mode":        "off",
				"maxOverhead": float64(40),
			},
		},
	}, client)
	var obOff map[string]any
	if err := json.Unmarshal(rawOff, &obOff); err != nil {
		t.Fatalf("unmarshal off outbound: %v", err)
	}
	qsOff := obOff["streamSettings"].(map[string]any)["qfastv2Settings"].(map[string]any)
	if _, ok := qsOff["brutalLossComp"]; ok {
		t.Fatalf("genQFastV2 must omit brutalLossComp when congestion != brutal: %#v", qsOff)
	}
	fecOff := qsOff["fec"].(map[string]any)
	if fecOff["mode"] != "off" {
		t.Fatalf("expected fec.mode=off, got %#v", fecOff)
	}
	if _, ok := fecOff["maxOverhead"]; ok {
		t.Fatalf("genQFastV2 must omit fec.maxOverhead when fec.mode == off: %#v", fecOff)
	}

	// Case 2: congestion == brutal + fec.mode == auto -> preserves brutalLossComp and fec.maxOverhead.
	rawBrutal := jsonSvc.genQFastV2(subSvc.ForRequest("example.com"), inbound, map[string]any{
		"qfastv2Settings": map[string]any{
			"cipher":         "aegis-128l",
			"congestion":     "brutal",
			"upMbps":         float64(50),
			"downMbps":       float64(200),
			"brutalLossComp": true,
			"fec": map[string]any{
				"mode":        "auto",
				"maxOverhead": float64(35),
			},
		},
	}, client)
	var obBrutal map[string]any
	if err := json.Unmarshal(rawBrutal, &obBrutal); err != nil {
		t.Fatalf("unmarshal brutal outbound: %v", err)
	}
	qsBrutal := obBrutal["streamSettings"].(map[string]any)["qfastv2Settings"].(map[string]any)
	if qsBrutal["brutalLossComp"] != true {
		t.Fatalf("genQFastV2 should preserve brutalLossComp when congestion == brutal: %#v", qsBrutal)
	}
	fecBrutal := qsBrutal["fec"].(map[string]any)
	if fecBrutal["mode"] != "auto" || fecBrutal["maxOverhead"] != float64(35) {
		t.Fatalf("genQFastV2 should preserve fec.maxOverhead when fec.mode == auto: %#v", fecBrutal)
	}
}
