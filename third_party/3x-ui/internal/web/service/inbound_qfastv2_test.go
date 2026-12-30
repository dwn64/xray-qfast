package service

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func TestQFastV2InboundLifecycleAndCoexistenceWithV1(t *testing.T) {
	dbDir := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", dbDir)
	dbtest.InitDB(t, filepath.Join(dbDir, "x-ui.db"))

	svc := &InboundService{}
	createdV2, _, err := svc.AddInbound(&model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "0.0.0.0",
		Port:           26443,
		Protocol:       model.QFastV2,
		Remark:         "qfastv2-test",
		Settings:       `{"psk":"initial-v2-psk-123"}`,
		StreamSettings: `{"network":"qfastv2","security":"none","qfastv2Settings":{"cipher":"aegis-128l","priority":"zero-retx","maxMTU":0}}`,
		Sniffing:       `{"enabled":true,"destOverride":["http","tls"]}`,
	})
	if err != nil {
		t.Fatalf("AddInbound(qfastv2): %v", err)
	}
	if createdV2.Tag != "in-26443-udp" {
		t.Fatalf("qfastv2 auto tag = %q, want in-26443-udp", createdV2.Tag)
	}

	// TCP inbound on the same port must NOT conflict (QFAST V2 is UDP-only).
	if _, _, err := svc.AddInbound(&model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "0.0.0.0",
		Port:           26443,
		Protocol:       model.VLESS,
		Remark:         "vless-tcp-same-port",
		Settings:       `{"clients":[],"decryption":"none"}`,
		StreamSettings: `{"network":"tcp","security":"none","tcpSettings":{}}`,
	}); err != nil {
		t.Fatalf("TCP inbound sharing port with qfastv2 should succeed: %v", err)
	}

	// QFast V1 inbound on the SAME UDP port MUST conflict.
	if _, _, err := svc.AddInbound(&model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "0.0.0.0",
		Port:           26443,
		Protocol:       model.QFast,
		Remark:         "qfast-v1-dup-port",
		Settings:       `{"psk":"other-psk"}`,
		StreamSettings: `{"network":"qfast","security":"none","qfastSettings":{"cipher":"aegis-128l"}}`,
	}); err == nil {
		t.Fatal("qfast V1 inbound on same UDP port as qfastv2 must conflict")
	}

	// QFast V1 inbound on a DIFFERENT UDP port coexists cleanly with QFAST V2!
	createdV1, _, err := svc.AddInbound(&model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "0.0.0.0",
		Port:           26444,
		Protocol:       model.QFast,
		Remark:         "qfast-v1-coexist",
		Settings:       `{"psk":"v1-psk-456"}`,
		StreamSettings: `{"network":"qfast","security":"none","qfastSettings":{"cipher":"aegis-128l","mtu":1400}}`,
	})
	if err != nil {
		t.Fatalf("AddInbound(qfast v1 on distinct port): %v", err)
	}

	// Edit V2 without clients succeeds and updates settings + maxMTU.
	createdV2.Settings = `{"psk":"rotated-v2-psk-456"}`
	createdV2.StreamSettings = `{"network":"qfastv2","security":"none","qfastv2Settings":{"cipher":"aes-128-gcm","priority":"bandwidth","maxMTU":1360}}`
	updatedV2, _, err := svc.UpdateInbound(createdV2)
	if err != nil {
		t.Fatalf("UpdateInbound(qfastv2): %v", err)
	}

	// Generated Xray config must emit clean qfast (V1) AND qfastv2 (V2) side by side.
	cfg, err := (&XrayService{}).GetXrayConfig()
	if err != nil {
		t.Fatalf("GetXrayConfig: %v", err)
	}
	var v1Cfg, v2Cfg *xray.InboundConfig
	for i := range cfg.InboundConfigs {
		switch cfg.InboundConfigs[i].Tag {
		case createdV1.Tag:
			v1Cfg = &cfg.InboundConfigs[i]
		case updatedV2.Tag:
			v2Cfg = &cfg.InboundConfigs[i]
		}
	}
	if v1Cfg == nil || v2Cfg == nil {
		t.Fatalf("missing inbound in generated Xray config: v1=%v v2=%v", v1Cfg != nil, v2Cfg != nil)
	}
	if v1Cfg.Protocol != "qfast" || v2Cfg.Protocol != "qfastv2" {
		t.Fatalf("protocols = (%q, %q), want (qfast, qfastv2)", v1Cfg.Protocol, v2Cfg.Protocol)
	}
	var settings map[string]any
	if err := json.Unmarshal(v2Cfg.Settings, &settings); err != nil {
		t.Fatalf("unmarshal qfastv2 settings: %v", err)
	}
	if settings["psk"] != "rotated-v2-psk-456" {
		t.Fatalf("settings.psk = %v, want rotated-v2-psk-456", settings["psk"])
	}
	if _, hasClients := settings["clients"]; hasClients {
		t.Fatalf("single-psk qfastv2 settings must not contain clients key: %#v", settings)
	}
	var stream map[string]any
	if err := json.Unmarshal(v2Cfg.StreamSettings, &stream); err != nil {
		t.Fatalf("unmarshal qfastv2 streamSettings: %v", err)
	}
	if stream["network"] != "qfastv2" || stream["security"] != "none" {
		t.Fatalf("unexpected streamSettings: %#v", stream)
	}
	qs := stream["qfastv2Settings"].(map[string]any)
	if qs["cipher"] != "aes-128-gcm" || qs["priority"] != "bandwidth" || qs["maxMTU"] != float64(1360) {
		t.Fatalf("unexpected qfastv2Settings: %#v", qs)
	}

	if _, err := svc.SetInboundEnable(updatedV2.Id, false); err != nil {
		t.Fatalf("SetInboundEnable(false): %v", err)
	}
	if _, err := svc.DelInbound(updatedV2.Id); err != nil {
		t.Fatalf("DelInbound(qfastv2): %v", err)
	}
}

func TestQFastV2MultiUserClientsLifecycle(t *testing.T) {
	dbDir := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", dbDir)
	dbtest.InitDB(t, filepath.Join(dbDir, "x-ui.db"))

	inSvc := &InboundService{}
	cliSvc := &ClientService{}

	qf2, _, err := inSvc.AddInbound(&model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "0.0.0.0",
		Port:           27443,
		Protocol:       model.QFastV2,
		Remark:         "qfastv2-multi",
		Settings:       `{"clients":[]}`,
		StreamSettings: `{"network":"qfastv2","security":"none","qfastv2Settings":{"cipher":"aegis-128l","priority":"zero-retx"}}`,
	})
	if err != nil {
		t.Fatalf("AddInbound(qfastv2 multi): %v", err)
	}

	if _, err := cliSvc.Create(inSvc, &ClientCreatePayload{
		Client:     model.Client{Email: "alice@qfastv2", Password: "alice-v2-secret-psk", Enable: true},
		InboundIds: []int{qf2.Id},
	}); err != nil {
		t.Fatalf("Create alice: %v", err)
	}
	if _, err := cliSvc.Create(inSvc, &ClientCreatePayload{
		Client:     model.Client{Email: "bob@qfastv2", Enable: true},
		InboundIds: []int{qf2.Id},
	}); err != nil {
		t.Fatalf("Create bob: %v", err)
	}

	// Duplicate PSK on the same QFAST V2 inbound MUST be rejected.
	if _, err := cliSvc.Create(inSvc, &ClientCreatePayload{
		Client:     model.Client{Email: "mallory@qfastv2", Password: "alice-v2-secret-psk", Enable: true},
		InboundIds: []int{qf2.Id},
	}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate PSK error, got %v", err)
	}

	cfg, err := (&XrayService{}).GetXrayConfig()
	if err != nil {
		t.Fatalf("GetXrayConfig: %v", err)
	}
	var qf2Cfg *xray.InboundConfig
	for i := range cfg.InboundConfigs {
		if cfg.InboundConfigs[i].Tag == qf2.Tag {
			qf2Cfg = &cfg.InboundConfigs[i]
			break
		}
	}
	if qf2Cfg == nil {
		t.Fatalf("missing qfastv2 inbound %s in Xray config", qf2.Tag)
	}
	var parsed struct {
		PSK     *string          `json:"psk"`
		Clients []map[string]any `json:"clients"`
	}
	if err := json.Unmarshal(qf2Cfg.Settings, &parsed); err != nil {
		t.Fatalf("unmarshal settings: %v", err)
	}
	if parsed.PSK != nil {
		t.Fatalf("multi-user qfastv2 must not emit legacy psk, got %q", *parsed.PSK)
	}
	if len(parsed.Clients) != 2 {
		t.Fatalf("emitted clients count = %d, want 2: %#v", len(parsed.Clients), parsed.Clients)
	}

	rows, err := inSvc.GetInboundSummaries(context.Background(), 1)
	if err != nil {
		t.Fatalf("GetInboundSummaries: %v", err)
	}
	var foundSummary bool
	for _, r := range rows {
		if r.ID == qf2.Id {
			foundSummary = true
			if r.Counts.Total != 2 || r.Counts.Active != 2 {
				t.Fatalf("summary counts = %+v, want Total=2 Active=2", r.Counts)
			}
		}
	}
	if !foundSummary {
		t.Fatalf("qfastv2 inbound %d not in summaries", qf2.Id)
	}

	updatedPayload := `{"clients":[{"email":"alice@qfastv2","password":"alice-v2-rotated-psk","enable":true}]}`
	if _, err := cliSvc.UpdateInboundClient(inSvc, &model.Inbound{Id: qf2.Id, Settings: updatedPayload}, "alice@qfastv2"); err != nil {
		t.Fatalf("UpdateInboundClient(qfastv2): %v", err)
	}

	reloaded, err := inSvc.GetInbound(qf2.Id)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	reloaded.Remark = "qfastv2-multi-edited"
	reloaded.Settings = `{}`
	if _, _, err := inSvc.UpdateInbound(reloaded); err != nil {
		t.Fatalf("UpdateInbound(omitted clients): %v", err)
	}
	afterClients, err := cliSvc.ListForInbound(nil, qf2.Id)
	if err != nil || len(afterClients) != 2 {
		t.Fatalf("clients after edit = %d (err=%v), want 2", len(afterClients), err)
	}
}
