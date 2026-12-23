package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func TestQFastInboundLifecycleAndXrayConfig(t *testing.T) {
	dbDir := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", dbDir)
	dbtest.InitDB(t, filepath.Join(dbDir, "x-ui.db"))

	svc := &InboundService{}
	created, _, err := svc.AddInbound(&model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "0.0.0.0",
		Port:           24443,
		Protocol:       model.QFast,
		Remark:         "qfast-test",
		Settings:       `{"psk":"initial-psk-123"}`,
		StreamSettings: `{"network":"qfast","security":"none","qfastSettings":{"cipher":"aegis-128l","priority":"zero-retx","mtu":0}}`,
		Sniffing:       `{"enabled":true,"destOverride":["http","tls"]}`,
	})
	if err != nil {
		t.Fatalf("AddInbound(qfast): %v", err)
	}
	if created.Tag != "in-24443-udp" {
		t.Fatalf("qfast auto tag = %q, want in-24443-udp", created.Tag)
	}

	// TCP inbound on the same port must NOT conflict (QFast is UDP-only).
	if _, _, err := svc.AddInbound(&model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "0.0.0.0",
		Port:           24443,
		Protocol:       model.VLESS,
		Remark:         "vless-tcp-same-port",
		Settings:       `{"clients":[],"decryption":"none"}`,
		StreamSettings: `{"network":"tcp","security":"none","tcpSettings":{}}`,
	}); err != nil {
		t.Fatalf("TCP inbound sharing port with qfast should succeed: %v", err)
	}

	// Second UDP inbound on the same port MUST conflict.
	if _, _, err := svc.AddInbound(&model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "0.0.0.0",
		Port:           24443,
		Protocol:       model.QFast,
		Remark:         "qfast-dup-port",
		Settings:       `{"psk":"other-psk"}`,
		StreamSettings: `{"network":"qfast","security":"none","qfastSettings":{"cipher":"aegis-128l"}}`,
	}); err == nil {
		t.Fatal("second qfast inbound on same UDP port must conflict")
	}

	// Edit without clients succeeds and updates settings + mtu.
	created.Settings = `{"psk":"rotated-psk-456"}`
	created.StreamSettings = `{"network":"qfast","security":"none","qfastSettings":{"cipher":"aes-128-gcm","priority":"bandwidth","mtu":1400}}`
	updated, _, err := svc.UpdateInbound(created)
	if err != nil {
		t.Fatalf("UpdateInbound(qfast): %v", err)
	}

	// Generated Xray config must emit clean qfast JSON with no clients[] array.
	cfg, err := (&XrayService{}).GetXrayConfig()
	if err != nil {
		t.Fatalf("GetXrayConfig: %v", err)
	}
	var qfastCfg *xray.InboundConfig
	for i := range cfg.InboundConfigs {
		if cfg.InboundConfigs[i].Tag == updated.Tag {
			qfastCfg = &cfg.InboundConfigs[i]
			break
		}
	}
	if qfastCfg == nil {
		t.Fatalf("qfast inbound %q missing from generated Xray config", updated.Tag)
	}
	if qfastCfg.Protocol != "qfast" {
		t.Fatalf("protocol = %q, want qfast", qfastCfg.Protocol)
	}
	var settings map[string]any
	if err := json.Unmarshal(qfastCfg.Settings, &settings); err != nil {
		t.Fatalf("unmarshal qfast settings: %v", err)
	}
	if settings["psk"] != "rotated-psk-456" {
		t.Fatalf("settings.psk = %v, want rotated-psk-456", settings["psk"])
	}
	if _, hasClients := settings["clients"]; hasClients {
		t.Fatalf("qfast settings must not contain clients key: %#v", settings)
	}
	var stream map[string]any
	if err := json.Unmarshal(qfastCfg.StreamSettings, &stream); err != nil {
		t.Fatalf("unmarshal qfast streamSettings: %v", err)
	}
	if stream["network"] != "qfast" || stream["security"] != "none" {
		t.Fatalf("unexpected streamSettings: %#v", stream)
	}
	qs := stream["qfastSettings"].(map[string]any)
	if qs["cipher"] != "aes-128-gcm" || qs["priority"] != "bandwidth" || qs["mtu"] != float64(1400) {
		t.Fatalf("unexpected qfastSettings: %#v", qs)
	}

	// Toggle disable and delete cleanly.
	if _, err := svc.SetInboundEnable(updated.Id, false); err != nil {
		t.Fatalf("SetInboundEnable(false): %v", err)
	}
	if _, err := svc.DelInbound(updated.Id); err != nil {
		t.Fatalf("DelInbound(qfast): %v", err)
	}
}

func TestQFastMultiUserClientsLifecycle(t *testing.T) {
	dbDir := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", dbDir)
	dbtest.InitDB(t, filepath.Join(dbDir, "x-ui.db"))

	inSvc := &InboundService{}
	cliSvc := &ClientService{}

	// 1. Create a multi-user QFast inbound starting with clients: [] (no legacy psk).
	qf, _, err := inSvc.AddInbound(&model.Inbound{
		UserId:         1,
		Enable:         true,
		Listen:         "0.0.0.0",
		Port:           25443,
		Protocol:       model.QFast,
		Remark:         "qfast-multi",
		Settings:       `{"clients":[]}`,
		StreamSettings: `{"network":"qfast","security":"none","qfastSettings":{"cipher":"aegis-128l","priority":"zero-retx"}}`,
	})
	if err != nil {
		t.Fatalf("AddInbound(qfast multi): %v", err)
	}

	// 2. Create client Alice with explicit password, and Bob with blank password (must auto-mint).
	if _, err := cliSvc.Create(inSvc, &ClientCreatePayload{
		Client:     model.Client{Email: "alice@qfast", Password: "alice-secret-psk", Enable: true},
		InboundIds: []int{qf.Id},
	}); err != nil {
		t.Fatalf("Create alice: %v", err)
	}
	if _, err := cliSvc.Create(inSvc, &ClientCreatePayload{
		Client:     model.Client{Email: "bob@qfast", Enable: true},
		InboundIds: []int{qf.Id},
	}); err != nil {
		t.Fatalf("Create bob: %v", err)
	}

	// 3. Duplicate PSK on the same QFast inbound MUST be rejected.
	if _, err := cliSvc.Create(inSvc, &ClientCreatePayload{
		Client:     model.Client{Email: "mallory@qfast", Password: "alice-secret-psk", Enable: true},
		InboundIds: []int{qf.Id},
	}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate PSK error, got %v", err)
	}

	// 4. GetXrayConfig emits settings.clients with both users' passwords and no legacy psk key.
	cfg, err := (&XrayService{}).GetXrayConfig()
	if err != nil {
		t.Fatalf("GetXrayConfig: %v", err)
	}
	var qfCfg *xray.InboundConfig
	for i := range cfg.InboundConfigs {
		if cfg.InboundConfigs[i].Tag == qf.Tag {
			qfCfg = &cfg.InboundConfigs[i]
			break
		}
	}
	if qfCfg == nil {
		t.Fatalf("missing qfast inbound %s in Xray config", qf.Tag)
	}
	var parsed struct {
		PSK     *string          `json:"psk"`
		Clients []map[string]any `json:"clients"`
	}
	if err := json.Unmarshal(qfCfg.Settings, &parsed); err != nil {
		t.Fatalf("unmarshal settings: %v", err)
	}
	if parsed.PSK != nil {
		t.Fatalf("multi-user qfast must not emit legacy psk, got %q", *parsed.PSK)
	}
	if len(parsed.Clients) != 2 {
		t.Fatalf("emitted clients count = %d, want 2: %#v", len(parsed.Clients), parsed.Clients)
	}
	for _, c := range parsed.Clients {
		if pw, _ := c["password"].(string); pw == "" {
			t.Fatalf("emitted qfast client missing password: %#v", c)
		}
	}

	// 5. GetInboundSummaries tracks clients for QFast.
	rows, err := inSvc.GetInboundSummaries(context.Background(), 1)
	if err != nil {
		t.Fatalf("GetInboundSummaries: %v", err)
	}
	var foundSummary bool
	for _, r := range rows {
		if r.ID == qf.Id {
			foundSummary = true
			if r.Counts.Total != 2 || r.Counts.Active != 2 {
				t.Fatalf("summary counts = %+v, want Total=2 Active=2", r.Counts)
			}
		}
	}
	if !foundSummary {
		t.Fatalf("qfast inbound %d not in summaries", qf.Id)
	}

	// 6. UpdateInboundClient rotates Alice's password cleanly.
	updatedPayload := `{"clients":[{"email":"alice@qfast","password":"alice-rotated-psk","enable":true}]}`
	if _, err := cliSvc.UpdateInboundClient(inSvc, &model.Inbound{Id: qf.Id, Settings: updatedPayload}, "alice@qfast"); err != nil {
		t.Fatalf("UpdateInboundClient(qfast): %v", err)
	}

	// 7. Editing the multi-user QFast inbound with omitted clients (matching InboundFormModal edit mode)
	// preserves stored clients and passes core build validation.
	reloaded, err := inSvc.GetInbound(qf.Id)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	reloaded.Remark = "qfast-multi-edited"
	reloaded.Settings = `{}`
	if _, _, err := inSvc.UpdateInbound(reloaded); err != nil {
		t.Fatalf("UpdateInbound(omitted clients): %v", err)
	}
	afterClients, err := cliSvc.ListForInbound(nil, qf.Id)
	if err != nil || len(afterClients) != 2 {
		t.Fatalf("clients after edit = %d (err=%v), want 2", len(afterClients), err)
	}
}

func TestQFastXrayUpdateChecksumVerification(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake cores are POSIX shell scripts")
	}
	const current, next = "1.0.0", "1.1.0"
	assetName := xrayAssetName()
	goodCore := []byte(fakeXrayCore(next, true))
	goodSum := sha256.Sum256(goodCore)
	badSum := strings.Repeat("0", 64)

	t.Run("SHA256SUMS mismatch aborts update", func(t *testing.T) {
		dbDir := t.TempDir()
		t.Setenv("XUI_DB_FOLDER", dbDir)
		dbtest.InitDB(t, filepath.Join(dbDir, "x-ui.db"))
		binFolder := t.TempDir()
		t.Setenv("XUI_BIN_FOLDER", binFolder)
		t.Setenv("XUI_LOG_FOLDER", t.TempDir())
		if err := os.WriteFile(filepath.Join(binFolder, xray.GetBinaryName()), []byte(fakeXrayCore(current, true)), 0o755); err != nil {
			t.Fatal(err)
		}
		useFreeXrayAPIPort(t)
		startFakeCore(t)

		mux := http.NewServeMux()
		mux.HandleFunc("/releases", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `[{"tag_name":"v%s","assets":[{"name":%q}]}]`, next, assetName)
		})
		mux.HandleFunc("/download/v"+next+"/SHA256SUMS", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, "%s  %s\n", badSum, assetName)
		})
		mux.HandleFunc("/download/v"+next+"/"+assetName, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(goodCore)
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)

		oldRel, oldDl := xrayReleasesURL, xrayDownloadURL
		xrayReleasesURL, xrayDownloadURL = srv.URL+"/releases", srv.URL+"/download"
		t.Cleanup(func() { xrayReleasesURL, xrayDownloadURL = oldRel, oldDl })

		err := (&ServerService{}).UpdateXray("v" + next)
		if err == nil || !strings.Contains(err.Error(), "SHA-256 checksum mismatch") {
			t.Fatalf("expected SHA-256 mismatch error, got %v", err)
		}
	})

	t.Run("asset digest fallback verifies when SHA256SUMS is 404", func(t *testing.T) {
		dbDir := t.TempDir()
		t.Setenv("XUI_DB_FOLDER", dbDir)
		dbtest.InitDB(t, filepath.Join(dbDir, "x-ui.db"))
		binFolder := t.TempDir()
		t.Setenv("XUI_BIN_FOLDER", binFolder)
		t.Setenv("XUI_LOG_FOLDER", t.TempDir())
		if err := os.WriteFile(filepath.Join(binFolder, xray.GetBinaryName()), []byte(fakeXrayCore(current, true)), 0o755); err != nil {
			t.Fatal(err)
		}
		useFreeXrayAPIPort(t)
		startFakeCore(t)

		mux := http.NewServeMux()
		mux.HandleFunc("/releases", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `[{"tag_name":"v%s","assets":[{"name":%q,"digest":"sha256:%s"}]}]`, next, assetName, hex.EncodeToString(goodSum[:]))
		})
		mux.HandleFunc("/download/v"+next+"/"+assetName, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(goodCore)
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)

		oldRel, oldDl := xrayReleasesURL, xrayDownloadURL
		xrayReleasesURL, xrayDownloadURL = srv.URL+"/releases", srv.URL+"/download"
		t.Cleanup(func() { xrayReleasesURL, xrayDownloadURL = oldRel, oldDl })

		if err := (&ServerService{}).UpdateXray("v" + next); err != nil {
			t.Fatalf("UpdateXray with asset digest failed: %v", err)
		}
		if got := XrayProcess().GetXrayVersion(); got != next {
			t.Fatalf("running version = %q, want %q", got, next)
		}
	})
}
