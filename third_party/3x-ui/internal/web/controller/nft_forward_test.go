package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/nftforward"
	"github.com/mhsanaei/3x-ui/v3/internal/web/entity"
	"github.com/mhsanaei/3x-ui/v3/internal/web/locale"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

type stubControllerNftExec struct {
	appliedScript string
	active        bool
}

func (s *stubControllerNftExec) Available() (string, string, bool) {
	return "/usr/sbin/nft", "nftables v1.1.6", true
}

func (s *stubControllerNftExec) Check(_ context.Context, _ string) error { return nil }

func (s *stubControllerNftExec) Apply(_ context.Context, script string) error {
	s.appliedScript = script
	s.active = true
	return nil
}

func (s *stubControllerNftExec) DeleteTable(_ context.Context, _ string) error {
	s.active = false
	s.appliedScript = ""
	return nil
}

func (s *stubControllerNftExec) TableExists(_ context.Context, _ string) (bool, error) {
	return s.active, nil
}

func (s *stubControllerNftExec) ListTable(_ context.Context, _ string) (string, error) {
	return s.appliedScript, nil
}

func (s *stubControllerNftExec) ListAllTables(_ context.Context, managed string) ([]nftforward.NftTableSummary, error) {
	if s.active {
		return []nftforward.NftTableSummary{{Family: "inet", Name: managed, Managed: true}}, nil
	}
	return nil, nil
}

func (s *stubControllerNftExec) ReadCounters(_ context.Context, _ string) (map[int]nftforward.RuleCounterSnapshot, error) {
	return map[int]nftforward.RuleCounterSnapshot{}, nil
}

func (s *stubControllerNftExec) SupportsFlowtable(_ context.Context, _ string) bool { return false }

func TestNftForwardControllerEndpoints(t *testing.T) {
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "x-ui.db"))
	stubExec := &stubControllerNftExec{}
	restore := service.SetNftForwardExecutorForTest(stubExec)
	t.Cleanup(restore)

	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(func(c *gin.Context) {
		c.Set("I18n", func(_ locale.I18nType, key string, _ ...string) string { return key })
		c.Next()
	})
	NewNftForwardController(engine.Group("/panel/api/nftForward"))

	postBody, _ := json.Marshal(map[string]any{
		"name":       "API-Test-Rule",
		"enabled":    true,
		"mode":       "dnat",
		"protocol":   "both",
		"listenPort": "15500",
		"targetAddr": "198.51.100.25",
		"targetPort": 443,
		"snatMode":   "masquerade",
	})
	wAdd := httptest.NewRecorder()
	reqAdd := httptest.NewRequest(http.MethodPost, "/panel/api/nftForward/rules/add", bytes.NewReader(postBody))
	reqAdd.Header.Set("Content-Type", "application/json")
	engine.ServeHTTP(wAdd, reqAdd)
	if wAdd.Code != http.StatusOK {
		t.Fatalf("POST /rules/add status = %d, body=%s", wAdd.Code, wAdd.Body.String())
	}
	var addMsg entity.Msg
	if err := json.Unmarshal(wAdd.Body.Bytes(), &addMsg); err != nil || !addMsg.Success {
		t.Fatalf("POST /rules/add msg = %+v, err=%v", addMsg, err)
	}
	if !stubExec.active {
		t.Fatal("expected nft table to become active after /rules/add")
	}

	wOv := httptest.NewRecorder()
	engine.ServeHTTP(wOv, httptest.NewRequest(http.MethodGet, "/panel/api/nftForward/overview", nil))
	if wOv.Code != http.StatusOK {
		t.Fatalf("GET /overview status = %d", wOv.Code)
	}

	var ovEnvelope struct {
		Success bool                       `json:"success"`
		Obj     service.NftForwardOverview `json:"obj"`
	}
	if err := json.Unmarshal(wOv.Body.Bytes(), &ovEnvelope); err != nil || !ovEnvelope.Success {
		t.Fatalf("decode /overview: %v", err)
	}
	if len(ovEnvelope.Obj.Rules) != 1 || ovEnvelope.Obj.Rules[0].Name != "API-Test-Rule" {
		t.Fatalf("unexpected overview rules: %+v", ovEnvelope.Obj.Rules)
	}

	wInsp := httptest.NewRecorder()
	engine.ServeHTTP(wInsp, httptest.NewRequest(http.MethodGet, "/panel/api/nftForward/inspect", nil))
	if wInsp.Code != http.StatusOK {
		t.Fatalf("GET /inspect status = %d", wInsp.Code)
	}

	wFlush := httptest.NewRecorder()
	engine.ServeHTTP(wFlush, httptest.NewRequest(http.MethodPost, "/panel/api/nftForward/flush", nil))
	if wFlush.Code != http.StatusOK || stubExec.active {
		t.Fatalf("POST /flush status=%d active=%v", wFlush.Code, stubExec.active)
	}
}
