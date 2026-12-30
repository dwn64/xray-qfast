package controller

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/mhsanaei/3x-ui/v3/internal/web/locale"
)

func postParseOutboundLink(t *testing.T, link string) (success bool, msg string, obj map[string]any) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(func(c *gin.Context) {
		c.Set("I18n", func(_ locale.I18nType, key string, _ ...string) string { return key })
		c.Next()
	})
	NewXraySettingController(engine.Group("/panel/api"))
	form := url.Values{"link": {link}}
	req := httptest.NewRequest(http.MethodPost, "/panel/api/xray/parseOutboundLink", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	var body struct {
		Success bool           `json:"success"`
		Msg     string         `json:"msg"`
		Obj     map[string]any `json:"obj"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %s: %v", w.Body.String(), err)
	}
	return body.Success, body.Msg, body.Obj
}

func TestParseOutboundLinkReturnsTheTemplateOutbound(t *testing.T) {
	success, msg, obj := postParseOutboundLink(t, "trojan://p%40ss@example.com:8443?security=tls&sni=example.com#edge")
	if !success {
		t.Fatalf("parse failed: %s", msg)
	}
	server := obj["settings"].(map[string]any)
	if obj["protocol"] != "trojan" || obj["tag"] != "edge" || server["address"] != "example.com" ||
		server["port"] != float64(8443) || server["password"] != "p@ss" {
		t.Fatalf("outbound = %v", obj)
	}
}

func TestParseOutboundLinkReturnsQFastOutbound(t *testing.T) {
	success, msg, obj := postParseOutboundLink(t, "qfast://p%40ss%3Aword@qf.example.com:8443?priority=bandwidth&mtu=1400#qf-edge")
	if !success {
		t.Fatalf("parse failed: %s", msg)
	}
	server := obj["settings"].(map[string]any)
	stream := obj["streamSettings"].(map[string]any)
	qs := stream["qfastSettings"].(map[string]any)
	if obj["protocol"] != "qfast" || obj["tag"] != "qf-edge" ||
		server["address"] != "qf.example.com" || server["port"] != float64(8443) || server["psk"] != "p@ss:word" ||
		stream["network"] != "qfast" || stream["security"] != "none" ||
		qs["cipher"] != "aegis-128l" || qs["priority"] != "bandwidth" || qs["mtu"] != float64(1400) {
		t.Fatalf("outbound = %v", obj)
	}
}

func TestParseOutboundLinkReturnsQFastV2Outbound(t *testing.T) {
	success, msg, obj := postParseOutboundLink(t, "qfastv2://p%40ss%3Aword@qf2.example.com:8443?priority=bandwidth&max_mtu=1360#qf2-edge")
	if !success {
		t.Fatalf("parse failed: %s", msg)
	}
	server := obj["settings"].(map[string]any)
	stream := obj["streamSettings"].(map[string]any)
	qs := stream["qfastv2Settings"].(map[string]any)
	if obj["protocol"] != "qfastv2" || obj["tag"] != "qf2-edge" ||
		server["address"] != "qf2.example.com" || server["port"] != float64(8443) || server["psk"] != "p@ss:word" ||
		stream["network"] != "qfastv2" || stream["security"] != "none" ||
		qs["cipher"] != "aegis-128l" || qs["priority"] != "bandwidth" || qs["maxMTU"] != float64(1360) {
		t.Fatalf("outbound = %v", obj)
	}
}

// url.Parse quotes the whole link in its error, and the response and the warning log must not.
func TestParseOutboundLinkKeepsTheLinkOutOfTheError(t *testing.T) {
	success, msg, obj := postParseOutboundLink(t, "vless://secret-uuid@exa%zzmple.com:443?type=tcp")
	if success || obj != nil {
		t.Fatalf("a malformed link parsed: %v", obj)
	}
	if strings.Contains(msg, "secret-uuid") || !strings.Contains(msg, `invalid URL escape "%zz"`) {
		t.Fatalf("msg = %q, want the parse error without the link", msg)
	}
}
