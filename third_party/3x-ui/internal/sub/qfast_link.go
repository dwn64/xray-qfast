package sub

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

type qfastParam struct {
	key, val string
}

// isLegacySinglePSKQFast reports whether inbound is a legacy single-PSK QFast inbound
// without managed per-user clients.
func (s *SubService) isLegacySinglePSKQFast(inbound *model.Inbound) bool {
	if inbound == nil || inbound.Protocol != model.QFast {
		return false
	}
	settings := s.linkSettings(inbound)
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	qs, _ := stream["qfastSettings"].(map[string]any)
	psk, _ := settings["psk"].(string)
	if psk == "" && qs != nil {
		psk, _ = qs["psk"].(string)
	}
	if psk == "" {
		return false
	}
	if inbound.Settings != "" {
		var raw map[string]json.RawMessage
		if json.Unmarshal([]byte(inbound.Settings), &raw) == nil {
			if c, ok := raw["clients"]; ok && strings.TrimSpace(string(c)) != "null" {
				return false
			}
			if u, ok := raw["users"]; ok && strings.TrimSpace(string(u)) != "null" {
				return false
			}
		}
	}
	if inbound.Id > 0 {
		if db := database.GetDB(); db != nil {
			var count int64
			if err := db.Model(&model.ClientInbound{}).Where("inbound_id = ?", inbound.Id).Limit(1).Count(&count).Error; err == nil && count > 0 {
				return false
			}
		}
	}
	return true
}

// genQFastLink renders qfast:// share URIs across all advertised endpoints for a QFast inbound.
func (s *SubService) genQFastLink(inbound *model.Inbound, email string) string {
	if inbound == nil || inbound.Protocol != model.QFast {
		return ""
	}
	settings := s.linkSettings(inbound)
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	qs, _ := stream["qfastSettings"].(map[string]any)
	var psk string
	if email != "" {
		client, ok := s.clientForLink(inbound, email)
		if !ok {
			return ""
		}
		psk = client.Password
	} else if s.isLegacySinglePSKQFast(inbound) {
		psk, _ = settings["psk"].(string)
		if psk == "" && qs != nil {
			psk, _ = qs["psk"].(string)
		}
	}
	if psk == "" {
		return ""
	}

	endpoints := s.advertisedEndpoints(inbound)
	links := make([]string, 0, len(endpoints))
	for _, endpoint := range endpoints {
		if endpoint.Address == "" || endpoint.Port == 0 {
			continue
		}
		remark := s.endpointRemark(inbound, email, endpoint.ep, "qfast")
		if !s.omitServerDescription {
			remark = appendHappServerDescription(remark, endpoint.ServerDescription)
		}
		if uri := BuildQFastURI(psk, endpoint.Address, endpoint.Port, qs, remark); uri != "" {
			links = append(links, uri)
		}
	}
	return strings.Join(links, "\n")
}

// BuildQFastURI encodes a QFast server configuration as a qfast:// share URI per docs/QFAST.md §5.
func BuildQFastURI(psk, host string, port int, qs map[string]any, remark string) string {
	if psk == "" || host == "" || port <= 0 {
		return ""
	}
	params := buildQFastURIParams(qs)
	var sb strings.Builder
	sb.WriteString("qfast://")
	sb.WriteString(encodeUserinfo(psk))
	sb.WriteByte('@')
	sb.WriteString(joinHostPort(host, port))
	if len(params) > 0 {
		sb.WriteByte('?')
		for i, p := range params {
			if i > 0 {
				sb.WriteByte('&')
			}
			sb.WriteString(p.key)
			sb.WriteByte('=')
			sb.WriteString(p.val)
		}
	}
	if remark != "" {
		sb.WriteByte('#')
		sb.WriteString(escapeLinkFragment(remark, encodeURIComponent))
	}
	return sb.String()
}

func buildQFastURIParams(qs map[string]any) []qfastParam {
	if len(qs) == 0 {
		return nil
	}
	var out []qfastParam
	add := func(k, v string) {
		out = append(out, qfastParam{key: k, val: v})
	}

	cipher := qfastNorm(qfastStr(qs, "cipher"))
	if cipher != "" && cipher != "aegis-128l" {
		add("cipher", cipher)
	}

	priority := qfastNorm(qfastStr(qs, "priority"))
	if priority == "" {
		priority = "zero-retx"
	}
	rawCC := qfastNorm(qfastStr(qs, "congestion"))
	if rawCC == "dynamic-brutal" {
		rawCC = "auto-bandwidth"
	}
	cc := rawCC
	if cc == "" {
		if priority == "bandwidth" {
			cc = "auto-bandwidth"
		} else {
			cc = "auto"
		}
	}
	bbrProf := qfastNorm(qfastStr(qs, "bbrProfile"))

	fecMap, _ := qs["fec"].(map[string]any)
	rawFecMode := qfastNorm(qfastStr(fecMap, "mode"))
	rawFecProfile := qfastNorm(qfastStr(fecMap, "profile"))
	if rawFecMode == "eco" {
		rawFecMode = "auto"
		if rawFecProfile == "" {
			rawFecProfile = "balanced"
		}
	}
	if rawFecProfile == "eco" {
		rawFecProfile = "balanced"
	}
	fecMode := rawFecMode
	if fecMode == "" {
		fecMode = "auto"
	}
	fecProfile := rawFecProfile
	if fecMode == "auto" && fecProfile == "" {
		if priority == "bandwidth" {
			fecProfile = "bandwidth"
		} else {
			fecProfile = "zero-retx"
		}
	}

	pureZeroRetx := cc == "auto" && fecMode == "auto" && fecProfile == "zero-retx"
	pureBandwidth := cc == "auto-bandwidth" && fecMode == "auto" && fecProfile == "bandwidth"

	if pureBandwidth {
		add("priority", "bandwidth")
	} else if !pureZeroRetx {
		if cc != "auto" {
			add("cc", cc)
		}
		if cc == "bbr" && bbrProf != "" && bbrProf != "aggressive" {
			add("bbr", bbrProf)
		}
	}

	up := qfastInt(qs, "upMbps")
	if maxUp := qfastInt(qs, "maxUpMbps"); maxUp > 0 {
		up = maxUp
	}
	if up > 0 {
		add("up", strconv.FormatInt(up, 10))
	}
	down := qfastInt(qs, "downMbps")
	if maxDown := qfastInt(qs, "maxDownMbps"); maxDown > 0 {
		down = maxDown
	}
	if down > 0 {
		add("down", strconv.FormatInt(down, 10))
	}
	if lossComp, _ := qs["brutalLossComp"].(bool); lossComp {
		add("loss_comp", "1")
	}

	if !pureZeroRetx && !pureBandwidth {
		switch fecMode {
		case "off":
			add("fec", "off")
		case "fixed":
			d := qfastInt(fecMap, "dataShards")
			p := qfastInt(fecMap, "parityShards")
			if d <= 0 {
				d = 8
				if p <= 0 {
					p = 2
				}
			}
			add("fec", fmt.Sprintf("%d:%d", d, p))
		case "auto":
			if fecProfile != "zero-retx" {
				add("fec", "auto")
				add("fec_profile", fecProfile)
			}
		}
	}

	if fecMax := qfastInt(fecMap, "maxOverhead"); fecMax > 0 {
		add("fec_max", strconv.FormatInt(fecMax, 10))
	}
	if flush := qfastInt(fecMap, "flushMs"); flush > 0 {
		add("flush", strconv.FormatInt(flush, 10))
	}
	if small := qfastInt(fecMap, "smallThreshold"); small > 0 && small != 256 {
		add("small", strconv.FormatInt(small, 10))
	}
	if fecMap != nil {
		if dup, ok := fecMap["firstPktDup"].(bool); ok && !dup {
			add("dup", "0")
		}
	}
	if mtu := qfastInt(qs, "mtu"); mtu >= 860 && mtu <= 1500 && mtu != 1280 {
		add("mtu", strconv.FormatInt(mtu, 10))
	}
	if rw, ok := qfastOptionalInt(qs, "replayWindowSec"); ok && rw >= 0 && rw != 300 {
		add("rw", strconv.FormatInt(rw, 10))
	}
	if ka, ok := qfastOptionalInt(qs, "keepAliveSec"); ok && ka >= 0 && ka != 10 {
		add("keepalive", strconv.FormatInt(ka, 10))
	}
	if idle := qfastInt(qs, "idleTimeoutSec"); idle > 0 && idle != 30 {
		add("idle", strconv.FormatInt(idle, 10))
	}
	if udpIdle := qfastInt(qs, "udpIdleTimeoutSec"); udpIdle > 0 && udpIdle != 60 {
		add("udp_idle", strconv.FormatInt(udpIdle, 10))
	}
	if swinBytes := qfastInt(qs, "streamReceiveWindow"); swinBytes >= 1<<20 {
		add("swin", strconv.FormatInt(swinBytes/(1<<20), 10))
	}
	if cwinBytes := qfastInt(qs, "connReceiveWindow"); cwinBytes >= 1<<20 {
		add("cwin", strconv.FormatInt(cwinBytes/(1<<20), 10))
	}
	return out
}

func qfastNorm(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func qfastStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

func qfastInt(m map[string]any, key string) int64 {
	v, _ := qfastOptionalInt(m, key)
	return v
}

func qfastOptionalInt(m map[string]any, key string) (int64, bool) {
	if m == nil {
		return 0, false
	}
	raw, exists := m[key]
	if !exists || raw == nil {
		return 0, false
	}
	switch v := raw.(type) {
	case float64:
		return int64(v), true
	case int:
		return int64(v), true
	case int64:
		return v, true
	case uint64:
		return int64(v), true
	case uint32:
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	default:
		return 0, false
	}
}
