package sub

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

// isLegacySinglePSKQFastV2 reports whether inbound is a single-PSK QFAST V2 inbound
// without managed per-user clients.
func (s *SubService) isLegacySinglePSKQFastV2(inbound *model.Inbound) bool {
	if inbound == nil || inbound.Protocol != model.QFastV2 {
		return false
	}
	settings := s.linkSettings(inbound)
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	qs, _ := stream["qfastv2Settings"].(map[string]any)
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

func (s *SubService) isLegacySinglePSKQFastAny(inbound *model.Inbound) bool {
	return s.isLegacySinglePSKQFast(inbound) || s.isLegacySinglePSKQFastV2(inbound)
}

// genQFastV2Link renders qfastv2:// share URIs across all advertised endpoints for a QFAST V2 inbound.
func (s *SubService) genQFastV2Link(inbound *model.Inbound, email string) string {
	if inbound == nil || inbound.Protocol != model.QFastV2 {
		return ""
	}
	settings := s.linkSettings(inbound)
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	qs, _ := stream["qfastv2Settings"].(map[string]any)
	var psk string
	if email != "" {
		client, ok := s.clientForLink(inbound, email)
		if !ok {
			return ""
		}
		psk = client.Password
	} else if s.isLegacySinglePSKQFastV2(inbound) {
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
		remark := s.endpointRemark(inbound, email, endpoint.ep, "qfastv2")
		if !s.omitServerDescription {
			remark = appendHappServerDescription(remark, endpoint.ServerDescription)
		}
		if uri := BuildQFastV2URI(psk, endpoint.Address, endpoint.Port, qs, remark); uri != "" {
			links = append(links, uri)
		}
	}
	return strings.Join(links, "\n")
}

// BuildQFastV2URI encodes a QFAST V2 server configuration as a qfastv2:// share URI per docs/QFASTV2.md §5.
func BuildQFastV2URI(psk, host string, port int, qs map[string]any, remark string) string {
	if psk == "" || host == "" || port <= 0 {
		return ""
	}
	params := buildQFastV2URIParams(qs)
	var sb strings.Builder
	sb.WriteString("qfastv2://")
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

func buildQFastV2URIParams(qs map[string]any) []qfastParam {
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
	if priority == "bandwidth" {
		add("priority", "bandwidth")
	}

	cc := qfastNorm(qfastStr(qs, "congestion"))
	if cc == "brutal" || cc == "reno" {
		add("cc", cc)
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
	if lossComp, _ := qs["brutalLossComp"].(bool); lossComp && cc == "brutal" {
		add("loss_comp", "1")
	}

	fecMap, _ := qs["fec"].(map[string]any)
	fecMode := qfastNorm(qfastStr(fecMap, "mode"))
	if fecMode == "off" {
		add("fec", "off")
	} else if fecMax := qfastInt(fecMap, "maxOverhead"); fecMax >= 1 && fecMax <= 100 {
		add("fec_max", strconv.FormatInt(fecMax, 10))
	}

	if maxMTU := qfastInt(qs, "maxMTU"); maxMTU >= 1200 && maxMTU < 1452 {
		add("max_mtu", strconv.FormatInt(maxMTU, 10))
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
