package link

import (
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
)

var qfastV1LegacyParams = []string{"mtu", "bbr", "fec_profile", "flush", "small", "dup"}

func parseQFastV2(raw string) (*ParseResult, error) {
	u, remark, err := parseShareURL(raw)
	if err != nil {
		return nil, fmt.Errorf("qfastv2 parse: %w", err)
	}
	if u.Scheme != "qfastv2" {
		return nil, fmt.Errorf("qfastv2: unexpected scheme %q", u.Scheme)
	}
	host := u.Hostname()
	port := defaultPort(u.Port(), 443)
	if host == "" || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("qfastv2: missing host or port")
	}
	psk := ""
	if u.User != nil {
		psk = u.User.Username()
		if pass, ok := u.User.Password(); ok {
			psk += ":" + pass
		}
	}
	if psk == "" {
		return nil, fmt.Errorf("qfastv2: missing psk")
	}

	q, err := url.ParseQuery(strings.ReplaceAll(u.RawQuery, "+", "%2B"))
	if err != nil {
		return nil, err
	}
	for _, legacy := range qfastV1LegacyParams {
		if q.Has(legacy) {
			return nil, fmt.Errorf("qfastv2: unsupported legacy parameter %q", legacy)
		}
	}
	qs := map[string]any{}

	cipher := strings.ToLower(strings.TrimSpace(q.Get("cipher")))
	if cipher == "" {
		cipher = "aegis-128l"
	}
	switch cipher {
	case "aegis-128l", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305":
		qs["cipher"] = cipher
	default:
		return nil, fmt.Errorf("qfastv2: unsupported cipher %q", cipher)
	}

	priority := strings.ToLower(strings.TrimSpace(q.Get("priority")))
	if priority != "" {
		if priority != "zero-retx" && priority != "bandwidth" {
			return nil, fmt.Errorf("qfastv2: unsupported priority %q", priority)
		}
		qs["priority"] = priority
	} else if strings.TrimSpace(q.Get("cc")) == "" && strings.TrimSpace(q.Get("fec")) == "" {
		qs["priority"] = "zero-retx"
	}

	cc := strings.ToLower(strings.TrimSpace(q.Get("cc")))
	if cc != "" {
		switch cc {
		case "auto", "brutal", "reno":
			qs["congestion"] = cc
		default:
			return nil, fmt.Errorf("qfastv2: unsupported cc %q", cc)
		}
	}
	if up, has, err := parseQFastV2OptionalUint(q, "up"); err != nil {
		return nil, err
	} else if has && up > 0 {
		qs["upMbps"] = up
	}
	if down, has, err := parseQFastV2OptionalUint(q, "down"); err != nil {
		return nil, err
	} else if has && down > 0 {
		qs["downMbps"] = down
	}
	if lossCompRaw := strings.ToLower(strings.TrimSpace(q.Get("loss_comp"))); lossCompRaw != "" {
		switch lossCompRaw {
		case "1", "true":
			if cc == "brutal" {
				qs["brutalLossComp"] = true
			}
		case "0", "false":
		default:
			return nil, fmt.Errorf("qfastv2: invalid loss_comp %q", lossCompRaw)
		}
	}

	fec := map[string]any{}
	fecMode := strings.ToLower(strings.TrimSpace(q.Get("fec")))
	if fecMode != "" {
		if fecMode != "auto" && fecMode != "off" {
			return nil, fmt.Errorf("qfastv2: unsupported fec %q", fecMode)
		}
		fec["mode"] = fecMode
	}
	if maxOH, has, err := parseQFastV2OptionalUint(q, "fec_max"); err != nil {
		return nil, err
	} else if has {
		if maxOH > 100 {
			return nil, fmt.Errorf("qfastv2: fec_max must be 0..100, got %d", maxOH)
		}
		if maxOH > 0 && fecMode != "off" {
			fec["maxOverhead"] = maxOH
		}
	}
	if len(fec) > 0 {
		qs["fec"] = fec
	}

	if maxMTU, has, err := parseQFastV2OptionalUint(q, "max_mtu"); err != nil {
		return nil, err
	} else if has && maxMTU != 0 {
		if maxMTU < 1200 || maxMTU > 1452 {
			return nil, fmt.Errorf("qfastv2: max_mtu must be 0 or 1200..1452, got %d", maxMTU)
		}
		qs["maxMTU"] = maxMTU
	}
	if rwRaw := strings.TrimSpace(q.Get("rw")); rwRaw != "" {
		rw, err := strconv.ParseInt(rwRaw, 10, 32)
		if err != nil || rw < 0 {
			return nil, fmt.Errorf("qfastv2: invalid rw %q", rwRaw)
		}
		qs["replayWindowSec"] = rw
	}
	if kaRaw := strings.TrimSpace(q.Get("keepalive")); kaRaw != "" {
		ka, err := strconv.ParseUint(kaRaw, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("qfastv2: invalid keepalive %q", kaRaw)
		}
		qs["keepAliveSec"] = ka
	}
	if idle, has, err := parseQFastV2OptionalUint32(q, "idle"); err != nil {
		return nil, err
	} else if has && idle > 0 {
		qs["idleTimeoutSec"] = idle
	}
	if udpIdle, has, err := parseQFastV2OptionalUint32(q, "udp_idle"); err != nil {
		return nil, err
	} else if has && udpIdle > 0 {
		qs["udpIdleTimeoutSec"] = udpIdle
	}
	if swin, has, err := parseQFastV2OptionalUint(q, "swin"); err != nil {
		return nil, err
	} else if has && swin > 0 {
		if swin > math.MaxUint64>>20 {
			return nil, fmt.Errorf("qfastv2: swin overflow")
		}
		qs["streamReceiveWindow"] = swin * (1 << 20)
	}
	if cwin, has, err := parseQFastV2OptionalUint(q, "cwin"); err != nil {
		return nil, err
	} else if has && cwin > 0 {
		if cwin > math.MaxUint64>>20 {
			return nil, fmt.Errorf("qfastv2: cwin overflow")
		}
		qs["connReceiveWindow"] = cwin * (1 << 20)
	}

	ob := Outbound{
		"tag":      remark,
		"protocol": "qfastv2",
		"settings": map[string]any{
			"address": host,
			"port":    port,
			"psk":     psk,
		},
		"streamSettings": map[string]any{
			"network":         "qfastv2",
			"security":        "none",
			"qfastv2Settings": qs,
		},
	}
	identity := "qfastv2:" + psk + "@" + strings.ToLower(host) + ":" + strconv.Itoa(port) + "?" + canonicalQuery(q)
	return &ParseResult{
		Outbound: ob,
		Identity: identity,
	}, nil
}

func parseQFastV2OptionalUint(q url.Values, key string) (uint64, bool, error) {
	raw := strings.TrimSpace(q.Get(key))
	if raw == "" {
		return 0, false, nil
	}
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("qfastv2: invalid %s %q", key, raw)
	}
	return n, true, nil
}

func parseQFastV2OptionalUint32(q url.Values, key string) (uint64, bool, error) {
	raw := strings.TrimSpace(q.Get(key))
	if raw == "" {
		return 0, false, nil
	}
	n, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0, false, fmt.Errorf("qfastv2: invalid %s %q", key, raw)
	}
	return n, true, nil
}
