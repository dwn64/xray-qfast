package link

import (
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
)

func parseQFast(raw string) (*ParseResult, error) {
	u, remark, err := parseShareURL(raw)
	if err != nil {
		return nil, fmt.Errorf("qfast parse: %w", err)
	}
	if u.Scheme != "qfast" {
		return nil, fmt.Errorf("qfast: unexpected scheme %q", u.Scheme)
	}
	host := u.Hostname()
	port := defaultPort(u.Port(), 443)
	if host == "" || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("qfast: missing host or port")
	}
	psk := ""
	if u.User != nil {
		psk = u.User.Username()
		if pass, ok := u.User.Password(); ok {
			psk += ":" + pass
		}
	}
	if psk == "" {
		return nil, fmt.Errorf("qfast: missing psk")
	}

	q, err := url.ParseQuery(strings.ReplaceAll(u.RawQuery, "+", "%2B"))
	if err != nil {
		return nil, err
	}
	qs := map[string]any{}

	cipher := strings.ToLower(strings.TrimSpace(q.Get("cipher")))
	if cipher == "" {
		cipher = "aegis-128l"
	}
	qs["cipher"] = cipher

	if priority := strings.ToLower(strings.TrimSpace(q.Get("priority"))); priority != "" {
		qs["priority"] = priority
	} else if q.Get("cc") == "" && q.Get("fec") == "" && q.Get("fec_profile") == "" {
		qs["priority"] = "zero-retx"
	}
	if cc := strings.ToLower(strings.TrimSpace(q.Get("cc"))); cc != "" {
		qs["congestion"] = cc
	}
	if bbr := strings.ToLower(strings.TrimSpace(q.Get("bbr"))); bbr != "" {
		qs["bbrProfile"] = bbr
	}
	if up, ok := parsePositiveUint(q.Get("up")); ok {
		qs["upMbps"] = up
	}
	if down, ok := parsePositiveUint(q.Get("down")); ok {
		qs["downMbps"] = down
	}
	if q.Get("loss_comp") == "1" || strings.EqualFold(q.Get("loss_comp"), "true") {
		qs["brutalLossComp"] = true
	}

	fec := map[string]any{}
	if fecRaw := strings.ToLower(strings.TrimSpace(q.Get("fec"))); fecRaw != "" {
		if dStr, pStr, isFixed := strings.Cut(fecRaw, ":"); isFixed {
			d, err1 := strconv.ParseUint(dStr, 10, 32)
			p, err2 := strconv.ParseUint(pStr, 10, 32)
			if err1 == nil && err2 == nil {
				fec["mode"] = "fixed"
				fec["dataShards"] = d
				fec["parityShards"] = p
			}
		} else {
			fec["mode"] = fecRaw
		}
	}
	if prof := strings.ToLower(strings.TrimSpace(q.Get("fec_profile"))); prof != "" {
		fec["profile"] = prof
	}
	if maxOH, ok := parsePositiveUint(q.Get("fec_max")); ok {
		fec["maxOverhead"] = maxOH
	}
	if flush, ok := parsePositiveUint(q.Get("flush")); ok {
		fec["flushMs"] = flush
	}
	if small, ok := parsePositiveUint(q.Get("small")); ok {
		fec["smallThreshold"] = small
	}
	if dupRaw := strings.TrimSpace(q.Get("dup")); dupRaw == "0" || strings.EqualFold(dupRaw, "false") {
		fec["firstPktDup"] = false
	}
	if len(fec) > 0 {
		qs["fec"] = fec
	}

	if mtu, ok := parsePositiveUint(q.Get("mtu")); ok {
		qs["mtu"] = mtu
	}
	if rwRaw := strings.TrimSpace(q.Get("rw")); rwRaw != "" {
		if rw, err := strconv.ParseInt(rwRaw, 10, 32); err == nil && rw >= 0 {
			qs["replayWindowSec"] = rw
		}
	}
	if kaRaw := strings.TrimSpace(q.Get("keepalive")); kaRaw != "" {
		if ka, err := strconv.ParseUint(kaRaw, 10, 32); err == nil {
			qs["keepAliveSec"] = ka
		}
	}
	if idle, ok := parsePositiveUint(q.Get("idle")); ok {
		qs["idleTimeoutSec"] = idle
	}
	if udpIdle, ok := parsePositiveUint(q.Get("udp_idle")); ok {
		qs["udpIdleTimeoutSec"] = udpIdle
	}
	if swin, ok := parsePositiveUint(q.Get("swin")); ok && swin <= math.MaxUint64>>20 {
		qs["streamReceiveWindow"] = swin * (1 << 20)
	}
	if cwin, ok := parsePositiveUint(q.Get("cwin")); ok && cwin <= math.MaxUint64>>20 {
		qs["connReceiveWindow"] = cwin * (1 << 20)
	}

	ob := Outbound{
		"tag":      remark,
		"protocol": "qfast",
		"settings": map[string]any{
			"address": host,
			"port":    port,
			"psk":     psk,
		},
		"streamSettings": map[string]any{
			"network":       "qfast",
			"security":      "none",
			"qfastSettings": qs,
		},
	}
	identity := "qfast:" + psk + "@" + strings.ToLower(host) + ":" + strconv.Itoa(port) + "?" + canonicalQuery(q)
	return &ParseResult{
		Outbound: ob,
		Identity: identity,
	}, nil
}

func parsePositiveUint(raw string) (uint64, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	n, err := strconv.ParseUint(raw, 10, 64)
	return n, err == nil && n > 0
}
