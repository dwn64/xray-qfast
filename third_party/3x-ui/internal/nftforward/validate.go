package nftforward

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	tableNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	ifaceNameRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
	domainRe    = regexp.MustCompile(`^(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*\.?$`)
)

type PortRange struct {
	Start int
	End   int
}

type PortSpec struct {
	Ranges []PortRange
}

func (p PortSpec) IsSinglePort() bool {
	return len(p.Ranges) == 1 && p.Ranges[0].Start == p.Ranges[0].End
}

func (p PortSpec) IsSingleRange() bool {
	return len(p.Ranges) == 1 && p.Ranges[0].Start < p.Ranges[0].End
}

func (p PortSpec) Count() int {
	total := 0
	for _, r := range p.Ranges {
		total += r.End - r.Start + 1
	}
	return total
}

func (p PortSpec) Contains(port int) bool {
	for _, r := range p.Ranges {
		if port >= r.Start && port <= r.End {
			return true
		}
	}
	return false
}

func (p PortSpec) NftExpr() string {
	parts := make([]string, 0, len(p.Ranges))
	for _, r := range p.Ranges {
		if r.Start == r.End {
			parts = append(parts, strconv.Itoa(r.Start))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", r.Start, r.End))
		}
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

func ParsePortSpec(raw string) (PortSpec, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return PortSpec{}, fmt.Errorf("listen port is required")
	}
	tokens := strings.Split(cleaned, ",")
	ranges := make([]PortRange, 0, len(tokens))
	for _, tok := range tokens {
		part := strings.TrimSpace(tok)
		if part == "" {
			return PortSpec{}, fmt.Errorf("invalid empty segment in port specification %q", raw)
		}
		if startStr, endStr, isRange := strings.Cut(part, "-"); isRange {
			start, err1 := parseSinglePort(strings.TrimSpace(startStr))
			end, err2 := parseSinglePort(strings.TrimSpace(endStr))
			if err1 != nil || err2 != nil {
				return PortSpec{}, fmt.Errorf("invalid port range %q", part)
			}
			if start > end {
				return PortSpec{}, fmt.Errorf("port range start %d exceeds end %d", start, end)
			}
			ranges = append(ranges, PortRange{Start: start, End: end})
			continue
		}
		port, err := parseSinglePort(part)
		if err != nil {
			return PortSpec{}, err
		}
		ranges = append(ranges, PortRange{Start: port, End: port})
	}
	return PortSpec{Ranges: ranges}, nil
}

func parseSinglePort(s string) (int, error) {
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("port %q must be an integer between 1 and 65535", s)
	}
	return port, nil
}

func PortSpecsOverlap(a, b PortSpec) (int, bool) {
	for _, ra := range a.Ranges {
		for _, rb := range b.Ranges {
			lo := max(ra.Start, rb.Start)
			hi := min(ra.End, rb.End)
			if lo <= hi {
				return lo, true
			}
		}
	}
	return 0, false
}

func ValidateTableName(name string) error {
	if !tableNameRe.MatchString(name) {
		return fmt.Errorf("invalid nftables table name %q", name)
	}
	return nil
}

func ValidateInterfaceName(iface string) error {
	if iface == "" {
		return nil
	}
	if !ifaceNameRe.MatchString(iface) {
		return fmt.Errorf("invalid network interface name %q", iface)
	}
	return nil
}

func ValidateHostOrIP(host string) error {
	trimmed := strings.TrimSpace(strings.Trim(host, "[]"))
	if trimmed == "" {
		return fmt.Errorf("target address is required")
	}
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return nil
	}
	if len(trimmed) > 253 || !domainRe.MatchString(trimmed) {
		return fmt.Errorf("invalid IP or domain name %q", host)
	}
	return nil
}

func ParsePrefixLines(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ';' || r == ' ' || r == '\t'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if trimmed := strings.TrimSpace(f); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func SplitPrefixes(entries []string) (v4 []string, v6 []string, err error) {
	seen4 := make(map[string]struct{})
	seen6 := make(map[string]struct{})
	for _, raw := range entries {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			pfx, perr := netip.ParsePrefix(item)
			if perr != nil {
				return nil, nil, fmt.Errorf("invalid CIDR prefix %q", item)
			}
			norm := pfx.Masked().String()
			if pfx.Addr().Is4() {
				if _, ok := seen4[norm]; !ok {
					seen4[norm] = struct{}{}
					v4 = append(v4, norm)
				}
			} else {
				if _, ok := seen6[norm]; !ok {
					seen6[norm] = struct{}{}
					v6 = append(v6, norm)
				}
			}
			continue
		}
		addr, aerr := netip.ParseAddr(strings.Trim(item, "[]"))
		if aerr != nil {
			return nil, nil, fmt.Errorf("invalid IP address %q", item)
		}
		norm := addr.Unmap().String()
		if addr.Unmap().Is4() {
			if _, ok := seen4[norm]; !ok {
				seen4[norm] = struct{}{}
				v4 = append(v4, norm)
			}
		} else {
			if _, ok := seen6[norm]; !ok {
				seen6[norm] = struct{}{}
				v6 = append(v6, norm)
			}
		}
	}
	return v4, v6, nil
}

func protocolsOverlap(a, b string) bool {
	na := normalizeProtocol(a)
	nb := normalizeProtocol(b)
	return na == ProtoBoth || nb == ProtoBoth || na == nb
}

func familiesMayOverlap(a, b string) bool {
	fa := normalizeFamily(a)
	fb := normalizeFamily(b)
	if fa == FamilyAuto || fb == FamilyAuto || fa == FamilyDual || fb == FamilyDual {
		return true
	}
	return fa == fb
}

func scopesOverlap(addrA, ifaceA, addrB, ifaceB string) bool {
	if addrA != "" && addrB != "" && !strings.EqualFold(addrA, addrB) {
		return false
	}
	if ifaceA != "" && ifaceB != "" && ifaceA != ifaceB {
		return false
	}
	return true
}

func DetectRuleConflicts(rules []CompileRule, panelPort int, allowPanelPort bool) error {
	type parsedEntry struct {
		rule CompileRule
		spec PortSpec
	}
	active := make([]parsedEntry, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled || r.PausedReason != "" {
			continue
		}
		spec, err := ParsePortSpec(r.ListenPort)
		if err != nil {
			return fmt.Errorf("rule %q: %w", r.Name, err)
		}
		if !allowPanelPort && panelPort > 0 && spec.Contains(panelPort) && protocolsOverlap(r.Protocol, ProtoTCP) {
			if strings.TrimSpace(r.ListenAddr) == "" {
				return fmt.Errorf("rule %q listen port %s includes the active 3x-ui panel TCP port %d, which would lock out web access", r.Name, r.ListenPort, panelPort)
			}
		}
		for _, prev := range active {
			if !protocolsOverlap(r.Protocol, prev.rule.Protocol) {
				continue
			}
			if !familiesMayOverlap(r.AddressFamily, prev.rule.AddressFamily) {
				continue
			}
			if !scopesOverlap(strings.TrimSpace(r.ListenAddr), strings.TrimSpace(r.ListenInterface), strings.TrimSpace(prev.rule.ListenAddr), strings.TrimSpace(prev.rule.ListenInterface)) {
				continue
			}
			if port, hit := PortSpecsOverlap(spec, prev.spec); hit {
				return fmt.Errorf("rule %q listen port %d conflicts with enabled rule %q (#%d)", r.Name, port, prev.rule.Name, prev.rule.ID)
			}
		}
		active = append(active, parsedEntry{rule: r, spec: spec})
	}
	return nil
}

// ParseQuickRulesText parses batch quick-add lines formatted as:
// "<listenPort> <targetHost:port | :localPort | targetHost> [both|tcp|udp] [name...]".
func ParseQuickRulesText(raw string) ([]QuickRuleDraft, error) {
	lines := strings.Split(raw, "\n")
	drafts := make([]QuickRuleDraft, 0, len(lines))
	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			return nil, fmt.Errorf("line %d: expected '<listenPort> <target> [protocol] [name]'", idx+1)
		}
		listenSpec, err := ParsePortSpec(fields[0])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", idx+1, err)
		}

		targetToken := fields[1]
		mode := ModeDNAT
		targetAddr := ""
		targetPort := 0

		if strings.HasPrefix(targetToken, ":") {
			mode = ModeRedirect
			p, perr := parseSinglePort(strings.TrimPrefix(targetToken, ":"))
			if perr != nil {
				return nil, fmt.Errorf("line %d: invalid redirect target port %q", idx+1, targetToken)
			}
			targetPort = p
		} else if host, portStr, splitErr := net.SplitHostPort(targetToken); splitErr == nil {
			if host == "" || host == "127.0.0.1" || host == "::1" || strings.EqualFold(host, "localhost") {
				if host == "" {
					mode = ModeRedirect
				}
			}
			if mode == ModeDNAT {
				if herr := ValidateHostOrIP(host); herr != nil {
					return nil, fmt.Errorf("line %d: %w", idx+1, herr)
				}
				targetAddr = strings.Trim(host, "[]")
			}
			p, perr := parseSinglePort(portStr)
			if perr != nil {
				return nil, fmt.Errorf("line %d: %w", idx+1, perr)
			}
			targetPort = p
		} else {
			if herr := ValidateHostOrIP(targetToken); herr != nil {
				return nil, fmt.Errorf("line %d: invalid target %q (expected host:port, :port, or host for 1:1 range)", idx+1, targetToken)
			}
			if !listenSpec.IsSingleRange() && !listenSpec.IsSinglePort() {
				return nil, fmt.Errorf("line %d: target port can only be omitted for single-port or contiguous-range 1:1 forwarding", idx+1)
			}
			targetAddr = strings.Trim(targetToken, "[]")
		}

		proto := ProtoBoth
		nameStart := 2
		if len(fields) > 2 {
			cand := strings.ToLower(fields[2])
			if cand == ProtoBoth || cand == ProtoTCP || cand == ProtoUDP || cand == "tcp+udp" {
				if cand == "tcp+udp" {
					proto = ProtoBoth
				} else {
					proto = cand
				}
				nameStart = 3
			}
		}
		name := ""
		if len(fields) > nameStart {
			name = strings.Join(fields[nameStart:], " ")
		}
		if name == "" {
			if mode == ModeRedirect {
				name = fmt.Sprintf("Redirect-%s-to-%d", fields[0], targetPort)
			} else if targetPort > 0 {
				name = fmt.Sprintf("Fwd-%s-to-%s-%d", fields[0], targetAddr, targetPort)
			} else {
				name = fmt.Sprintf("Fwd-%s-to-%s", fields[0], targetAddr)
			}
		}

		drafts = append(drafts, QuickRuleDraft{
			Name:       name,
			Mode:       mode,
			Protocol:   proto,
			ListenPort: fields[0],
			TargetAddr: targetAddr,
			TargetPort: targetPort,
		})
	}
	if len(drafts) == 0 {
		return nil, fmt.Errorf("no rules found in input")
	}
	return drafts, nil
}

func sortedStrings(in []string) []string {
	cp := append([]string(nil), in...)
	sort.Strings(cp)
	return cp
}
