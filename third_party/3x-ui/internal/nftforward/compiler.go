package nftforward

import (
	"fmt"
	"net/netip"
	"strings"
)

type resolvedTarget struct {
	addr   string
	isIPv6 bool
	port   int
	weight int
}

func normalizeProtocol(proto string) string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case ProtoTCP:
		return ProtoTCP
	case ProtoUDP:
		return ProtoUDP
	default:
		return ProtoBoth
	}
}

func normalizeFamily(fam string) string {
	switch strings.ToLower(strings.TrimSpace(fam)) {
	case FamilyIPv4:
		return FamilyIPv4
	case FamilyIPv6:
		return FamilyIPv6
	case FamilyDual:
		return FamilyDual
	default:
		return FamilyAuto
	}
}

func normalizeMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case ModeRedirect:
		return ModeRedirect
	case ModeLoadBalance:
		return ModeLoadBalance
	default:
		return ModeDNAT
	}
}

func normalizeSNAT(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case SNATStatic:
		return SNATStatic
	case SNATNone:
		return SNATNone
	default:
		return SNATMasquerade
	}
}

func normalizeLBStrategy(strategy string) string {
	switch strings.ToLower(strings.TrimSpace(strategy)) {
	case LBSourceHash:
		return LBSourceHash
	case LBRandom:
		return LBRandom
	case LBFailover:
		return LBFailover
	default:
		return LBRoundRobin
	}
}

func sanitizeComment(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 32 && r <= 126 && r != '"' && r != '\\' {
			b.WriteRune(r)
		}
		if b.Len() >= 64 {
			break
		}
	}
	return b.String()
}

func Compile(spec EngineSpec, rules []CompileRule) (CompileResult, error) {
	tableName := strings.TrimSpace(spec.TableName)
	if tableName == "" {
		tableName = DefaultTableName
	}
	if err := ValidateTableName(tableName); err != nil {
		return CompileResult{}, err
	}

	globalAllow4, globalAllow6, err := SplitPrefixes(spec.GlobalAllowlist)
	if err != nil {
		return CompileResult{}, fmt.Errorf("global allowlist: %w", err)
	}
	globalBlock4, globalBlock6, err := SplitPrefixes(spec.GlobalBlocklist)
	if err != nil {
		return CompileResult{}, fmt.Errorf("global blocklist: %w", err)
	}

	var flowDevices []string
	if spec.FlowtableEnabled {
		for _, dev := range spec.FlowtableDevices {
			d := strings.TrimSpace(dev)
			if d == "" {
				continue
			}
			if err := ValidateInterfaceName(d); err != nil {
				return CompileResult{}, fmt.Errorf("flowtable device: %w", err)
			}
			flowDevices = append(flowDevices, fmt.Sprintf("%q", d))
		}
	}

	var counters []string
	var sets []string
	var prerouting []string
	var natOutput []string
	var inputChain []string
	var outputChain []string
	var forwardChain []string
	var postrouting []string
	var warnings []string
	snippets := make(map[int]string, len(rules))

	if len(globalAllow4) > 0 {
		sets = append(sets, renderIPSet("global_allow4", "ipv4_addr", globalAllow4))
	}
	if len(globalAllow6) > 0 {
		sets = append(sets, renderIPSet("global_allow6", "ipv6_addr", globalAllow6))
	}
	if len(globalBlock4) > 0 {
		sets = append(sets, renderIPSet("global_block4", "ipv4_addr", globalBlock4))
		if len(globalAllow4) > 0 {
			prerouting = append(prerouting, "    ip saddr != @global_allow4 ip saddr @global_block4 return")
		} else {
			prerouting = append(prerouting, "    ip saddr @global_block4 return")
		}
	}
	if len(globalBlock6) > 0 {
		sets = append(sets, renderIPSet("global_block6", "ipv6_addr", globalBlock6))
		if len(globalAllow6) > 0 {
			prerouting = append(prerouting, "    ip6 saddr != @global_allow6 ip6 saddr @global_block6 return")
		} else {
			prerouting = append(prerouting, "    ip6 saddr @global_block6 return")
		}
	}

	if spec.GlobalMSSClamp {
		forwardChain = append(forwardChain, fmt.Sprintf("    tcp flags syn / syn,rst ct mark & 0x%08x == 0x%08x tcp option maxseg size set rt mtu", ConntrackMarkMask, ConntrackMarkPrefix))
	}

	activeCount := 0
	for _, r := range rules {
		if !r.Enabled || r.PausedReason != "" {
			continue
		}
		if r.ID <= 0 || r.ID > MaxRuleMarkID {
			return CompileResult{}, fmt.Errorf("rule %q has out-of-range ID %d", r.Name, r.ID)
		}
		compiled, warn, err := compileSingleRule(spec, r, len(flowDevices) > 0)
		if err != nil {
			return CompileResult{}, fmt.Errorf("rule %q (#%d): %w", r.Name, r.ID, err)
		}
		if warn != "" {
			warnings = append(warnings, warn)
		}
		if len(compiled.prerouting) == 0 {
			continue
		}
		activeCount++
		counters = append(counters, compiled.counters...)
		sets = append(sets, compiled.sets...)
		prerouting = append(prerouting, compiled.prerouting...)
		natOutput = append(natOutput, compiled.natOutput...)
		inputChain = append(inputChain, compiled.inputChain...)
		outputChain = append(outputChain, compiled.outputChain...)
		forwardChain = append(forwardChain, compiled.forwardChain...)
		postrouting = append(postrouting, compiled.postrouting...)
		snippets[r.ID] = strings.Join(compiled.snippetLines, "\n")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\n", tableName)
	fmt.Fprintf(&b, "delete table inet %s\n", tableName)
	fmt.Fprintf(&b, "table inet %s {\n", tableName)

	for _, c := range counters {
		b.WriteString(c)
	}
	for _, s := range sets {
		b.WriteString(s)
	}
	if len(flowDevices) > 0 {
		b.WriteString("  flowtable fastpath {\n")
		b.WriteString("    hook ingress priority filter\n")
		fmt.Fprintf(&b, "    devices = { %s }\n", strings.Join(sortedStrings(flowDevices), ", "))
		b.WriteString("  }\n")
	}

	writeChain(&b, "prerouting", "type nat hook prerouting priority dstnat; policy accept;", prerouting)
	if len(natOutput) > 0 {
		writeChain(&b, "nat_output", "type nat hook output priority dstnat; policy accept;", natOutput)
	}
	if len(inputChain) > 0 {
		writeChain(&b, "input", "type filter hook input priority filter - 10; policy accept;", inputChain)
	}
	if len(outputChain) > 0 {
		writeChain(&b, "output", "type filter hook output priority filter - 10; policy accept;", outputChain)
	}
	if len(forwardChain) > 0 {
		writeChain(&b, "forward", "type filter hook forward priority filter - 10; policy accept;", forwardChain)
	}
	if len(postrouting) > 0 {
		writeChain(&b, "postrouting", "type nat hook postrouting priority srcnat; policy accept;", postrouting)
	}

	b.WriteString("}\n")

	return CompileResult{
		TableName:       tableName,
		Script:          b.String(),
		ActiveRuleCount: activeCount,
		RuleSnippets:    snippets,
		Warnings:        warnings,
	}, nil
}

type ruleFragments struct {
	counters     []string
	sets         []string
	prerouting   []string
	natOutput    []string
	inputChain   []string
	outputChain  []string
	forwardChain []string
	postrouting  []string
	snippetLines []string
}

func compileSingleRule(spec EngineSpec, r CompileRule, flowAvailable bool) (ruleFragments, string, error) {
	var frag ruleFragments
	if err := ValidateInterfaceName(strings.TrimSpace(r.ListenInterface)); err != nil {
		return frag, "", err
	}
	if err := ValidateInterfaceName(strings.TrimSpace(r.OutInterface)); err != nil {
		return frag, "", err
	}
	portSpec, err := ParsePortSpec(r.ListenPort)
	if err != nil {
		return frag, "", err
	}

	var listenIP netip.Addr
	hasListenIP := false
	if strings.TrimSpace(r.ListenAddr) != "" {
		addr, aerr := netip.ParseAddr(strings.Trim(strings.TrimSpace(r.ListenAddr), "[]"))
		if aerr != nil {
			return frag, "", fmt.Errorf("invalid listen IP %q", r.ListenAddr)
		}
		listenIP = addr.Unmap()
		hasListenIP = true
	}

	allow4, allow6, err := SplitPrefixes(r.AllowedSources)
	if err != nil {
		return frag, "", fmt.Errorf("allowed sources: %w", err)
	}
	deny4, deny6, err := SplitPrefixes(r.BlockedSources)
	if err != nil {
		return frag, "", fmt.Errorf("blocked sources: %w", err)
	}

	mark := RuleMark(r.ID)
	markHex := fmt.Sprintf("0x%08x", mark)
	upCounter := fmt.Sprintf("r_%d_up", r.ID)
	downCounter := fmt.Sprintf("r_%d_down", r.ID)
	frag.counters = append(frag.counters,
		fmt.Sprintf("  counter %s {\n    packets %d bytes %d\n  }\n", upCounter, r.SeedUpPackets, r.SeedUpBytes),
		fmt.Sprintf("  counter %s {\n    packets %d bytes %d\n  }\n", downCounter, r.SeedDownPackets, r.SeedDownBytes),
	)

	allowSet4, allowSet6 := "", ""
	denySet4, denySet6 := "", ""
	if len(allow4) > 0 {
		allowSet4 = fmt.Sprintf("r_%d_allow4", r.ID)
		frag.sets = append(frag.sets, renderIPSet(allowSet4, "ipv4_addr", allow4))
	}
	if len(allow6) > 0 {
		allowSet6 = fmt.Sprintf("r_%d_allow6", r.ID)
		frag.sets = append(frag.sets, renderIPSet(allowSet6, "ipv6_addr", allow6))
	}
	if len(deny4) > 0 {
		denySet4 = fmt.Sprintf("r_%d_deny4", r.ID)
		frag.sets = append(frag.sets, renderIPSet(denySet4, "ipv4_addr", deny4))
	}
	if len(deny6) > 0 {
		denySet6 = fmt.Sprintf("r_%d_deny6", r.ID)
		frag.sets = append(frag.sets, renderIPSet(denySet6, "ipv6_addr", deny6))
	}

	mode := normalizeMode(r.Mode)
	protoExpr := buildL4MatchExpr(normalizeProtocol(r.Protocol), portSpec)
	iifPrefix := ""
	if iface := strings.TrimSpace(r.ListenInterface); iface != "" {
		iifPrefix = fmt.Sprintf("iifname %q ", iface)
	}
	comment := sanitizeComment(fmt.Sprintf("xui-r%d-%s", r.ID, r.Name))

	var emitV4, emitV6 bool
	switch mode {
	case ModeRedirect:
		if r.TargetPort < 1 || r.TargetPort > 65535 {
			return frag, "", fmt.Errorf("redirect target port must be 1..65535")
		}
		fam := normalizeFamily(r.AddressFamily)
		if hasListenIP {
			emitV4 = listenIP.Is4()
			emitV6 = listenIP.Is6()
		} else {
			emitV4 = fam == FamilyAuto || fam == FamilyDual || fam == FamilyIPv4
			emitV6 = fam == FamilyAuto || fam == FamilyDual || fam == FamilyIPv6
		}

		if emitV4 && emitV6 && !hasListenIP && allowSet4 == "" && allowSet6 == "" && denySet4 == "" && denySet6 == "" {
			line := fmt.Sprintf("    %s%sct mark set %s redirect to :%d comment %q", iifPrefix, protoExpr, markHex, r.TargetPort, comment)
			frag.prerouting = append(frag.prerouting, line)
			frag.snippetLines = append(frag.snippetLines, strings.TrimSpace(line))
		} else {
			if emitV4 && (len(r.AllowedSources) == 0 || allowSet4 != "") {
				match4 := buildFamilyMatch(false, hasListenIP, listenIP, allowSet4, denySet4)
				line := fmt.Sprintf("    %s%s%sct mark set %s redirect to :%d comment %q", iifPrefix, match4, protoExpr, markHex, r.TargetPort, comment)
				frag.prerouting = append(frag.prerouting, line)
				frag.snippetLines = append(frag.snippetLines, strings.TrimSpace(line))
			}
			if emitV6 && (len(r.AllowedSources) == 0 || allowSet6 != "") {
				match6 := buildFamilyMatch(true, hasListenIP, listenIP, allowSet6, denySet6)
				line := fmt.Sprintf("    %s%s%sct mark set %s redirect to :%d comment %q", iifPrefix, match6, protoExpr, markHex, r.TargetPort, comment)
				frag.prerouting = append(frag.prerouting, line)
				frag.snippetLines = append(frag.snippetLines, strings.TrimSpace(line))
			}
		}

		if len(frag.prerouting) == 0 {
			return frag, fmt.Sprintf("rule %q (#%d) skipped: no matching IP family for allowed sources", r.Name, r.ID), nil
		}

		if r.MaxConn > 0 {
			frag.inputChain = append(frag.inputChain, fmt.Sprintf("    ct mark %s ct state new ct count over %d drop", markHex, r.MaxConn))
		}
		if r.UpRateKBps > 0 {
			frag.inputChain = append(frag.inputChain, fmt.Sprintf("    ct mark %s ct direction original limit rate over %d kbytes/second drop", markHex, r.UpRateKBps))
		}
		if r.DownRateKBps > 0 {
			frag.outputChain = append(frag.outputChain, fmt.Sprintf("    ct mark %s ct direction reply limit rate over %d kbytes/second drop", markHex, r.DownRateKBps))
		}
		frag.inputChain = append(frag.inputChain, fmt.Sprintf("    ct mark %s ct direction original counter name %q", markHex, upCounter))
		frag.outputChain = append(frag.outputChain, fmt.Sprintf("    ct mark %s ct direction reply counter name %q", markHex, downCounter))
		return frag, "", nil

	case ModeDNAT:
		v4Addr, v6Addr, err := resolveRuleDNATAddresses(r)
		if err != nil {
			return frag, "", err
		}
		if v4Addr == "" && v6Addr == "" {
			return frag, fmt.Sprintf("rule %q (#%d) waiting for DDNS resolution of %q", r.Name, r.ID, r.TargetAddr), nil
		}
		dnatAction4, dnatAction6, err := buildDNATActions(r, portSpec, v4Addr, v6Addr)
		if err != nil {
			return frag, "", err
		}

		if dnatAction4 != "" && (!hasListenIP || listenIP.Is4()) && (len(r.AllowedSources) == 0 || allowSet4 != "") {
			emitV4 = true
			match4 := buildFamilyMatch(false, hasListenIP, listenIP, allowSet4, denySet4)
			line := fmt.Sprintf("    %s%s%sct mark set %s %s comment %q", iifPrefix, match4, protoExpr, markHex, dnatAction4, comment)
			frag.prerouting = append(frag.prerouting, line)
			frag.snippetLines = append(frag.snippetLines, strings.TrimSpace(line))
			if r.HairpinNAT {
				hpMatch := buildFamilyMatch(false, hasListenIP, listenIP, "", "")
				frag.natOutput = append(frag.natOutput, fmt.Sprintf("    %s%sct mark set %s %s comment %q", hpMatch, protoExpr, markHex, dnatAction4, comment+"-hairpin"))
			}
		}
		if dnatAction6 != "" && (!hasListenIP || listenIP.Is6()) && (len(r.AllowedSources) == 0 || allowSet6 != "") {
			emitV6 = true
			match6 := buildFamilyMatch(true, hasListenIP, listenIP, allowSet6, denySet6)
			line := fmt.Sprintf("    %s%s%sct mark set %s %s comment %q", iifPrefix, match6, protoExpr, markHex, dnatAction6, comment)
			frag.prerouting = append(frag.prerouting, line)
			frag.snippetLines = append(frag.snippetLines, strings.TrimSpace(line))
			if r.HairpinNAT {
				hpMatch := buildFamilyMatch(true, hasListenIP, listenIP, "", "")
				frag.natOutput = append(frag.natOutput, fmt.Sprintf("    %s%sct mark set %s %s comment %q", hpMatch, protoExpr, markHex, dnatAction6, comment+"-hairpin"))
			}
		}

	case ModeLoadBalance:
		if r.TargetPortEnd > 0 {
			return frag, "", fmt.Errorf("shifted port range is not supported in load_balance mode")
		}
		v4Targets, v6Targets, err := selectLoadBalanceTargets(r)
		if err != nil {
			return frag, "", err
		}
		if len(v4Targets) == 0 && len(v6Targets) == 0 {
			return frag, fmt.Sprintf("rule %q (#%d) skipped: no resolved active load-balance targets", r.Name, r.ID), nil
		}
		strategy := normalizeLBStrategy(r.LBStrategy)
		if len(v4Targets) > 0 && (!hasListenIP || listenIP.Is4()) && (len(r.AllowedSources) == 0 || allowSet4 != "") {
			emitV4 = true
			action4 := buildLBAction(false, strategy, v4Targets)
			match4 := buildFamilyMatch(false, hasListenIP, listenIP, allowSet4, denySet4)
			line := fmt.Sprintf("    %s%s%sct mark set %s %s comment %q", iifPrefix, match4, protoExpr, markHex, action4, comment)
			frag.prerouting = append(frag.prerouting, line)
			frag.snippetLines = append(frag.snippetLines, strings.TrimSpace(line))
		}
		if len(v6Targets) > 0 && (!hasListenIP || listenIP.Is6()) && (len(r.AllowedSources) == 0 || allowSet6 != "") {
			emitV6 = true
			action6 := buildLBAction(true, strategy, v6Targets)
			match6 := buildFamilyMatch(true, hasListenIP, listenIP, allowSet6, denySet6)
			line := fmt.Sprintf("    %s%s%sct mark set %s %s comment %q", iifPrefix, match6, protoExpr, markHex, action6, comment)
			frag.prerouting = append(frag.prerouting, line)
			frag.snippetLines = append(frag.snippetLines, strings.TrimSpace(line))
		}
	}

	if len(frag.prerouting) == 0 {
		return frag, fmt.Sprintf("rule %q (#%d) skipped: no active forwarding family matched", r.Name, r.ID), nil
	}

	if r.MSSClamp && !spec.GlobalMSSClamp {
		frag.forwardChain = append(frag.forwardChain, fmt.Sprintf("    tcp flags syn / syn,rst ct mark %s tcp option maxseg size set rt mtu", markHex))
	}
	if r.DSCP > 0 && r.DSCP <= 63 {
		if emitV4 {
			frag.forwardChain = append(frag.forwardChain, fmt.Sprintf("    ct mark %s meta nfproto ipv4 ip dscp set %d", markHex, r.DSCP))
		}
		if emitV6 {
			frag.forwardChain = append(frag.forwardChain, fmt.Sprintf("    ct mark %s meta nfproto ipv6 ip6 dscp set %d", markHex, r.DSCP))
		}
	}
	if r.MaxConn > 0 {
		frag.forwardChain = append(frag.forwardChain, fmt.Sprintf("    ct mark %s ct state new ct count over %d drop", markHex, r.MaxConn))
	}
	if r.UpRateKBps > 0 {
		frag.forwardChain = append(frag.forwardChain, fmt.Sprintf("    ct mark %s ct direction original limit rate over %d kbytes/second drop", markHex, r.UpRateKBps))
	}
	if r.DownRateKBps > 0 {
		frag.forwardChain = append(frag.forwardChain, fmt.Sprintf("    ct mark %s ct direction reply limit rate over %d kbytes/second drop", markHex, r.DownRateKBps))
	}
	if flowAvailable && r.UpRateKBps == 0 && r.DownRateKBps == 0 {
		frag.forwardChain = append(frag.forwardChain, fmt.Sprintf("    meta l4proto { tcp, udp } ct mark %s ct state established flow add @fastpath", markHex))
	}

	verdict := ""
	if spec.AcceptForward {
		verdict = " accept"
	}
	frag.forwardChain = append(frag.forwardChain,
		fmt.Sprintf("    ct mark %s ct direction original counter name %q%s", markHex, upCounter, verdict),
		fmt.Sprintf("    ct mark %s ct direction reply counter name %q%s", markHex, downCounter, verdict),
	)

	snatLines, err := buildPostroutingSNAT(r, markHex, emitV4, emitV6)
	if err != nil {
		return frag, "", err
	}
	frag.postrouting = append(frag.postrouting, snatLines...)

	return frag, "", nil
}

func buildL4MatchExpr(proto string, spec PortSpec) string {
	expr := spec.NftExpr()
	switch proto {
	case ProtoTCP:
		return fmt.Sprintf("meta l4proto tcp tcp dport %s ", expr)
	case ProtoUDP:
		return fmt.Sprintf("meta l4proto udp udp dport %s ", expr)
	default:
		return fmt.Sprintf("meta l4proto { tcp, udp } th dport %s ", expr)
	}
}

func buildFamilyMatch(isV6 bool, hasListenIP bool, listenIP netip.Addr, allowSet string, denySet string) string {
	var parts []string
	if isV6 {
		parts = append(parts, "meta nfproto ipv6")
		if hasListenIP && listenIP.Is6() {
			parts = append(parts, fmt.Sprintf("ip6 daddr %s", listenIP.String()))
		}
		if denySet != "" {
			parts = append(parts, fmt.Sprintf("ip6 saddr != @%s", denySet))
		}
		if allowSet != "" {
			parts = append(parts, fmt.Sprintf("ip6 saddr @%s", allowSet))
		}
	} else {
		parts = append(parts, "meta nfproto ipv4")
		if hasListenIP && listenIP.Is4() {
			parts = append(parts, fmt.Sprintf("ip daddr %s", listenIP.String()))
		}
		if denySet != "" {
			parts = append(parts, fmt.Sprintf("ip saddr != @%s", denySet))
		}
		if allowSet != "" {
			parts = append(parts, fmt.Sprintf("ip saddr @%s", allowSet))
		}
	}
	return strings.Join(parts, " ") + " "
}

func resolveRuleDNATAddresses(r CompileRule) (v4 string, v6 string, err error) {
	if err := ValidateHostOrIP(r.TargetAddr); err != nil {
		return "", "", err
	}
	fam := normalizeFamily(r.AddressFamily)
	trimmed := strings.Trim(strings.TrimSpace(r.TargetAddr), "[]")
	if addr, parseErr := netip.ParseAddr(trimmed); parseErr == nil {
		unmapped := addr.Unmap()
		if unmapped.Is4() {
			if fam == FamilyIPv6 {
				return "", "", fmt.Errorf("target %q is IPv4 but rule family is ipv6", r.TargetAddr)
			}
			return unmapped.String(), "", nil
		}
		if fam == FamilyIPv4 {
			return "", "", fmt.Errorf("target %q is IPv6 but rule family is ipv4", r.TargetAddr)
		}
		return "", unmapped.String(), nil
	}

	if fam != FamilyIPv6 && strings.TrimSpace(r.ResolvedIPv4) != "" {
		addr, aerr := netip.ParseAddr(strings.TrimSpace(r.ResolvedIPv4))
		if aerr == nil && addr.Unmap().Is4() {
			v4 = addr.Unmap().String()
		}
	}
	if fam != FamilyIPv4 && strings.TrimSpace(r.ResolvedIPv6) != "" {
		addr, aerr := netip.ParseAddr(strings.Trim(strings.TrimSpace(r.ResolvedIPv6), "[]"))
		if aerr == nil && addr.Is6() {
			v6 = addr.String()
		}
	}
	return v4, v6, nil
}

func buildDNATActions(r CompileRule, listenSpec PortSpec, v4Addr string, v6Addr string) (act4 string, act6 string, err error) {
	if r.TargetPort < 0 || r.TargetPort > 65535 {
		return "", "", fmt.Errorf("invalid target port %d", r.TargetPort)
	}
	if r.TargetPortEnd > 0 {
		if !listenSpec.IsSingleRange() {
			return "", "", fmt.Errorf("shifted target port range requires a single contiguous listen port range")
		}
		srcRange := listenSpec.Ranges[0]
		srcSpan := srcRange.End - srcRange.Start
		dstSpan := r.TargetPortEnd - r.TargetPort
		if r.TargetPort < 1 || r.TargetPortEnd > 65535 || dstSpan != srcSpan {
			return "", "", fmt.Errorf("shifted target port range %d-%d must have the exact same span (%d ports) as listen range %d-%d", r.TargetPort, r.TargetPortEnd, srcSpan+1, srcRange.Start, srcRange.End)
		}
		if srcSpan+1 > MaxShiftedPortRangeSize {
			return "", "", fmt.Errorf("shifted port range span %d exceeds maximum %d (use 1:1 same-port range for larger spans)", srcSpan+1, MaxShiftedPortRangeSize)
		}
		entries := make([]string, 0, srcSpan+1)
		for offset := 0; offset <= srcSpan; offset++ {
			entries = append(entries, fmt.Sprintf("%d : %d", srcRange.Start+offset, r.TargetPort+offset))
		}
		mapExpr := "th dport map { " + strings.Join(entries, ", ") + " }"
		if v4Addr != "" {
			act4 = fmt.Sprintf("dnat ip to %s : %s", v4Addr, mapExpr)
		}
		if v6Addr != "" {
			act6 = fmt.Sprintf("dnat ip6 to %s : %s", v6Addr, mapExpr)
		}
		return act4, act6, nil
	}

	if r.TargetPort == 0 {
		if len(listenSpec.Ranges) != 1 {
			return "", "", fmt.Errorf("multi-segment listen ports require an explicit target port")
		}
		if v4Addr != "" {
			act4 = fmt.Sprintf("dnat ip to %s", v4Addr)
		}
		if v6Addr != "" {
			act6 = fmt.Sprintf("dnat ip6 to %s", v6Addr)
		}
		return act4, act6, nil
	}

	if v4Addr != "" {
		act4 = fmt.Sprintf("dnat ip to %s:%d", v4Addr, r.TargetPort)
	}
	if v6Addr != "" {
		act6 = fmt.Sprintf("dnat ip6 to [%s]:%d", v6Addr, r.TargetPort)
	}
	return act4, act6, nil
}

func selectLoadBalanceTargets(r CompileRule) (v4 []resolvedTarget, v6 []resolvedTarget, err error) {
	if len(r.Targets) == 0 {
		return nil, nil, fmt.Errorf("load_balance rule requires at least one target")
	}
	fam := normalizeFamily(r.AddressFamily)
	strategy := normalizeLBStrategy(r.LBStrategy)

	type candidate struct {
		ep   TargetEndpoint
		v4   string
		v6   string
		good bool
	}
	var primaries, backups []candidate
	for _, ep := range r.Targets {
		if !ep.Enabled {
			continue
		}
		if ep.Port < 1 || ep.Port > 65535 {
			return nil, nil, fmt.Errorf("target %q has invalid port %d", ep.Address, ep.Port)
		}
		if err := ValidateHostOrIP(ep.Address); err != nil {
			return nil, nil, err
		}
		c := candidate{ep: ep, good: ep.Healthy == nil || *ep.Healthy}
		trimmed := strings.Trim(strings.TrimSpace(ep.Address), "[]")
		if addr, perr := netip.ParseAddr(trimmed); perr == nil {
			if addr.Unmap().Is4() {
				c.v4 = addr.Unmap().String()
			} else {
				c.v6 = addr.String()
			}
		} else {
			if addr4, aerr := netip.ParseAddr(strings.TrimSpace(ep.ResolvedIPv4)); aerr == nil && addr4.Unmap().Is4() {
				c.v4 = addr4.Unmap().String()
			}
			if addr6, aerr := netip.ParseAddr(strings.Trim(strings.TrimSpace(ep.ResolvedIPv6), "[]")); aerr == nil && addr6.Is6() {
				c.v6 = addr6.String()
			}
		}
		if ep.Backup {
			backups = append(backups, c)
		} else {
			primaries = append(primaries, c)
		}
	}

	pickPool := func(isV6 bool) []resolvedTarget {
		extract := func(list []candidate, requireGood bool) []resolvedTarget {
			var out []resolvedTarget
			for _, c := range list {
				if requireGood && !c.good {
					continue
				}
				ip := c.v4
				if isV6 {
					ip = c.v6
				}
				if ip == "" {
					continue
				}
				w := c.ep.Weight
				if w < 1 {
					w = 1
				}
				if w > 64 {
					w = 64
				}
				out = append(out, resolvedTarget{addr: ip, isIPv6: isV6, port: c.ep.Port, weight: w})
				if strategy == LBFailover && len(out) == 1 {
					return out
				}
			}
			return out
		}
		if pool := extract(primaries, true); len(pool) > 0 {
			return pool
		}
		if pool := extract(backups, true); len(pool) > 0 {
			return pool
		}
		if pool := extract(primaries, false); len(pool) > 0 {
			return pool
		}
		return extract(backups, false)
	}

	if fam != FamilyIPv6 {
		v4 = pickPool(false)
	}
	if fam != FamilyIPv4 {
		v6 = pickPool(true)
	}
	return v4, v6, nil
}

func buildLBAction(isV6 bool, strategy string, targets []resolvedTarget) string {
	familyKw := "ip"
	hashExpr := "jhash ip saddr"
	if isV6 {
		familyKw = "ip6"
		hashExpr = "jhash ip6 saddr"
	}
	if len(targets) == 1 {
		t := targets[0]
		if isV6 {
			return fmt.Sprintf("dnat ip6 to [%s]:%d", t.addr, t.port)
		}
		return fmt.Sprintf("dnat ip to %s:%d", t.addr, t.port)
	}

	var slots []string
	slotIdx := 0
	for _, t := range targets {
		for range t.weight {
			slots = append(slots, fmt.Sprintf("%d : %s . %d", slotIdx, t.addr, t.port))
			slotIdx++
		}
	}
	selector := fmt.Sprintf("numgen inc mod %d", slotIdx)
	switch strategy {
	case LBSourceHash:
		selector = fmt.Sprintf("%s mod %d", hashExpr, slotIdx)
	case LBRandom:
		selector = fmt.Sprintf("numgen random mod %d", slotIdx)
	}
	return fmt.Sprintf("dnat %s to %s map { %s }", familyKw, selector, strings.Join(slots, ", "))
}

func buildPostroutingSNAT(r CompileRule, markHex string, emitV4 bool, emitV6 bool) ([]string, error) {
	snat := normalizeSNAT(r.SNATMode)
	if snat == SNATNone {
		return nil, nil
	}
	oifExpr := ""
	if iface := strings.TrimSpace(r.OutInterface); iface != "" {
		oifExpr = fmt.Sprintf("oifname %q ", iface)
	}
	if snat == SNATMasquerade {
		return []string{fmt.Sprintf("    ct mark %s %smasquerade", markHex, oifExpr)}, nil
	}

	var lines []string
	if emitV4 {
		raw4 := strings.TrimSpace(r.SNATAddr)
		if raw4 == "" {
			return nil, fmt.Errorf("static SNAT mode requires an IPv4 SNAT address")
		}
		addr4, err := netip.ParseAddr(raw4)
		if err != nil || !addr4.Unmap().Is4() {
			return nil, fmt.Errorf("invalid IPv4 SNAT address %q", r.SNATAddr)
		}
		lines = append(lines, fmt.Sprintf("    ct mark %s %smeta nfproto ipv4 snat ip to %s", markHex, oifExpr, addr4.Unmap().String()))
	}
	if emitV6 {
		raw6 := strings.Trim(strings.TrimSpace(r.SNATAddrV6), "[]")
		if raw6 == "" {
			return nil, fmt.Errorf("static SNAT mode on IPv6 rule requires an IPv6 SNAT address")
		}
		addr6, err := netip.ParseAddr(raw6)
		if err != nil || !addr6.Is6() {
			return nil, fmt.Errorf("invalid IPv6 SNAT address %q", r.SNATAddrV6)
		}
		lines = append(lines, fmt.Sprintf("    ct mark %s %smeta nfproto ipv6 snat ip6 to %s", markHex, oifExpr, addr6.String()))
	}
	return lines, nil
}

func renderIPSet(name string, nftType string, elements []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  set %s {\n", name)
	fmt.Fprintf(&b, "    type %s\n", nftType)
	b.WriteString("    flags interval\n")
	b.WriteString("    auto-merge\n")
	fmt.Fprintf(&b, "    elements = { %s }\n", strings.Join(elements, ", "))
	b.WriteString("  }\n")
	return b.String()
}

func writeChain(b *strings.Builder, name string, header string, lines []string) {
	fmt.Fprintf(b, "  chain %s {\n", name)
	fmt.Fprintf(b, "    %s\n", header)
	for _, line := range lines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteString("  }\n")
}
