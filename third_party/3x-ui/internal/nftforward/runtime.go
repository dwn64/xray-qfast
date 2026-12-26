package nftforward

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	sysctlIPv4ForwardPath    = "/proc/sys/net/ipv4/ip_forward"
	sysctlIPv6ForwardPath    = "/proc/sys/net/ipv6/conf/all/forwarding"
	sysctlConntrackCountPath = "/proc/sys/net/netfilter/nf_conntrack_count"
	sysctlConntrackMaxPath   = "/proc/sys/net/netfilter/nf_conntrack_max"
	procKernelReleasePath    = "/proc/sys/kernel/osrelease"
)

func ReadSysctlStatus() SysctlStatus {
	var st SysctlStatus
	st.IPv4Forward = readProcInt(sysctlIPv4ForwardPath) == 1
	st.IPv6Forward = readProcInt(sysctlIPv6ForwardPath) == 1
	st.ConntrackCount = readProcInt(sysctlConntrackCountPath)
	st.ConntrackMax = readProcInt(sysctlConntrackMaxPath)
	st.SysctlWritableV4 = isFileWritable(sysctlIPv4ForwardPath)
	st.SysctlWritableV6 = isFileWritable(sysctlIPv6ForwardPath)
	if raw, err := os.ReadFile(procKernelReleasePath); err == nil {
		st.KernelRelease = strings.TrimSpace(string(raw))
	}
	return st
}

func ApplySysctlForwarding(enableIPv4 bool, enableIPv6 bool) error {
	var errs []string
	if enableIPv4 {
		if err := os.WriteFile(sysctlIPv4ForwardPath, []byte("1\n"), 0o644); err != nil {
			errs = append(errs, fmt.Sprintf("enable net.ipv4.ip_forward: %v", err))
		}
	}
	if enableIPv6 {
		if _, statErr := os.Stat(sysctlIPv6ForwardPath); statErr == nil {
			if err := os.WriteFile(sysctlIPv6ForwardPath, []byte("1\n"), 0o644); err != nil {
				errs = append(errs, fmt.Sprintf("enable net.ipv6.conf.all.forwarding: %v", err))
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func readProcInt(path string) int64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func isFileWritable(path string) bool {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func ReadActiveConntrack(ruleNames map[int]string, limit int) []ConntrackEntry {
	for _, candidate := range []string{"/proc/net/nf_conntrack", "/proc/net/ip_conntrack"} {
		raw, err := os.ReadFile(candidate)
		if err == nil {
			return ParseConntrackText(string(raw), ruleNames, limit)
		}
	}
	return []ConntrackEntry{}
}

func ParseConntrackText(raw string, ruleNames map[int]string, limit int) []ConntrackEntry {
	if limit <= 0 {
		limit = 200
	}
	lines := strings.Split(raw, "\n")
	out := make([]ConntrackEntry, 0)
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		var markVal uint32
		hasMark := false
		for _, f := range fields {
			if valStr, ok := strings.CutPrefix(f, "mark="); ok {
				parsed, err := strconv.ParseUint(valStr, 10, 32)
				if err == nil {
					markVal = uint32(parsed)
					hasMark = true
				}
				break
			}
		}
		if !hasMark {
			continue
		}
		ruleID, matched := RuleIDFromMark(markVal)
		if !matched {
			continue
		}

		entry := ConntrackEntry{
			RuleID:   ruleID,
			RuleName: ruleNames[ruleID],
			Family:   fields[0],
			Protocol: fields[2],
		}
		if len(fields) > 4 {
			if ttl, err := strconv.Atoi(fields[4]); err == nil {
				entry.TimeoutSec = ttl
			}
		}
		if len(fields) > 5 && !strings.Contains(fields[5], "=") && !strings.HasPrefix(fields[5], "[") {
			entry.State = fields[5]
		}

		seenTuple := 0
		for _, f := range fields {
			k, v, isKV := strings.Cut(f, "=")
			if !isKV {
				continue
			}
			switch k {
			case "src":
				seenTuple++
				switch seenTuple {
				case 1:
					entry.ClientAddr = v
				case 2:
					entry.TargetAddr = v
				}
			case "dst":
				if seenTuple == 1 {
					entry.ListenAddr = v
				}
			case "sport":
				p, _ := strconv.Atoi(v)
				switch seenTuple {
				case 1:
					entry.ClientPort = p
				case 2:
					entry.TargetPort = p
				}
			case "dport":
				p, _ := strconv.Atoi(v)
				if seenTuple == 1 {
					entry.ListenPort = p
				}
			case "packets":
				pkts, _ := strconv.ParseUint(v, 10, 64)
				switch seenTuple {
				case 1:
					entry.UpPackets = pkts
				case 2:
					entry.DownPacket = pkts
				}
			case "bytes":
				bts, _ := strconv.ParseUint(v, 10, 64)
				switch seenTuple {
				case 1:
					entry.UpBytes = bts
				case 2:
					entry.DownBytes = bts
				}
			}
		}
		out = append(out, entry)
	}

	sort.Slice(out, func(i, j int) bool {
		return (out[i].UpBytes + out[i].DownBytes) > (out[j].UpBytes + out[j].DownBytes)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func ResolveAddress(ctx context.Context, host string) (ipv4 string, ipv6 string, err error) {
	trimmed := strings.Trim(strings.TrimSpace(host), "[]")
	if trimmed == "" {
		return "", "", fmt.Errorf("empty host")
	}
	if addr, perr := netip.ParseAddr(trimmed); perr == nil {
		unmapped := addr.Unmap()
		if unmapped.Is4() {
			return unmapped.String(), "", nil
		}
		return "", unmapped.String(), nil
	}

	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, trimmed)
	if err != nil {
		return "", "", err
	}
	for _, item := range addrs {
		parsed, ok := netip.AddrFromSlice(item.IP)
		if !ok {
			continue
		}
		unmapped := parsed.Unmap()
		if unmapped.Is4() && ipv4 == "" {
			ipv4 = unmapped.String()
		} else if unmapped.Is6() && ipv6 == "" {
			ipv6 = unmapped.String()
		}
	}
	if ipv4 == "" && ipv6 == "" {
		return "", "", fmt.Errorf("no A or AAAA records found for %q", trimmed)
	}
	return ipv4, ipv6, nil
}

func ProbeTargetTCP(ctx context.Context, host string, port int, timeout time.Duration) TargetProbeResult {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	res := TargetProbeResult{
		Address: host,
		Port:    port,
	}
	resolveCtx, cancelResolve := context.WithTimeout(ctx, timeout)
	defer cancelResolve()

	v4, v6, err := ResolveAddress(resolveCtx, host)
	res.ResolvedIPv4 = v4
	res.ResolvedIPv6 = v6
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if port <= 0 {
		res.Reachable = true
		return res
	}

	dialHost := v4
	if dialHost == "" {
		dialHost = v6
	}
	dialAddr := net.JoinHostPort(dialHost, strconv.Itoa(port))
	dialCtx, cancelDial := context.WithTimeout(ctx, timeout)
	defer cancelDial()

	start := time.Now()
	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "tcp", dialAddr)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	_ = conn.Close()
	res.Reachable = true
	res.LatencyMs = max(1, int(time.Since(start).Milliseconds()))
	return res
}

func RunDiagnostics(ctx context.Context, execNft Executor, tableName string) DiagnosticReport {
	if tableName == "" {
		tableName = DefaultTableName
	}
	rep := DiagnosticReport{
		Healthy:     true,
		Sysctl:      ReadSysctlStatus(),
		OtherTables: []NftTableSummary{},
		Checks:      []DiagnosticCheck{},
	}

	_, ver, avail := execNft.Available()
	rep.NftAvailable = avail
	rep.NftVersion = ver
	if !avail {
		rep.Healthy = false
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Key:        "nft_binary",
			Status:     "error",
			Title:      "nftables CLI",
			Detail:     "nft executable not found in PATH",
			Suggestion: "Install nftables (e.g. apt install -y nftables or dnf install -y nftables)",
		})
		return rep
	}
	rep.Checks = append(rep.Checks, DiagnosticCheck{
		Key:    "nft_binary",
		Status: "ok",
		Title:  "nftables CLI",
		Detail: ver,
	})

	tables, err := execNft.ListAllTables(ctx, tableName)
	if err != nil {
		rep.Healthy = false
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Key:        "netlink_permission",
			Status:     "error",
			Title:      "Netfilter Netlink Access",
			Detail:     err.Error(),
			Suggestion: "Ensure x-ui runs with CAP_NET_ADMIN privilege and kernel nf_tables support",
		})
		return rep
	}
	rep.NetlinkPermitted = true
	rep.Checks = append(rep.Checks, DiagnosticCheck{
		Key:    "netlink_permission",
		Status: "ok",
		Title:  "Netfilter Netlink Access",
		Detail: "CAP_NET_ADMIN netlink table listing verified",
	})

	hasExternalFilter := false
	for _, tbl := range tables {
		if tbl.Managed {
			rep.TableActive = true
			continue
		}
		rep.OtherTables = append(rep.OtherTables, tbl)
		if tbl.Name == "filter" || strings.Contains(strings.ToLower(tbl.Name), "ufw") || strings.Contains(strings.ToLower(tbl.Name), "firewalld") || strings.Contains(strings.ToLower(tbl.Name), "docker") {
			hasExternalFilter = true
		}
	}

	if rep.Sysctl.IPv4Forward {
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Key:    "ipv4_forward",
			Status: "ok",
			Title:  "Kernel IPv4 Forwarding",
			Detail: "net.ipv4.ip_forward = 1",
		})
	} else {
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Key:        "ipv4_forward",
			Status:     "warning",
			Title:      "Kernel IPv4 Forwarding",
			Detail:     "net.ipv4.ip_forward = 0",
			Suggestion: "Enable IPv4 forwarding in Engine Settings or apply a forwarding rule (auto-enabled)",
		})
	}

	if rep.Sysctl.IPv6Forward {
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Key:    "ipv6_forward",
			Status: "ok",
			Title:  "Kernel IPv6 Forwarding",
			Detail: "net.ipv6.conf.all.forwarding = 1",
		})
	} else {
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Key:        "ipv6_forward",
			Status:     "info",
			Title:      "Kernel IPv6 Forwarding",
			Detail:     "net.ipv6.conf.all.forwarding = 0",
			Suggestion: "Automatically enabled when IPv6 or dual-stack rules are applied",
		})
	}

	rep.FlowtableSupported = execNft.SupportsFlowtable(ctx, "lo")
	if rep.FlowtableSupported {
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Key:    "flowtable",
			Status: "ok",
			Title:  "Kernel Flowtable Offload",
			Detail: "nf_flow_table_inet fastpath offload is supported by kernel",
		})
	} else {
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Key:    "flowtable",
			Status: "info",
			Title:  "Kernel Flowtable Offload",
			Detail: "nf_flow_table_inet module not available; standard Netfilter forwarding remains active",
		})
	}

	if hasExternalFilter {
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Key:        "table_isolation",
			Status:     "info",
			Title:      "Coexisting Firewall Tables",
			Detail:     fmt.Sprintf("Detected %d non-managed nftables table(s); %s stays isolated in its own inet table", len(rep.OtherTables), tableName),
			Suggestion: "If Docker or UFW uses a default DROP policy in its own FORWARD chain, verify UFW DEFAULT_FORWARD_POLICY=ACCEPT or DOCKER-USER allow rules",
		})
	} else {
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Key:    "table_isolation",
			Status: "ok",
			Title:  "Table Namespace Isolation",
			Detail: fmt.Sprintf("Isolated table inet %s has no conflicting firewall tables", tableName),
		})
	}

	return rep
}
