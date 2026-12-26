package nftforward

import (
	"context"
	"os/exec"
	"strings"
	"testing"
)

func TestParsePortSpec(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		wantExpr  string
		wantCount int
		wantRange bool
		wantErr   bool
	}{
		{name: "single port", input: "443", wantExpr: "443", wantCount: 1},
		{name: "contiguous range", input: "20000-20010", wantExpr: "20000-20010", wantCount: 11, wantRange: true},
		{name: "multi port and range", input: "8080, 8443, 9000-9002", wantExpr: "{ 8080, 8443, 9000-9002 }", wantCount: 5},
		{name: "empty rejected", input: "  ", wantErr: true},
		{name: "zero port rejected", input: "0", wantErr: true},
		{name: "over 65535 rejected", input: "70000", wantErr: true},
		{name: "inverted range rejected", input: "500-400", wantErr: true},
		{name: "non numeric rejected", input: "80;drop", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePortSpec(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParsePortSpec(%q) succeeded with %+v, want error", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParsePortSpec(%q) unexpected error: %v", tc.input, err)
			}
			if got.NftExpr() != tc.wantExpr {
				t.Errorf("NftExpr() = %q, want %q", got.NftExpr(), tc.wantExpr)
			}
			if got.Count() != tc.wantCount {
				t.Errorf("Count() = %d, want %d", got.Count(), tc.wantCount)
			}
			if got.IsSingleRange() != tc.wantRange {
				t.Errorf("IsSingleRange() = %v, want %v", got.IsSingleRange(), tc.wantRange)
			}
		})
	}
}

func TestDetectRuleConflictsAndPanelGuard(t *testing.T) {
	t.Run("overlapping listen port and protocol rejected", func(t *testing.T) {
		rules := []CompileRule{
			{ID: 1, Name: "HK-Main", Enabled: true, Mode: ModeDNAT, Protocol: ProtoBoth, ListenPort: "10000-10010", TargetAddr: "1.1.1.1", TargetPort: 443},
			{ID: 2, Name: "JP-Sub", Enabled: true, Mode: ModeDNAT, Protocol: ProtoUDP, ListenPort: "10005", TargetAddr: "2.2.2.2", TargetPort: 443},
		}
		err := DetectRuleConflicts(rules, 2053, false)
		if err == nil || !strings.Contains(err.Error(), "HK-Main") {
			t.Fatalf("DetectRuleConflicts() = %v, want conflict mentioning HK-Main", err)
		}
	})

	t.Run("disjoint tcp and udp on same port allowed", func(t *testing.T) {
		rules := []CompileRule{
			{ID: 1, Name: "TCP-Only", Enabled: true, Mode: ModeDNAT, Protocol: ProtoTCP, ListenPort: "10000", TargetAddr: "1.1.1.1", TargetPort: 443},
			{ID: 2, Name: "UDP-Only", Enabled: true, Mode: ModeDNAT, Protocol: ProtoUDP, ListenPort: "10000", TargetAddr: "2.2.2.2", TargetPort: 443},
		}
		if err := DetectRuleConflicts(rules, 2053, false); err != nil {
			t.Fatalf("DetectRuleConflicts() unexpected error: %v", err)
		}
	})

	t.Run("panel listen port lockout blocked by default", func(t *testing.T) {
		rules := []CompileRule{
			{ID: 1, Name: "Oops-Panel", Enabled: true, Mode: ModeDNAT, Protocol: ProtoBoth, ListenPort: "2050-2060", TargetAddr: "1.1.1.1", TargetPort: 443},
		}
		err := DetectRuleConflicts(rules, 2053, false)
		if err == nil || !strings.Contains(err.Error(), "2053") {
			t.Fatalf("DetectRuleConflicts() = %v, want panel port 2053 protection error", err)
		}
	})
}

func TestSplitPrefixes(t *testing.T) {
	v4, v6, err := SplitPrefixes([]string{"10.1.2.3/8", "192.168.1.5", "2001:db8::5/64", "2001:db8::1"})
	if err != nil {
		t.Fatalf("SplitPrefixes() unexpected error: %v", err)
	}
	wantV4 := []string{"10.0.0.0/8", "192.168.1.5"}
	wantV6 := []string{"2001:db8::/64", "2001:db8::1"}
	if strings.Join(v4, ",") != strings.Join(wantV4, ",") {
		t.Errorf("v4 = %v, want %v", v4, wantV4)
	}
	if strings.Join(v6, ",") != strings.Join(wantV6, ",") {
		t.Errorf("v6 = %v, want %v", v6, wantV6)
	}

	if _, _, err := SplitPrefixes([]string{"not-an-ip"}); err == nil {
		t.Fatal("SplitPrefixes(invalid) succeeded, want error")
	}
}

func TestCompileAndKernelCheck(t *testing.T) {
	unhealthy := false
	healthy := true

	spec := EngineSpec{
		Enabled:         true,
		TableName:       "xui_nft_compile_suite",
		GlobalMSSClamp:  true,
		AcceptForward:   true,
		GlobalAllowlist: []string{"198.51.100.1"},
		GlobalBlocklist: []string{"203.0.113.0/24", "203.0.113.9", "2001:db8:dead::/48"},
	}

	rules := []CompileRule{
		{
			ID:              1,
			Name:            "HK-BGP-Full",
			Enabled:         true,
			Mode:            ModeDNAT,
			Protocol:        ProtoBoth,
			AddressFamily:   FamilyDual,
			ListenInterface: "eth0",
			ListenPort:      "10001",
			TargetAddr:      "relay.example.com",
			TargetPort:      443,
			ResolvedIPv4:    "1.2.3.4",
			ResolvedIPv6:    "2001:db8::10",
			SNATMode:        SNATMasquerade,
			OutInterface:    "eth0",
			HairpinNAT:      true,
			MSSClamp:        true,
			DSCP:            46,
			MaxConn:         200,
			UpRateKBps:      10240,
			DownRateKBps:    51200,
			AllowedSources:  []string{"10.0.0.0/8", "10.1.1.1", "2001:db8:1::/48"},
			BlockedSources:  []string{"10.9.9.9"},
			SeedUpPackets:   15,
			SeedUpBytes:     4096,
			SeedDownPackets: 30,
			SeedDownBytes:   65536,
		},
		{
			ID:            2,
			Name:          "Range-SamePort-StaticSNAT",
			Enabled:       true,
			Mode:          ModeDNAT,
			Protocol:      ProtoUDP,
			AddressFamily: FamilyIPv4,
			ListenAddr:    "192.0.2.10",
			ListenPort:    "21000-21050",
			TargetAddr:    "5.6.7.8",
			TargetPort:    0,
			SNATMode:      SNATStatic,
			SNATAddr:      "198.51.100.55",
		},
		{
			ID:            3,
			Name:          "Range-Shifted-Offset",
			Enabled:       true,
			Mode:          ModeDNAT,
			Protocol:      ProtoTCP,
			AddressFamily: FamilyIPv4,
			ListenPort:    "22000-22003",
			TargetAddr:    "5.6.7.8",
			TargetPort:    32000,
			TargetPortEnd: 32003,
			SNATMode:      SNATNone,
		},
		{
			ID:            4,
			Name:          "QFast-PortHop-Redirect",
			Enabled:       true,
			Mode:          ModeRedirect,
			Protocol:      ProtoUDP,
			AddressFamily: FamilyDual,
			ListenPort:    "30000-45000",
			TargetPort:    443,
		},
		{
			ID:            5,
			Name:          "LB-SourceHash",
			Enabled:       true,
			Mode:          ModeLoadBalance,
			Protocol:      ProtoBoth,
			AddressFamily: FamilyIPv4,
			ListenPort:    "10005",
			LBStrategy:    LBSourceHash,
			SNATMode:      SNATMasquerade,
			Targets: []TargetEndpoint{
				{Address: "1.1.1.1", Port: 443, Weight: 2, Enabled: true, Healthy: &healthy},
				{Address: "8.8.8.8", Port: 8443, Weight: 1, Enabled: true, Healthy: &healthy},
				{Address: "9.9.9.9", Port: 443, Weight: 1, Enabled: true, Healthy: &unhealthy},
			},
		},
		{
			ID:            6,
			Name:          "Failover-ActiveStandby",
			Enabled:       true,
			Mode:          ModeLoadBalance,
			Protocol:      ProtoBoth,
			AddressFamily: FamilyIPv4,
			ListenPort:    "10006",
			LBStrategy:    LBFailover,
			SNATMode:      SNATMasquerade,
			Targets: []TargetEndpoint{
				{Address: "1.1.1.1", Port: 443, Weight: 1, Backup: false, Enabled: true, Healthy: &unhealthy},
				{Address: "2.2.2.2", Port: 8443, Weight: 1, Backup: true, Enabled: true, Healthy: &healthy},
			},
		},
		{
			ID:           7,
			Name:         "Paused-Quota",
			Enabled:      true,
			PausedReason: "quota_exceeded",
			Mode:         ModeDNAT,
			Protocol:     ProtoBoth,
			ListenPort:   "10007",
			TargetAddr:   "1.2.3.4",
			TargetPort:   443,
		},
	}

	out, err := Compile(spec, rules)
	if err != nil {
		t.Fatalf("Compile() unexpected error: %v", err)
	}

	mustContain := []string{
		"table inet xui_nft_compile_suite",
		"delete table inet xui_nft_compile_suite",
		"packets 15 bytes 4096",
		"packets 30 bytes 65536",
		"dnat ip to 1.2.3.4:443",
		"dnat ip6 to [2001:db8::10]:443",
		"snat ip to 198.51.100.55",
		"th dport map { 22000 : 32000, 22001 : 32001, 22002 : 32002, 22003 : 32003 }",
		"redirect to :443",
		"jhash ip saddr mod 3 map",
		"dnat ip to 2.2.2.2:8443",
		"ip dscp set 46",
		"limit rate over 10240 kbytes/second drop",
	}
	for _, needle := range mustContain {
		if !strings.Contains(out.Script, needle) {
			t.Errorf("compiled script missing %q\nfull script:\n%s", needle, out.Script)
		}
	}
	if strings.Contains(out.Script, "9.9.9.9") {
		t.Errorf("unhealthy LB backend 9.9.9.9 should be excluded when healthy peers exist:\n%s", out.Script)
	}
	if strings.Contains(out.Script, "10007") {
		t.Errorf("paused rule 7 should be excluded from compiled script:\n%s", out.Script)
	}

	if _, err := exec.LookPath("nft"); err == nil {
		execNft := NewCLIExecutor()
		if checkErr := execNft.Check(context.Background(), out.Script); checkErr != nil {
			lower := strings.ToLower(checkErr.Error())
			if strings.Contains(lower, "operation not permitted") ||
				strings.Contains(lower, "permission denied") ||
				strings.Contains(lower, "must be root") {
				t.Skipf("nft -c requires CAP_NET_ADMIN: %v", checkErr)
			}
			t.Fatalf("kernel nft -c rejected compiled script: %v\nscript:\n%s", checkErr, out.Script)
		}
	}
}
