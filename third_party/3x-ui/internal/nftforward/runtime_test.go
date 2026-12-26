package nftforward

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestParseConntrackEntries(t *testing.T) {
	raw := strings.Join([]string{
		"ipv4     2 tcp      6 431999 ESTABLISHED src=203.0.113.50 dst=192.0.2.10 sport=54321 dport=10001 packets=12 bytes=1840 src=1.2.3.4 dst=192.0.2.10 sport=443 dport=54321 packets=18 bytes=24500 [ASSURED] mark=1481637889 zone=0 use=2",
		"ipv6     10 udp      17 29 src=2001:db8:client::9 dst=2001:db8:local::1 sport=60123 dport=10002 packets=4 bytes=512 src=2001:db8:target::2 dst=2001:db8:local::1 sport=8443 dport=60123 packets=3 bytes=900 mark=1481637890 use=1",
		"ipv4     2 tcp      6 120 TIME_WAIT src=127.0.0.1 dst=127.0.0.1 sport=41111 dport=2053 packets=5 bytes=400 src=127.0.0.1 dst=127.0.0.1 sport=2053 dport=41111 packets=5 bytes=600 mark=0 use=1",
	}, "\n")

	entries := ParseConntrackText(raw, map[int]string{1: "HK-Main", 2: "JP-UDP"}, 50)
	if len(entries) != 2 {
		t.Fatalf("len(entries) = %d, want 2: %+v", len(entries), entries)
	}
	first := entries[0]
	if first.RuleID != 1 || first.RuleName != "HK-Main" {
		t.Errorf("first rule = (%d, %q), want (1, HK-Main)", first.RuleID, first.RuleName)
	}
	if first.Protocol != "tcp" || first.State != "ESTABLISHED" {
		t.Errorf("first proto/state = (%q, %q), want (tcp, ESTABLISHED)", first.Protocol, first.State)
	}
	if first.ClientAddr != "203.0.113.50" || first.ClientPort != 54321 || first.ListenPort != 10001 {
		t.Errorf("first client/listen = %s:%d -> %d", first.ClientAddr, first.ClientPort, first.ListenPort)
	}
	if first.TargetAddr != "1.2.3.4" || first.TargetPort != 443 {
		t.Errorf("first target = %s:%d, want 1.2.3.4:443", first.TargetAddr, first.TargetPort)
	}
	if first.UpBytes != 1840 || first.DownBytes != 24500 {
		t.Errorf("first bytes = (%d, %d), want (1840, 24500)", first.UpBytes, first.DownBytes)
	}
}

func TestParseCountersJSONAndLiveExecutor(t *testing.T) {
	sampleJSON := `{"nftables":[{"metainfo":{"version":"1.1.6"}},{"counter":{"family":"inet","name":"r_1_up","table":"xui_nft_forward","packets":12,"bytes":4096}},{"counter":{"family":"inet","name":"r_1_down","table":"xui_nft_forward","packets":30,"bytes":81920}}]}`
	counters, err := ParseCountersJSON([]byte(sampleJSON))
	if err != nil {
		t.Fatalf("ParseCountersJSON() unexpected error: %v", err)
	}
	rc, ok := counters[1]
	if !ok {
		t.Fatalf("missing rule 1 counter in %+v", counters)
	}
	if rc.UpPackets != 12 || rc.UpBytes != 4096 || rc.DownPackets != 30 || rc.DownBytes != 81920 {
		t.Errorf("rule 1 counters = %+v, want {12, 4096, 30, 81920}", rc)
	}

	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft binary not available")
	}

	tableName := fmt.Sprintf("xui_nft_test_%d", os.Getpid())
	execNft := NewCLIExecutor()
	ctx := context.Background()

	out, err := Compile(EngineSpec{
		Enabled:   true,
		TableName: tableName,
	}, []CompileRule{
		{
			ID:              11,
			Name:            "LiveCounterTest",
			Enabled:         true,
			Mode:            ModeDNAT,
			Protocol:        ProtoTCP,
			AddressFamily:   FamilyIPv4,
			ListenPort:      "59911",
			TargetAddr:      "127.0.0.1",
			TargetPort:      59912,
			SNATMode:        SNATNone,
			SeedUpPackets:   7,
			SeedUpBytes:     777,
			SeedDownPackets: 9,
			SeedDownBytes:   999,
		},
	})
	if err != nil {
		t.Fatalf("Compile() error: %v", err)
	}

	if err := execNft.Apply(ctx, out.Script); err != nil {
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "operation not permitted") ||
			strings.Contains(lower, "permission denied") ||
			strings.Contains(lower, "must be root") {
			t.Skipf("nft apply requires CAP_NET_ADMIN: %v", err)
		}
		t.Fatalf("Apply() error: %v", err)
	}
	t.Cleanup(func() {
		_ = execNft.DeleteTable(context.Background(), tableName)
	})

	exists, err := execNft.TableExists(ctx, tableName)
	if err != nil || !exists {
		t.Fatalf("TableExists() = (%v, %v), want (true, nil)", exists, err)
	}

	liveCounters, err := execNft.ReadCounters(ctx, tableName)
	if err != nil {
		t.Fatalf("ReadCounters() error: %v", err)
	}
	got11 := liveCounters[11]
	if got11.UpPackets != 7 || got11.UpBytes != 777 || got11.DownPackets != 9 || got11.DownBytes != 999 {
		t.Errorf("live counters = %+v, want {7, 777, 9, 999}", got11)
	}

	if err := execNft.DeleteTable(ctx, tableName); err != nil {
		t.Fatalf("DeleteTable() error: %v", err)
	}
	exists, err = execNft.TableExists(ctx, tableName)
	if err != nil || exists {
		t.Fatalf("TableExists() after delete = (%v, %v), want (false, nil)", exists, err)
	}
}

func TestParseQuickRulesTextAndProbeTarget(t *testing.T) {
	raw := strings.Join([]string{
		"# comment ignored",
		"10001 1.2.3.4:443 HK-Relay-1",
		"10002,10003 [2001:db8::1]:8443 tcp HK-IPv6-Web",
		"20000-20010 5.6.7.8 udp Range-1to1",
		"30000-40000 :443 udp QFast-Hop",
	}, "\n")
	drafts, err := ParseQuickRulesText(raw)
	if err != nil {
		t.Fatalf("ParseQuickRulesText() unexpected error: %v", err)
	}
	if len(drafts) != 4 {
		t.Fatalf("len(drafts) = %d, want 4", len(drafts))
	}
	if drafts[0].Mode != ModeDNAT || drafts[0].Protocol != ProtoBoth || drafts[0].TargetPort != 443 || drafts[0].Name != "HK-Relay-1" {
		t.Errorf("draft[0] = %+v", drafts[0])
	}
	if drafts[1].TargetAddr != "2001:db8::1" || drafts[1].Protocol != ProtoTCP {
		t.Errorf("draft[1] = %+v", drafts[1])
	}
	if drafts[2].TargetAddr != "5.6.7.8" || drafts[2].TargetPort != 0 || drafts[2].Protocol != ProtoUDP {
		t.Errorf("draft[2] = %+v", drafts[2])
	}
	if drafts[3].Mode != ModeRedirect || drafts[3].TargetPort != 443 {
		t.Errorf("draft[3] = %+v", drafts[3])
	}

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	probe := ProbeTargetTCP(context.Background(), "127.0.0.1", port, 2*time.Second)
	if !probe.Reachable || probe.ResolvedIPv4 != "127.0.0.1" || probe.LatencyMs < 1 {
		t.Errorf("ProbeTargetTCP(open) = %+v, want reachable", probe)
	}
}
