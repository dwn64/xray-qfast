package service

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/nftforward"
)

type fakeNftExecutor struct {
	mu           sync.Mutex
	tableExists  bool
	activeTable  string
	lastScript   string
	applyCalls   int
	deleteCalls  int
	liveCounters map[int]nftforward.RuleCounterSnapshot
}

func newFakeNftExecutor() *fakeNftExecutor {
	return &fakeNftExecutor{
		liveCounters: make(map[int]nftforward.RuleCounterSnapshot),
	}
}

func (f *fakeNftExecutor) Available() (string, string, bool) {
	return "/usr/sbin/nft", "nftables v1.1.6 (fake)", true
}

func (f *fakeNftExecutor) Check(_ context.Context, script string) error {
	if !strings.Contains(script, "table inet ") {
		return net.InvalidAddrError("missing table header")
	}
	return nil
}

func (f *fakeNftExecutor) Apply(_ context.Context, script string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tableExists = true
	f.lastScript = script
	f.applyCalls++
	return nil
}

func (f *fakeNftExecutor) DeleteTable(_ context.Context, tableName string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.activeTable == "" || f.activeTable == tableName {
		f.tableExists = false
		f.lastScript = ""
	}
	f.deleteCalls++
	return nil
}

func (f *fakeNftExecutor) TableExists(_ context.Context, _ string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tableExists, nil
}

func (f *fakeNftExecutor) ListTable(_ context.Context, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastScript, nil
}

func (f *fakeNftExecutor) ListAllTables(_ context.Context, managed string) ([]nftforward.NftTableSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []nftforward.NftTableSummary
	if f.tableExists {
		out = append(out, nftforward.NftTableSummary{Family: "inet", Name: managed, Managed: true})
	}
	out = append(out, nftforward.NftTableSummary{Family: "ip", Name: "filter", Managed: false})
	return out, nil
}

func (f *fakeNftExecutor) ReadCounters(_ context.Context, _ string) (map[int]nftforward.RuleCounterSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make(map[int]nftforward.RuleCounterSnapshot, len(f.liveCounters))
	for k, v := range f.liveCounters {
		cp[k] = v
	}
	return cp, nil
}

func (f *fakeNftExecutor) SupportsFlowtable(_ context.Context, _ string) bool {
	return false
}

func TestNftForwardServiceLifecycleGovernanceAndImportExport(t *testing.T) {
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "x-ui.db"))
	fakeExec := newFakeNftExecutor()
	restore := SetNftForwardExecutorForTest(fakeExec)
	t.Cleanup(restore)

	var svc NftForwardService
	ctx := context.Background()

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()
	backendPort := ln.Addr().(*net.TCPAddr).Port

	created, err := svc.AddRule(ctx, model.NftForwardRule{
		Name:               "HK-Primary",
		GroupName:          "HK",
		Enabled:            true,
		Mode:               nftforward.ModeDNAT,
		Protocol:           nftforward.ProtoBoth,
		ListenPort:         "10088",
		TargetAddr:         "127.0.0.1",
		TargetPort:         backendPort,
		SnatMode:           nftforward.SNATMasquerade,
		QuotaBytes:         5000,
		QuotaDirection:     "both",
		HealthCheckEnabled: true,
	})
	if err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}
	if created.Id <= 0 || !fakeExec.tableExists || !strings.Contains(fakeExec.lastScript, "10088") {
		t.Fatalf("rule not applied to executor: id=%d exists=%v script=%s", created.Id, fakeExec.tableExists, fakeExec.lastScript)
	}

	_, conflictErr := svc.AddRule(ctx, model.NftForwardRule{
		Name:       "HK-Conflict",
		Enabled:    true,
		Mode:       nftforward.ModeDNAT,
		Protocol:   nftforward.ProtoTCP,
		ListenPort: "10080-10090",
		TargetAddr: "127.0.0.1",
		TargetPort: backendPort,
	})
	if conflictErr == nil || !strings.Contains(conflictErr.Error(), "HK-Primary") {
		t.Fatalf("expected conflict error mentioning HK-Primary, got %v", conflictErr)
	}

	probeRep, err := svc.ProbeRule(ctx, created.Id)
	if err != nil {
		t.Fatalf("ProbeRule() error: %v", err)
	}
	if probeRep.HealthStatus != "healthy" || probeRep.LatencyMs < 1 {
		t.Errorf("ProbeRule() = %+v, want healthy", probeRep)
	}

	fakeExec.mu.Lock()
	fakeExec.liveCounters[created.Id] = nftforward.RuleCounterSnapshot{
		UpPackets:   10,
		UpBytes:     2000,
		DownPackets: 20,
		DownBytes:   3500,
	}
	fakeExec.mu.Unlock()

	if err := svc.SyncCountersAndGovernance(ctx, time.Now()); err != nil {
		t.Fatalf("SyncCountersAndGovernance() error: %v", err)
	}

	ov, err := svc.GetOverview(ctx)
	if err != nil {
		t.Fatalf("GetOverview() error: %v", err)
	}
	if len(ov.Rules) != 1 {
		t.Fatalf("len(ov.Rules) = %d, want 1", len(ov.Rules))
	}
	if ov.Rules[0].PausedReason != "quota_exceeded" {
		t.Errorf("PausedReason = %q, want quota_exceeded (up=%d down=%d)", ov.Rules[0].PausedReason, ov.Rules[0].UpBytes, ov.Rules[0].DownBytes)
	}

	fakeExec.mu.Lock()
	fakeExec.liveCounters[created.Id] = nftforward.RuleCounterSnapshot{}
	fakeExec.mu.Unlock()

	if err := svc.ResetRuleTraffic(ctx, created.Id); err != nil {
		t.Fatalf("ResetRuleTraffic() error: %v", err)
	}
	ovAfterReset, err := svc.GetOverview(ctx)
	if err != nil {
		t.Fatalf("GetOverview() after reset error: %v", err)
	}
	if ovAfterReset.Rules[0].UpBytes != 0 || ovAfterReset.Rules[0].DownBytes != 0 || ovAfterReset.Rules[0].PausedReason != "" {
		t.Errorf("after ResetRuleTraffic got %+v, want zeroed and unpaused", ovAfterReset.Rules[0])
	}

	batchRes, err := svc.QuickAddRules(ctx, NftQuickAddRequest{
		Text:      "20001 1.1.1.1:443 JP-1\n20002 :8443 udp Local-Hop",
		GroupName: "BatchGroup",
		SnatMode:  nftforward.SNATMasquerade,
	})
	if err != nil {
		t.Fatalf("QuickAddRules() error: %v", err)
	}
	if batchRes.Affected != 2 {
		t.Errorf("QuickAddRules affected = %d, want 2", batchRes.Affected)
	}

	backup, err := svc.ExportBackup(ctx)
	if err != nil {
		t.Fatalf("ExportBackup() error: %v", err)
	}
	if len(backup.Rules) != 3 {
		t.Fatalf("len(backup.Rules) = %d, want 3", len(backup.Rules))
	}

	importRes, err := svc.ImportBackup(ctx, NftImportRequest{
		Mode:   "replace",
		Config: &backup.Config,
		Rules:  backup.Rules[:1],
	})
	if err != nil {
		t.Fatalf("ImportBackup() error: %v", err)
	}
	if importRes.Affected != 1 {
		t.Errorf("ImportBackup affected = %d, want 1", importRes.Affected)
	}
}
