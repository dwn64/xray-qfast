package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/nftforward"
)

type NftHostInterface struct {
	Name string   `json:"name" example:"eth0"`
	Up   bool     `json:"up" example:"true"`
	Ipv4 []string `json:"ipv4" example:"[\"192.0.2.10\"]"`
	Ipv6 []string `json:"ipv6" example:"[\"2001:db8::10\"]"`
}

type NftForwardRuleView struct {
	model.NftForwardRule
	UpSpeedBps   int64  `json:"upSpeedBps" example:"131072"`
	DownSpeedBps int64  `json:"downSpeedBps" example:"1048576"`
	ActiveConns  int    `json:"activeConns" example:"12"`
	NftSnippet   string `json:"nftSnippet" example:"meta l4proto { tcp, udp } th dport 10001 ct mark set 0x58500001 dnat ip to 203.0.113.20:443"`
}

type NftEngineStatus struct {
	NftAvailable      bool                    `json:"nftAvailable" example:"true"`
	NftVersion        string                  `json:"nftVersion" example:"nftables v1.1.6"`
	TableActive       bool                    `json:"tableActive" example:"true"`
	ActiveRuleCount   int                     `json:"activeRuleCount" example:"4"`
	TotalRuleCount    int                     `json:"totalRuleCount" example:"5"`
	HealthyCount      int                     `json:"healthyCount" example:"4"`
	UnhealthyCount    int                     `json:"unhealthyCount" example:"0"`
	PausedCount       int                     `json:"pausedCount" example:"1"`
	TotalUpBytes      int64                   `json:"totalUpBytes" example:"104857600"`
	TotalDownBytes    int64                   `json:"totalDownBytes" example:"1073741824"`
	TotalUpSpeedBps   int64                   `json:"totalUpSpeedBps" example:"262144"`
	TotalDownSpeedBps int64                   `json:"totalDownSpeedBps" example:"2097152"`
	PanelPort         int                     `json:"panelPort" example:"2053"`
	LastAppliedAt     int64                   `json:"lastAppliedAt" example:"1700000000000"`
	LastApplyError    string                  `json:"lastApplyError" example:""`
	Sysctl            nftforward.SysctlStatus `json:"sysctl"`
}

type NftForwardOverview struct {
	Config     model.NftForwardConfig `json:"config"`
	Rules      []NftForwardRuleView   `json:"rules"`
	Groups     []string               `json:"groups" example:"[\"HK-Relay\"]"`
	Interfaces []NftHostInterface     `json:"interfaces"`
	Engine     NftEngineStatus        `json:"engine"`
}

type NftRuleProbeReport struct {
	RuleId       int                            `json:"ruleId" example:"1"`
	HealthStatus string                         `json:"healthStatus" example:"healthy"`
	LatencyMs    int                            `json:"latencyMs" example:"14"`
	ResolvedIpv4 string                         `json:"resolvedIpv4" example:"203.0.113.20"`
	ResolvedIpv6 string                         `json:"resolvedIpv6" example:""`
	HealthError  string                         `json:"healthError" example:""`
	Targets      []nftforward.TargetProbeResult `json:"targets"`
}

type NftBatchResult struct {
	Affected int `json:"affected" example:"3"`
}

type NftKernelInspect struct {
	CompiledScript    string                       `json:"compiledScript" example:"table inet xui_nft_forward { ... }"`
	LiveKernelRuleset string                       `json:"liveKernelRuleset" example:"table inet xui_nft_forward { ... }"`
	CheckOk           bool                         `json:"checkOk" example:"true"`
	CheckError        string                       `json:"checkError" example:""`
	Warnings          []string                     `json:"warnings" example:""`
	Tables            []nftforward.NftTableSummary `json:"tables"`
}

type NftForwardBackup struct {
	Version    int                    `json:"version" example:"1"`
	ExportedAt int64                  `json:"exportedAt" example:"1700000000000"`
	Config     model.NftForwardConfig `json:"config"`
	Rules      []model.NftForwardRule `json:"rules"`
}

type NftQuickAddRequest struct {
	Text      string `json:"text"`
	GroupName string `json:"groupName"`
	SnatMode  string `json:"snatMode"`
}

type NftBulkActionRequest struct {
	Action    string `json:"action"`
	Ids       []int  `json:"ids"`
	GroupName string `json:"groupName"`
}

type NftImportRequest struct {
	Mode   string                  `json:"mode"`
	Config *model.NftForwardConfig `json:"config,omitempty"`
	Rules  []model.NftForwardRule  `json:"rules"`
}

type NftSysctlRequest struct {
	Ipv4Forward bool `json:"ipv4Forward"`
	Ipv6Forward bool `json:"ipv6Forward"`
}

type NftProbeTargetRequest struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

type nftRateSample struct {
	upBytes    int64
	downBytes  int64
	upSpeed    int64
	downSpeed  int64
	sampledAt  time.Time
	lastKernel nftforward.RuleCounterSnapshot
}

var nftRuntime = struct {
	mu               sync.Mutex
	exec             nftforward.Executor
	activeTable      string
	lastAppliedAt    int64
	lastApplyError   string
	rates            map[int]nftRateSample
	lastDDNSRun      time.Time
	lastHealthRun    time.Time
	lastReconcileRun time.Time
}{
	exec:  nftforward.NewCLIExecutor(),
	rates: make(map[int]nftRateSample),
}

func SetNftForwardExecutorForTest(exec nftforward.Executor) func() {
	nftRuntime.mu.Lock()
	prev := nftRuntime.exec
	nftRuntime.exec = exec
	nftRuntime.activeTable = ""
	nftRuntime.lastAppliedAt = 0
	nftRuntime.lastApplyError = ""
	nftRuntime.rates = make(map[int]nftRateSample)
	nftRuntime.lastDDNSRun = time.Time{}
	nftRuntime.lastHealthRun = time.Time{}
	nftRuntime.lastReconcileRun = time.Time{}
	nftRuntime.mu.Unlock()
	return func() {
		nftRuntime.mu.Lock()
		nftRuntime.exec = prev
		nftRuntime.rates = make(map[int]nftRateSample)
		nftRuntime.mu.Unlock()
	}
}

type NftForwardService struct {
	settingService SettingService
}

func (s *NftForwardService) getPanelPort() int {
	port, err := s.settingService.GetListenPort()
	if err != nil || port <= 0 {
		return 2053
	}
	return port
}

func (s *NftForwardService) ensureConfig(db *gorm.DB) (model.NftForwardConfig, error) {
	var cfg model.NftForwardConfig
	err := db.First(&cfg, 1).Error
	if err == nil {
		if cfg.NftTableName == "" {
			cfg.NftTableName = nftforward.DefaultTableName
		}
		if cfg.DdnsIntervalSec < 15 {
			cfg.DdnsIntervalSec = 60
		}
		if cfg.HealthIntervalSec < 10 {
			cfg.HealthIntervalSec = 30
		}
		if cfg.HealthTimeoutMs < 500 {
			cfg.HealthTimeoutMs = 3000
		}
		return cfg, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return cfg, err
	}
	cfg = model.DefaultNftForwardConfig()
	if createErr := db.Create(&cfg).Error; createErr != nil {
		if loadErr := db.First(&cfg, 1).Error; loadErr == nil {
			return cfg, nil
		}
		return cfg, createErr
	}
	return cfg, nil
}

func (s *NftForwardService) listRulesDB(db *gorm.DB) ([]model.NftForwardRule, error) {
	var rules []model.NftForwardRule
	err := db.Order("sort_order ASC, id ASC").Find(&rules).Error
	return rules, err
}

func parseRuleTargets(raw string) ([]nftforward.TargetEndpoint, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return []nftforward.TargetEndpoint{}, nil
	}
	var list []nftforward.TargetEndpoint
	if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
		return nil, fmt.Errorf("invalid targetsJson: %w", err)
	}
	return list, nil
}

func toCompileRule(r model.NftForwardRule) (nftforward.CompileRule, error) {
	targets, err := parseRuleTargets(r.TargetsJson)
	if err != nil {
		return nftforward.CompileRule{}, err
	}
	return nftforward.CompileRule{
		ID:              r.Id,
		Name:            r.Name,
		Enabled:         r.Enabled,
		PausedReason:    r.PausedReason,
		Mode:            r.Mode,
		Protocol:        r.Protocol,
		AddressFamily:   r.AddressFamily,
		ListenAddr:      r.ListenAddr,
		ListenInterface: r.ListenInterface,
		ListenPort:      r.ListenPort,
		TargetAddr:      r.TargetAddr,
		TargetPort:      r.TargetPort,
		TargetPortEnd:   r.TargetPortEnd,
		ResolvedIPv4:    r.ResolvedIpv4,
		ResolvedIPv6:    r.ResolvedIpv6,
		Targets:         targets,
		LBStrategy:      r.LbStrategy,
		SNATMode:        r.SnatMode,
		SNATAddr:        r.SnatAddr,
		SNATAddrV6:      r.SnatAddrV6,
		OutInterface:    r.OutInterface,
		HairpinNAT:      r.HairpinNat,
		MSSClamp:        r.MssClamp,
		DSCP:            r.Dscp,
		MaxConn:         r.MaxConn,
		UpRateKBps:      r.UpRateKBps,
		DownRateKBps:    r.DownRateKBps,
		AllowedSources:  nftforward.ParsePrefixLines(r.AllowedSources),
		BlockedSources:  nftforward.ParsePrefixLines(r.BlockedSources),
		SeedUpPackets:   uint64(max(int64(0), r.UpPackets)),
		SeedUpBytes:     uint64(max(int64(0), r.UpBytes)),
		SeedDownPackets: uint64(max(int64(0), r.DownPackets)),
		SeedDownBytes:   uint64(max(int64(0), r.DownBytes)),
	}, nil
}

func toEngineSpec(cfg model.NftForwardConfig, flowtableSupported bool) nftforward.EngineSpec {
	return nftforward.EngineSpec{
		Enabled:          cfg.Enabled,
		TableName:        cfg.NftTableName,
		GlobalMSSClamp:   cfg.GlobalMssClamp,
		AcceptForward:    cfg.AcceptForward,
		FlowtableEnabled: cfg.FlowtableEnabled && flowtableSupported,
		FlowtableDevices: nftforward.ParsePrefixLines(cfg.FlowtableDevices),
		GlobalAllowlist:  nftforward.ParsePrefixLines(cfg.GlobalAllowlist),
		GlobalBlocklist:  nftforward.ParsePrefixLines(cfg.GlobalBlocklist),
	}
}

func normalizeAndValidateRule(r *model.NftForwardRule) error {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" {
		return fmt.Errorf("rule name is required")
	}
	r.GroupName = strings.TrimSpace(r.GroupName)
	r.ListenPort = strings.TrimSpace(r.ListenPort)
	r.ListenAddr = strings.TrimSpace(r.ListenAddr)
	r.ListenInterface = strings.TrimSpace(r.ListenInterface)
	r.TargetAddr = strings.Trim(strings.TrimSpace(r.TargetAddr), "[]")
	r.OutInterface = strings.TrimSpace(r.OutInterface)
	r.SnatAddr = strings.TrimSpace(r.SnatAddr)
	r.SnatAddrV6 = strings.Trim(strings.TrimSpace(r.SnatAddrV6), "[]")

	switch strings.ToLower(strings.TrimSpace(r.Mode)) {
	case nftforward.ModeRedirect:
		r.Mode = nftforward.ModeRedirect
	case nftforward.ModeLoadBalance:
		r.Mode = nftforward.ModeLoadBalance
	default:
		r.Mode = nftforward.ModeDNAT
	}

	switch strings.ToLower(strings.TrimSpace(r.Protocol)) {
	case nftforward.ProtoTCP:
		r.Protocol = nftforward.ProtoTCP
	case nftforward.ProtoUDP:
		r.Protocol = nftforward.ProtoUDP
	default:
		r.Protocol = nftforward.ProtoBoth
	}

	switch strings.ToLower(strings.TrimSpace(r.AddressFamily)) {
	case nftforward.FamilyIPv4:
		r.AddressFamily = nftforward.FamilyIPv4
	case nftforward.FamilyIPv6:
		r.AddressFamily = nftforward.FamilyIPv6
	case nftforward.FamilyDual:
		r.AddressFamily = nftforward.FamilyDual
	default:
		r.AddressFamily = nftforward.FamilyAuto
	}

	switch strings.ToLower(strings.TrimSpace(r.SnatMode)) {
	case nftforward.SNATStatic:
		r.SnatMode = nftforward.SNATStatic
	case nftforward.SNATNone:
		r.SnatMode = nftforward.SNATNone
	default:
		r.SnatMode = nftforward.SNATMasquerade
	}

	switch strings.ToLower(strings.TrimSpace(r.LbStrategy)) {
	case nftforward.LBSourceHash:
		r.LbStrategy = nftforward.LBSourceHash
	case nftforward.LBRandom:
		r.LbStrategy = nftforward.LBRandom
	case nftforward.LBFailover:
		r.LbStrategy = nftforward.LBFailover
	default:
		r.LbStrategy = nftforward.LBRoundRobin
	}

	switch strings.ToLower(strings.TrimSpace(r.QuotaDirection)) {
	case "up":
		r.QuotaDirection = "up"
	case "down":
		r.QuotaDirection = "down"
	default:
		r.QuotaDirection = "both"
	}

	switch strings.ToLower(strings.TrimSpace(r.TrafficReset)) {
	case "daily", "weekly", "monthly":
		r.TrafficReset = strings.ToLower(strings.TrimSpace(r.TrafficReset))
	default:
		r.TrafficReset = "never"
	}
	if r.TrafficResetDay < 1 || r.TrafficResetDay > 31 {
		r.TrafficResetDay = 1
	}
	if r.Dscp < 0 || r.Dscp > 63 {
		return fmt.Errorf("DSCP value must be between 0 and 63")
	}
	if r.MaxConn < 0 || r.UpRateKBps < 0 || r.DownRateKBps < 0 || r.QuotaBytes < 0 {
		return fmt.Errorf("limits and quotas cannot be negative")
	}

	portSpec, err := nftforward.ParsePortSpec(r.ListenPort)
	if err != nil {
		return err
	}
	if err := nftforward.ValidateInterfaceName(r.ListenInterface); err != nil {
		return err
	}
	if err := nftforward.ValidateInterfaceName(r.OutInterface); err != nil {
		return err
	}
	if r.ListenAddr != "" {
		if _, err := netip.ParseAddr(strings.Trim(r.ListenAddr, "[]")); err != nil {
			return fmt.Errorf("invalid listen IP %q", r.ListenAddr)
		}
	}
	if _, _, err := nftforward.SplitPrefixes(nftforward.ParsePrefixLines(r.AllowedSources)); err != nil {
		return fmt.Errorf("allowed sources: %w", err)
	}
	if _, _, err := nftforward.SplitPrefixes(nftforward.ParsePrefixLines(r.BlockedSources)); err != nil {
		return fmt.Errorf("blocked sources: %w", err)
	}

	switch r.Mode {
	case nftforward.ModeRedirect:
		if r.TargetPort < 1 || r.TargetPort > 65535 {
			return fmt.Errorf("redirect mode requires a local target port between 1 and 65535")
		}
		r.TargetPortEnd = 0
	case nftforward.ModeDNAT:
		if err := nftforward.ValidateHostOrIP(r.TargetAddr); err != nil {
			return err
		}
		if r.TargetPort < 0 || r.TargetPort > 65535 {
			return fmt.Errorf("target port must be between 0 and 65535")
		}
		if r.TargetPort == 0 && len(portSpec.Ranges) != 1 {
			return fmt.Errorf("multi-segment listen ports require an explicit target port")
		}
		if r.TargetPortEnd > 0 {
			if !portSpec.IsSingleRange() {
				return fmt.Errorf("shifted target port range requires a single listen port range")
			}
			span := portSpec.Ranges[0].End - portSpec.Ranges[0].Start
			if r.TargetPort < 1 || r.TargetPortEnd > 65535 || (r.TargetPortEnd-r.TargetPort) != span {
				return fmt.Errorf("shifted target range %d-%d must match the %d-port span of %s", r.TargetPort, r.TargetPortEnd, span+1, r.ListenPort)
			}
			if span+1 > nftforward.MaxShiftedPortRangeSize {
				return fmt.Errorf("shifted port range span exceeds %d ports", nftforward.MaxShiftedPortRangeSize)
			}
		}
	case nftforward.ModeLoadBalance:
		targets, err := parseRuleTargets(r.TargetsJson)
		if err != nil {
			return err
		}
		enabledCount := 0
		for i := range targets {
			targets[i].Address = strings.Trim(strings.TrimSpace(targets[i].Address), "[]")
			if err := nftforward.ValidateHostOrIP(targets[i].Address); err != nil {
				return fmt.Errorf("target #%d: %w", i+1, err)
			}
			if targets[i].Port < 1 || targets[i].Port > 65535 {
				return fmt.Errorf("target #%d port must be between 1 and 65535", i+1)
			}
			if targets[i].Weight < 1 {
				targets[i].Weight = 1
			}
			if targets[i].Enabled {
				enabledCount++
			}
		}
		if enabledCount == 0 {
			return fmt.Errorf("load_balance mode requires at least one enabled target")
		}
		encoded, _ := json.Marshal(targets)
		r.TargetsJson = string(encoded)
	}

	if r.TargetsJson == "" {
		r.TargetsJson = "[]"
	}
	return nil
}

func resolveRuleTargetImmediate(ctx context.Context, r *model.NftForwardRule) {
	resolveCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	nowMs := time.Now().UnixMilli()

	switch r.Mode {
	case nftforward.ModeDNAT:
		v4, v6, err := nftforward.ResolveAddress(resolveCtx, r.TargetAddr)
		if err != nil {
			r.ResolveError = err.Error()
			return
		}
		r.ResolvedIpv4 = v4
		r.ResolvedIpv6 = v6
		r.LastResolvedAt = nowMs
		r.ResolveError = ""
	case nftforward.ModeLoadBalance:
		targets, err := parseRuleTargets(r.TargetsJson)
		if err != nil {
			return
		}
		for i := range targets {
			v4, v6, rerr := nftforward.ResolveAddress(resolveCtx, targets[i].Address)
			if rerr == nil {
				targets[i].ResolvedIPv4 = v4
				targets[i].ResolvedIPv6 = v6
			}
		}
		if encoded, merr := json.Marshal(targets); merr == nil {
			r.TargetsJson = string(encoded)
		}
		r.LastResolvedAt = nowMs
	}
}

func evaluateRulePauseReason(r model.NftForwardRule, nowMs int64) string {
	if r.ExpiryTime > 0 && nowMs >= r.ExpiryTime {
		return "expired"
	}
	if r.QuotaBytes > 0 {
		var used int64
		switch r.QuotaDirection {
		case "up":
			used = r.UpBytes
		case "down":
			used = r.DownBytes
		default:
			used = r.UpBytes + r.DownBytes
		}
		if used >= r.QuotaBytes {
			return "quota_exceeded"
		}
	}
	return ""
}

func shouldTriggerScheduledReset(r model.NftForwardRule, now time.Time) bool {
	if r.TrafficReset == "" || r.TrafficReset == "never" {
		return false
	}
	last := time.UnixMilli(r.LastResetAt).In(now.Location())
	if r.LastResetAt <= 0 {
		last = time.UnixMilli(max(int64(1), r.CreatedAt)).In(now.Location())
	}
	switch r.TrafficReset {
	case "daily":
		return now.Year() != last.Year() || now.YearDay() != last.YearDay()
	case "weekly":
		y1, w1 := now.ISOWeek()
		y2, w2 := last.ISOWeek()
		return y1 != y2 || w1 != w2
	case "monthly":
		if now.Day() != r.TrafficResetDay {
			return false
		}
		return now.Year() != last.Year() || now.Month() != last.Month()
	default:
		return false
	}
}

func (s *NftForwardService) validateAllRulesNoConflict(rules []model.NftForwardRule, cfg model.NftForwardConfig) error {
	compileRules := make([]nftforward.CompileRule, 0, len(rules))
	for _, r := range rules {
		cr, err := toCompileRule(r)
		if err != nil {
			return err
		}
		compileRules = append(compileRules, cr)
	}
	if err := nftforward.DetectRuleConflicts(compileRules, s.getPanelPort(), cfg.AllowPanelPort); err != nil {
		return err
	}
	_, err := nftforward.Compile(toEngineSpec(cfg, false), compileRules)
	return err
}

func (s *NftForwardService) scrapeCountersLocked(ctx context.Context, db *gorm.DB, tableName string, rules []model.NftForwardRule, now time.Time) ([]model.NftForwardRule, error) {
	if tableName == "" || len(rules) == 0 {
		return rules, nil
	}
	_, _, avail := nftRuntime.exec.Available()
	if !avail {
		return rules, nil
	}
	counters, err := nftRuntime.exec.ReadCounters(ctx, tableName)
	if err != nil || len(counters) == 0 {
		return rules, nil
	}

	for i := range rules {
		r := &rules[i]
		snap, ok := counters[r.Id]
		if !ok {
			continue
		}
		prev := nftRuntime.rates[r.Id]
		nextUp := r.UpBytes
		nextDown := r.DownBytes
		nextUpPkts := r.UpPackets
		nextDownPkts := r.DownPackets

		liveUp := int64(snap.UpBytes)
		liveDown := int64(snap.DownBytes)
		liveUpPkts := int64(snap.UpPackets)
		liveDownPkts := int64(snap.DownPackets)

		if snap.UpBytes < prev.lastKernel.UpBytes {
			nextUp += liveUp
			nextUpPkts += liveUpPkts
		} else if liveUp > nextUp {
			nextUp = liveUp
			nextUpPkts = max(nextUpPkts, liveUpPkts)
		}

		if snap.DownBytes < prev.lastKernel.DownBytes {
			nextDown += liveDown
			nextDownPkts += liveDownPkts
		} else if liveDown > nextDown {
			nextDown = liveDown
			nextDownPkts = max(nextDownPkts, liveDownPkts)
		}

		var upSpeed, downSpeed int64
		if !prev.sampledAt.IsZero() {
			dt := now.Sub(prev.sampledAt).Seconds()
			if dt >= 0.5 {
				upSpeed = max(int64(0), int64(float64(nextUp-prev.upBytes)/dt))
				downSpeed = max(int64(0), int64(float64(nextDown-prev.downBytes)/dt))
			}
		}

		nftRuntime.rates[r.Id] = nftRateSample{
			upBytes:    nextUp,
			downBytes:  nextDown,
			upSpeed:    upSpeed,
			downSpeed:  downSpeed,
			sampledAt:  now,
			lastKernel: snap,
		}

		if nextUp != r.UpBytes || nextDown != r.DownBytes || nextUpPkts != r.UpPackets || nextDownPkts != r.DownPackets {
			r.UpBytes = nextUp
			r.DownBytes = nextDown
			r.UpPackets = nextUpPkts
			r.DownPackets = nextDownPkts
			if uerr := db.Model(&model.NftForwardRule{}).Where("id = ?", r.Id).Updates(map[string]any{
				"up_bytes":     r.UpBytes,
				"down_bytes":   r.DownBytes,
				"up_packets":   r.UpPackets,
				"down_packets": r.DownPackets,
			}).Error; uerr != nil {
				return rules, uerr
			}
		}
	}
	return rules, nil
}

func (s *NftForwardService) applyKernelLocked(ctx context.Context, db *gorm.DB, cfg model.NftForwardConfig, rules []model.NftForwardRule) error {
	nowMs := time.Now().UnixMilli()
	for i := range rules {
		reason := evaluateRulePauseReason(rules[i], nowMs)
		if reason != rules[i].PausedReason {
			rules[i].PausedReason = reason
			_ = db.Model(&model.NftForwardRule{}).Where("id = ?", rules[i].Id).Update("paused_reason", reason).Error
		}
	}

	_, _, avail := nftRuntime.exec.Available()
	if !avail {
		nftRuntime.lastApplyError = "nft binary not found in PATH"
		return nil
	}

	if nftRuntime.activeTable != "" && nftRuntime.activeTable != cfg.NftTableName {
		_ = nftRuntime.exec.DeleteTable(ctx, nftRuntime.activeTable)
	}

	if !cfg.Enabled {
		if err := nftRuntime.exec.DeleteTable(ctx, cfg.NftTableName); err != nil {
			nftRuntime.lastApplyError = err.Error()
			return err
		}
		nftRuntime.activeTable = cfg.NftTableName
		nftRuntime.lastAppliedAt = nowMs
		nftRuntime.lastApplyError = ""
		return nil
	}

	compileRules := make([]nftforward.CompileRule, 0, len(rules))
	needsIPv6 := false
	for _, r := range rules {
		cr, err := toCompileRule(r)
		if err != nil {
			nftRuntime.lastApplyError = err.Error()
			return err
		}
		if r.Enabled && r.PausedReason == "" {
			if r.AddressFamily == nftforward.FamilyIPv6 || r.AddressFamily == nftforward.FamilyDual || r.ResolvedIpv6 != "" {
				needsIPv6 = true
			}
		}
		compileRules = append(compileRules, cr)
	}

	flowSupported := cfg.FlowtableEnabled && nftRuntime.exec.SupportsFlowtable(ctx, "lo")
	compiled, err := nftforward.Compile(toEngineSpec(cfg, flowSupported), compileRules)
	if err != nil {
		nftRuntime.lastApplyError = err.Error()
		return err
	}

	hasGlobalBlock := strings.TrimSpace(cfg.GlobalBlocklist) != ""
	if compiled.ActiveRuleCount == 0 && !hasGlobalBlock {
		if err := nftRuntime.exec.DeleteTable(ctx, cfg.NftTableName); err != nil {
			nftRuntime.lastApplyError = err.Error()
			return err
		}
		nftRuntime.activeTable = cfg.NftTableName
		nftRuntime.lastAppliedAt = nowMs
		nftRuntime.lastApplyError = ""
		return nil
	}

	if cfg.AutoSysctl {
		_ = nftforward.ApplySysctlForwarding(true, needsIPv6)
	}
	if err := nftRuntime.exec.Check(ctx, compiled.Script); err != nil {
		nftRuntime.lastApplyError = err.Error()
		return err
	}
	if err := nftRuntime.exec.Apply(ctx, compiled.Script); err != nil {
		nftRuntime.lastApplyError = err.Error()
		return err
	}

	for _, r := range rules {
		sample := nftRuntime.rates[r.Id]
		sample.lastKernel = nftforward.RuleCounterSnapshot{
			UpPackets:   uint64(max(int64(0), r.UpPackets)),
			UpBytes:     uint64(max(int64(0), r.UpBytes)),
			DownPackets: uint64(max(int64(0), r.DownPackets)),
			DownBytes:   uint64(max(int64(0), r.DownBytes)),
		}
		nftRuntime.rates[r.Id] = sample
	}

	nftRuntime.activeTable = cfg.NftTableName
	nftRuntime.lastAppliedAt = nowMs
	nftRuntime.lastApplyError = ""
	return nil
}

func detectHostInterfaces() []NftHostInterface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return []NftHostInterface{}
	}
	out := make([]NftHostInterface, 0, len(ifaces))
	for _, iface := range ifaces {
		item := NftHostInterface{
			Name: iface.Name,
			Up:   iface.Flags&net.FlagUp != 0,
			Ipv4: []string{},
			Ipv6: []string{},
		}
		if addrs, aerr := iface.Addrs(); aerr == nil {
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if parsed, ok := netip.AddrFromSlice(ip); ok {
					u := parsed.Unmap()
					if u.IsLoopback() || u.IsLinkLocalUnicast() {
						continue
					}
					if u.Is4() {
						item.Ipv4 = append(item.Ipv4, u.String())
					} else {
						item.Ipv6 = append(item.Ipv6, u.String())
					}
				}
			}
		}
		out = append(out, item)
	}
	slices.SortFunc(out, func(a, b NftHostInterface) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func (s *NftForwardService) GetOverview(ctx context.Context) (*NftForwardOverview, error) {
	nftRuntime.mu.Lock()
	defer nftRuntime.mu.Unlock()

	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		return nil, err
	}
	rules, err := s.listRulesDB(db)
	if err != nil {
		return nil, err
	}

	compileRules := make([]nftforward.CompileRule, 0, len(rules))
	ruleNameMap := make(map[int]string, len(rules))
	for _, r := range rules {
		ruleNameMap[r.Id] = r.Name
		if cr, cerr := toCompileRule(r); cerr == nil {
			compileRules = append(compileRules, cr)
		}
	}
	compiled, _ := nftforward.Compile(toEngineSpec(cfg, false), compileRules)

	conns := nftforward.ReadActiveConntrack(ruleNameMap, 2000)
	connCounts := make(map[int]int)
	for _, c := range conns {
		connCounts[c.RuleID]++
	}

	groupSet := make(map[string]struct{})
	views := make([]NftForwardRuleView, 0, len(rules))
	var totalUp, totalDown, totalUpSpd, totalDownSpd int64
	var activeCount, healthyCount, unhealthyCount, pausedCount int

	for _, r := range rules {
		if r.GroupName != "" {
			groupSet[r.GroupName] = struct{}{}
		}
		rate := nftRuntime.rates[r.Id]
		totalUp += r.UpBytes
		totalDown += r.DownBytes
		totalUpSpd += rate.upSpeed
		totalDownSpd += rate.downSpeed

		if r.Enabled && r.PausedReason == "" {
			activeCount++
		}
		if r.PausedReason != "" {
			pausedCount++
		}
		switch r.HealthStatus {
		case "healthy":
			healthyCount++
		case "unhealthy":
			unhealthyCount++
		}

		views = append(views, NftForwardRuleView{
			NftForwardRule: r,
			UpSpeedBps:     rate.upSpeed,
			DownSpeedBps:   rate.downSpeed,
			ActiveConns:    connCounts[r.Id],
			NftSnippet:     compiled.RuleSnippets[r.Id],
		})
	}

	groups := make([]string, 0, len(groupSet))
	for g := range groupSet {
		groups = append(groups, g)
	}
	slices.Sort(groups)

	_, ver, avail := nftRuntime.exec.Available()
	tableActive := false
	if avail {
		tableActive, _ = nftRuntime.exec.TableExists(ctx, cfg.NftTableName)
	}

	return &NftForwardOverview{
		Config:     cfg,
		Rules:      views,
		Groups:     groups,
		Interfaces: detectHostInterfaces(),
		Engine: NftEngineStatus{
			NftAvailable:      avail,
			NftVersion:        ver,
			TableActive:       tableActive,
			ActiveRuleCount:   activeCount,
			TotalRuleCount:    len(rules),
			HealthyCount:      healthyCount,
			UnhealthyCount:    unhealthyCount,
			PausedCount:       pausedCount,
			TotalUpBytes:      totalUp,
			TotalDownBytes:    totalDown,
			TotalUpSpeedBps:   totalUpSpd,
			TotalDownSpeedBps: totalDownSpd,
			PanelPort:         s.getPanelPort(),
			LastAppliedAt:     nftRuntime.lastAppliedAt,
			LastApplyError:    nftRuntime.lastApplyError,
			Sysctl:            nftforward.ReadSysctlStatus(),
		},
	}, nil
}

func (s *NftForwardService) UpdateConfig(ctx context.Context, next model.NftForwardConfig) (*NftForwardOverview, error) {
	next.NftTableName = strings.TrimSpace(next.NftTableName)
	if next.NftTableName == "" {
		next.NftTableName = nftforward.DefaultTableName
	}
	if err := nftforward.ValidateTableName(next.NftTableName); err != nil {
		return nil, err
	}
	if _, _, err := nftforward.SplitPrefixes(nftforward.ParsePrefixLines(next.GlobalAllowlist)); err != nil {
		return nil, fmt.Errorf("global allowlist: %w", err)
	}
	if _, _, err := nftforward.SplitPrefixes(nftforward.ParsePrefixLines(next.GlobalBlocklist)); err != nil {
		return nil, fmt.Errorf("global blocklist: %w", err)
	}
	for _, dev := range nftforward.ParsePrefixLines(next.FlowtableDevices) {
		if err := nftforward.ValidateInterfaceName(dev); err != nil {
			return nil, fmt.Errorf("flowtable device: %w", err)
		}
	}
	if next.DdnsIntervalSec < 15 || next.DdnsIntervalSec > 86400 {
		next.DdnsIntervalSec = 60
	}
	if next.HealthIntervalSec < 10 || next.HealthIntervalSec > 86400 {
		next.HealthIntervalSec = 30
	}
	if next.HealthTimeoutMs < 500 || next.HealthTimeoutMs > 30000 {
		next.HealthTimeoutMs = 3000
	}

	nftRuntime.mu.Lock()
	db := database.GetDB().WithContext(ctx)
	prevCfg, err := s.ensureConfig(db)
	if err != nil {
		nftRuntime.mu.Unlock()
		return nil, err
	}
	rules, err := s.listRulesDB(db)
	if err != nil {
		nftRuntime.mu.Unlock()
		return nil, err
	}
	rules, _ = s.scrapeCountersLocked(ctx, db, prevCfg.NftTableName, rules, time.Now())

	next.Id = 1
	if err := s.validateAllRulesNoConflict(rules, next); err != nil {
		nftRuntime.mu.Unlock()
		return nil, err
	}
	if err := db.Save(&next).Error; err != nil {
		nftRuntime.mu.Unlock()
		return nil, err
	}
	nftRuntime.activeTable = prevCfg.NftTableName
	if err := s.applyKernelLocked(ctx, db, next, rules); err != nil {
		_ = db.Save(&prevCfg).Error
		nftRuntime.mu.Unlock()
		return nil, err
	}
	nftRuntime.mu.Unlock()
	return s.GetOverview(ctx)
}

func (s *NftForwardService) ApplyNow(ctx context.Context) (*NftForwardOverview, error) {
	nftRuntime.mu.Lock()
	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		nftRuntime.mu.Unlock()
		return nil, err
	}
	cfg.Enabled = true
	if err := db.Save(&cfg).Error; err != nil {
		nftRuntime.mu.Unlock()
		return nil, err
	}
	rules, err := s.listRulesDB(db)
	if err != nil {
		nftRuntime.mu.Unlock()
		return nil, err
	}
	rules, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, rules, time.Now())
	if err := s.applyKernelLocked(ctx, db, cfg, rules); err != nil {
		nftRuntime.mu.Unlock()
		return nil, err
	}
	nftRuntime.mu.Unlock()
	return s.GetOverview(ctx)
}

func (s *NftForwardService) FlushEngine(ctx context.Context) (*NftForwardOverview, error) {
	nftRuntime.mu.Lock()
	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		nftRuntime.mu.Unlock()
		return nil, err
	}
	rules, err := s.listRulesDB(db)
	if err != nil {
		nftRuntime.mu.Unlock()
		return nil, err
	}
	rules, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, rules, time.Now())
	cfg.Enabled = false
	if err := db.Save(&cfg).Error; err != nil {
		nftRuntime.mu.Unlock()
		return nil, err
	}
	if err := s.applyKernelLocked(ctx, db, cfg, rules); err != nil {
		nftRuntime.mu.Unlock()
		return nil, err
	}
	nftRuntime.mu.Unlock()
	return s.GetOverview(ctx)
}

func (s *NftForwardService) ApplySysctl(req NftSysctlRequest) (nftforward.SysctlStatus, error) {
	err := nftforward.ApplySysctlForwarding(req.Ipv4Forward, req.Ipv6Forward)
	return nftforward.ReadSysctlStatus(), err
}

func (s *NftForwardService) AddRule(ctx context.Context, rule model.NftForwardRule) (*NftForwardRuleView, error) {
	if err := normalizeAndValidateRule(&rule); err != nil {
		return nil, err
	}
	resolveRuleTargetImmediate(ctx, &rule)

	nftRuntime.mu.Lock()
	defer nftRuntime.mu.Unlock()

	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		return nil, err
	}
	existing, err := s.listRulesDB(db)
	if err != nil {
		return nil, err
	}
	existing, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, existing, time.Now())

	if rule.SortOrder <= 0 {
		rule.SortOrder = len(existing) + 1
	}
	rule.Id = 0
	rule.UpBytes = 0
	rule.DownBytes = 0
	rule.UpPackets = 0
	rule.DownPackets = 0
	rule.PausedReason = evaluateRulePauseReason(rule, time.Now().UnixMilli())

	candidateList := append(append([]model.NftForwardRule(nil), existing...), rule)
	candidateList[len(candidateList)-1].Id = len(existing) + 1
	if err := s.validateAllRulesNoConflict(candidateList, cfg); err != nil {
		return nil, err
	}

	if err := db.Create(&rule).Error; err != nil {
		return nil, err
	}
	allRules, err := s.listRulesDB(db)
	if err != nil {
		return nil, err
	}
	if err := s.applyKernelLocked(ctx, db, cfg, allRules); err != nil {
		_ = db.Delete(&model.NftForwardRule{}, rule.Id).Error
		return nil, err
	}
	return &NftForwardRuleView{NftForwardRule: rule}, nil
}

func (s *NftForwardService) UpdateRule(ctx context.Context, id int, next model.NftForwardRule) (*NftForwardRuleView, error) {
	if err := normalizeAndValidateRule(&next); err != nil {
		return nil, err
	}

	nftRuntime.mu.Lock()
	defer nftRuntime.mu.Unlock()

	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		return nil, err
	}
	existing, err := s.listRulesDB(db)
	if err != nil {
		return nil, err
	}
	existing, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, existing, time.Now())

	idx := slices.IndexFunc(existing, func(r model.NftForwardRule) bool { return r.Id == id })
	if idx < 0 {
		return nil, fmt.Errorf("rule #%d not found", id)
	}
	prev := existing[idx]

	next.Id = id
	next.UpBytes = prev.UpBytes
	next.DownBytes = prev.DownBytes
	next.UpPackets = prev.UpPackets
	next.DownPackets = prev.DownPackets
	next.LastResetAt = prev.LastResetAt
	next.CreatedAt = prev.CreatedAt
	if next.SortOrder <= 0 {
		next.SortOrder = prev.SortOrder
	}
	if next.TargetAddr != prev.TargetAddr || next.Mode != prev.Mode || next.TargetsJson != prev.TargetsJson {
		resolveRuleTargetImmediate(ctx, &next)
	} else {
		next.ResolvedIpv4 = prev.ResolvedIpv4
		next.ResolvedIpv6 = prev.ResolvedIpv6
		next.LastResolvedAt = prev.LastResolvedAt
		next.ResolveError = prev.ResolveError
		next.HealthStatus = prev.HealthStatus
		next.LatencyMs = prev.LatencyMs
		next.LastCheckedAt = prev.LastCheckedAt
		next.HealthError = prev.HealthError
	}
	next.PausedReason = evaluateRulePauseReason(next, time.Now().UnixMilli())

	candidate := append([]model.NftForwardRule(nil), existing...)
	candidate[idx] = next
	if err := s.validateAllRulesNoConflict(candidate, cfg); err != nil {
		return nil, err
	}
	if err := db.Save(&next).Error; err != nil {
		return nil, err
	}
	if err := s.applyKernelLocked(ctx, db, cfg, candidate); err != nil {
		_ = db.Save(&prev).Error
		return nil, err
	}
	return &NftForwardRuleView{NftForwardRule: next}, nil
}

func (s *NftForwardService) DeleteRule(ctx context.Context, id int) error {
	nftRuntime.mu.Lock()
	defer nftRuntime.mu.Unlock()

	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		return err
	}
	rules, err := s.listRulesDB(db)
	if err != nil {
		return err
	}
	rules, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, rules, time.Now())

	if err := db.Delete(&model.NftForwardRule{}, id).Error; err != nil {
		return err
	}
	delete(nftRuntime.rates, id)

	remaining := slices.DeleteFunc(rules, func(r model.NftForwardRule) bool { return r.Id == id })
	return s.applyKernelLocked(ctx, db, cfg, remaining)
}

func (s *NftForwardService) SetRuleEnable(ctx context.Context, id int, enable bool) error {
	nftRuntime.mu.Lock()
	defer nftRuntime.mu.Unlock()

	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		return err
	}
	rules, err := s.listRulesDB(db)
	if err != nil {
		return err
	}
	rules, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, rules, time.Now())

	idx := slices.IndexFunc(rules, func(r model.NftForwardRule) bool { return r.Id == id })
	if idx < 0 {
		return fmt.Errorf("rule #%d not found", id)
	}
	prevEnable := rules[idx].Enabled
	rules[idx].Enabled = enable
	rules[idx].PausedReason = evaluateRulePauseReason(rules[idx], time.Now().UnixMilli())
	if err := s.validateAllRulesNoConflict(rules, cfg); err != nil {
		return err
	}
	if err := db.Model(&model.NftForwardRule{}).Where("id = ?", id).Updates(map[string]any{
		"enabled":       enable,
		"paused_reason": rules[idx].PausedReason,
	}).Error; err != nil {
		return err
	}
	if err := s.applyKernelLocked(ctx, db, cfg, rules); err != nil {
		_ = db.Model(&model.NftForwardRule{}).Where("id = ?", id).Update("enabled", prevEnable).Error
		return err
	}
	return nil
}

func (s *NftForwardService) ResetRuleTraffic(ctx context.Context, id int) error {
	nftRuntime.mu.Lock()
	defer nftRuntime.mu.Unlock()

	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		return err
	}
	rules, err := s.listRulesDB(db)
	if err != nil {
		return err
	}
	rules, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, rules, time.Now())

	idx := slices.IndexFunc(rules, func(r model.NftForwardRule) bool { return r.Id == id })
	if idx < 0 {
		return fmt.Errorf("rule #%d not found", id)
	}
	nowMs := time.Now().UnixMilli()
	rules[idx].UpBytes = 0
	rules[idx].DownBytes = 0
	rules[idx].UpPackets = 0
	rules[idx].DownPackets = 0
	rules[idx].LastResetAt = nowMs
	rules[idx].PausedReason = evaluateRulePauseReason(rules[idx], nowMs)

	if err := db.Model(&model.NftForwardRule{}).Where("id = ?", id).Updates(map[string]any{
		"up_bytes":      int64(0),
		"down_bytes":    int64(0),
		"up_packets":    int64(0),
		"down_packets":  int64(0),
		"last_reset_at": nowMs,
		"paused_reason": rules[idx].PausedReason,
	}).Error; err != nil {
		return err
	}
	delete(nftRuntime.rates, id)
	return s.applyKernelLocked(ctx, db, cfg, rules)
}

func (s *NftForwardService) ReorderRules(ctx context.Context, ids []int) error {
	nftRuntime.mu.Lock()
	defer nftRuntime.mu.Unlock()

	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		return err
	}
	rules, err := s.listRulesDB(db)
	if err != nil {
		return err
	}
	rules, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, rules, time.Now())

	orderByID := make(map[int]int, len(ids))
	for i, id := range ids {
		orderByID[id] = i + 1
	}
	nextOrder := len(ids) + 1
	err = db.Transaction(func(tx *gorm.DB) error {
		for i := range rules {
			ord, ok := orderByID[rules[i].Id]
			if !ok {
				ord = nextOrder
				nextOrder++
			}
			rules[i].SortOrder = ord
			if uerr := tx.Model(&model.NftForwardRule{}).Where("id = ?", rules[i].Id).Update("sort_order", ord).Error; uerr != nil {
				return uerr
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	slices.SortFunc(rules, func(a, b model.NftForwardRule) int {
		if a.SortOrder != b.SortOrder {
			return a.SortOrder - b.SortOrder
		}
		return a.Id - b.Id
	})
	return s.applyKernelLocked(ctx, db, cfg, rules)
}

func (s *NftForwardService) ProbeTarget(ctx context.Context, req NftProbeTargetRequest) (nftforward.TargetProbeResult, error) {
	if err := nftforward.ValidateHostOrIP(req.Address); err != nil {
		return nftforward.TargetProbeResult{}, err
	}
	if req.Port < 0 || req.Port > 65535 {
		return nftforward.TargetProbeResult{}, fmt.Errorf("port must be between 0 and 65535")
	}
	return nftforward.ProbeTargetTCP(ctx, req.Address, req.Port, 3*time.Second), nil
}

func (s *NftForwardService) ProbeRule(ctx context.Context, id int) (*NftRuleProbeReport, error) {
	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		return nil, err
	}
	var rule model.NftForwardRule
	if err := db.First(&rule, id).Error; err != nil {
		return nil, err
	}

	timeout := time.Duration(cfg.HealthTimeoutMs) * time.Millisecond
	rep, changed := probeSingleRuleModel(ctx, &rule, timeout)

	nftRuntime.mu.Lock()
	defer nftRuntime.mu.Unlock()
	if err := db.Model(&model.NftForwardRule{}).Where("id = ?", rule.Id).Updates(map[string]any{
		"resolved_ipv4":    rule.ResolvedIpv4,
		"resolved_ipv6":    rule.ResolvedIpv6,
		"last_resolved_at": rule.LastResolvedAt,
		"resolve_error":    rule.ResolveError,
		"targets_json":     rule.TargetsJson,
		"health_status":    rule.HealthStatus,
		"latency_ms":       rule.LatencyMs,
		"last_checked_at":  rule.LastCheckedAt,
		"health_error":     rule.HealthError,
	}).Error; err != nil {
		return nil, err
	}
	if changed {
		if allRules, lerr := s.listRulesDB(db); lerr == nil {
			allRules, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, allRules, time.Now())
			_ = s.applyKernelLocked(ctx, db, cfg, allRules)
		}
	}
	return &rep, nil
}

func probeSingleRuleModel(ctx context.Context, rule *model.NftForwardRule, timeout time.Duration) (NftRuleProbeReport, bool) {
	nowMs := time.Now().UnixMilli()
	rep := NftRuleProbeReport{
		RuleId:  rule.Id,
		Targets: []nftforward.TargetProbeResult{},
	}
	needReapply := false

	switch rule.Mode {
	case nftforward.ModeRedirect:
		res := nftforward.ProbeTargetTCP(ctx, "127.0.0.1", rule.TargetPort, timeout)
		rep.Targets = append(rep.Targets, res)
		rule.LastCheckedAt = nowMs
		if res.Reachable {
			rule.HealthStatus = "healthy"
			rule.LatencyMs = res.LatencyMs
			rule.HealthError = ""
		} else {
			rule.HealthStatus = "unhealthy"
			rule.LatencyMs = 0
			rule.HealthError = res.Error
		}
	case nftforward.ModeDNAT:
		probePort := rule.TargetPort
		if probePort == 0 {
			if ps, err := nftforward.ParsePortSpec(rule.ListenPort); err == nil && len(ps.Ranges) > 0 {
				probePort = ps.Ranges[0].Start
			}
		}
		res := nftforward.ProbeTargetTCP(ctx, rule.TargetAddr, probePort, timeout)
		rep.Targets = append(rep.Targets, res)
		if res.ResolvedIPv4 != "" || res.ResolvedIPv6 != "" {
			if res.ResolvedIPv4 != rule.ResolvedIpv4 || res.ResolvedIPv6 != rule.ResolvedIpv6 {
				needReapply = true
			}
			rule.ResolvedIpv4 = res.ResolvedIPv4
			rule.ResolvedIpv6 = res.ResolvedIPv6
			rule.LastResolvedAt = nowMs
			rule.ResolveError = ""
		} else if res.Error != "" {
			rule.ResolveError = res.Error
		}
		rule.LastCheckedAt = nowMs
		if res.Reachable {
			rule.HealthStatus = "healthy"
			rule.LatencyMs = res.LatencyMs
			rule.HealthError = ""
		} else {
			rule.HealthStatus = "unhealthy"
			rule.LatencyMs = 0
			rule.HealthError = res.Error
		}
	case nftforward.ModeLoadBalance:
		targets, err := parseRuleTargets(rule.TargetsJson)
		if err != nil {
			rule.HealthStatus = "unhealthy"
			rule.HealthError = err.Error()
			break
		}
		goodCount, enabledCount, bestLatency := 0, 0, 0
		var lastErr string
		for i := range targets {
			if !targets[i].Enabled {
				continue
			}
			enabledCount++
			res := nftforward.ProbeTargetTCP(ctx, targets[i].Address, targets[i].Port, timeout)
			rep.Targets = append(rep.Targets, res)
			prevHealthy := targets[i].Healthy == nil || *targets[i].Healthy
			if res.ResolvedIPv4 != "" || res.ResolvedIPv6 != "" {
				if res.ResolvedIPv4 != targets[i].ResolvedIPv4 || res.ResolvedIPv6 != targets[i].ResolvedIPv6 {
					needReapply = true
				}
				targets[i].ResolvedIPv4 = res.ResolvedIPv4
				targets[i].ResolvedIPv6 = res.ResolvedIPv6
			}
			ok := res.Reachable
			if ok != prevHealthy {
				needReapply = true
			}
			targets[i].Healthy = &ok
			targets[i].LatencyMs = res.LatencyMs
			targets[i].LastError = res.Error
			if ok {
				goodCount++
				if bestLatency == 0 || res.LatencyMs < bestLatency {
					bestLatency = res.LatencyMs
				}
			} else if res.Error != "" {
				lastErr = res.Error
			}
		}
		if encoded, merr := json.Marshal(targets); merr == nil {
			rule.TargetsJson = string(encoded)
		}
		rule.LastCheckedAt = nowMs
		rule.LastResolvedAt = nowMs
		rule.LatencyMs = bestLatency
		switch {
		case goodCount == enabledCount && enabledCount > 0:
			rule.HealthStatus = "healthy"
			rule.HealthError = ""
		case goodCount > 0:
			rule.HealthStatus = "degraded"
			rule.HealthError = lastErr
		default:
			rule.HealthStatus = "unhealthy"
			rule.HealthError = lastErr
		}
	}

	rep.HealthStatus = rule.HealthStatus
	rep.LatencyMs = rule.LatencyMs
	rep.ResolvedIpv4 = rule.ResolvedIpv4
	rep.ResolvedIpv6 = rule.ResolvedIpv6
	rep.HealthError = rule.HealthError
	return rep, needReapply
}

func (s *NftForwardService) QuickAddRules(ctx context.Context, req NftQuickAddRequest) (*NftBatchResult, error) {
	drafts, err := nftforward.ParseQuickRulesText(req.Text)
	if err != nil {
		return nil, err
	}
	snatMode := req.SnatMode
	if snatMode == "" {
		snatMode = nftforward.SNATMasquerade
	}

	newRules := make([]model.NftForwardRule, 0, len(drafts))
	for _, d := range drafts {
		r := model.NftForwardRule{
			Name:               d.Name,
			GroupName:          strings.TrimSpace(req.GroupName),
			Enabled:            true,
			Mode:               d.Mode,
			Protocol:           d.Protocol,
			AddressFamily:      nftforward.FamilyAuto,
			ListenPort:         d.ListenPort,
			TargetAddr:         d.TargetAddr,
			TargetPort:         d.TargetPort,
			SnatMode:           snatMode,
			MssClamp:           true,
			HealthCheckEnabled: true,
		}
		if err := normalizeAndValidateRule(&r); err != nil {
			return nil, err
		}
		resolveRuleTargetImmediate(ctx, &r)
		newRules = append(newRules, r)
	}

	nftRuntime.mu.Lock()
	defer nftRuntime.mu.Unlock()

	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		return nil, err
	}
	existing, err := s.listRulesDB(db)
	if err != nil {
		return nil, err
	}
	existing, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, existing, time.Now())

	candidate := append([]model.NftForwardRule(nil), existing...)
	baseID := len(existing) + 1
	for i := range newRules {
		newRules[i].SortOrder = len(existing) + i + 1
		cp := newRules[i]
		cp.Id = baseID + i
		candidate = append(candidate, cp)
	}
	if err := s.validateAllRulesNoConflict(candidate, cfg); err != nil {
		return nil, err
	}

	if err := db.Transaction(func(tx *gorm.DB) error {
		for i := range newRules {
			if cerr := tx.Create(&newRules[i]).Error; cerr != nil {
				return cerr
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	allRules, err := s.listRulesDB(db)
	if err != nil {
		return nil, err
	}
	if err := s.applyKernelLocked(ctx, db, cfg, allRules); err != nil {
		return nil, err
	}
	return &NftBatchResult{Affected: len(newRules)}, nil
}

func (s *NftForwardService) BulkAction(ctx context.Context, req NftBulkActionRequest) (*NftBatchResult, error) {
	if len(req.Ids) == 0 {
		return &NftBatchResult{Affected: 0}, nil
	}
	idSet := make(map[int]struct{}, len(req.Ids))
	for _, id := range req.Ids {
		idSet[id] = struct{}{}
	}

	if req.Action == "probe" {
		count := 0
		for id := range idSet {
			if _, err := s.ProbeRule(ctx, id); err == nil {
				count++
			}
		}
		return &NftBatchResult{Affected: count}, nil
	}

	nftRuntime.mu.Lock()
	defer nftRuntime.mu.Unlock()

	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		return nil, err
	}
	rules, err := s.listRulesDB(db)
	if err != nil {
		return nil, err
	}
	rules, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, rules, time.Now())

	nowMs := time.Now().UnixMilli()
	affected := 0

	switch req.Action {
	case "enable", "disable":
		enable := req.Action == "enable"
		candidate := append([]model.NftForwardRule(nil), rules...)
		for i := range candidate {
			if _, ok := idSet[candidate[i].Id]; ok {
				candidate[i].Enabled = enable
				candidate[i].PausedReason = evaluateRulePauseReason(candidate[i], nowMs)
				affected++
			}
		}
		if enable {
			if err := s.validateAllRulesNoConflict(candidate, cfg); err != nil {
				return nil, err
			}
		}
		if err := db.Model(&model.NftForwardRule{}).Where("id IN ?", req.Ids).Update("enabled", enable).Error; err != nil {
			return nil, err
		}
		if err := s.applyKernelLocked(ctx, db, cfg, candidate); err != nil {
			return nil, err
		}
	case "delete":
		res := db.Where("id IN ?", req.Ids).Delete(&model.NftForwardRule{})
		if res.Error != nil {
			return nil, res.Error
		}
		affected = int(res.RowsAffected)
		for id := range idSet {
			delete(nftRuntime.rates, id)
		}
		remaining := slices.DeleteFunc(rules, func(r model.NftForwardRule) bool {
			_, hit := idSet[r.Id]
			return hit
		})
		if err := s.applyKernelLocked(ctx, db, cfg, remaining); err != nil {
			return nil, err
		}
	case "resetTraffic":
		for i := range rules {
			if _, ok := idSet[rules[i].Id]; ok {
				rules[i].UpBytes = 0
				rules[i].DownBytes = 0
				rules[i].UpPackets = 0
				rules[i].DownPackets = 0
				rules[i].LastResetAt = nowMs
				rules[i].PausedReason = evaluateRulePauseReason(rules[i], nowMs)
				delete(nftRuntime.rates, rules[i].Id)
				affected++
			}
		}
		if err := db.Model(&model.NftForwardRule{}).Where("id IN ?", req.Ids).Updates(map[string]any{
			"up_bytes":      int64(0),
			"down_bytes":    int64(0),
			"up_packets":    int64(0),
			"down_packets":  int64(0),
			"last_reset_at": nowMs,
			"paused_reason": "",
		}).Error; err != nil {
			return nil, err
		}
		if err := s.applyKernelLocked(ctx, db, cfg, rules); err != nil {
			return nil, err
		}
	case "setGroup":
		group := strings.TrimSpace(req.GroupName)
		res := db.Model(&model.NftForwardRule{}).Where("id IN ?", req.Ids).Update("group_name", group)
		if res.Error != nil {
			return nil, res.Error
		}
		affected = int(res.RowsAffected)
	default:
		return nil, fmt.Errorf("unsupported bulk action %q", req.Action)
	}

	return &NftBatchResult{Affected: affected}, nil
}

func (s *NftForwardService) InspectKernel(ctx context.Context) (*NftKernelInspect, error) {
	nftRuntime.mu.Lock()
	defer nftRuntime.mu.Unlock()

	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		return nil, err
	}
	rules, err := s.listRulesDB(db)
	if err != nil {
		return nil, err
	}

	compileRules := make([]nftforward.CompileRule, 0, len(rules))
	for _, r := range rules {
		cr, cerr := toCompileRule(r)
		if cerr != nil {
			return nil, cerr
		}
		compileRules = append(compileRules, cr)
	}

	_, _, avail := nftRuntime.exec.Available()
	flowSupported := avail && cfg.FlowtableEnabled && nftRuntime.exec.SupportsFlowtable(ctx, "lo")
	compiled, err := nftforward.Compile(toEngineSpec(cfg, flowSupported), compileRules)
	if err != nil {
		return nil, err
	}

	out := &NftKernelInspect{
		CompiledScript: compiled.Script,
		Warnings:       compiled.Warnings,
		Tables:         []nftforward.NftTableSummary{},
	}
	if out.Warnings == nil {
		out.Warnings = []string{}
	}
	if !avail {
		out.CheckError = "nft binary not found in PATH"
		return out, nil
	}

	if cerr := nftRuntime.exec.Check(ctx, compiled.Script); cerr != nil {
		out.CheckError = cerr.Error()
	} else {
		out.CheckOk = true
	}
	if live, lerr := nftRuntime.exec.ListTable(ctx, cfg.NftTableName); lerr == nil {
		out.LiveKernelRuleset = live
	}
	if tables, terr := nftRuntime.exec.ListAllTables(ctx, cfg.NftTableName); terr == nil && tables != nil {
		out.Tables = tables
	}
	return out, nil
}

func (s *NftForwardService) ListConntrack(ctx context.Context, ruleID int, limit int) ([]nftforward.ConntrackEntry, error) {
	db := database.GetDB().WithContext(ctx)
	rules, err := s.listRulesDB(db)
	if err != nil {
		return nil, err
	}
	nameMap := make(map[int]string, len(rules))
	for _, r := range rules {
		nameMap[r.Id] = r.Name
	}
	entries := nftforward.ReadActiveConntrack(nameMap, max(100, limit))
	if ruleID <= 0 {
		return entries, nil
	}
	filtered := make([]nftforward.ConntrackEntry, 0)
	for _, e := range entries {
		if e.RuleID == ruleID {
			filtered = append(filtered, e)
		}
	}
	return filtered, nil
}

func (s *NftForwardService) Diagnostics(ctx context.Context) (nftforward.DiagnosticReport, error) {
	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		return nftforward.DiagnosticReport{}, err
	}
	nftRuntime.mu.Lock()
	execNft := nftRuntime.exec
	nftRuntime.mu.Unlock()
	return nftforward.RunDiagnostics(ctx, execNft, cfg.NftTableName), nil
}

func (s *NftForwardService) ExportBackup(ctx context.Context) (*NftForwardBackup, error) {
	nftRuntime.mu.Lock()
	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		nftRuntime.mu.Unlock()
		return nil, err
	}
	rules, err := s.listRulesDB(db)
	if err != nil {
		nftRuntime.mu.Unlock()
		return nil, err
	}
	rules, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, rules, time.Now())
	nftRuntime.mu.Unlock()

	return &NftForwardBackup{
		Version:    1,
		ExportedAt: time.Now().UnixMilli(),
		Config:     cfg,
		Rules:      rules,
	}, nil
}

func (s *NftForwardService) ImportBackup(ctx context.Context, req NftImportRequest) (*NftBatchResult, error) {
	replace := strings.EqualFold(strings.TrimSpace(req.Mode), "replace")
	cleaned := make([]model.NftForwardRule, 0, len(req.Rules))
	for _, r := range req.Rules {
		cp := r
		cp.Id = 0
		if err := normalizeAndValidateRule(&cp); err != nil {
			return nil, fmt.Errorf("rule %q: %w", cp.Name, err)
		}
		resolveRuleTargetImmediate(ctx, &cp)
		cleaned = append(cleaned, cp)
	}

	nftRuntime.mu.Lock()
	defer nftRuntime.mu.Unlock()

	db := database.GetDB().WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		return nil, err
	}
	if req.Config != nil {
		nextCfg := *req.Config
		nextCfg.Id = 1
		if strings.TrimSpace(nextCfg.NftTableName) == "" {
			nextCfg.NftTableName = cfg.NftTableName
		}
		if err := nftforward.ValidateTableName(nextCfg.NftTableName); err != nil {
			return nil, err
		}
		cfg = nextCfg
	}

	existing, err := s.listRulesDB(db)
	if err != nil {
		return nil, err
	}
	existing, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, existing, time.Now())

	var base []model.NftForwardRule
	if !replace {
		base = append(base, existing...)
	}
	candidate := append([]model.NftForwardRule(nil), base...)
	for i := range cleaned {
		cleaned[i].SortOrder = len(base) + i + 1
		cp := cleaned[i]
		cp.Id = len(base) + i + 1
		candidate = append(candidate, cp)
	}
	if err := s.validateAllRulesNoConflict(candidate, cfg); err != nil {
		return nil, err
	}

	if err := db.Transaction(func(tx *gorm.DB) error {
		if req.Config != nil {
			if serr := tx.Save(&cfg).Error; serr != nil {
				return serr
			}
		}
		if replace {
			if derr := tx.Where("1 = 1").Delete(&model.NftForwardRule{}).Error; derr != nil {
				return derr
			}
		}
		for i := range cleaned {
			if cerr := tx.Create(&cleaned[i]).Error; cerr != nil {
				return cerr
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if replace {
		nftRuntime.rates = make(map[int]nftRateSample)
	}

	allRules, err := s.listRulesDB(db)
	if err != nil {
		return nil, err
	}
	if err := s.applyKernelLocked(ctx, db, cfg, allRules); err != nil {
		return nil, err
	}
	return &NftBatchResult{Affected: len(cleaned)}, nil
}

func (s *NftForwardService) ReconcileOnStartup(ctx context.Context) {
	nftRuntime.mu.Lock()
	defer nftRuntime.mu.Unlock()

	db := database.GetDB()
	if db == nil {
		return
	}
	db = db.WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil || !cfg.AutoApplyOnBoot || !cfg.Enabled {
		return
	}
	rules, err := s.listRulesDB(db)
	if err != nil {
		return
	}
	if len(rules) == 0 && strings.TrimSpace(cfg.GlobalBlocklist) == "" {
		return
	}
	rules, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, rules, time.Now())
	if err := s.applyKernelLocked(ctx, db, cfg, rules); err != nil {
		logger.Warning("NFT forward startup apply failed:", err)
	}
}

func (s *NftForwardService) SyncCountersAndGovernance(ctx context.Context, now time.Time) error {
	nftRuntime.mu.Lock()
	defer nftRuntime.mu.Unlock()

	db := database.GetDB()
	if db == nil {
		return nil
	}
	db = db.WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		return err
	}
	rules, err := s.listRulesDB(db)
	if err != nil || len(rules) == 0 {
		return err
	}
	rules, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, rules, now)

	nowMs := now.UnixMilli()
	stateChanged := false
	for i := range rules {
		if shouldTriggerScheduledReset(rules[i], now) {
			rules[i].UpBytes = 0
			rules[i].DownBytes = 0
			rules[i].UpPackets = 0
			rules[i].DownPackets = 0
			rules[i].LastResetAt = nowMs
			delete(nftRuntime.rates, rules[i].Id)
			_ = db.Model(&model.NftForwardRule{}).Where("id = ?", rules[i].Id).Updates(map[string]any{
				"up_bytes":      int64(0),
				"down_bytes":    int64(0),
				"up_packets":    int64(0),
				"down_packets":  int64(0),
				"last_reset_at": nowMs,
			}).Error
			stateChanged = true
		}
		reason := evaluateRulePauseReason(rules[i], nowMs)
		if reason != rules[i].PausedReason {
			rules[i].PausedReason = reason
			_ = db.Model(&model.NftForwardRule{}).Where("id = ?", rules[i].Id).Update("paused_reason", reason).Error
			stateChanged = true
		}
	}

	if stateChanged {
		return s.applyKernelLocked(ctx, db, cfg, rules)
	}
	return nil
}

func (s *NftForwardService) RunScheduledMaintenance(ctx context.Context, now time.Time) {
	if err := s.SyncCountersAndGovernance(ctx, now); err != nil {
		logger.Debug("NFT forward counter sync:", err)
	}

	db := database.GetDB()
	if db == nil {
		return
	}
	db = db.WithContext(ctx)
	cfg, err := s.ensureConfig(db)
	if err != nil {
		return
	}
	rules, err := s.listRulesDB(db)
	if err != nil {
		return
	}

	nftRuntime.mu.Lock()
	dueDDNS := now.Sub(nftRuntime.lastDDNSRun) >= time.Duration(cfg.DdnsIntervalSec)*time.Second
	dueHealth := now.Sub(nftRuntime.lastHealthRun) >= time.Duration(cfg.HealthIntervalSec)*time.Second
	dueReconcile := cfg.AutoReconcile && cfg.Enabled && now.Sub(nftRuntime.lastReconcileRun) >= 30*time.Second
	if dueDDNS {
		nftRuntime.lastDDNSRun = now
	}
	if dueHealth {
		nftRuntime.lastHealthRun = now
	}
	if dueReconcile {
		nftRuntime.lastReconcileRun = now
	}
	nftRuntime.mu.Unlock()

	reapplyNeeded := false
	timeout := time.Duration(cfg.HealthTimeoutMs) * time.Millisecond

	if dueHealth {
		for _, r := range rules {
			if !r.Enabled || r.PausedReason != "" || !r.HealthCheckEnabled {
				continue
			}
			cp := r
			_, changed := probeSingleRuleModel(ctx, &cp, timeout)
			_ = db.Model(&model.NftForwardRule{}).Where("id = ?", cp.Id).Updates(map[string]any{
				"resolved_ipv4":    cp.ResolvedIpv4,
				"resolved_ipv6":    cp.ResolvedIpv6,
				"last_resolved_at": cp.LastResolvedAt,
				"resolve_error":    cp.ResolveError,
				"targets_json":     cp.TargetsJson,
				"health_status":    cp.HealthStatus,
				"latency_ms":       cp.LatencyMs,
				"last_checked_at":  cp.LastCheckedAt,
				"health_error":     cp.HealthError,
			}).Error
			if changed {
				reapplyNeeded = true
			}
		}
	} else if dueDDNS {
		for _, r := range rules {
			if !r.Enabled || r.PausedReason != "" || r.Mode == nftforward.ModeRedirect {
				continue
			}
			if r.Mode == nftforward.ModeDNAT {
				if _, perr := netip.ParseAddr(r.TargetAddr); perr == nil {
					continue
				}
			}
			cp := r
			prevV4, prevV6, prevTargets := cp.ResolvedIpv4, cp.ResolvedIpv6, cp.TargetsJson
			resolveRuleTargetImmediate(ctx, &cp)
			if cp.ResolvedIpv4 != prevV4 || cp.ResolvedIpv6 != prevV6 || cp.TargetsJson != prevTargets {
				reapplyNeeded = true
			}
			_ = db.Model(&model.NftForwardRule{}).Where("id = ?", cp.Id).Updates(map[string]any{
				"resolved_ipv4":    cp.ResolvedIpv4,
				"resolved_ipv6":    cp.ResolvedIpv6,
				"last_resolved_at": cp.LastResolvedAt,
				"resolve_error":    cp.ResolveError,
				"targets_json":     cp.TargetsJson,
			}).Error
		}
	}

	if reapplyNeeded || dueReconcile {
		nftRuntime.mu.Lock()
		defer nftRuntime.mu.Unlock()
		freshRules, lerr := s.listRulesDB(db)
		if lerr != nil {
			return
		}
		if !reapplyNeeded && dueReconcile {
			activeWanted := strings.TrimSpace(cfg.GlobalBlocklist) != ""
			for _, fr := range freshRules {
				if fr.Enabled && fr.PausedReason == "" {
					activeWanted = true
					break
				}
			}
			if !activeWanted {
				return
			}
			if _, _, avail := nftRuntime.exec.Available(); !avail {
				return
			}
			if exists, terr := nftRuntime.exec.TableExists(ctx, cfg.NftTableName); terr == nil && exists {
				return
			}
		}
		freshRules, _ = s.scrapeCountersLocked(ctx, db, cfg.NftTableName, freshRules, time.Now())
		_ = s.applyKernelLocked(ctx, db, cfg, freshRules)
	}
}
