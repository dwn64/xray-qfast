package nftforward

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

type Executor interface {
	Available() (string, string, bool)
	Check(ctx context.Context, script string) error
	Apply(ctx context.Context, script string) error
	DeleteTable(ctx context.Context, tableName string) error
	TableExists(ctx context.Context, tableName string) (bool, error)
	ListTable(ctx context.Context, tableName string) (string, error)
	ListAllTables(ctx context.Context, managedTable string) ([]NftTableSummary, error)
	ReadCounters(ctx context.Context, tableName string) (map[int]RuleCounterSnapshot, error)
	SupportsFlowtable(ctx context.Context, device string) bool
}

type CLIExecutor struct {
	binary string
}

func NewCLIExecutor() *CLIExecutor {
	bin, _ := exec.LookPath("nft")
	return &CLIExecutor{binary: bin}
}

func (e *CLIExecutor) binPath() (string, error) {
	if e.binary != "" {
		return e.binary, nil
	}
	bin, err := exec.LookPath("nft")
	if err != nil {
		return "", fmt.Errorf("nft binary not found in PATH")
	}
	e.binary = bin
	return bin, nil
}

func (e *CLIExecutor) Available() (string, string, bool) {
	bin, err := e.binPath()
	if err != nil {
		return "", "", false
	}
	out, err := exec.CommandContext(context.Background(), bin, "--version").CombinedOutput()
	if err != nil {
		return bin, "", false
	}
	return bin, strings.TrimSpace(string(out)), true
}

func (e *CLIExecutor) Check(ctx context.Context, script string) error {
	_, err := e.runWithStdin(ctx, script, "-c", "-f", "-")
	return err
}

func (e *CLIExecutor) Apply(ctx context.Context, script string) error {
	_, err := e.runWithStdin(ctx, script, "-f", "-")
	return err
}

func (e *CLIExecutor) DeleteTable(ctx context.Context, tableName string) error {
	if err := ValidateTableName(tableName); err != nil {
		return err
	}
	exists, err := e.TableExists(ctx, tableName)
	if err != nil || !exists {
		return err
	}
	_, err = e.runWithStdin(ctx, "", "delete", "table", "inet", tableName)
	return err
}

func (e *CLIExecutor) TableExists(ctx context.Context, tableName string) (bool, error) {
	if err := ValidateTableName(tableName); err != nil {
		return false, err
	}
	tables, err := e.ListAllTables(ctx, tableName)
	if err != nil {
		return false, err
	}
	for _, t := range tables {
		if t.Family == "inet" && t.Name == tableName {
			return true, nil
		}
	}
	return false, nil
}

func (e *CLIExecutor) ListTable(ctx context.Context, tableName string) (string, error) {
	if err := ValidateTableName(tableName); err != nil {
		return "", err
	}
	exists, err := e.TableExists(ctx, tableName)
	if err != nil {
		return "", err
	}
	if !exists {
		return "", nil
	}
	return e.runWithStdin(ctx, "", "list", "table", "inet", tableName)
}

func (e *CLIExecutor) ListAllTables(ctx context.Context, managedTable string) ([]NftTableSummary, error) {
	out, err := e.runWithStdin(ctx, "", "-j", "list", "tables")
	if err != nil {
		return nil, err
	}
	return ParseTablesJSON([]byte(out), managedTable)
}

func (e *CLIExecutor) ReadCounters(ctx context.Context, tableName string) (map[int]RuleCounterSnapshot, error) {
	if err := ValidateTableName(tableName); err != nil {
		return nil, err
	}
	exists, err := e.TableExists(ctx, tableName)
	if err != nil || !exists {
		return map[int]RuleCounterSnapshot{}, err
	}
	out, err := e.runWithStdin(ctx, "", "-j", "list", "counters", "table", "inet", tableName)
	if err != nil {
		return nil, err
	}
	return ParseCountersJSON([]byte(out))
}

func (e *CLIExecutor) SupportsFlowtable(ctx context.Context, device string) bool {
	if device == "" {
		device = "lo"
	}
	if ValidateInterfaceName(device) != nil {
		return false
	}
	probe := fmt.Sprintf("table inet xui_flow_probe {\n  flowtable fp {\n    hook ingress priority filter\n    devices = { %q }\n  }\n}\n", device)
	return e.Check(ctx, probe) == nil
}

func (e *CLIExecutor) runWithStdin(ctx context.Context, stdin string, args ...string) (string, error) {
	bin, err := e.binPath()
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := strings.TrimSpace(stderr.String())
		if errText == "" {
			errText = err.Error()
		}
		return "", fmt.Errorf("nft %s: %s", strings.Join(args, " "), errText)
	}
	return stdout.String(), nil
}

type nftJSONEnvelope struct {
	Nftables []struct {
		Table *struct {
			Family string `json:"family"`
			Name   string `json:"name"`
		} `json:"table,omitempty"`
		Counter *struct {
			Name    string `json:"name"`
			Packets uint64 `json:"packets"`
			Bytes   uint64 `json:"bytes"`
		} `json:"counter,omitempty"`
	} `json:"nftables"`
}

func ParseTablesJSON(raw []byte, managedTable string) ([]NftTableSummary, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	var env nftJSONEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("decode nft tables json: %w", err)
	}
	out := make([]NftTableSummary, 0, len(env.Nftables))
	for _, item := range env.Nftables {
		if item.Table == nil {
			continue
		}
		out = append(out, NftTableSummary{
			Family:  item.Table.Family,
			Name:    item.Table.Name,
			Managed: item.Table.Family == "inet" && item.Table.Name == managedTable,
		})
	}
	return out, nil
}

func ParseCountersJSON(raw []byte) (map[int]RuleCounterSnapshot, error) {
	out := make(map[int]RuleCounterSnapshot)
	if len(bytes.TrimSpace(raw)) == 0 {
		return out, nil
	}
	var env nftJSONEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("decode nft counters json: %w", err)
	}
	for _, item := range env.Nftables {
		if item.Counter == nil {
			continue
		}
		ruleID, isUp, ok := parseRuleCounterName(item.Counter.Name)
		if !ok {
			continue
		}
		snap := out[ruleID]
		if isUp {
			snap.UpPackets = item.Counter.Packets
			snap.UpBytes = item.Counter.Bytes
		} else {
			snap.DownPackets = item.Counter.Packets
			snap.DownBytes = item.Counter.Bytes
		}
		out[ruleID] = snap
	}
	return out, nil
}

func parseRuleCounterName(name string) (ruleID int, isUp bool, ok bool) {
	if !strings.HasPrefix(name, "r_") {
		return 0, false, false
	}
	rest := strings.TrimPrefix(name, "r_")
	if idStr, found := strings.CutSuffix(rest, "_up"); found {
		id, err := strconv.Atoi(idStr)
		return id, true, err == nil && id > 0
	}
	if idStr, found := strings.CutSuffix(rest, "_down"); found {
		id, err := strconv.Atoi(idStr)
		return id, false, err == nil && id > 0
	}
	return 0, false, false
}
