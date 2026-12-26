package database

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestNftForwardModelsMigrateAndPersist(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "nft-test.db")
	if err := InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { _ = CloseDB() })

	cfg := model.DefaultNftForwardConfig()
	if err := GetDB().Save(&cfg).Error; err != nil {
		t.Fatalf("save NftForwardConfig: %v", err)
	}

	var loadedCfg model.NftForwardConfig
	if err := GetDB().First(&loadedCfg, 1).Error; err != nil {
		t.Fatalf("load NftForwardConfig: %v", err)
	}
	if loadedCfg.NftTableName != "xui_nft_forward" || !loadedCfg.Enabled || !loadedCfg.GlobalMssClamp {
		t.Errorf("unexpected NftForwardConfig: %+v", loadedCfg)
	}

	rule := model.NftForwardRule{
		Name:       "HK-Relay-1",
		GroupName:  "HK",
		Enabled:    true,
		SortOrder:  1,
		Mode:       "dnat",
		Protocol:   "both",
		ListenPort: "10001",
		TargetAddr: "203.0.113.20",
		TargetPort: 443,
		SnatMode:   "masquerade",
	}
	if err := GetDB().Create(&rule).Error; err != nil {
		t.Fatalf("create NftForwardRule: %v", err)
	}
	if rule.Id <= 0 {
		t.Fatalf("expected auto-increment rule.Id > 0, got %d", rule.Id)
	}

	var loadedRule model.NftForwardRule
	if err := GetDB().First(&loadedRule, rule.Id).Error; err != nil {
		t.Fatalf("load NftForwardRule: %v", err)
	}
	if loadedRule.Name != "HK-Relay-1" || loadedRule.TargetPort != 443 || loadedRule.CreatedAt <= 0 {
		t.Errorf("unexpected NftForwardRule: %+v", loadedRule)
	}
}
