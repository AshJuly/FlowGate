package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSaveAndModuleMeta(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASHFLOW_DATA_DIR", tmp)
	t.Setenv("ASHFLOW_MODULE_DIR", tmp)

	prop := "id=ashflow\nname=FlowGate 分流代理\nversion=v2.0.0\nauthor=AshJuly\n"
	if err := os.WriteFile(filepath.Join(tmp, "module.prop"), []byte(prop), 0o644); err != nil {
		t.Fatal(err)
	}

	meta := ReadModuleMeta(tmp)
	if meta.Author != "AshJuly" || meta.Version != "2.0.0" || meta.ID != "ashflow" {
		t.Fatalf("unexpected meta: %+v", meta)
	}

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if !cfg.DNSIntercept || cfg.MemoryProfile != "balanced" || cfg.PanelToken == "" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	cfg.SelectedPackages = []string{"com.google.android.gms", "com.google.android.gms", "com.android.vending"}
	cfg.DomainRules = []string{"*.GitHub.com.", "x.com", "x.com"}
	if err := Save(cfg); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	reloaded, err := Load()
	if err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	if len(reloaded.SelectedPackages) != 2 {
		t.Fatalf("expected 2 deduplicated packages, got %v", reloaded.SelectedPackages)
	}
	if len(reloaded.DomainRules) != 2 || reloaded.DomainRules[0] != "github.com" {
		t.Fatalf("unexpected domains: %v", reloaded.DomainRules)
	}
}

func TestUpgradeFromV1050ConfigSchema(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASHFLOW_DATA_DIR", tmp)

	v1050JSON := `{
  "config_version": 1,
  "enabled": true,
  "selected_packages": ["com.android.vending", "com.google.android.gms"],
  "domain_proxy_enabled": true,
  "domain_rules": ["github.com", "x.com"],
  "ipv6": false,
  "use_system_proxy": false,
  "bypass_system_proxy": true,
  "active_sub": "sub_legacy01",
  "node": "HK-IEPL-01",
  "controller_secret": "legacysecret123",
  "panel_enabled": true,
  "panel_bind": "0.0.0.0",
  "panel_port": 8077,
  "panel_token": "legacytoken456",
  "subs": [
    {"id": "sub_legacy01", "name": "MyAirport", "format": "clash", "count": 12, "updated_at": "2026-12-01T10:00:00Z"}
  ]
}`
	if err := os.WriteFile(filepath.Join(tmp, "config.json"), []byte(v1050JSON), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load legacy config failed: %v", err)
	}
	if cfg.PanelToken != "legacytoken456" || cfg.ControllerSecret != "legacysecret123" {
		t.Fatalf("failed to preserve legacy tokens: %+v", cfg)
	}
	if cfg.ActiveSubID != "sub_legacy01" || cfg.SelectedNode != "HK-IEPL-01" {
		t.Fatalf("failed to preserve active_sub / node: active=%q node=%q", cfg.ActiveSubID, cfg.SelectedNode)
	}
	if !cfg.DNSIntercept {
		t.Fatalf("expected DNSIntercept=true when upgrading from v1.0.50")
	}
}

func TestValidDomainAndTokenPersist(t *testing.T) {
	for _, ok := range []string{"github.com", "www.google.com.hk", "x.com", "xn--fiqs8s.example.com"} {
		if !ValidDomain(ok) {
			t.Fatalf("domain %q should be valid", ok)
		}
	}
	for _, bad := range []string{"evil.com,DIRECT", "a b.com", "a/b.com", "a_b.com", "-bad.com", "bad-.com", "localhost", "1.2.3.4", "a.c", "a..com"} {
		if ValidDomain(bad) {
			t.Fatalf("domain %q should be rejected", bad)
		}
	}
	if len(RandomHex(16)) != 32 || RandomHex(16) == RandomHex(16) {
		t.Fatal("RandomHex must produce distinct 32-char values")
	}

	tmp := t.TempDir()
	t.Setenv("ASHFLOW_DATA_DIR", tmp)
	if err := os.WriteFile(filepath.Join(tmp, "config.json"), []byte(`{"enabled":false,"panel_token":"","controller_secret":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg1, err := Load()
	if err != nil || cfg1.PanelToken == "" || cfg1.ControllerSecret == "" {
		t.Fatalf("empty secrets must be generated: %+v err=%v", cfg1, err)
	}
	cfg2, err := Load()
	if err != nil || cfg2.PanelToken != cfg1.PanelToken || cfg2.ControllerSecret != cfg1.ControllerSecret {
		t.Fatal("generated secrets must persist across Load")
	}
}

func TestParseProcAge(t *testing.T) {
	// /proc/<pid>/stat with field 22 (starttime) = 1200 ticks (12s) and uptime = 30.5s -> age ~18.5s
	stat := "967 (system_server) S 1 967 967 0 -1 4194624 1 2 3 4 5 6 7 8 20 0 100 0 1200 10000 500"
	age := parseProcAge(stat, "30.50 100.00")
	if age < 18*1e9 || age > 19*1e9 {
		t.Fatalf("expected ~18.5s age, got %v", age)
	}
}
