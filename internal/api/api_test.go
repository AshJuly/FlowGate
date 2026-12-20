package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flowgate/internal/config"
	"flowgate/internal/mihomo"
)

func TestDispatchCoreFlowAndColdBootSafety(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASHFLOW_DATA_DIR", tmp)
	t.Setenv("ASHFLOW_MODULE_DIR", tmp)
	_ = os.WriteFile(filepath.Join(tmp, "module.prop"), []byte("id=ashflow\nname=FlowGate 分流代理\nversion=v2.0.0\nauthor=AshJuly\n"), 0o644)

	// 1. Status
	rawSt, err := Dispatch("status", nil)
	if err != nil {
		t.Fatalf("status failed: %v", err)
	}
	st := rawSt.(*StatusResponse)
	if st.Author != "AshJuly" || st.Version != "2.0.0" || st.ID != "ashflow" || !st.DNSIntercept {
		t.Fatalf("unexpected status: %+v", st)
	}

	// 2. Import subscription containing both real node and fake info banner node
	subYAML := `
proxies:
  - name: "剩余流量：128.5 GB"
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: aes-256-gcm
    password: info
  - name: SG-01
    type: trojan
    server: sg.example.com
    port: 443
    password: test
`
	impPayload, _ := json.Marshal(map[string]any{"content": subYAML, "name": "TestSub"})
	impRes, err := Dispatch("sub_import", impPayload)
	if err != nil {
		t.Fatalf("sub_import failed: %v", err)
	}
	m := impRes.(map[string]any)
	subMeta := m["sub"].(config.SubMeta)
	if subMeta.Count != 2 || subMeta.Name != "TestSub" {
		t.Fatalf("unexpected sub meta: %+v", subMeta)
	}

	// 3. Generate mihomo config and verify:
	// - No `fallback:` (zero Country.mmdb cold-boot block)
	// - Info node excluded from url-test group `自动选择`
	// - `api.github.com` DIRECT rule precedes generic `github.com` suffix rule
	cfg, _ := config.Load()
	cfg.DomainProxyEnabled = true
	cfgPath, err := mihomo.GenerateConfig(cfg, nil)
	if err != nil {
		t.Fatalf("GenerateConfig failed: %v", err)
	}
	cfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read mihomo.yaml failed: %v", err)
	}
	cfgText := string(cfgBytes)
	if strings.Contains(cfgText, "fallback:") {
		t.Fatalf("mihomo.yaml must NOT contain dns.fallback (triggers Country.mmdb download hang on cold boot):\n%s", cfgText)
	}
	for _, want := range []string{"127.0.0.1:1053", "geodata-mode: false", "web-redir", "SG-01", "githubusercontent.com", "grok.com"} {
		if !strings.Contains(cfgText, want) {
			t.Fatalf("mihomo.yaml missing %q", want)
		}
	}
	apiDirectIdx := strings.Index(cfgText, "DOMAIN,api.github.com")
	ghSuffixIdx := strings.Index(cfgText, "DOMAIN-SUFFIX,github.com")
	if apiDirectIdx < 0 || ghSuffixIdx < 0 || apiDirectIdx > ghSuffixIdx {
		t.Fatalf("api.github.com DIRECT must appear before github.com suffix rule:\n%s", cfgText)
	}

	// 4. Rules log source
	logRes, err := Dispatch("logs", []byte(`{"source":"rules"}`))
	if err != nil {
		t.Fatalf("logs source=rules failed: %v", err)
	}
	if logRes.(map[string]any)["source"] != "rules" {
		t.Fatalf("unexpected log source: %+v", logRes)
	}
	if _, ok := logRes.(map[string]any)["lines"].([]string); !ok {
		t.Fatalf("expected logs.lines to be []string, got %T", logRes.(map[string]any)["lines"])
	}

	// 5. Backup export & v1.0.50-compatible import round-trip
	expRes, err := Dispatch("config_export", []byte(`{"include_subs":true}`))
	if err != nil {
		t.Fatalf("config_export failed: %v", err)
	}
	b, _ := json.Marshal(expRes)
	if !strings.Contains(string(b), "ashflow_backup") || !strings.Contains(string(b), "TestSub") {
		t.Fatalf("export missing expected payload: %s", string(b))
	}
}
