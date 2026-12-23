package mihomo

import (
	"os"
	"strings"
	"testing"

	"flowgate/internal/apps"
	"flowgate/internal/config"
)

func TestGenerateConfigRefusesDirectOnly(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASHFLOW_DATA_DIR", tmp)
	t.Setenv("ASHFLOW_MODULE_DIR", tmp)

	cfg := config.DefaultConfig()
	cfg.Enabled = true
	if _, err := GenerateConfig(cfg, nil); err == nil || !strings.Contains(err.Error(), "直连泄漏") {
		t.Fatalf("no sub + no sysproxy must error, got %v", err)
	}

	cfg.ActiveSubID = "sub_missing"
	if _, err := GenerateConfig(cfg, nil); err == nil || !strings.Contains(err.Error(), "订阅加载失败") {
		t.Fatalf("missing sub file must error, got %v", err)
	}

	// 合法路径：无订阅但有系统代理回退。
	cfg.ActiveSubID = ""
	cfg.UseSystemProxy = true
	path, err := GenerateConfig(cfg, &apps.SystemProxy{Host: "192.168.1.10", Port: 7890})
	if err != nil {
		t.Fatalf("system proxy fallback must succeed: %v", err)
	}
	if path == "" {
		t.Fatal("expected config path")
	}
}

func TestParseConnectionsSummary(t *testing.T) {
	raw := []byte(`{"uploadTotal":12345,"downloadTotal":67890,"connections":[{"id":"1"},{"id":"2"},{"id":"3"}]}`)
	ts, err := parseConnectionsSummary(raw)
	if err != nil {
		t.Fatalf("parseConnectionsSummary failed: %v", err)
	}
	if ts.Connections != 3 || ts.UploadTotal != 12345 || ts.DownloadTotal != 67890 {
		t.Fatalf("unexpected TrafficStats: %+v", ts)
	}
}

func TestSnifferSkipsGoogleapisCNProbe(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASHFLOW_DATA_DIR", tmp)
	t.Setenv("ASHFLOW_MODULE_DIR", tmp)

	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.UseSystemProxy = true
	cfg.DomainProxyEnabled = true
	path, err := GenerateConfig(cfg, &apps.SystemProxy{Host: "192.168.1.10", Port: 7890})
	if err != nil {
		t.Fatalf("GenerateConfig failed: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config failed: %v", err)
	}
	text := string(raw)
	if !strings.Contains(text, "+.googleapis.cn") {
		t.Fatalf("expected +.googleapis.cn in sniffer skip-domain:\n%s", text)
	}
	if strings.Contains(text, "DOMAIN-SUFFIX,googleapis.cn,") {
		t.Fatalf("googleapis.cn must stay DIRECT in web-domains, not proxied:\n%s", text)
	}
}
