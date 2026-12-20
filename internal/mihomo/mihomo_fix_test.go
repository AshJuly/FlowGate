package mihomo

import (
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
