package mihomo

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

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

func TestDNSAntiPollutionConfigAndNoDeadlock(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASHFLOW_DATA_DIR", tmp)
	t.Setenv("ASHFLOW_MODULE_DIR", tmp)

	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.UseSystemProxy = true
	cfg.DomainProxyEnabled = true
	cfg.DomainRules = append(append([]string{}, config.DefaultDomains...), "custom-blocked.org")

	path, err := GenerateConfig(cfg, &apps.SystemProxy{Host: "192.168.1.10", Port: 7890})
	if err != nil {
		t.Fatalf("GenerateConfig failed: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config failed: %v", err)
	}

	var parsed struct {
		DNS struct {
			EnhancedMode          string              `yaml:"enhanced-mode"`
			DefaultNameserver     []string            `yaml:"default-nameserver"`
			ProxyServerNameserver []string            `yaml:"proxy-server-nameserver"`
			DirectNameserver      []string            `yaml:"direct-nameserver"`
			Nameserver            []string            `yaml:"nameserver"`
			Fallback              []string            `yaml:"fallback"`
			NameserverPolicy      map[string][]string `yaml:"nameserver-policy"`
		} `yaml:"dns"`
	}
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("generated mihomo.yaml invalid YAML: %v", err)
	}

	if parsed.DNS.EnhancedMode != "redir-host" {
		t.Fatalf("expected redir-host so unselected domestic apps never get fake-ip, got %q", parsed.DNS.EnhancedMode)
	}
	if len(parsed.DNS.Fallback) != 0 {
		t.Fatalf("must omit dns.fallback to prevent Country.mmdb download and proxy overhead on domestic apps, got %v", parsed.DNS.Fallback)
	}
	// Anti-deadlock: proxy-server-nameserver must stay domestic pure IP
	if len(parsed.DNS.ProxyServerNameserver) == 0 || parsed.DNS.ProxyServerNameserver[0] != "223.5.5.5" {
		t.Fatalf("proxy-server-nameserver must stay domestic DNS, got %v", parsed.DNS.ProxyServerNameserver)
	}
	// Domestic default nameserver must stay domestic DoH (not proxied)
	for _, ns := range parsed.DNS.Nameserver {
		if strings.Contains(ns, "#"+GroupMain) {
			t.Fatalf("default nameserver must stay direct domestic DoH for WeChat/QQ speed, got %v", parsed.DNS.Nameserver)
		}
	}
	// Overseas & Google & custom DomainRules must route through pure-IP proxy DoH (#机场节点)
	wantProxy := []string{
		"+.google.com",
		"+.googleapis.com",
		"+.gstatic.com",
		"+.youtube.com",
		"+.googlevideo.com",
		"+.gmail.com",
		"+.gvt1.com",
		"+.android.com",
		"+.telegram.org",
		"+.x.com",
		"+.github.com",
		"+.custom-blocked.org",
	}
	for _, k := range wantProxy {
		servers := parsed.DNS.NameserverPolicy[k]
		if len(servers) < 2 || servers[0] != "https://8.8.8.8/dns-query#"+GroupMain || servers[1] != "https://1.1.1.1/dns-query#"+GroupMain {
			t.Fatalf("nameserver-policy[%q] expected pure-IP proxy DoH via %s, got %v", k, GroupMain, servers)
		}
	}
	// googleapis.cn must stay on domestic DoH, NOT proxy DoH
	cnServers := parsed.DNS.NameserverPolicy["+.googleapis.cn"]
	if len(cnServers) == 0 || strings.Contains(strings.Join(cnServers, ","), GroupMain) {
		t.Fatalf("+.googleapis.cn must stay on domestic DoH, got %v", cnServers)
	}
}

func TestTCPPortListeningInProc(t *testing.T) {
	tmp := t.TempDir()
	tcpPath := tmp + "/tcp"
	tcp6Path := tmp + "/tcp6"

	tcpContent := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 0100007F:4A92 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1114055",
		"   1: 0100007F:45E2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1104860",
		"   2: 0100007F:DA76 0100007F:45E7 06 00000000:00000000 03:0000151C 00000000     0        0 0",
		"   3: 0100007F:45E8 0100007F:9999 01 00000000:00000000 00:00000000 00000000     0        0 12345",
	}, "\n")
	tcp6Content := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   3: 00000000000000000000000000000000:45E6 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1104867",
		"   4: 00000000000000000000000000000000:45E7 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1114855",
	}, "\n")

	if err := os.WriteFile(tcpPath, []byte(tcpContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tcp6Path, []byte(tcp6Content), 0o600); err != nil {
		t.Fatal(err)
	}

	paths := []string{tcpPath, tcp6Path}
	for _, p := range []int{19090, 17890, 17894, 17895} {
		ok, avail := tcpPortListeningInProc(p, paths)
		if !avail || !ok {
			t.Fatalf("expected port %d to be listening (ok=%v, avail=%v)", p, ok, avail)
		}
	}
	// Port 17896 (0x45E8) is ESTABLISHED (01), NOT LISTEN (0A) -> must return false.
	if ok, avail := tcpPortListeningInProc(17896, paths); !avail || ok {
		t.Fatalf("expected non-LISTEN port 17896 to be false (ok=%v, avail=%v)", ok, avail)
	}
	// Missing proc files -> procAvailable must be false so caller falls back cleanly.
	if ok, avail := tcpPortListeningInProc(17894, []string{tmp + "/missing"}); avail || ok {
		t.Fatalf("expected missing proc files to report avail=false (ok=%v, avail=%v)", ok, avail)
	}
}

func TestParsePortConflictFromLog(t *testing.T) {
	logText := strings.Join([]string{
		`time="2026-12-31T11:51:58+08:00" level=error msg="External controller listen error: listen tcp 127.0.0.1:19090: bind: address already in use"`,
		`time="2026-12-31T11:51:58+08:00" level=error msg="Listener mixed-local listen err: listen tcp 127.0.0.1:17890: bind: address already in use"`,
		`time="2026-12-31T11:51:58+08:00" level=error msg="Listener redir-in listen err: listen tcp 0.0.0.0:17894: bind: address already in use"`,
	}, "\n")
	got := parsePortConflictFromLog(logText)
	for _, want := range []string{"127.0.0.1:19090", "127.0.0.1:17890", "0.0.0.0:17894"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in conflict summary, got %q", want, got)
		}
	}
	if clean := parsePortConflictFromLog(`level=info msg="Initial configuration complete"`); clean != "" {
		t.Fatalf("expected empty conflict on normal log, got %q", clean)
	}
}

func TestExplainDomainRoute(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DomainProxyEnabled = true
	cfg.DomainRules = []string{"github.com", "youtube.com"}
	cfg.DirectDomainRules = []string{"cn.example.com"}
	cfg.RejectDomainRules = []string{"ads.example.com"}

	cases := []struct {
		input  string
		action string
	}{
		{"https://sub.ads.example.com/pixel", "reject"},
		{"cn.example.com", "direct"},
		{"api.github.com", "direct"},
		{"raw.githubusercontent.com", "proxy"},
		{"github-production-release-asset-2e65be.s3.amazonaws.com", "proxy"},
		{"googlevideo.com", "proxy"},
		{"unlisted.example.org", "direct"},
	}
	for _, tc := range cases {
		got := ExplainDomainRoute(cfg, tc.input)
		if got.Action != tc.action {
			t.Fatalf("ExplainDomainRoute(%q) = %+v, want action %q", tc.input, got, tc.action)
		}
	}
}
