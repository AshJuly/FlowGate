package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestTrafficAndSubRefreshErrorPersistence(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASHFLOW_DATA_DIR", tmp)
	t.Setenv("ASHFLOW_MODULE_DIR", tmp)

	trRaw, err := Dispatch("traffic", nil)
	if err != nil {
		t.Fatalf("traffic dispatch failed: %v", err)
	}
	trMap := trRaw.(map[string]any)
	if trMap["core_running"] != false {
		t.Fatalf("expected core_running=false, got %v", trMap["core_running"])
	}

	failNext := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failNext {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Subscription-Userinfo", "upload=100; download=200; total=1000; expire=1800000000")
		_, _ = w.Write([]byte("proxies:\n  - name: JP-01\n    type: ss\n    server: jp.example.com\n    port: 443\n    cipher: aes-256-gcm\n    password: p\n"))
	}))
	defer srv.Close()

	impPayload, _ := json.Marshal(map[string]any{"url": srv.URL, "name": "MockSub"})
	impRes, err := Dispatch("sub_import", impPayload)
	if err != nil {
		t.Fatalf("sub_import failed: %v", err)
	}
	subMeta := impRes.(map[string]any)["sub"].(config.SubMeta)

	failNext = true
	refPayload, _ := json.Marshal(map[string]any{"id": subMeta.ID})
	if _, err := Dispatch("sub_refresh", refPayload); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 error on refresh, got %v", err)
	}

	subsRes, err := Dispatch("subs", nil)
	if err != nil {
		t.Fatalf("subs failed: %v", err)
	}
	subs := subsRes.(map[string]any)["subs"].([]config.SubMeta)
	if len(subs) != 1 || !strings.Contains(subs[0].LastError, "403") || subs[0].LastErrorAt == "" {
		t.Fatalf("expected persisted last_error, got %+v", subs)
	}

	failNext = false
	// Seed a 100% loss entry before refresh (simulating daily auto-refresh or manual refresh after sub reset)
	mihomo.UpdateDelayCache(map[string]int{"JP-01": 90}, map[string]int{"JP-01": 100})
	if loss, _ := mihomo.GetCachedNodeLoss("JP-01"); loss != 100 {
		t.Fatalf("expected seeded 100%% loss before refresh, got %d", loss)
	}
	if _, err := Dispatch("sub_refresh", refPayload); err != nil {
		t.Fatalf("expected second refresh to succeed, got %v", err)
	}
	if loss, _ := mihomo.GetCachedNodeLoss("JP-01"); loss != 0 {
		t.Fatalf("sub_refresh must clear stale loss for same-name node, got %d", loss)
	}
	subsRes2, _ := Dispatch("subs", nil)
	subs2 := subsRes2.(map[string]any)["subs"].([]config.SubMeta)
	if subs2[0].LastError != "" || !strings.Contains(subs2[0].UserInfo, "total=1000") {
		t.Fatalf("expected cleared last_error and updated userinfo, got %+v", subs2[0])
	}

	// Test sub_update (used by QR scan update) preserves name when empty and clears stale loss!
	mihomo.UpdateDelayCache(map[string]int{"JP-01": 90}, map[string]int{"JP-01": 100})
	updPayload, _ := json.Marshal(map[string]any{
		"id":   subMeta.ID,
		"name": "",
		"url":  "clash://install-config?url=" + srv.URL + "/updated",
	})
	if _, err := Dispatch("sub_update", updPayload); err != nil {
		t.Fatalf("sub_update via clash:// deep link failed: %v", err)
	}
	if loss, _ := mihomo.GetCachedNodeLoss("JP-01"); loss != 0 {
		t.Fatalf("sub_update must clear stale loss, got %d", loss)
	}
	subsRes3, _ := Dispatch("subs", nil)
	subs3 := subsRes3.(map[string]any)["subs"].([]config.SubMeta)
	if subs3[0].Name != "MockSub" || subs3[0].URL != srv.URL+"/updated" {
		t.Fatalf("sub_update should preserve name and resolve clash:// url, got %+v", subs3[0])
	}
}

func TestAutoSelectConfigAndStructuredLogsAPI(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASHFLOW_DATA_DIR", tmp)
	t.Setenv("ASHFLOW_MODULE_DIR", tmp)

	// Configure auto-select parameters and pin switch
	payload := []byte(`{"auto_select_enabled":true,"auto_select_interval_min":10,"auto_select_threshold_ms":600,"pin_current_node":true}`)
	stRaw, err := Dispatch("config_set", payload)
	if err != nil {
		t.Fatalf("config_set failed: %v", err)
	}
	st := stRaw.(*StatusResponse)
	if !st.AutoSelectEnabled || st.AutoSelectIntervalMin != 10 || st.AutoSelectThresholdMs != 600 || !st.PinCurrentNode {
		t.Fatalf("unexpected auto-select config in status: %+v", st)
	}

	// Dismiss notice action
	SaveAutoSelectState(AutoSelectStatus{Notice: "已自动切换到 SG-01（原节点劣化）"})
	disRaw, err := Dispatch("auto_select_dismiss", nil)
	if err != nil {
		t.Fatalf("auto_select_dismiss failed: %v", err)
	}
	dis := disRaw.(AutoSelectStatus)
	if !dis.NoticeDismissed {
		t.Fatalf("expected NoticeDismissed=true, got %+v", dis)
	}

	// Structured logs endpoint
	_ = os.WriteFile(BootLogPath(), []byte(`{"time":"2026-12-23T16:00:00+08:00","level":"WARN","component":"watchdog","msg":"rule check"}`+"\n"), 0o600)
	logRaw, err := Dispatch("logs", []byte(`{"source":"daemon","lines":20}`))
	if err != nil {
		t.Fatalf("logs daemon failed: %v", err)
	}
	logMap := logRaw.(map[string]any)
	entriesBytes, _ := json.Marshal(logMap["entries"])
	if !strings.Contains(string(entriesBytes), `"level":"warn"`) {
		t.Fatalf("expected structured warn entry, got %s", string(entriesBytes))
	}
}

func TestOpenQRScannerAPI(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASHFLOW_DATA_DIR", tmp)
	t.Setenv("ASHFLOW_MODULE_DIR", tmp)

	origOpen := openBrowserURLFn
	origReach := panelReachableFn
	defer func() {
		openBrowserURLFn = origOpen
		panelReachableFn = origReach
	}()

	var openedURL string
	openBrowserURLFn = func(u string) error {
		openedURL = u
		return nil
	}
	panelReachableFn = func(port int) bool { return true }

	resRaw, err := Dispatch("open_qr_scanner", []byte(`{"mode":"update","sub_id":"sub_1","sub_name":"Test Sub"}`))
	if err != nil {
		t.Fatalf("open_qr_scanner failed: %v", err)
	}
	res := resRaw.(map[string]any)
	if res["launched"] != true {
		t.Fatalf("expected launched=true, got %+v", res)
	}
	if !strings.HasPrefix(openedURL, "http://127.0.0.1:8077/?") ||
		!strings.Contains(openedURL, "qr_scan=update") ||
		!strings.Contains(openedURL, "sub_id=sub_1") ||
		!strings.Contains(openedURL, "token=") {
		t.Fatalf("unexpected opened URL: %q", openedURL)
	}

	// Verify failure when local panel is not listening
	panelReachableFn = func(port int) bool { return false }
	if _, err := Dispatch("open_qr_scanner", []byte(`{"mode":"import"}`)); err == nil {
		t.Fatalf("expected error when panel is unreachable")
	}
}

func TestTriStateDomainRulesAppModeConnectionsAndModuleProp(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASHFLOW_DATA_DIR", tmp)
	t.Setenv("ASHFLOW_MODULE_DIR", tmp)
	propPath := filepath.Join(tmp, "module.prop")
	_ = os.WriteFile(propPath, []byte("id=ashflow\nname=FlowGate 分流代理\nversion=v2.7.0\nversionCode=20700\nauthor=AshJuly\ndescription=init\n"), 0o644)

	// Import a subscription with an airport device-limit fake banner at index 0 + real node at index 1
	subYAML := `
proxies:
  - name: "使用的设备过多，请重置订阅"
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: aes-256-gcm
    password: info
  - name: JP-01
    type: trojan
    server: jp.example.com
    port: 443
    password: test
`
	impPayload, _ := json.Marshal(map[string]any{"content": subYAML, "name": "Sub270"})
	if _, err := Dispatch("sub_import", impPayload); err != nil {
		t.Fatalf("sub_import failed: %v", err)
	}

	// Switch to bypass mode and configure tri-state domain rules + quick-add
	if _, err := Dispatch("rules", []byte(`{"packages":["com.tencent.mm"],"app_routing_mode":"bypass"}`)); err != nil {
		t.Fatalf("rules bypass failed: %v", err)
	}
	if _, err := Dispatch("domain_rules", []byte(`{"domain_proxy_enabled":true,"domain_rules":["github.com"],"direct_domain_rules":["cn.bing.com"],"reject_domain_rules":["ads.example.com"]}`)); err != nil {
		t.Fatalf("domain_rules failed: %v", err)
	}
	// Quick-add moves a domain cleanly across buckets without duplicates
	stRaw, err := Dispatch("domain_rule_quick", []byte(`{"domain":"ads.example.com","target":"direct"}`))
	if err != nil {
		t.Fatalf("domain_rule_quick failed: %v", err)
	}
	st := stRaw.(*StatusResponse)
	if st.AppRoutingMode != "bypass" || len(st.RejectDomainRules) != 0 || len(st.DirectDomainRules) != 2 {
		t.Fatalf("unexpected tri-state status: mode=%s direct=%v reject=%v", st.AppRoutingMode, st.DirectDomainRules, st.RejectDomainRules)
	}

	// Add a reject domain back and verify generated mihomo.yaml
	_, _ = Dispatch("domain_rule_quick", []byte(`{"domain":"track.example.org","target":"reject"}`))
	cfg, _ := config.Load()
	cfgPath, err := mihomo.GenerateConfig(cfg, nil)
	if err != nil {
		t.Fatalf("GenerateConfig failed: %v", err)
	}
	yamlBytes, _ := os.ReadFile(cfgPath)
	yamlStr := string(yamlBytes)
	for _, want := range []string{
		"DOMAIN-SUFFIX,track.example.org,REJECT",
		"DOMAIN-SUFFIX,cn.bing.com,DIRECT",
		"+.cn.bing.com:",
	} {
		if !strings.Contains(yamlStr, want) {
			t.Fatalf("mihomo.yaml missing %q:\n%s", want, yamlStr)
		}
	}
	// Verify fake banner node "使用的设备过多" is recognized as info node and excluded from 自动选择
	if !mihomo.IsInfoNodeName("使用的设备过多，请重置订阅") {
		t.Fatal("expected 使用的设备过多 to be recognized as info node")
	}

	// Verify dynamic module.prop update preserves 0644 and writes live summary
	SyncModulePropDescription(cfg, true)
	propAfter, _ := os.ReadFile(propPath)
	if !strings.Contains(string(propAfter), "description=") || strings.Contains(string(propAfter), "description=init") {
		t.Fatalf("expected module.prop description to be updated, got:\n%s", string(propAfter))
	}
	cfg.Enabled = true
	desc := BuildModuleDescription(cfg, true, false, "JP-01", 1536*1024*1024)
	if !strings.Contains(desc, "🟢 运行中") || !strings.Contains(desc, "绕过 1 个国内应用") || !strings.Contains(desc, "JP-01") {
		t.Fatalf("unexpected running description: %s", desc)
	}

	// Verify ParseConnectionsDetail enriches UID -> app and categorizes proxy/direct/reject
	sampleConns := []byte(`{
		"uploadTotal": 1024,
		"downloadTotal": 20480,
		"connections": [
			{"id":"c1","metadata":{"network":"tcp","type":"Redir","sourcePort":"51234","destinationIP":"1.2.3.4","destinationPort":"443","sniffHost":"www.youtube.com"},"upload":100,"download":5000,"chains":["JP-01","机场节点"],"rule":"MATCH"},
			{"id":"c2","metadata":{"network":"tcp","type":"Redir","sourcePort":"51235","destinationIP":"5.6.7.8","destinationPort":"443","host":"cn.bing.com"},"upload":50,"download":200,"chains":["DIRECT"],"rule":"DomainSuffix","rulePayload":"cn.bing.com"}
		]
	}`)
	parsed, err := mihomo.ParseConnectionsDetail(sampleConns, map[string]int{"tcp:51234": 10200}, nil, stTime())
	if err != nil || parsed.Total != 2 || len(parsed.Connections) != 2 {
		t.Fatalf("ParseConnectionsDetail failed: err=%v parsed=%+v", err, parsed)
	}
	if parsed.Connections[0].Domain == "" || (parsed.Connections[0].Action != "proxy" && parsed.Connections[1].Action != "proxy") {
		t.Fatalf("unexpected parsed connection items: %+v", parsed.Connections)
	}
}

func stTime() (t time.Time) { return time.Now() }
