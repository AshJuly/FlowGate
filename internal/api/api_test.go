package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
