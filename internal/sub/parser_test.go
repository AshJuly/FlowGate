package sub

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseClashYAML(t *testing.T) {
	yamlData := `
proxies:
  - name: HK-01
    type: trojan
    server: hk.example.com
    port: 443
    password: secret
  - name: HK-01
    type: ss
    server: hk2.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pass
`
	res, err := ParseContent([]byte(yamlData))
	if err != nil {
		t.Fatalf("ParseContent failed: %v", err)
	}
	if res.Format != "clash" || len(res.Proxies) != 2 {
		t.Fatalf("unexpected parse result: %+v", res)
	}
	if res.Proxies[1]["name"] != "HK-01 #2" {
		t.Fatalf("expected deduplicated name, got %v", res.Proxies[1]["name"])
	}
}

func TestParseBase64AndModernShareURIs(t *testing.T) {
	vmessJSON := `{"v":"2","ps":"JP-VMess","add":"jp.example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"ws","tls":"tls","host":"jp.example.com","path":"/ws"}`
	vmessURI := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))
	ssURI := "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:secret")) + "@sg.example.com:8388/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dbing.com#SG-SS"
	trojanURI := "trojan://pass123@us.example.com:443?sni=us.example.com#US-Trojan"
	hy2URI := "hy2://pass456@tw.example.com:443?sni=tw.example.com&insecure=1&mport=20000-30000#TW-Hy2"
	vlessReality := "vless://22222222-2222-2222-2222-222222222222@kr.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=pubkey123&sid=abcd&flow=xtls-rprx-vision#KR-Reality"
	anytlsURI := "anytls://secret789@de.example.com:443?sni=de.example.com#DE-AnyTLS"
	ssrRaw := "hk.example.com:8388:origin:aes-256-cfb:plain:" + base64.RawURLEncoding.EncodeToString([]byte("ssrpass")) + "/?remarks=" + base64.RawURLEncoding.EncodeToString([]byte("HK-SSR"))
	ssrURI := "ssr://" + base64.RawURLEncoding.EncodeToString([]byte(ssrRaw))

	joined := strings.Join([]string{vmessURI, ssURI, trojanURI, hy2URI, vlessReality, anytlsURI, ssrURI}, "\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(joined))

	res, err := ParseContent([]byte(encoded))
	if err != nil {
		t.Fatalf("ParseContent base64 failed: %v", err)
	}
	if res.Format != "base64" || len(res.Proxies) != 7 {
		t.Fatalf("expected 7 proxies, got format=%s count=%d", res.Format, len(res.Proxies))
	}
}

func TestRejectHTMLResponse(t *testing.T) {
	_, err := ParseContent([]byte("<!DOCTYPE html><html><body>Cloudflare Challenge</body></html>"))
	if err == nil || !strings.Contains(err.Error(), "HTML") {
		t.Fatalf("expected HTML detection error, got %v", err)
	}
}

func TestResolveDeepLink(t *testing.T) {
	cases := []struct {
		raw      string
		wantURL  string
		wantName string
	}{
		{
			raw:      "clash://install-config?url=https%3A%2F%2Fexample.com%2Fsub.yaml",
			wantURL:  "https://example.com/sub.yaml",
			wantName: "",
		},
		{
			raw:      "clash://install-config?url=https%3A%2F%2Fexample.com%2Fapi%2Fv1%2Fsub%3Ftoken%3Dabc&name=%E6%B5%8B%E8%AF%95%E8%AE%A2%E9%98%85",
			wantURL:  "https://example.com/api/v1/sub?token=abc",
			wantName: "测试订阅",
		},
		{
			raw:      "clashmeta://install-config?url=https%3A%2F%2Fexample.org%2Fclash.yml&name=MetaSub",
			wantURL:  "https://example.org/clash.yml",
			wantName: "MetaSub",
		},
		{
			raw:      "flclash://install-config?url=https%3A%2F%2Fexample.net%2Fprofile",
			wantURL:  "https://example.net/profile",
			wantName: "",
		},
		{
			raw:      "sub://" + base64.StdEncoding.EncodeToString([]byte("https://example.com/b64sub")) + "#MyB64Sub",
			wantURL:  "https://example.com/b64sub",
			wantName: "MyB64Sub",
		},
		{
			raw:      "shadowrocket://add/sub://" + base64.StdEncoding.EncodeToString([]byte("https://example.com/srsub")) + "?remark=RocketSub",
			wantURL:  "https://example.com/srsub",
			wantName: "RocketSub",
		},
		{
			raw:      "hiddify://import/https://example.com/hidsub#HidSub",
			wantURL:  "https://example.com/hidsub",
			wantName: "HidSub",
		},
	}
	for _, tc := range cases {
		gotURL, gotName := ResolveDeepLinkWithName(tc.raw)
		if gotURL != tc.wantURL || gotName != tc.wantName {
			t.Fatalf("ResolveDeepLinkWithName(%q) = (%q, %q), want (%q, %q)", tc.raw, gotURL, gotName, tc.wantURL, tc.wantName)
		}
		if got := ResolveDeepLink(tc.raw); got != tc.wantURL {
			t.Fatalf("ResolveDeepLink(%q) = %q, want %q", tc.raw, got, tc.wantURL)
		}
	}
}

func TestFetchURLUserInfoAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/err" {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		w.Header().Set("Subscription-Userinfo", "upload=10; download=20; total=100; expire=1900000000")
		w.Header().Set("Content-Disposition", `attachment; filename*=UTF-8''%E6%9C%BA%E5%9C%BA%E8%AE%A2%E9%98%85.yaml`)
		_, _ = w.Write([]byte("proxies:\n  - name: SG-01\n    type: ss\n    server: 1.1.1.1\n    port: 443\n    cipher: aes-256-gcm\n    password: x\n"))
	}))
	defer srv.Close()

	res, err := FetchURL(srv.URL+"/ok", 0)
	if err != nil {
		t.Fatalf("FetchURL ok failed: %v", err)
	}
	if res.SuggestedName != "机场订阅" || !strings.Contains(res.UserInfo, "total=100") {
		t.Fatalf("unexpected FetchResult: %+v", res)
	}

	if _, err := FetchURL(srv.URL+"/err", 0); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected explicit 403 error, got %v", err)
	}
}

func TestParseMalformedURIsNoPanicAndBase64Clash(t *testing.T) {
	// Malformed share URIs missing userinfo, host, or valid port must NOT panic and must be skipped.
	malformed := strings.Join([]string{
		"vless://example.com:443#NoUUID",
		"trojan://example.com:443#NoPass",
		"hy2://example.com:443#NoPass",
		"tuic://example.com:443#NoUUID",
		"anytls://example.com:443#NoPass",
		"trojan://pass@:443#EmptyHost",
		"vless://uuid@example.com:99999#BadPort",
		"socks5://user:pass@ok.example.com:1080#ValidSocks",
	}, "\n")
	res, err := ParseContent([]byte(malformed))
	if err != nil {
		t.Fatalf("expected valid socks5 line to parse alongside malformed lines: %v", err)
	}
	if len(res.Proxies) != 1 || res.Proxies[0]["name"] != "ValidSocks" || res.Proxies[0]["username"] != "user" {
		t.Fatalf("unexpected proxies: %+v", res.Proxies)
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "7") {
		t.Fatalf("expected warning mentioning 7 skipped malformed lines, got %v", res.Warnings)
	}

	// Base64-encoded Clash YAML
	clashYAML := "proxies:\n  - name: B64-HK\n    type: ss\n    server: hk.example.com\n    port: 443\n    cipher: aes-256-gcm\n    password: p\n"
	b64Clash := base64.StdEncoding.EncodeToString([]byte(clashYAML))
	res2, err := ParseContent([]byte(b64Clash))
	if err != nil || res2.Format != "base64-clash" || len(res2.Proxies) != 1 {
		t.Fatalf("expected base64-clash parse, got res=%+v err=%v", res2, err)
	}
}
