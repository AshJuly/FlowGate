package sub

import (
	"encoding/base64"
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
	got := ResolveDeepLink("clash://install-config?url=https%3A%2F%2Fexample.com%2Fsub.yaml")
	if got != "https://example.com/sub.yaml" {
		t.Fatalf("unexpected resolved URL: %s", got)
	}
}
