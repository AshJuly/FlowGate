package sub

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"flowgate/internal/config"
)

type ParseResult struct {
	Format   string
	Proxies  []map[string]any
	Warnings []string
}

type FetchResult struct {
	Content       []byte
	StatusCode    int
	ContentType   string
	FinalURL      string
	UserInfo      string
	SuggestedName string
	Route         string
}

type LocalFile struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	DirLabel  string `json:"dir_label"`
	Size      int64  `json:"size"`
	UpdatedAt string `json:"updated_at"`
}

// ResolveDeepLinkWithName extracts the inner HTTP(S) subscription URL (and optional suggested name)
// from common airport/client QR deep links such as clash://install-config?url=...&name=...,
// shadowrocket://add/sub://<base64>?remark=..., sub://<base64>, and hiddify://import/<url>.
func ResolveDeepLinkWithName(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	low := strings.ToLower(raw)

	// 1. Standard query-based deep links: clash://, clashmeta://, clash-verge://, mihomo://, flclash://, sing-box://, etc.
	querySchemes := []string{
		"clash://", "clashmeta://", "clash-verge://", "mihomo://",
		"flclash://", "clashmi://", "sing-box://", "nekobox://",
		"v2rayng://", "karing://",
	}
	for _, prefix := range querySchemes {
		if strings.HasPrefix(low, prefix) {
			if u, err := url.Parse(raw); err == nil {
				q := u.Query()
				target := strings.TrimSpace(q.Get("url"))
				name := strings.TrimSpace(q.Get("name"))
				if name == "" {
					name = strings.TrimSpace(q.Get("remark"))
				}
				if target != "" {
					// Handle double-encoded http(s) URLs gracefully
					if !strings.HasPrefix(strings.ToLower(target), "http://") && !strings.HasPrefix(strings.ToLower(target), "https://") {
						if unesc, uerr := url.QueryUnescape(target); uerr == nil {
							unesc = strings.TrimSpace(unesc)
							if strings.HasPrefix(strings.ToLower(unesc), "http://") || strings.HasPrefix(strings.ToLower(unesc), "https://") {
								target = unesc
							}
						}
					}
					return target, name
				}
			}
		}
	}

	// 2. shadowrocket://add/sub://<base64> or sub://<base64>
	subPart := ""
	if strings.HasPrefix(low, "shadowrocket://add/sub://") {
		subPart = raw[len("shadowrocket://add/sub://"):]
	} else if strings.HasPrefix(low, "sub://") {
		subPart = raw[len("sub://"):]
	}
	if subPart != "" {
		name := ""
		b64 := subPart
		if hashIdx := strings.IndexByte(b64, '#'); hashIdx >= 0 {
			if dec, err := url.QueryUnescape(strings.TrimSpace(b64[hashIdx+1:])); err == nil && dec != "" {
				name = dec
			}
			b64 = b64[:hashIdx]
		}
		if qIdx := strings.IndexByte(b64, '?'); qIdx >= 0 {
			if q, err := url.ParseQuery(b64[qIdx+1:]); err == nil {
				if r := strings.TrimSpace(q.Get("remark")); r != "" {
					name = r
				} else if n := strings.TrimSpace(q.Get("name")); n != "" {
					name = n
				}
			}
			b64 = b64[:qIdx]
		}
		if dec, ok := tryDecodeBase64(strings.TrimSpace(b64)); ok {
			dec = strings.TrimSpace(dec)
			if strings.HasPrefix(strings.ToLower(dec), "http://") || strings.HasPrefix(strings.ToLower(dec), "https://") {
				return dec, name
			}
		}
	}

	// 3. hiddify://import/https://...[#name]
	if strings.HasPrefix(low, "hiddify://import/") {
		rest := strings.TrimSpace(raw[len("hiddify://import/"):])
		name := ""
		if hashIdx := strings.IndexByte(rest, '#'); hashIdx >= 0 {
			if dec, err := url.QueryUnescape(strings.TrimSpace(rest[hashIdx+1:])); err == nil && dec != "" {
				name = dec
			}
			rest = strings.TrimSpace(rest[:hashIdx])
		}
		if strings.HasPrefix(strings.ToLower(rest), "http://") || strings.HasPrefix(strings.ToLower(rest), "https://") {
			return rest, name
		}
	}

	return raw, ""
}

func ResolveDeepLink(raw string) string {
	target, _ := ResolveDeepLinkWithName(raw)
	return target
}

func IsShareURI(raw string) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	for _, p := range []string{"ss://", "ssr://", "vmess://", "vless://", "trojan://", "hysteria2://", "hy2://", "tuic://", "anytls://", "socks://", "socks5://"} {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

func loadRootCAs() *x509.CertPool {
	pool, _ := x509.SystemCertPool()
	if pool == nil {
		pool = x509.NewCertPool()
	}
	caPath := filepath.Join(config.ModuleDir(), "etc", "cacert.pem")
	if pem, err := os.ReadFile(caPath); err == nil {
		pool.AppendCertsFromPEM(pem)
	}
	return pool
}

func FetchURL(rawURL string, localProxyPort int) (*FetchResult, error) {
	target := ResolveDeepLink(rawURL)
	if !strings.HasPrefix(strings.ToLower(target), "http://") && !strings.HasPrefix(strings.ToLower(target), "https://") {
		return nil, fmt.Errorf("不支持的订阅链接协议")
	}

	type routeOpt struct {
		label string
		proxy func(*http.Request) (*url.URL, error)
	}
	var routes []routeOpt
	// Try local proxy first if mihomo is already running (faster for overseas airport domains), then direct!
	if localProxyPort > 0 {
		pu, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", localProxyPort))
		routes = append(routes, routeOpt{label: "本地代理", proxy: http.ProxyURL(pu)})
	}
	routes = append(routes, routeOpt{label: "直连", proxy: nil})

	rootCAs := loadRootCAs()
	// 部分机场按 UA 返回不同格式/拦截，HTTP 非 2xx 时换 UA 重试。
	userAgents := []string{
		"clash.meta/v1.19.34 clash-verge/v1.7.7",
		"ClashForAndroid/2.5.12",
		"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Mobile Safari/537.36",
	}
	const maxSubBytes = 16 * 1024 * 1024
	var lastErr error
	var triedRoutes []string
	for _, rt := range routes {
		triedRoutes = append(triedRoutes, rt.label)
		tr := &http.Transport{
			Proxy:               rt.proxy,
			TLSClientConfig:     &tls.Config{RootCAs: rootCAs},
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			DisableKeepAlives:   true,
		}
		client := &http.Client{
			Transport: tr,
			Timeout:   22 * time.Second,
		}
		for _, ua := range userAgents {
			req, err := http.NewRequest(http.MethodGet, target, nil)
			if err != nil {
				lastErr = err
				break
			}
			req.Header.Set("User-Agent", ua)
			req.Header.Set("Accept", "*/*")

			resp, err := client.Do(req)
			if err != nil {
				lastErr = err
				break // 网络层错误换 UA 无意义，换下一条路由
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxSubBytes+1))
			_ = resp.Body.Close()
			if readErr != nil {
				lastErr = readErr
				break
			}
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				if stText := http.StatusText(resp.StatusCode); stText != "" {
					lastErr = fmt.Errorf("HTTP %d %s", resp.StatusCode, stText)
				} else {
					lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
				}
				continue
			}
			if len(body) > maxSubBytes {
				tr.CloseIdleConnections()
				return nil, fmt.Errorf("订阅内容超过 16MB 上限，已拒绝（避免静默截断导致节点丢失）")
			}
			tr.CloseIdleConnections()
			return &FetchResult{
				Content:       body,
				StatusCode:    resp.StatusCode,
				ContentType:   resp.Header.Get("Content-Type"),
				FinalURL:      resp.Request.URL.String(),
				UserInfo:      resp.Header.Get("Subscription-Userinfo"),
				SuggestedName: parseDispositionName(resp.Header.Get("Content-Disposition")),
				Route:         rt.label,
			}, nil
		}
		tr.CloseIdleConnections()
	}
	if lastErr == nil {
		lastErr = errors.New("订阅请求失败")
	}
	return nil, fmt.Errorf("订阅获取失败（已尝试 %s）: %w", strings.Join(triedRoutes, " / "), lastErr)
}

func parseDispositionName(hdr string) string {
	hdr = strings.TrimSpace(hdr)
	if hdr == "" {
		return ""
	}
	var rawName string
	for _, part := range strings.Split(hdr, ";") {
		part = strings.TrimSpace(part)
		low := strings.ToLower(part)
		if strings.HasPrefix(low, "filename*=") {
			val := strings.TrimSpace(part[len("filename*="):])
			if idx := strings.Index(val, "''"); idx >= 0 {
				val = val[idx+2:]
			}
			val = strings.Trim(val, `"'`)
			if dec, err := url.QueryUnescape(val); err == nil && dec != "" {
				rawName = dec
				break
			}
			rawName = val
			break
		}
		if strings.HasPrefix(low, "filename=") && rawName == "" {
			val := strings.Trim(strings.TrimSpace(part[len("filename="):]), `"'`)
			if dec, err := url.QueryUnescape(val); err == nil && dec != "" {
				val = dec
			}
			rawName = val
		}
	}
	rawName = strings.TrimSpace(filepath.Base(rawName))
	if rawName == "" || rawName == "." || rawName == ".." {
		return ""
	}
	for _, ext := range []string{".yaml", ".yml", ".txt", ".conf"} {
		if strings.HasSuffix(strings.ToLower(rawName), ext) {
			rawName = rawName[:len(rawName)-len(ext)]
			break
		}
	}
	return strings.TrimSpace(rawName)
}

// ParseContent parses Clash/Mihomo YAML, raw share URI list, or Base64-encoded URI list.
func ParseContent(raw []byte) (*ParseResult, error) {
	text := strings.TrimSpace(string(raw))
	text = strings.TrimPrefix(text, "\xef\xbb\xbf")
	if text == "" {
		return nil, errors.New("订阅内容为空")
	}

	lowPrefix := strings.ToLower(text[:min(len(text), 256)])
	if strings.HasPrefix(lowPrefix, "<!doctype html") || strings.HasPrefix(lowPrefix, "<html") {
		return nil, errors.New("订阅链接返回了 HTML 网页而非节点配置，请检查订阅地址是否失效或被防火墙拦截")
	}

	if res, ok := tryParseClashYAML([]byte(text)); ok {
		return res, nil
	}
	if res, ok := tryParseURILines(text); ok {
		res.Format = "uri"
		return res, nil
	}
	if decoded, ok := tryDecodeBase64(text); ok {
		if res, ok2 := tryParseClashYAML([]byte(decoded)); ok2 {
			res.Format = "base64-clash"
			return res, nil
		}
		if res, ok2 := tryParseURILines(decoded); ok2 {
			res.Format = "base64"
			return res, nil
		}
	}

	return nil, errors.New("无法识别订阅格式：未找到有效的 Clash proxies 或节点分享链接")
}

func tryParseClashYAML(raw []byte) (*ParseResult, bool) {
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil || doc == nil {
		return nil, false
	}
	rawProxies, ok := doc["proxies"]
	if !ok {
		return nil, false
	}
	list, ok := rawProxies.([]any)
	if !ok || len(list) == 0 {
		return nil, false
	}
	proxies := make([]map[string]any, 0, len(list))
	seen := make(map[string]int)
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		ptype, _ := m["type"].(string)
		if strings.TrimSpace(name) == "" || strings.TrimSpace(ptype) == "" {
			continue
		}
		m["name"] = uniqueName(strings.TrimSpace(name), seen)
		proxies = append(proxies, m)
	}
	if len(proxies) == 0 {
		return nil, false
	}
	return &ParseResult{
		Format:  "clash",
		Proxies: proxies,
	}, true
}

func tryDecodeBase64(s string) (string, bool) {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if len(clean) < 12 {
		return "", false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if out, err := enc.DecodeString(clean); err == nil && len(out) > 0 {
			return string(out), true
		}
	}
	return "", false
}

func tryParseURILines(text string) (*ParseResult, bool) {
	lines := strings.Split(text, "\n")
	proxies := make([]map[string]any, 0)
	seen := make(map[string]int)
	var warnings []string
	unsupported := 0

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := parseSingleURI(line)
		if err != nil {
			if IsShareURI(line) {
				unsupported++
			}
			continue
		}
		if p != nil {
			name, _ := p["name"].(string)
			p["name"] = uniqueName(name, seen)
			proxies = append(proxies, p)
		}
	}
	if len(proxies) == 0 {
		return nil, false
	}
	if unsupported > 0 {
		warnings = append(warnings, fmt.Sprintf("跳过 %d 条格式异常的节点链接", unsupported))
	}
	return &ParseResult{
		Format:   "uri",
		Proxies:  proxies,
		Warnings: warnings,
	}, true
}

func uniqueName(name string, seen map[string]int) string {
	if name == "" {
		name = "Node"
	}
	cnt := seen[name]
	seen[name] = cnt + 1
	if cnt == 0 {
		return name
	}
	return fmt.Sprintf("%s #%d", name, cnt+1)
}

func parseSingleURI(line string) (map[string]any, error) {
	low := strings.ToLower(line)
	switch {
	case strings.HasPrefix(low, "ss://"):
		return parseSS(line)
	case strings.HasPrefix(low, "ssr://"):
		return parseSSR(line)
	case strings.HasPrefix(low, "vmess://"):
		return parseVMess(line)
	case strings.HasPrefix(low, "vless://"):
		return parseVLESS(line)
	case strings.HasPrefix(low, "trojan://"):
		return parseTrojan(line)
	case strings.HasPrefix(low, "hysteria2://"), strings.HasPrefix(low, "hy2://"):
		return parseHysteria2(line)
	case strings.HasPrefix(low, "tuic://"):
		return parseTUIC(line)
	case strings.HasPrefix(low, "anytls://"):
		return parseAnyTLS(line)
	case strings.HasPrefix(low, "socks://"), strings.HasPrefix(low, "socks5://"):
		return parseSocks(line)
	default:
		return nil, errors.New("unsupported scheme")
	}
}

func parseSS(raw string) (map[string]any, error) {
	body := raw[len("ss://"):]
	name := ""
	if idx := strings.IndexByte(body, '#'); idx >= 0 {
		name, _ = url.QueryUnescape(body[idx+1:])
		body = body[:idx]
	}
	var queryVals url.Values
	if idx := strings.IndexByte(body, '?'); idx >= 0 {
		queryVals, _ = url.ParseQuery(body[idx+1:])
		body = body[:idx]
	}
	var userinfo, hostport string
	if at := strings.LastIndexByte(body, '@'); at >= 0 {
		userinfo = body[:at]
		hostport = body[at+1:]
		if dec, ok := tryDecodeBase64(userinfo); ok && strings.Contains(dec, ":") {
			userinfo = dec
		} else {
			userinfo, _ = url.QueryUnescape(userinfo)
		}
	} else {
		dec, ok := tryDecodeBase64(body)
		if !ok {
			return nil, errors.New("invalid ss base64")
		}
		at2 := strings.LastIndexByte(dec, '@')
		if at2 < 0 {
			return nil, errors.New("invalid ss format")
		}
		userinfo = dec[:at2]
		hostport = dec[at2+1:]
	}
	cipher, password, ok := strings.Cut(userinfo, ":")
	if !ok {
		return nil, errors.New("invalid ss userinfo")
	}
	u, err := url.Parse("http://" + strings.TrimSuffix(hostport, "/"))
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 || port > 65535 || u.Hostname() == "" {
		return nil, errors.New("invalid ss host or port")
	}
	if name == "" {
		name = fmt.Sprintf("SS-%s:%d", u.Hostname(), port)
	}
	p := map[string]any{
		"name":     strings.TrimSpace(name),
		"type":     "ss",
		"server":   u.Hostname(),
		"port":     port,
		"cipher":   cipher,
		"password": password,
		"udp":      true,
	}
	// Support SIP002 simple-obfs / v2ray-plugin query param
	if plug := queryVals.Get("plugin"); plug != "" {
		parts := strings.Split(plug, ";")
		kv := map[string]string{}
		for _, part := range parts[1:] {
			k, v, ok := strings.Cut(part, "=")
			if ok {
				kv[k] = v
			}
		}
		if strings.Contains(parts[0], "obfs") {
			p["plugin"] = "obfs"
			opts := map[string]any{}
			if m := kv["obfs"]; m != "" {
				opts["mode"] = m
			}
			if h := kv["obfs-host"]; h != "" {
				opts["host"] = h
			}
			p["plugin-opts"] = opts
		}
	}
	return p, nil
}

func parseSSR(raw string) (map[string]any, error) {
	dec, ok := tryDecodeBase64(raw[len("ssr://"):])
	if !ok {
		return nil, errors.New("invalid ssr base64")
	}
	mainPart, paramPart, _ := strings.Cut(dec, "/?")
	cols := strings.Split(mainPart, ":")
	if len(cols) < 6 {
		return nil, errors.New("invalid ssr fields")
	}
	port, err := strconv.Atoi(cols[1])
	if err != nil || port <= 0 || port > 65535 || strings.TrimSpace(cols[0]) == "" {
		return nil, errors.New("invalid ssr host or port")
	}
	pw, _ := tryDecodeBase64(cols[5])
	if pw == "" {
		pw = cols[5]
	}
	q, _ := url.ParseQuery(paramPart)
	name, _ := tryDecodeBase64(q.Get("remarks"))
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("SSR-%s:%d", cols[0], port)
	}
	p := map[string]any{
		"name":     strings.TrimSpace(name),
		"type":     "ssr",
		"server":   cols[0],
		"port":     port,
		"protocol": cols[2],
		"cipher":   cols[3],
		"obfs":     cols[4],
		"password": pw,
		"udp":      true,
	}
	if op, ok := tryDecodeBase64(q.Get("obfsparam")); ok && op != "" {
		p["obfs-param"] = op
	}
	if pp, ok := tryDecodeBase64(q.Get("protoparam")); ok && pp != "" {
		p["protocol-param"] = pp
	}
	return p, nil
}

func parseVMess(raw string) (map[string]any, error) {
	dec, ok := tryDecodeBase64(raw[len("vmess://"):])
	if !ok {
		return nil, errors.New("invalid vmess base64")
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(dec), &m); err != nil {
		return nil, err
	}
	str := func(k string) string {
		if v, ok := m[k]; ok && v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	port, err := strconv.Atoi(str("port"))
	if err != nil || port <= 0 || port > 65535 || strings.TrimSpace(str("add")) == "" {
		return nil, errors.New("invalid vmess host or port")
	}
	aid, _ := strconv.Atoi(str("aid"))
	name := strings.TrimSpace(str("ps"))
	if name == "" {
		name = fmt.Sprintf("VMess-%s:%d", str("add"), port)
	}
	cipher := str("scy")
	if cipher == "" {
		cipher = "auto"
	}
	p := map[string]any{
		"name":    name,
		"type":    "vmess",
		"server":  str("add"),
		"port":    port,
		"uuid":    str("id"),
		"alterId": aid,
		"cipher":  cipher,
		"udp":     true,
	}
	if strings.EqualFold(str("tls"), "tls") {
		p["tls"] = true
		if sni := str("sni"); sni != "" {
			p["servername"] = sni
		} else if host := str("host"); host != "" {
			p["servername"] = host
		}
	}
	netType := strings.ToLower(str("net"))
	if netType == "ws" {
		p["network"] = "ws"
		wsOpts := map[string]any{}
		if path := str("path"); path != "" {
			wsOpts["path"] = path
		}
		if host := str("host"); host != "" {
			wsOpts["headers"] = map[string]any{"Host": host}
		}
		p["ws-opts"] = wsOpts
	} else if netType == "grpc" {
		p["network"] = "grpc"
		if path := str("path"); path != "" {
			p["grpc-opts"] = map[string]any{"grpc-service-name": path}
		}
	}
	return p, nil
}

func parseVLESS(raw string) (map[string]any, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 || port > 65535 || u.Hostname() == "" {
		return nil, errors.New("invalid vless host or port")
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, errors.New("missing vless uuid")
	}
	q := u.Query()
	name, _ := url.QueryUnescape(u.Fragment)
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("VLESS-%s:%d", u.Hostname(), port)
	}
	p := map[string]any{
		"name":   strings.TrimSpace(name),
		"type":   "vless",
		"server": u.Hostname(),
		"port":   port,
		"uuid":   u.User.Username(),
		"udp":    true,
	}
	if flow := q.Get("flow"); flow != "" {
		p["flow"] = flow
	}
	sec := strings.ToLower(q.Get("security"))
	if sec == "tls" || sec == "reality" {
		p["tls"] = true
		if sni := q.Get("sni"); sni != "" {
			p["servername"] = sni
		}
		if fp := q.Get("fp"); fp != "" {
			p["client-fingerprint"] = fp
		}
		if q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true") {
			p["skip-cert-verify"] = true
		}
		if sec == "reality" {
			ro := map[string]any{}
			if pbk := q.Get("pbk"); pbk != "" {
				ro["public-key"] = pbk
			}
			if sid := q.Get("sid"); sid != "" {
				ro["short-id"] = sid
			}
			p["reality-opts"] = ro
		}
	}
	if strings.EqualFold(q.Get("type"), "ws") {
		p["network"] = "ws"
		wsOpts := map[string]any{}
		if path := q.Get("path"); path != "" {
			wsOpts["path"] = path
		}
		if host := q.Get("host"); host != "" {
			wsOpts["headers"] = map[string]any{"Host": host}
		}
		p["ws-opts"] = wsOpts
	} else if strings.EqualFold(q.Get("type"), "grpc") {
		p["network"] = "grpc"
		if sn := q.Get("serviceName"); sn != "" {
			p["grpc-opts"] = map[string]any{"grpc-service-name": sn}
		}
	}
	return p, nil
}

func parseTrojan(raw string) (map[string]any, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 || port > 65535 || u.Hostname() == "" {
		return nil, errors.New("invalid trojan host or port")
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, errors.New("missing trojan password")
	}
	q := u.Query()
	name, _ := url.QueryUnescape(u.Fragment)
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("Trojan-%s:%d", u.Hostname(), port)
	}
	p := map[string]any{
		"name":     strings.TrimSpace(name),
		"type":     "trojan",
		"server":   u.Hostname(),
		"port":     port,
		"password": u.User.Username(),
		"udp":      true,
	}
	if sni := q.Get("sni"); sni != "" {
		p["sni"] = sni
	}
	if q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true") {
		p["skip-cert-verify"] = true
	}
	if strings.EqualFold(q.Get("type"), "ws") {
		p["network"] = "ws"
		wsOpts := map[string]any{}
		if path := q.Get("path"); path != "" {
			wsOpts["path"] = path
		}
		if host := q.Get("host"); host != "" {
			wsOpts["headers"] = map[string]any{"Host": host}
		}
		p["ws-opts"] = wsOpts
	} else if strings.EqualFold(q.Get("type"), "grpc") {
		p["network"] = "grpc"
		if sn := q.Get("serviceName"); sn != "" {
			p["grpc-opts"] = map[string]any{"grpc-service-name": sn}
		}
	}
	return p, nil
}

func parseHysteria2(raw string) (map[string]any, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Hostname() == "" {
		return nil, errors.New("invalid hysteria2 host")
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, errors.New("missing hysteria2 password")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 || port > 65535 {
		port = 443
	}
	q := u.Query()
	name, _ := url.QueryUnescape(u.Fragment)
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("Hy2-%s:%d", u.Hostname(), port)
	}
	p := map[string]any{
		"name":     strings.TrimSpace(name),
		"type":     "hysteria2",
		"server":   u.Hostname(),
		"port":     port,
		"password": u.User.Username(),
	}
	if sni := q.Get("sni"); sni != "" {
		p["sni"] = sni
	}
	if mport := q.Get("mport"); mport != "" {
		p["ports"] = mport
	}
	if q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true") {
		p["skip-cert-verify"] = true
	}
	if obfs := q.Get("obfs"); obfs != "" {
		p["obfs"] = obfs
		if op := q.Get("obfs-password"); op != "" {
			p["obfs-password"] = op
		}
	}
	return p, nil
}

func parseTUIC(raw string) (map[string]any, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 || port > 65535 || u.Hostname() == "" {
		return nil, errors.New("invalid tuic host or port")
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, errors.New("missing tuic uuid")
	}
	q := u.Query()
	pw, _ := u.User.Password()
	name, _ := url.QueryUnescape(u.Fragment)
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("TUIC-%s:%d", u.Hostname(), port)
	}
	p := map[string]any{
		"name":     strings.TrimSpace(name),
		"type":     "tuic",
		"server":   u.Hostname(),
		"port":     port,
		"uuid":     u.User.Username(),
		"password": pw,
		"udp":      true,
	}
	if sni := q.Get("sni"); sni != "" {
		p["sni"] = sni
	}
	if alpn := q.Get("alpn"); alpn != "" {
		p["alpn"] = strings.Split(alpn, ",")
	}
	if cc := q.Get("congestion_control"); cc != "" {
		p["congestion-controller"] = cc
	}
	return p, nil
}

func parseAnyTLS(raw string) (map[string]any, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Hostname() == "" {
		return nil, errors.New("invalid anytls host")
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, errors.New("missing anytls password")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 || port > 65535 {
		port = 443
	}
	q := u.Query()
	name, _ := url.QueryUnescape(u.Fragment)
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("AnyTLS-%s:%d", u.Hostname(), port)
	}
	p := map[string]any{
		"name":     strings.TrimSpace(name),
		"type":     "anytls",
		"server":   u.Hostname(),
		"port":     port,
		"password": u.User.Username(),
		"udp":      true,
	}
	if sni := q.Get("sni"); sni != "" {
		p["sni"] = sni
	}
	if q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true") {
		p["skip-cert-verify"] = true
	}
	return p, nil
}

func parseSocks(raw string) (map[string]any, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 || port > 65535 || u.Hostname() == "" {
		return nil, errors.New("invalid socks host or port")
	}
	name, _ := url.QueryUnescape(u.Fragment)
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("SOCKS5-%s:%d", u.Hostname(), port)
	}
	p := map[string]any{
		"name":   strings.TrimSpace(name),
		"type":   "socks5",
		"server": u.Hostname(),
		"port":   port,
		"udp":    true,
	}
	if u.User != nil {
		if un := u.User.Username(); un != "" {
			p["username"] = un
		}
		if pw, ok := u.User.Password(); ok && pw != "" {
			p["password"] = pw
		}
	}
	return p, nil
}

func SaveNormalizedProxies(dstPath string, proxies []map[string]any) error {
	doc := map[string]any{"proxies": proxies}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(dstPath, out, 0o600)
}

func LoadNormalizedProxies(path string) ([]map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	res, err := ParseContent(raw)
	if err != nil {
		return nil, err
	}
	return res.Proxies, nil
}

func ScanLocalFiles(backupMode bool) []LocalFile {
	dirs := []struct {
		path  string
		label string
	}{
		{"/sdcard", "存储根目录"},
		{"/sdcard/Download", "下载"},
		{"/sdcard/Documents", "文档"},
		{"/sdcard/Download/WeiXin", "微信下载"},
		{"/sdcard/Download/Telegram", "Telegram"},
		{"/sdcard/Android/data/com.tencent.mobileqq/Tencent/QQfile_recv", "QQ 接收"},
	}
	exts := map[string]bool{".yaml": true, ".yml": true, ".txt": true, ".conf": true, ".json": true}
	if backupMode {
		exts = map[string]bool{".json": true}
	}
	var out []LocalFile
	for _, d := range dirs {
		entries, err := os.ReadDir(d.path)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			ext := strings.ToLower(filepath.Ext(name))
			if !exts[ext] {
				continue
			}
			if backupMode && !strings.HasPrefix(strings.ToLower(name), "ashflow-backup") && !strings.HasPrefix(strings.ToLower(name), "ksu-proxy-backup") {
				continue
			}
			info, err := e.Info()
			if err != nil || info.Size() == 0 || info.Size() > 8*1024*1024 {
				continue
			}
			out = append(out, LocalFile{
				Name:      name,
				Path:      filepath.Join(d.path, name),
				DirLabel:  d.label,
				Size:      info.Size(),
				UpdatedAt: info.ModTime().Format(time.RFC3339),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].UpdatedAt > out[j].UpdatedAt
	})
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}
