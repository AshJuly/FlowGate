package diag

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"flowgate/internal/config"
)

type NetCheckItem struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Route      string `json:"route"` // "proxy" or "direct"
	OK         bool   `json:"ok"`
	StatusCode int    `json:"status_code,omitempty"`
	LatencyMs  int    `json:"latency_ms"`
	Detail     string `json:"detail,omitempty"`
	Error      string `json:"error,omitempty"`
}

type ExitIPInfo struct {
	IP      string `json:"ip,omitempty"`
	Country string `json:"country,omitempty"`
	Colo    string `json:"colo,omitempty"`
	Source  string `json:"source,omitempty"`
	Error   string `json:"error,omitempty"`
}

type NetCheckResult struct {
	CheckedAt   string         `json:"checked_at"`
	CoreRunning bool           `json:"core_running"`
	Node        string         `json:"node,omitempty"`
	ExitIP      ExitIPInfo     `json:"exit_ip"`
	Checks      []NetCheckItem `json:"checks"`
}

func loadProbeRootCAs() *x509.CertPool {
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

func newProbeClient(proxyURL string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives:     true,
		TLSClientConfig:       &tls.Config{RootCAs: loadProbeRootCAs()},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DialContext: (&net.Dialer{
			Timeout: timeout,
		}).DialContext,
	}
	if proxyURL != "" {
		if u, err := url.Parse(proxyURL); err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func parseCloudflareTrace(body string) (ip, loc, colo string) {
	for _, line := range strings.Split(body, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			ip = strings.TrimSpace(v)
		case "loc":
			loc = strings.TrimSpace(v)
		case "colo":
			colo = strings.TrimSpace(v)
		}
	}
	return ip, loc, colo
}

func probeExitIP(ctx context.Context, client *http.Client) ExitIPInfo {
	// Primary: Cloudflare trace (fast, HTTPS, returns IP + ISO country + edge colo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err == nil {
		req.Header.Set("User-Agent", "FlowGate/2.8")
		if resp, rerr := client.Do(req); rerr == nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 400 {
				ip, loc, colo := parseCloudflareTrace(string(raw))
				if ip != "" {
					return ExitIPInfo{IP: ip, Country: loc, Colo: colo, Source: "Cloudflare"}
				}
			}
		}
	}
	// Fallback: ip-api.com JSON
	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://ip-api.com/json/?fields=query,countryCode,country", nil)
	if err == nil {
		req2.Header.Set("User-Agent", "FlowGate/2.8")
		if resp, rerr := client.Do(req2); rerr == nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var parsed struct {
					Query       string `json:"query"`
					CountryCode string `json:"countryCode"`
					Country     string `json:"country"`
				}
				if json.Unmarshal(raw, &parsed) == nil && parsed.Query != "" {
					return ExitIPInfo{
						IP:      parsed.Query,
						Country: parsed.CountryCode,
						Colo:    parsed.Country,
						Source:  "ip-api",
					}
				}
			}
		}
	}
	return ExitIPInfo{Error: "未能获取出口 IP（请检查当前节点是否可用）"}
}

func probeHTTP(ctx context.Context, client *http.Client, id, name, route string, urls []string) NetCheckItem {
	item := NetCheckItem{ID: id, Name: name, Route: route}
	var lastErr string
	for _, target := range urls {
		start := time.Now()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		req.Header.Set("User-Agent", "FlowGate/2.8")
		resp, err := client.Do(req)
		elapsed := int(time.Since(start).Milliseconds())
		if err != nil {
			lastErr = conciseNetErr(err)
			item.LatencyMs = elapsed
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
		_ = resp.Body.Close()
		item.StatusCode = resp.StatusCode
		item.LatencyMs = elapsed
		// 2xx/3xx/401/403/404 from target edge still proves TLS + HTTP reachability (e.g., API endpoints)
		if resp.StatusCode >= 200 && resp.StatusCode < 500 {
			item.OK = true
			item.Detail = fmt.Sprintf("HTTP %d", resp.StatusCode)
			return item
		}
		lastErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	item.Error = lastErr
	return item
}

func conciseNetErr(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	low := strings.ToLower(s)
	switch {
	case strings.Contains(low, "timeout") || strings.Contains(low, "deadline exceeded"):
		return "连接超时"
	case strings.Contains(low, "connection refused"):
		return "连接被拒绝"
	case strings.Contains(low, "eof"):
		return "连接中断 (EOF)"
	case strings.Contains(low, "no such host"):
		return "DNS 解析失败"
	case strings.Contains(low, "tls") || strings.Contains(low, "x509"):
		return "TLS 握手失败"
	default:
		if len(s) > 72 {
			return s[:72] + "…"
		}
		return s
	}
}

// RunNetCheck runs concurrent connectivity probes through both the local mihomo mixed proxy
// and direct network, returning exit IP info and per-target reachability within ~5s.
func RunNetCheck(proxyPort int, coreRunning bool, nodeName string) *NetCheckResult {
	res := &NetCheckResult{
		CheckedAt:   time.Now().Format(time.RFC3339),
		CoreRunning: coreRunning,
		Node:        nodeName,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5500*time.Millisecond)
	defer cancel()

	directClient := newProbeClient("", 4200*time.Millisecond)
	var proxyClient *http.Client
	if coreRunning && proxyPort > 0 {
		proxyClient = newProbeClient(fmt.Sprintf("http://127.0.0.1:%d", proxyPort), 4500*time.Millisecond)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex

	// Always check direct connectivity
	checks := make([]NetCheckItem, 4)
	wg.Add(1)
	go func() {
		defer wg.Done()
		item := probeHTTP(ctx, directClient, "direct", "国内直连", "direct", []string{
			"https://connect.rom.miui.com/generate_204",
			"https://www.baidu.com",
		})
		mu.Lock()
		checks[3] = item
		mu.Unlock()
	}()

	if proxyClient == nil {
		res.ExitIP = ExitIPInfo{Error: "代理内核未运行"}
		checks[0] = NetCheckItem{ID: "google", Name: "Google", Route: "proxy", Error: "代理未启动"}
		checks[1] = NetCheckItem{ID: "github", Name: "GitHub", Route: "proxy", Error: "代理未启动"}
		checks[2] = NetCheckItem{ID: "openai", Name: "ChatGPT / OpenAI", Route: "proxy", Error: "代理未启动"}
	} else {
		wg.Add(4)
		go func() {
			defer wg.Done()
			info := probeExitIP(ctx, proxyClient)
			mu.Lock()
			res.ExitIP = info
			mu.Unlock()
		}()
		go func() {
			defer wg.Done()
			item := probeHTTP(ctx, proxyClient, "google", "Google", "proxy", []string{
				"https://www.google.com/generate_204",
			})
			mu.Lock()
			checks[0] = item
			mu.Unlock()
		}()
		go func() {
			defer wg.Done()
			item := probeHTTP(ctx, proxyClient, "github", "GitHub", "proxy", []string{
				"https://github.com/robots.txt",
			})
			mu.Lock()
			checks[1] = item
			mu.Unlock()
		}()
		go func() {
			defer wg.Done()
			item := probeHTTP(ctx, proxyClient, "openai", "ChatGPT / OpenAI", "proxy", []string{
				"https://chatgpt.com/cdn-cgi/trace",
				"https://api.openai.com",
			})
			mu.Lock()
			checks[2] = item
			mu.Unlock()
		}()
	}

	wg.Wait()
	res.Checks = checks
	return res
}
