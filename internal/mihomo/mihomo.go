package mihomo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"flowgate/internal/apps"
	"flowgate/internal/config"
	"flowgate/internal/sub"
)

const (
	GroupMain = "机场节点"
	GroupAuto = "自动选择"
)

var (
	githubLinkedDomains = []string{
		"github.com",
		"githubusercontent.com",
		"githubassets.com",
		"github.io",
		"objects.githubusercontent.com",
		"release-assets.githubusercontent.com",
		"codeload.github.com",
		"raw.githubusercontent.com",
	}
	xLinkedDomains = []string{
		"x.com",
		"twitter.com",
		"twimg.com",
		"t.co",
		"grok.com",
		"x.ai",
		"pscp.tv",
		"periscope.tv",
		"twttr.com",
		"ads-twitter.com",
	}
	youtubeLinkedDomains = []string{
		"youtube.com",
		"youtu.be",
		"googlevideo.com",
		"ytimg.com",
		"ggpht.com",
		"youtubei.googleapis.com",
		"youtube-nocookie.com",
	}
	googleLinkedDomains = []string{
		"google.com",
		"google.com.hk",
		"googleapis.com",
		"gstatic.com",
		"googleusercontent.com",
		"ggpht.com",
		"gvt1.com",
		"gvt2.com",
		"gvt3.com",
		"mtalk.google.com",
		"gemini.google.com",
		"waa-pa.googleapis.com",
		"robinfrontend-pa.googleapis.com",
	}
	openaiLinkedDomains = []string{
		"chatgpt.com",
		"openai.com",
		"oaistatic.com",
		"oaiusercontent.com",
		"ab.chatgpt.com",
		"android.chat.openai.com",
	}
	infoNodeKeywords = []string{
		"剩余流量",
		"套餐到期",
		"到期时间",
		"距离下次",
		"重置剩余",
		"官网",
		"发布页",
		"防失联",
		"订阅更新",
		"请更新订阅",
		"更新订阅",
		"重置订阅",
		"流量已用",
		"流量耗尽",
		"过期时间",
		"已过期",
		"套餐已到期",
		"套餐异常",
		"使用的设备",
		"设备过多",
		"设备超限",
		"同时在线",
		"禁止测速",
		"维护中",
		"节点故障",
		"版本过低",
		"请升级",
		"官方群",
		"TG群",
		"电报群",
		"客服",
		"公告",
		"备用地址",
		"邀请返利",
		"优惠码",
	}

	// Overseas / GFW-poisoned domains resolved via proxy DoH (nameserver-policy) while
	// domestic apps (WeChat/QQ/Taobao/OEM/.cn) keep fast local domestic DoH with zero proxy detour.
	overseasDNSDomains = []string{
		// Google / Play / YouTube / Gmail / GMS / Android / Firebase / Chrome
		"google.com",
		"google.com.hk",
		"google.com.tw",
		"google.co.jp",
		"google.co.uk",
		"google.co.kr",
		"google.de",
		"google.sg",
		"google.com.sg",
		"google.ca",
		"google.com.au",
		"google",
		"googleapis.com",
		"gstatic.com",
		"googleusercontent.com",
		"ggpht.com",
		"gvt1.com",
		"gvt2.com",
		"gvt3.com",
		"xn--ngstr-lra8j.com",
		"gmail.com",
		"googlemail.com",
		"youtube.com",
		"youtu.be",
		"googlevideo.com",
		"ytimg.com",
		"youtube-nocookie.com",
		"yt.be",
		"android.com",
		"chromium.org",
		"chrome.com",
		"pki.goog",
		"goog",
		"1e100.net",
		"widevine.com",
		"googlezip.net",
		"googlecode.com",
		"googlesource.com",
		"googletagmanager.com",
		"googleadservices.com",
		"googlesyndication.com",
		"doubleclick.net",
		"google-analytics.com",
		"recaptcha.net",
		"ampproject.org",
		"withgoogle.com",
		"g.co",
		"goo.gl",
		"app-measurement.com",
		"firebaseio.com",
		"firebaseapp.com",
		"web.app",
		"blogger.com",
		"blogspot.com",
		"gcr.io",
		"pkg.dev",
		"dns.google",
		// Telegram
		"telegram.org",
		"telegram.me",
		"t.me",
		"telegra.ph",
		"telesco.pe",
		"cdn-telegram.org",
		"tg.dev",
		// X / Twitter
		"x.com",
		"twitter.com",
		"twimg.com",
		"t.co",
		"grok.com",
		"x.ai",
		"twttr.com",
		"pscp.tv",
		"periscope.tv",
		// GitHub / Dev / Cloudflare
		"github.com",
		"githubusercontent.com",
		"githubassets.com",
		"github.io",
		"githubapp.com",
		"gitlab.com",
		"stackoverflow.com",
		"docker.io",
		"docker.com",
		"npmjs.org",
		"pypi.org",
		"huggingface.co",
		"cloudflare.com",
		"cloudflare-dns.com",
		// AI services
		"openai.com",
		"chatgpt.com",
		"oaistatic.com",
		"oaiusercontent.com",
		"claude.ai",
		"anthropic.com",
		"perplexity.ai",
		"cursor.sh",
		"cursor.com",
		// Social / Messaging / Media / News / Stores
		"instagram.com",
		"cdninstagram.com",
		"facebook.com",
		"fbcdn.net",
		"fbsbx.com",
		"whatsapp.com",
		"whatsapp.net",
		"threads.net",
		"meta.com",
		"discord.com",
		"discord.gg",
		"discordapp.com",
		"discordapp.net",
		"discord.media",
		"reddit.com",
		"redd.it",
		"redditmedia.com",
		"redditstatic.com",
		"wikipedia.org",
		"wikimedia.org",
		"wiktionary.org",
		"twitch.tv",
		"ttvnw.net",
		"jtvnw.net",
		"spotify.com",
		"scdn.co",
		"spotifycdn.com",
		"netflix.com",
		"nflxvideo.net",
		"nflximg.net",
		"nflxso.net",
		"pixiv.net",
		"pximg.net",
		"line.me",
		"line-scdn.net",
		"line-apps.com",
		"signal.org",
		"proton.me",
		"protonmail.com",
		"tiktok.com",
		"tiktokv.com",
		"tiktokcdn.com",
		"medium.com",
		"quora.com",
		"pinterest.com",
		"pinimg.com",
		"bsky.app",
		"duckduckgo.com",
		"v2ex.com",
		"bbc.com",
		"bbc.co.uk",
		"nytimes.com",
		"reuters.com",
		"bloomberg.com",
		"theguardian.com",
		"wsj.com",
		"apkmirror.com",
		"apkpure.com",
		"f-droid.org",
		"steampowered.com",
		"steamcommunity.com",
		"steamstatic.com",
	}
)

type NodeItem struct {
	Name      string `json:"name"`
	Type      string `json:"type,omitempty"`
	Delay     int    `json:"delay"`
	LossPct   int    `json:"loss_pct,omitempty"`
	LossStale bool   `json:"loss_stale,omitempty"`
	Current   bool   `json:"current"`
	Stale     bool   `json:"stale,omitempty"`
	Pending   bool   `json:"pending,omitempty"`
	Error     string `json:"error,omitempty"`
}

type NodeListResult struct {
	CoreRunning bool       `json:"core_running"`
	Group       string     `json:"group"`
	Auto        string     `json:"auto"`
	AutoCurrent bool       `json:"auto_current"`
	Now         string     `json:"now"`
	TestedAt    string     `json:"tested_at,omitempty"`
	Testing     bool       `json:"testing,omitempty"`
	TestDone    int        `json:"test_done,omitempty"`
	TestTotal   int        `json:"test_total,omitempty"`
	Message     string     `json:"message,omitempty"`
	Nodes       []NodeItem `json:"nodes"`
}

func RuntimeConfigPath() string { return filepath.Join(config.RuntimeDir(), "mihomo.yaml") }
func CorePIDPath() string       { return filepath.Join(config.RuntimeDir(), "mihomo.pid") }
func CoreLogPath() string       { return filepath.Join(config.RuntimeDir(), "mihomo.log") }
func CoreStartTimePath() string { return filepath.Join(config.RuntimeDir(), "mihomo.started") }
func DelayCachePath() string    { return filepath.Join(config.RuntimeDir(), "delay_cache.json") }
func BinaryPath() string        { return filepath.Join(config.ModuleDir(), "bin", "mihomo") }
func CACertPath() string        { return filepath.Join(config.ModuleDir(), "etc", "cacert.pem") }

// IsInfoNodeName reports whether a node name looks like an airport info/banner entry.
func IsInfoNodeName(name string) bool {
	for _, kw := range infoNodeKeywords {
		if strings.Contains(name, kw) {
			return true
		}
	}
	return false
}

func isInfoNode(p map[string]any) bool {
	name, _ := p["name"].(string)
	server, _ := p["server"].(string)
	port := 0
	switch v := p["port"].(type) {
	case int:
		port = v
	case float64:
		port = int(v)
	case string:
		port, _ = strconv.Atoi(v)
	}
	server = strings.TrimSpace(strings.ToLower(server))
	if server == "" || server == "127.0.0.1" || server == "0.0.0.0" || server == "0.0.0.1" ||
		server == "localhost" || server == "example.com" || strings.HasSuffix(server, ".invalid") || port <= 1 {
		return true
	}
	return IsInfoNodeName(name)
}

// GenerateConfig builds /data/adb/ashflow/runtime/mihomo.yaml with zero GeoIP/MMDB cold-boot dependency.
func GenerateConfig(cfg *config.Config, sysProxy *apps.SystemProxy) (string, error) {
	var proxies []map[string]any
	var subLoadErr error
	if cfg.ActiveSubID != "" {
		loaded, err := sub.LoadNormalizedProxies(cfg.ResolveSubPath(cfg.ActiveSubID))
		if err != nil {
			subLoadErr = err
		} else {
			proxies = loaded
		}
	}

	allNames := make([]string, 0, len(proxies))
	autoNames := make([]string, 0, len(proxies))
	infoOnlyNames := make([]string, 0, 4)
	for _, p := range proxies {
		n, _ := p["name"].(string)
		if n == "" {
			continue
		}
		allNames = append(allNames, n)
		if !isInfoNode(p) {
			autoNames = append(autoNames, n)
		} else {
			infoOnlyNames = append(infoOnlyNames, n)
		}
	}
	if len(autoNames) == 0 && len(allNames) > 0 {
		autoNames = allNames
		infoOnlyNames = nil
	}

	// Optional system proxy fallback when no subscription is active
	if len(allNames) == 0 && cfg.UseSystemProxy && sysProxy != nil && sysProxy.Host != "" && sysProxy.Port > 0 {
		proxies = append(proxies, map[string]any{
			"name":   "系统代理",
			"type":   "http",
			"server": sysProxy.Host,
			"port":   sysProxy.Port,
		})
		allNames = append(allNames, "系统代理")
		autoNames = append(autoNames, "系统代理")
	}

	// 无可用节点时拒绝生成 DIRECT-only 配置，避免已选应用静默直连泄漏。
	// 合法例外：无订阅但配置了系统代理回退节点（上方已加入 allNames）。
	if len(allNames) == 0 {
		if subLoadErr != nil {
			return "", fmt.Errorf("订阅加载失败，拒绝启用以免直连泄漏: %w", subLoadErr)
		}
		if cfg.ActiveSubID != "" {
			return "", errors.New("订阅中没有可用节点，拒绝启用以免直连泄漏，请重新导入订阅")
		}
		return "", errors.New("尚未导入订阅且未配置系统代理回退，拒绝启用以免直连泄漏")
	}

	var proxyGroups []map[string]any
	if len(allNames) > 0 {
		// Place GroupAuto and real proxy nodes BEFORE info/banner nodes so default fallback
		// never lands on an airport notice banner at index 0.
		mainCandidates := make([]string, 0, 1+len(autoNames)+len(infoOnlyNames))
		mainCandidates = append(mainCandidates, GroupAuto)
		mainCandidates = append(mainCandidates, autoNames...)
		mainCandidates = append(mainCandidates, infoOnlyNames...)
		proxyGroups = append(proxyGroups,
			map[string]any{
				"name":    GroupMain,
				"type":    "select",
				"proxies": mainCandidates,
			},
			map[string]any{
				"name":      GroupAuto,
				"type":      "url-test",
				"proxies":   autoNames,
				"url":       "https://www.gstatic.com/generate_204",
				"interval":  180,
				"tolerance": 50,
			},
		)
	}

	listeners := []map[string]any{
		{
			"name":   "mixed-local",
			"type":   "mixed",
			"port":   config.MixedPort,
			"listen": "127.0.0.1",
		},
		{
			"name":   "tproxy-in",
			"type":   "tproxy",
			"port":   config.TProxyPort,
			"listen": "::",
			"udp":    true,
		},
		{
			"name":   "redir-in",
			"type":   "redir",
			"port":   config.RedirPort,
			"listen": "::",
		},
	}
	if cfg.HasWebDomainRules() {
		listeners = append(listeners, map[string]any{
			"name":   "web-redir",
			"type":   "redir",
			"port":   config.WebRedirPort,
			"listen": "::",
		})
	}

	// NOTE: Intentionally omit `dns.fallback` and `GEOIP` rules so mihomo NEVER blocks
	// cold-boot trying to download Country.mmdb / GeoSite.dat when internet is unproxied.
	// Use `redir-host` (so unselected domestic apps like WeChat/QQ never receive unreachable fake-IPs),
	// keep `default-nameserver`/`proxy-server-nameserver` on pure-IP domestic DNS (anti-deadlock for
	// proxy node domains), keep default `nameserver` on fast domestic DoH for CN apps, and route
	// overseas/GFW-poisoned domains via `nameserver-policy` -> pure-IP proxy DoH (`#机场节点`).
	doc := map[string]any{
		"mode":                "rule",
		"log-level":           "warning",
		"ipv6":                cfg.IPv6,
		"geodata-mode":        false,
		"allow-lan":           false,
		"bind-address":        "127.0.0.1",
		"external-controller": fmt.Sprintf("127.0.0.1:%d", config.ControllerPort),
		"secret":              cfg.ControllerSecret,
		// NOTE: Do NOT set `routing-mark` on Android! Android netd uses the lower 16 bits
		// of fwmark as netId; setting an arbitrary routing-mark blackholes mihomo's own
		// outbound sockets (and collides with TPROXY fwmark). Loop avoidance is handled
		// cleanly via `-m owner --uid-owner 0 --gid-owner 3005 -j RETURN` in iptables/ip6tables.
		"tcp-concurrent":      true,
		"keep-alive-interval": 30,
		"keep-alive-idle":     15,
		"disable-keep-alive":  false,
		"unified-delay":       true,
		"find-process-mode":   "off",
		"profile": map[string]any{
			"store-selected": true,
			"store-fake-ip":  false,
		},
		"listeners": listeners,
		"dns": map[string]any{
			"enable":          true,
			"ipv6":            cfg.IPv6,
			"listen":          fmt.Sprintf("127.0.0.1:%d", config.DNSPort),
			"enhanced-mode":   "redir-host",
			"cache-algorithm": "arc",
			"default-nameserver": []string{
				"223.5.5.5",
				"119.29.29.29",
				"223.6.6.6",
			},
			"proxy-server-nameserver": []string{
				"223.5.5.5",
				"119.29.29.29",
				"223.6.6.6",
			},
			"direct-nameserver": []string{
				"223.5.5.5",
				"119.29.29.29",
			},
			"nameserver": []string{
				"https://dns.alidns.com/dns-query",
				"https://doh.pub/dns-query",
			},
			"nameserver-policy": buildNameserverPolicy(cfg),
		},
		"sniffer": map[string]any{
			"enable":               true,
			"force-dns-mapping":    true,
			"parse-pure-ip":        true,
			"override-destination": true,
			"sniff": map[string]any{
				"HTTP": map[string]any{
					"ports":                []any{80, "8080-8880"},
					"override-destination": true,
				},
				"TLS": map[string]any{
					"ports": []any{443, 8443, "5228-5230", 993, 465},
				},
			},
			"skip-domain": []string{
				"Mijia Cloud",
				"+.wechat.com",
				"+.weixin.qq.com",
				"+.qq.com",
				"+.gtimg.cn",
				"+.qlogo.cn",
				"+.qpic.cn",
				"+.alipay.com",
				"+.alipayobjects.com",
				"+.taobao.com",
				"+.tmall.com",
				"+.alicdn.com",
				"+.jd.com",
				"+.360buyimg.com",
				"+.douyin.com",
				"+.bytedance.com",
				"+.byteimg.com",
				"+.xiaohongshu.com",
				"+.xhscdn.com",
				"+.bilibili.com",
				"+.bilivideo.com",
				"+.hdslb.com",
				"+.baidu.com",
				"+.bdstatic.com",
				"+.meituan.com",
				"+.163.com",
				"+.126.net",
				"+.coolapk.com",
				"+.coloros.com",
				"+.oplus.com",
				"+.heytapmobi.com",
				"+.xiaomi.com",
				"+.mi.com",
				"+.miui.com",
				"+.huawei.com",
				"+.vivo.com.cn",
				// Android / ROM captive-portal & CN connectivity probes (keep original IP on web-redir DIRECT)
				"+.googleapis.cn",
				"connect.rom.miui.com",
				"connectivitycheck.platform.hicloud.com",
				"wifi.vivo.com.cn",
				"conn1.oppomobile.com",
				"conn2.oppomobile.com",
				"captive.apple.com",
			},
		},
		"proxies":      proxies,
		"proxy-groups": proxyGroups,
		"rules":        buildRules(cfg),
	}
	if subRules := buildWebSubRules(cfg); len(subRules) > 0 {
		doc["sub-rules"] = map[string]any{
			"web-domains": subRules,
		}
	}

	out, err := yaml.Marshal(doc)
	if err != nil {
		return "", err
	}
	dst := RuntimeConfigPath()
	if err := config.WriteFileAtomic(dst, out, 0o600); err != nil {
		return "", err
	}
	return dst, nil
}

func buildNameserverPolicy(cfg *config.Config) map[string][]string {
	// Pure-IP DoH via GroupMain avoids domestic default-nameserver poisoning of dns.google / cloudflare-dns.com.
	proxyDoH := []string{
		"https://8.8.8.8/dns-query#" + GroupMain,
		"https://1.1.1.1/dns-query#" + GroupMain,
	}
	domesticDoH := []string{
		"https://dns.alidns.com/dns-query",
		"https://doh.pub/dns-query",
	}

	policy := make(map[string][]string, len(overseasDNSDomains)+len(cfg.DomainRules)+4)
	addProxy := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimLeft(d, "+*.")
		d = strings.TrimRight(d, ".")
		if d == "" || d == "googleapis.cn" || strings.HasSuffix(d, ".googleapis.cn") ||
			d == "gstatic.cn" || strings.HasSuffix(d, ".gstatic.cn") {
			return
		}
		policy["+."+d] = proxyDoH
	}
	for _, d := range overseasDNSDomains {
		addProxy(d)
	}
	if cfg != nil && len(cfg.DomainRules) > 0 {
		for _, d := range expandDomains(cfg.DomainRules) {
			addProxy(d)
		}
	}
	if cfg != nil && len(cfg.DirectDomainRules) > 0 {
		for _, d := range cfg.DirectDomainRules {
			d = strings.ToLower(strings.TrimSpace(d))
			d = strings.TrimLeft(d, "+*.")
			d = strings.TrimRight(d, ".")
			if d != "" {
				policy["+."+d] = domesticDoH
			}
		}
	}
	// Keep Android / ROM CN captive-portal probe domain pinned to domestic DNS.
	policy["+.googleapis.cn"] = domesticDoH
	return policy
}

func buildRules(cfg *config.Config) []string {
	rules := []string{
		"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
		"IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
		"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
		"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
	}

	if cfg != nil {
		for _, d := range cfg.RejectDomainRules {
			rules = append(rules, fmt.Sprintf("DOMAIN-SUFFIX,%s,REJECT", d))
		}
		for _, d := range cfg.DirectDomainRules {
			rules = append(rules, fmt.Sprintf("DOMAIN-SUFFIX,%s,DIRECT", d))
		}
	}

	if cfg.HasWebDomainRules() {
		rules = append(rules, "SUB-RULE,(IN-NAME,web-redir),web-domains")
	}

	rules = append(rules, "MATCH,"+GroupMain)
	return rules
}

func buildWebSubRules(cfg *config.Config) []string {
	if !cfg.HasWebDomainRules() {
		return nil
	}
	var rules []string
	for _, d := range cfg.RejectDomainRules {
		rules = append(rules, fmt.Sprintf("DOMAIN-SUFFIX,%s,REJECT", d))
	}
	for _, d := range cfg.DirectDomainRules {
		rules = append(rules, fmt.Sprintf("DOMAIN-SUFFIX,%s,DIRECT", d))
	}
	// Keep api.github.com direct on web-redir BEFORE generic github.com suffix rule
	// to prevent shared-node GitHub API 403 rate limits in third-party app updaters.
	hasGithub := false
	for _, d := range cfg.DomainRules {
		low := strings.ToLower(strings.TrimSpace(d))
		if low == "github.com" || strings.HasSuffix(low, ".github.com") {
			hasGithub = true
			break
		}
	}
	if hasGithub {
		rules = append(rules,
			"DOMAIN,api.github.com,DIRECT",
			"DOMAIN-KEYWORD,github-cloud,"+GroupMain,
			"DOMAIN-KEYWORD,github-production-,"+GroupMain,
		)
	}
	for _, d := range expandDomains(cfg.DomainRules) {
		rules = append(rules, fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", d, GroupMain))
	}
	rules = append(rules, "MATCH,DIRECT")
	return rules
}

func expandDomains(list []string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			return
		}
		if _, ok := seen[d]; !ok {
			seen[d] = struct{}{}
			out = append(out, d)
		}
	}
	for _, d := range list {
		low := strings.ToLower(strings.TrimSpace(d))
		add(low)
		switch {
		case low == "github.com" || strings.HasSuffix(low, ".github.com"):
			for _, x := range githubLinkedDomains {
				add(x)
			}
		case low == "x.com" || low == "twitter.com" || strings.HasSuffix(low, ".x.com") || strings.HasSuffix(low, ".twitter.com"):
			for _, x := range xLinkedDomains {
				add(x)
			}
		case low == "youtube.com" || low == "youtu.be" || strings.HasSuffix(low, ".youtube.com"):
			for _, x := range youtubeLinkedDomains {
				add(x)
			}
		case low == "google.com" || low == "google.com.hk" || strings.HasSuffix(low, ".google.com") || strings.HasSuffix(low, ".google.com.hk"):
			for _, x := range googleLinkedDomains {
				add(x)
			}
		case low == "chatgpt.com" || low == "openai.com" || strings.HasSuffix(low, ".openai.com"):
			for _, x := range openaiLinkedDomains {
				add(x)
			}
		}
	}
	return out
}

func MemoryEnv(profile string) (gogc string, memLimit string) {
	switch profile {
	case "low":
		return "40", "40MiB"
	case "high":
		return "100", "128MiB"
	default:
		return "60", "80MiB"
	}
}

func Start(cfg *config.Config, sysProxy *apps.SystemProxy) error {
	_ = Stop()

	cfgPath, err := GenerateConfig(cfg, sysProxy)
	if err != nil {
		return fmt.Errorf("生成 mihomo 配置失败: %w", err)
	}
	bin := BinaryPath()
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("找不到 mihomo 二进制: %s", bin)
	}

	// Use O_APPEND alongside O_TRUNC so subsequent in-place log truncation never creates NUL-byte holes.
	logFile, err := os.OpenFile(CoreLogPath(), os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}

	cmd := exec.Command(bin, "-d", config.RuntimeDir(), "-f", cfgPath)
	configureProcAttr(cmd)
	gogc, memLimit := MemoryEnv(cfg.MemoryProfile)
	env := append(os.Environ(),
		"GOGC="+gogc,
		"GOMEMLIMIT="+memLimit,
	)
	if _, err := os.Stat(CACertPath()); err == nil {
		env = append(env, "SSL_CERT_FILE="+CACertPath())
	}
	cmd.Env = env
	cmd.Stdout = logFile
	cmd.Stderr = logFile

	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return fmt.Errorf("启动 mihomo 失败: %w", err)
	}
	_ = logFile.Close()

	pid := cmd.Process.Pid
	EscapeCgroup(pid)
	if err := config.WriteFileAtomic(CorePIDPath(), []byte(strconv.Itoa(pid)), 0o600); err != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		go func() { _ = cmd.Wait() }()
		return fmt.Errorf("写入 mihomo PID 失败: %w", err)
	}
	_ = config.WriteFileAtomic(CoreStartTimePath(), []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0o600)
	go func() { _ = cmd.Wait() }()

	// Wait up to 5s for RedirPort + ControllerPort (+ WebRedirPort / DNSPort if enabled)
	// AND verify the Controller API authenticates with our secret so another conflicting
	// proxy process listening on 17894/19090 cannot fool readiness checks.
	needWebRedir := cfg.HasWebDomainRules()
	needDNS := cfg.DNSIntercept
	startAt := time.Now()
	deadline := startAt.Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if portListening(config.RedirPort) && portListening(config.ControllerPort) &&
			(!needWebRedir || portListening(config.WebRedirPort)) &&
			(!needDNS || DNSListening()) &&
			APIResponsive(cfg.ControllerSecret) {
			if conflict := detectPortConflictError(CoreLogPath()); conflict != "" {
				_ = Stop()
				return fmt.Errorf("端口被其他代理进程占用（%s），请检查是否同时启用了其他透明代理模块", conflict)
			}
			restoreSelectedNode(cfg)
			return nil
		}
		if time.Since(startAt) >= 250*time.Millisecond {
			if conflict := detectPortConflictError(CoreLogPath()); conflict != "" {
				_ = Stop()
				return fmt.Errorf("端口被其他代理进程占用（%s），请检查是否同时启用了其他透明代理模块", conflict)
			}
		}
		if !pidAlive(pid) {
			if conflict := detectPortConflictError(CoreLogPath()); conflict != "" {
				return fmt.Errorf("端口被其他代理进程占用（%s），请检查是否同时启用了其他透明代理模块", conflict)
			}
			return fmt.Errorf("mihomo 启动后异常退出，请查看内核日志")
		}
		time.Sleep(120 * time.Millisecond)
	}
	conflict := detectPortConflictError(CoreLogPath())
	ctrlUp := portListening(config.ControllerPort)
	apiOK := APIResponsive(cfg.ControllerSecret)
	_ = Stop()
	if conflict != "" {
		return fmt.Errorf("端口被其他代理进程占用（%s），请检查是否同时启用了其他透明代理模块", conflict)
	}
	if ctrlUp && !apiOK {
		return errors.New("控制端口 19090 鉴权失败（可能被其他 Clash/Mihomo 进程占用），请检查是否装有冲突模块")
	}
	return errors.New("mihomo 监听端口未在超时内全部就绪，已自动回滚停止")
}

// detectPortConflictError inspects a mihomo log file for "bind: address already in use" errors
// and returns a concise comma-separated list of conflicting listen addresses.
func detectPortConflictError(logPath string) string {
	raw, err := os.ReadFile(logPath)
	if err != nil || len(raw) == 0 {
		return ""
	}
	return parsePortConflictFromLog(string(raw))
}

func parsePortConflictFromLog(text string) string {
	if !strings.Contains(strings.ToLower(text), "address already in use") {
		return ""
	}
	seen := make(map[string]struct{})
	var addrs []string
	for _, line := range strings.Split(text, "\n") {
		low := strings.ToLower(line)
		if !strings.Contains(low, "address already in use") {
			continue
		}
		addr := ""
		if idx := strings.Index(line, "listen tcp "); idx >= 0 {
			rest := line[idx+len("listen tcp "):]
			if end := strings.Index(rest, ":"); end > 0 {
				// ip:port: bind: ...
				if end2 := strings.Index(rest[end+1:], ":"); end2 > 0 {
					addr = strings.TrimSpace(rest[:end+1+end2])
				}
			}
		} else if idx := strings.Index(line, "listen udp "); idx >= 0 {
			rest := line[idx+len("listen udp "):]
			if end := strings.Index(rest, ":"); end > 0 {
				if end2 := strings.Index(rest[end+1:], ":"); end2 > 0 {
					addr = strings.TrimSpace(rest[:end+1+end2])
				}
			}
		}
		if addr != "" {
			if _, ok := seen[addr]; !ok {
				seen[addr] = struct{}{}
				addrs = append(addrs, addr)
			}
		}
	}
	if len(addrs) == 0 {
		return "端口已被占用"
	}
	return strings.Join(addrs, ", ")
}

type DomainRouteMatch struct {
	Domain      string `json:"domain"`
	Action      string `json:"action"` // "proxy", "direct", "reject"
	Reason      string `json:"reason"`
	MatchedRule string `json:"matched_rule,omitempty"`
}

func domainMatchesSuffix(host, suffix string) bool {
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

// ExplainDomainRoute evaluates how a domain will be routed under cfg's tri-state domain rules
// (matching buildRules / buildWebSubRules semantics).
func ExplainDomainRoute(cfg *config.Config, rawDomain string) DomainRouteMatch {
	d := strings.ToLower(strings.TrimSpace(rawDomain))
	if idx := strings.Index(d, "://"); idx >= 0 {
		d = d[idx+3:]
	}
	if idx := strings.IndexAny(d, "/?#"); idx >= 0 {
		d = d[:idx]
	}
	if h, _, err := net.SplitHostPort(d); err == nil && h != "" {
		d = h
	}
	d = strings.TrimLeft(d, "+*.")
	d = strings.TrimRight(d, ".")

	res := DomainRouteMatch{Domain: d, Action: "direct"}
	if d == "" || !config.ValidDomain(d) {
		res.Reason = "请输入有效的域名（如 github.com 或 youtube.com）"
		return res
	}
	if cfg == nil {
		res.Reason = "未加载配置，默认直连"
		return res
	}
	for _, r := range cfg.RejectDomainRules {
		if domainMatchesSuffix(d, r) {
			res.Action = "reject"
			res.MatchedRule = "DOMAIN-SUFFIX," + r + ",REJECT"
			res.Reason = "命中拦截域名规则（优先级最高，应用与网页均拦截）"
			return res
		}
	}
	for _, r := range cfg.DirectDomainRules {
		if domainMatchesSuffix(d, r) {
			res.Action = "direct"
			res.MatchedRule = "DOMAIN-SUFFIX," + r + ",DIRECT"
			res.Reason = "命中强制直连白名单（使用国内 DoH 解析直连）"
			return res
		}
	}
	if !cfg.DomainProxyEnabled {
		res.Action = "direct"
		res.Reason = "「按网站域名分流」开关未开启（仅已选代理应用会走代理，其余应用直连）"
		return res
	}
	hasGithub := false
	for _, r := range cfg.DomainRules {
		if r == "github.com" || strings.HasSuffix(r, ".github.com") {
			hasGithub = true
			break
		}
	}
	if hasGithub {
		if d == "api.github.com" {
			res.Action = "direct"
			res.MatchedRule = "DOMAIN,api.github.com,DIRECT"
			res.Reason = "GitHub API 强制直连（避免共享节点触发 403 限流）"
			return res
		}
		if strings.Contains(d, "github-cloud") || strings.Contains(d, "github-production-") {
			res.Action = "proxy"
			res.MatchedRule = "DOMAIN-KEYWORD,github-cloud/production," + GroupMain
			res.Reason = "命中 GitHub 下载/发布资源联动规则，走代理"
			return res
		}
	}
	for _, r := range cfg.DomainRules {
		if domainMatchesSuffix(d, r) {
			res.Action = "proxy"
			res.MatchedRule = "DOMAIN-SUFFIX," + r + "," + GroupMain
			res.Reason = "命中代理域名规则，走代理节点"
			return res
		}
	}
	for _, expanded := range expandDomains(cfg.DomainRules) {
		if domainMatchesSuffix(d, expanded) {
			res.Action = "proxy"
			res.MatchedRule = "DOMAIN-SUFFIX," + expanded + "," + GroupMain
			res.Reason = "命中关联静态/媒体域名联动规则，自动走代理节点"
			return res
		}
	}
	res.Action = "direct"
	res.Reason = "未命中任何域名规则：浏览器/未选应用走直连（若所在 App 在代理名单中仍按应用走代理）"
	return res
}

func restoreSelectedNode(cfg *config.Config) {
	want := strings.TrimSpace(cfg.SelectedNode)
	if want == "" || (want != GroupAuto && IsInfoNodeName(want)) {
		want = GroupAuto
	}
	if err := SelectProxy(cfg.ControllerSecret, GroupMain, want); err != nil && want != GroupAuto {
		_ = SelectProxy(cfg.ControllerSecret, GroupMain, GroupAuto)
	}
	_, _ = EscapeInfoNodeSelection(cfg.ControllerSecret)
}

// EscapeInfoNodeSelection checks whether GroupMain currently points to an airport notice/banner
// fake node (e.g. from persisted cache.db or index-0 default) and escapes to GroupAuto or the
// first real proxy node.
func EscapeInfoNodeSelection(secret string) (fromNode, toNode string) {
	proxies, err := getProxiesFn(secret)
	if err != nil {
		return "", ""
	}
	mainGrp, ok := proxies[GroupMain]
	if !ok || mainGrp.Now == "" {
		return "", ""
	}
	cur := mainGrp.Now
	if cur == GroupAuto {
		if autoGrp, ok := proxies[GroupAuto]; ok && autoGrp.Now != "" && !IsInfoNodeName(autoGrp.Now) {
			return "", ""
		}
	}
	if cur != GroupAuto && !IsInfoNodeName(cur) {
		return "", ""
	}
	// If cur itself is an info node (or GroupAuto fell back onto an info node), pick GroupAuto first
	// if GroupAuto has a non-info active node, otherwise pick the first non-info node in GroupMain.All.
	if cur != GroupAuto {
		if autoGrp, ok := proxies[GroupAuto]; ok && autoGrp.Now != "" && !IsInfoNodeName(autoGrp.Now) {
			if SelectProxy(secret, GroupMain, GroupAuto) == nil {
				return cur, GroupAuto
			}
		}
	}
	for _, cand := range mainGrp.All {
		if cand == "" || cand == GroupAuto || cand == "DIRECT" || cand == "REJECT" || IsInfoNodeName(cand) {
			continue
		}
		if SelectProxy(secret, GroupMain, cand) == nil {
			return cur, cand
		}
	}
	return "", ""
}

func Stop() error {
	pid := ReadPID()
	if pid > 0 && isMihomoProcess(pid) {
		killPIDGracefully(pid, 2*time.Second)
	}
	_ = os.Remove(CorePIDPath())
	_ = os.Remove(CoreStartTimePath())
	return nil
}

// KillAllResidual stops the PID in mihomo.pid AND scans /proc to terminate any orphan
// mihomo processes belonging to ashflow (including processes launched from modules_update/ashflow
// before a soft reboot). Returns the list of terminated PIDs.
func KillAllResidual() []int {
	seen := make(map[int]struct{})
	var targets []int
	if pid := ReadPID(); pid > 0 && isMihomoProcess(pid) {
		seen[pid] = struct{}{}
		targets = append(targets, pid)
	}
	if entries, err := os.ReadDir("/proc"); err == nil {
		myPID := os.Getpid()
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			pid, err := strconv.Atoi(e.Name())
			if err != nil || pid <= 0 || pid == myPID {
				continue
			}
			if _, ok := seen[pid]; ok {
				continue
			}
			raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
			if err != nil || len(raw) == 0 {
				continue
			}
			cmd := strings.ReplaceAll(string(raw), "\x00", " ")
			if strings.Contains(cmd, "mihomo") && (strings.Contains(cmd, "ashflow") || strings.Contains(cmd, "mihomo.yaml")) {
				seen[pid] = struct{}{}
				targets = append(targets, pid)
			}
		}
	}
	var killed []int
	for _, pid := range targets {
		killPIDGracefully(pid, 1500*time.Millisecond)
		killed = append(killed, pid)
	}
	_ = os.Remove(CorePIDPath())
	_ = os.Remove(CoreStartTimePath())
	return killed
}

func killPIDGracefully(pid int, wait time.Duration) {
	if proc, err := os.FindProcess(pid); err == nil {
		_ = proc.Signal(syscall.SIGTERM)
		deadline := time.Now().Add(wait)
		for time.Now().Before(deadline) && pidAlive(pid) {
			time.Sleep(80 * time.Millisecond)
		}
		if pidAlive(pid) {
			_ = proc.Signal(syscall.SIGKILL)
			time.Sleep(100 * time.Millisecond)
		}
	}
}

func isMihomoProcess(pid int) bool {
	if !pidAlive(pid) {
		return false
	}
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return true
	}
	return strings.Contains(string(cmdline), "mihomo")
}

func ReadPID() int {
	b, err := os.ReadFile(CorePIDPath())
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return 0
	}
	return pid
}

func IsRunning() (bool, int) {
	pid := ReadPID()
	if pid <= 0 || !isMihomoProcess(pid) {
		return false, 0
	}
	return true, pid
}

// DNSListening reports whether mihomo's local DNS port (1053) is listening.
func DNSListening() bool {
	return udpPortListening(config.DNSPort)
}

func PortsHealthy(domainProxyActive bool) bool {
	if !portListening(config.RedirPort) || !portListening(config.ControllerPort) || !portListening(config.MixedPort) {
		return false
	}
	if !udpPortListening(config.TProxyPort) || !udpPortListening(config.DNSPort) {
		return false
	}
	if domainProxyActive && !portListening(config.WebRedirPort) {
		return false
	}
	return true
}

// udpPortListening 通过 /proc/net/udp{,6} 判断 UDP 端口是否在监听（TPROXY/DNS 无 TCP 握手可测）。
func udpPortListening(port int) bool {
	hexPort := fmt.Sprintf(":%04X", port)
	for _, f := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.HasSuffix(fields[1], hexPort) {
				return true
			}
		}
	}
	// 非 Linux（开发机测试）无 /proc/net/udp 时不误判为不健康。
	if _, err := os.Stat("/proc/net/udp"); err != nil {
		return true
	}
	return false
}

// APIResponsive verifies mihomo's event loop is actually running (not frozen in an OEM cgroup).
func APIResponsive(secret string) bool {
	_, code, err := ctrlRequest(secret, http.MethodGet, "/version", nil, 2*time.Second)
	return err == nil && code == 200
}

func MemoryMB(pid int) float64 {
	if pid <= 0 {
		return 0
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseFloat(fields[1], 64)
				if err == nil {
					return kb / 1024.0
				}
			}
		}
	}
	return 0
}

func UptimeSeconds() int64 {
	b, err := os.ReadFile(CoreStartTimePath())
	if err != nil {
		return 0
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || ts <= 0 {
		return 0
	}
	sec := time.Now().Unix() - ts
	if sec < 0 {
		return 0
	}
	return sec
}

func Uptime() string {
	b, err := os.ReadFile(CoreStartTimePath())
	if err != nil {
		return ""
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || ts <= 0 {
		return ""
	}
	d := time.Since(time.Unix(ts, 0))
	if d < 0 {
		d = 0
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	if h > 0 {
		return fmt.Sprintf("%dh %dm", h, m)
	}
	if m > 0 {
		return fmt.Sprintf("%dm %ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

var (
	cachedVerOnce sync.Once
	cachedVerStr  string
)

func Version() string {
	cachedVerOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, BinaryPath(), "-v").CombinedOutput()
		if err == nil {
			for _, f := range strings.Fields(string(out)) {
				if strings.HasPrefix(f, "v") && strings.Contains(f, ".") {
					cachedVerStr = f
					return
				}
			}
		}
		cachedVerStr = "v1.19.34"
	})
	return cachedVerStr
}

// --- Controller API (127.0.0.1:19090) ---

type controllerProxy struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Now     string   `json:"now"`
	All     []string `json:"all"`
	History []struct {
		Delay int `json:"delay"`
	} `json:"history"`
}

var (
	ctrlTransport = &http.Transport{
		Proxy:               nil, // Never route loopback controller calls through env HTTP_PROXY
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     30 * time.Second,
		DialContext:         (&net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	}
	ctrlClient = &http.Client{Transport: ctrlTransport}
)

func ctrlRequest(secret, method, path string, body []byte, timeout time.Duration) ([]byte, int, error) {
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("http://127.0.0.1:%d%s", config.ControllerPort, path), r)
	if err != nil {
		return nil, 0, err
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := ctrlClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	return data, resp.StatusCode, err
}

func GetProxies(secret string) (map[string]controllerProxy, error) {
	data, code, err := ctrlRequest(secret, http.MethodGet, "/proxies", nil, 3*time.Second)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, fmt.Errorf("controller HTTP %d", code)
	}
	var wrap struct {
		Proxies map[string]controllerProxy `json:"proxies"`
	}
	if err := json.Unmarshal(data, &wrap); err != nil {
		return nil, err
	}
	return wrap.Proxies, nil
}

func SelectProxy(secret, group, node string) error {
	payload, _ := json.Marshal(map[string]string{"name": node})
	_, code, err := ctrlRequest(secret, http.MethodPut, "/proxies/"+url.PathEscape(group), payload, 3*time.Second)
	if err != nil {
		return err
	}
	if code >= 300 {
		return fmt.Errorf("切换节点失败 (HTTP %d)", code)
	}
	return nil
}

// FlushAllConnections closes active upstream connections when Wi-Fi <-> Cellular switches.
func FlushAllConnections(secret string) {
	_, _, _ = ctrlRequest(secret, http.MethodDelete, "/connections", nil, 2*time.Second)
}

// CloseConnection closes a single active connection by ID (or all connections if id == "").
func CloseConnection(secret, id string) error {
	path := "/connections"
	if strings.TrimSpace(id) != "" {
		path = "/connections/" + url.PathEscape(strings.TrimSpace(id))
	}
	_, code, err := ctrlRequest(secret, http.MethodDelete, path, nil, 2*time.Second)
	if err != nil {
		return err
	}
	if code >= 400 {
		return fmt.Errorf("关闭连接失败 (HTTP %d)", code)
	}
	return nil
}

type ConnectionItem struct {
	ID          string `json:"id"`
	Network     string `json:"network"`
	Type        string `json:"type"`
	Host        string `json:"host"`
	Domain      string `json:"domain,omitempty"`
	DestIP      string `json:"dest_ip,omitempty"`
	DestPort    string `json:"dest_port,omitempty"`
	UID         int    `json:"uid,omitempty"`
	Package     string `json:"package,omitempty"`
	AppName     string `json:"app_name,omitempty"`
	AppIcon     bool   `json:"app_icon,omitempty"`
	Rule        string `json:"rule,omitempty"`
	Chain       string `json:"chain"`
	Action      string `json:"action"` // "proxy", "direct", "reject"
	Upload      int64  `json:"upload"`
	Download    int64  `json:"download"`
	DurationSec int64  `json:"duration_sec"`
}

type ConnectionsResult struct {
	CoreRunning   bool             `json:"core_running"`
	Total         int              `json:"total"`
	UploadTotal   int64            `json:"upload_total"`
	DownloadTotal int64            `json:"download_total"`
	Connections   []ConnectionItem `json:"connections"`
}

type rawMihomoConn struct {
	ID       string `json:"id"`
	Metadata struct {
		Network         string `json:"network"`
		Type            string `json:"type"`
		SourceIP        string `json:"sourceIP"`
		DestinationIP   string `json:"destinationIP"`
		SourcePort      string `json:"sourcePort"`
		DestinationPort string `json:"destinationPort"`
		Host            string `json:"host"`
		SniffHost       string `json:"sniffHost"`
		UID             int    `json:"uid"`
	} `json:"metadata"`
	Upload      int64    `json:"upload"`
	Download    int64    `json:"download"`
	Start       string   `json:"start"`
	Chains      []string `json:"chains"`
	Rule        string   `json:"rule"`
	RulePayload string   `json:"rulePayload"`
}

// ParseConnectionsDetail parses mihomo's /connections payload and enriches entries with app attribution.
func ParseConnectionsDetail(data []byte, socketUIDs map[string]int, uidApps map[int]apps.AppInfo, now time.Time) (*ConnectionsResult, error) {
	var raw struct {
		UploadTotal   int64           `json:"uploadTotal"`
		DownloadTotal int64           `json:"downloadTotal"`
		Connections   []rawMihomoConn `json:"connections"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	items := make([]ConnectionItem, 0, len(raw.Connections))
	for _, c := range raw.Connections {
		netProto := strings.ToLower(strings.TrimSpace(c.Metadata.Network))
		if netProto == "" {
			netProto = "tcp"
		}
		host := strings.TrimSpace(c.Metadata.SniffHost)
		if host == "" {
			host = strings.TrimSpace(c.Metadata.Host)
		}
		domain := ""
		if host != "" && net.ParseIP(host) == nil {
			d := strings.ToLower(strings.TrimRight(host, "."))
			if config.ValidDomain(d) {
				domain = d
			}
		}
		displayHost := host
		if displayHost == "" {
			displayHost = strings.TrimSpace(c.Metadata.DestinationIP)
		}

		uid := c.Metadata.UID
		if uid <= 0 && socketUIDs != nil && c.Metadata.SourcePort != "" {
			uid = socketUIDs[netProto+":"+c.Metadata.SourcePort]
		}
		var pkgName, appName string
		var appIcon bool
		if uid > 0 && uidApps != nil {
			if info, ok := uidApps[uid]; ok {
				pkgName = info.Package
				appName = info.Name
				appIcon = info.Icon
			}
		}

		chainLeaf := "DIRECT"
		if len(c.Chains) > 0 {
			chainLeaf = c.Chains[0]
		}
		action := "proxy"
		upLeaf := strings.ToUpper(strings.TrimSpace(chainLeaf))
		if upLeaf == "DIRECT" {
			action = "direct"
		} else if strings.HasPrefix(upLeaf, "REJECT") {
			action = "reject"
		}

		ruleDesc := c.Rule
		if c.RulePayload != "" {
			ruleDesc = c.Rule + "(" + c.RulePayload + ")"
		}

		var durSec int64
		if c.Start != "" {
			if t, err := time.Parse(time.RFC3339Nano, c.Start); err == nil {
				if d := int64(now.Sub(t).Seconds()); d > 0 {
					durSec = d
				}
			}
		}

		items = append(items, ConnectionItem{
			ID:          c.ID,
			Network:     netProto,
			Type:        c.Metadata.Type,
			Host:        displayHost,
			Domain:      domain,
			DestIP:      c.Metadata.DestinationIP,
			DestPort:    c.Metadata.DestinationPort,
			UID:         uid,
			Package:     pkgName,
			AppName:     appName,
			AppIcon:     appIcon,
			Rule:        ruleDesc,
			Chain:       chainLeaf,
			Action:      action,
			Upload:      c.Upload,
			Download:    c.Download,
			DurationSec: durSec,
		})
	}

	// Newest connections first (lowest duration_sec), tie-breaking by total bytes descending.
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].DurationSec != items[j].DurationSec {
			return items[i].DurationSec < items[j].DurationSec
		}
		return (items[i].Download + items[i].Upload) > (items[j].Download + items[j].Upload)
	})
	total := len(items)
	if len(items) > 150 {
		items = items[:150]
	}
	return &ConnectionsResult{
		CoreRunning:   true,
		Total:         total,
		UploadTotal:   raw.UploadTotal,
		DownloadTotal: raw.DownloadTotal,
		Connections:   items,
	}, nil
}

// resolveLocalSocketUIDs parses /proc/net/{tcp,tcp6,udp,udp6} on demand when viewing Live Connections,
// mapping "<proto>:<localPort>" -> Android app UID without enabling 24/7 find-process-mode in mihomo.
func resolveLocalSocketUIDs() map[string]int {
	if os.PathSeparator != '/' {
		return nil
	}
	out := make(map[string]int, 128)
	sources := []struct {
		proto string
		path  string
	}{
		{"tcp", "/proc/net/tcp"},
		{"tcp", "/proc/net/tcp6"},
		{"udp", "/proc/net/udp"},
		{"udp", "/proc/net/udp6"},
	}
	for _, src := range sources {
		raw, err := os.ReadFile(src.path)
		if err != nil {
			continue
		}
		lines := strings.Split(string(raw), "\n")
		for idx := 1; idx < len(lines); idx++ {
			fields := strings.Fields(lines[idx])
			if len(fields) < 8 {
				continue
			}
			uid, uerr := strconv.Atoi(fields[7])
			if uerr != nil || uid <= 0 {
				continue
			}
			localAddr := fields[1]
			colon := strings.LastIndexByte(localAddr, ':')
			if colon < 0 || colon+1 >= len(localAddr) {
				continue
			}
			portNum, perr := strconv.ParseUint(localAddr[colon+1:], 16, 16)
			if perr != nil || portNum == 0 {
				continue
			}
			key := fmt.Sprintf("%s:%d", src.proto, portNum)
			// Prefer non-root app UIDs (>= 10000) when multiple entries share a port
			if prev, exists := out[key]; !exists || (prev < 10000 && uid >= 10000) {
				out[key] = uid
			}
		}
	}
	return out
}

func GetConnections(secret string) *ConnectionsResult {
	running, _ := isRunningFn()
	if !running {
		return &ConnectionsResult{
			CoreRunning: false,
			Connections: []ConnectionItem{},
		}
	}
	data, code, err := ctrlRequest(secret, http.MethodGet, "/connections", nil, 3*time.Second)
	if err != nil || code != 200 {
		return &ConnectionsResult{
			CoreRunning: running,
			Connections: []ConnectionItem{},
		}
	}
	res, perr := ParseConnectionsDetail(data, resolveLocalSocketUIDs(), apps.LookupAppsByUID(), time.Now())
	if perr != nil {
		return &ConnectionsResult{
			CoreRunning: running,
			Connections: []ConnectionItem{},
		}
	}
	return res
}

type TrafficStats struct {
	Connections   int   `json:"connections"`
	UploadTotal   int64 `json:"upload_total"`
	DownloadTotal int64 `json:"download_total"`
}

func parseConnectionsSummary(data []byte) (*TrafficStats, error) {
	var raw struct {
		UploadTotal   int64             `json:"uploadTotal"`
		DownloadTotal int64             `json:"downloadTotal"`
		Connections   []json.RawMessage `json:"connections"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	return &TrafficStats{
		Connections:   len(raw.Connections),
		UploadTotal:   raw.UploadTotal,
		DownloadTotal: raw.DownloadTotal,
	}, nil
}

func GetTrafficStats(secret string) *TrafficStats {
	data, code, err := ctrlRequest(secret, http.MethodGet, "/connections", nil, 2*time.Second)
	if err != nil || code != 200 {
		return nil
	}
	ts, err := parseConnectionsSummary(data)
	if err != nil {
		return nil
	}
	return ts
}

func TestDelay(secret, node string, timeoutMs int) (int, error) {
	if timeoutMs <= 0 {
		timeoutMs = 3500
	}
	q := url.Values{}
	q.Set("url", "https://www.gstatic.com/generate_204")
	q.Set("timeout", strconv.Itoa(timeoutMs))
	path := fmt.Sprintf("/proxies/%s/delay?%s", url.PathEscape(node), q.Encode())
	data, code, err := ctrlRequest(secret, http.MethodGet, path, nil, time.Duration(timeoutMs+1500)*time.Millisecond)
	if err != nil {
		return 0, err
	}
	if code != 200 {
		return 0, fmt.Errorf("测速超时")
	}
	var res struct {
		Delay int `json:"delay"`
	}
	if err := json.Unmarshal(data, &res); err != nil || res.Delay <= 0 {
		return 0, fmt.Errorf("测速超时")
	}
	return res.Delay, nil
}

type delayCache struct {
	SubScope  string          `json:"sub_scope,omitempty"`
	TestedAt  string          `json:"tested_at"`
	Delays    map[string]int  `json:"delays"`
	Losses    map[string]int  `json:"losses,omitempty"`
	LossStale map[string]bool `json:"loss_stale,omitempty"`
}

var (
	delayCacheMu sync.Mutex
	testDelayFn  = TestDelay
	isRunningFn  = IsRunning
	getProxiesFn = GetProxies
)

// SubScopeFromConfig builds a subscription-bound cache scope key (active sub ID + UpdatedAt).
// Changing, refreshing, replacing, or deleting the active subscription changes this scope so
// identically named nodes from a previous or reset subscription never inherit stale loss/delay data.
func SubScopeFromConfig(cfg *config.Config) string {
	if cfg == nil || cfg.ActiveSubID == "" {
		return ""
	}
	for _, s := range cfg.Subs {
		if s.ID == cfg.ActiveSubID {
			if s.UpdatedAt != "" {
				return s.ID + "@" + s.UpdatedAt
			}
			return s.ID
		}
	}
	return cfg.ActiveSubID
}

func currentSubScope() string {
	cfg, err := config.Load()
	if err != nil {
		return ""
	}
	return SubScopeFromConfig(cfg)
}

func newEmptyDelayCache(scope string) delayCache {
	return delayCache{
		SubScope:  scope,
		Delays:    map[string]int{},
		Losses:    map[string]int{},
		LossStale: map[string]bool{},
	}
}

// ResetDelayCache clears persisted delay and loss cache and binds it to the given subscription scope.
func ResetDelayCache(subScope string) {
	delayCacheMu.Lock()
	defer delayCacheMu.Unlock()
	saveDelayCacheLocked(newEmptyDelayCache(subScope))
}

func loadDelayCache() delayCache {
	delayCacheMu.Lock()
	defer delayCacheMu.Unlock()
	return loadDelayCacheLocked(currentSubScope())
}

func loadDelayCacheLocked(scope string) delayCache {
	dc := newEmptyDelayCache(scope)
	raw, err := os.ReadFile(DelayCachePath())
	if err == nil {
		var disk delayCache
		if json.Unmarshal(raw, &disk) == nil {
			// Invalidate cache automatically if active subscription changed or cache predates sub_scope.
			if scope != "" && disk.SubScope != scope {
				return dc
			}
			dc = disk
			if dc.SubScope == "" {
				dc.SubScope = scope
			}
			if dc.Delays == nil {
				dc.Delays = map[string]int{}
			}
			if dc.Losses == nil {
				dc.Losses = map[string]int{}
			}
			if dc.LossStale == nil {
				dc.LossStale = map[string]bool{}
			}
		}
	}
	return dc
}

func saveDelayCacheLocked(dc delayCache) {
	if b, err := json.Marshal(dc); err == nil {
		_ = config.WriteFileAtomic(DelayCachePath(), b, 0o600)
	}
}

// GetCachedNodeLoss returns the cached packet loss percentage and whether it is stale/historical.
func GetCachedNodeLoss(name string) (int, bool) {
	dc := loadDelayCache()
	loss := dc.Losses[name]
	if loss <= 0 {
		return 0, false
	}
	return loss, dc.LossStale[name]
}

// UpdateDelayCache merges delay and packet loss measurements into the persisted cache safely.
func UpdateDelayCache(delays map[string]int, losses map[string]int) {
	scope := currentSubScope()
	delayCacheMu.Lock()
	defer delayCacheMu.Unlock()
	dc := loadDelayCacheLocked(scope)
	for k, v := range delays {
		if v > 0 {
			dc.Delays[k] = v
		}
	}
	for k, v := range losses {
		if v > 0 && v <= 100 {
			dc.Losses[k] = v
			delete(dc.LossStale, k)
		} else if v == 0 {
			delete(dc.Losses, k)
			delete(dc.LossStale, k)
		}
	}
	dc.TestedAt = time.Now().Format("15:04:05")
	saveDelayCacheLocked(dc)
}

// ProbeResult summarizes multi-round delay and packet loss probing via mihomo's /proxies/{name}/delay API.
type ProbeResult struct {
	Name       string
	AvgDelayMs int
	LossPct    int
	Success    int
	Total      int
}

// ProbeNode runs multiple non-disruptive mihomo delay API probes to measure average latency and loss%.
func ProbeNode(secret, name string, rounds int, timeoutMs int) ProbeResult {
	if rounds <= 0 {
		rounds = 3
	}
	if timeoutMs <= 0 {
		timeoutMs = 3000
	}
	sum := 0
	okCnt := 0
	for i := 0; i < rounds; i++ {
		if i > 0 {
			time.Sleep(100 * time.Millisecond)
		}
		if d, err := TestDelay(secret, name, timeoutMs); err == nil && d > 0 {
			sum += d
			okCnt++
		}
	}
	loss := ((rounds - okCnt) * 100) / rounds
	avg := 0
	if okCnt > 0 {
		avg = sum / okCnt
	}
	return ProbeResult{
		Name:       name,
		AvgDelayMs: avg,
		LossPct:    loss,
		Success:    okCnt,
		Total:      rounds,
	}
}

func TestSingleNodeWithCache(secret, name string) (delay int, cached int, testedAt string, err error) {
	scope := currentSubScope()
	delayCacheMu.Lock()
	dcSnap := loadDelayCacheLocked(scope)
	cached = dcSnap.Delays[name]
	delayCacheMu.Unlock()

	delay, err = testDelayFn(secret, name, 3500)
	testedAt = time.Now().Format("15:04:05")

	delayCacheMu.Lock()
	defer delayCacheMu.Unlock()
	dc := loadDelayCacheLocked(scope)
	if err == nil && delay > 0 {
		dc.Delays[name] = delay
		// A successful manual speed test clears any stale packet-loss badge for this node.
		delete(dc.Losses, name)
		delete(dc.LossStale, name)
		dc.TestedAt = testedAt
		saveDelayCacheLocked(dc)
	} else if dc.Losses[name] > 0 {
		// Timeout/failure: keep historical loss value but mark it stale so UI distinguishes it.
		dc.LossStale[name] = true
		saveDelayCacheLocked(dc)
	}
	return delay, cached, testedAt, err
}

func GetNodeList(secret string) *NodeListResult {
	running, _ := isRunningFn()
	res := &NodeListResult{
		CoreRunning: running,
		Group:       GroupMain,
		Auto:        GroupAuto,
		Nodes:       []NodeItem{},
	}
	if !running {
		res.Message = "代理未运行，请先启用代理"
		return res
	}
	proxies, err := getProxiesFn(secret)
	if err != nil {
		res.Message = "无法连接内核 API: " + err.Error()
		return res
	}
	mainGrp, ok := proxies[GroupMain]
	if !ok {
		res.Message = "暂无可用节点，请先导入订阅"
		return res
	}
	res.AutoCurrent = (mainGrp.Now == GroupAuto)
	activeNow := mainGrp.Now
	if res.AutoCurrent {
		if autoGrp, ok := proxies[GroupAuto]; ok && autoGrp.Now != "" {
			activeNow = autoGrp.Now
		}
	}
	res.Now = activeNow
	dc := loadDelayCache()
	res.TestedAt = dc.TestedAt

	for _, name := range mainGrp.All {
		if name == GroupAuto || name == "DIRECT" || name == "REJECT" {
			continue
		}
		p := proxies[name]
		delay := dc.Delays[name]
		if delay <= 0 && len(p.History) > 0 {
			delay = p.History[len(p.History)-1].Delay
		}
		loss := dc.Losses[name]
		res.Nodes = append(res.Nodes, NodeItem{
			Name:      name,
			Type:      p.Type,
			Delay:     delay,
			LossPct:   loss,
			LossStale: loss > 0 && dc.LossStale[name],
			Current:   name == activeNow,
		})
	}
	if len(res.Nodes) == 0 {
		res.Message = "暂无可用节点，请先导入订阅"
	}
	return res
}

func TestAllNodes(secret string, onProgress func(*NodeListResult)) (*NodeListResult, error) {
	list := GetNodeList(secret)
	if !list.CoreRunning {
		return nil, errors.New("代理未运行，请先启用代理")
	}
	if len(list.Nodes) == 0 {
		return list, nil
	}

	scope := currentSubScope()
	list.Testing = true
	list.TestTotal = len(list.Nodes)
	list.TestDone = 0
	for i := range list.Nodes {
		list.Nodes[i].Pending = true
	}
	if onProgress != nil {
		snap := *list
		snap.Nodes = append([]NodeItem(nil), list.Nodes...)
		onProgress(&snap)
	}

	var mu sync.Mutex
	okDelays := make(map[string]int, len(list.Nodes))
	failedNames := make(map[string]bool)
	sem := make(chan struct{}, 12)
	var wg sync.WaitGroup

	for i := range list.Nodes {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			// 错峰启动，避免瞬时并发峰值压垮内核/节点。
			time.Sleep(time.Duration(idx%12) * 40 * time.Millisecond)
			sem <- struct{}{}
			defer func() { <-sem }()

			name := list.Nodes[idx].Name
			delay, err := testDelayFn(secret, name, 3200)

			mu.Lock()
			list.Nodes[idx].Pending = false
			if err == nil && delay > 0 {
				list.Nodes[idx].Delay = delay
				list.Nodes[idx].Stale = false
				list.Nodes[idx].Error = ""
				// Manual speed test succeeded: clear stale packet loss evidence immediately.
				list.Nodes[idx].LossPct = 0
				list.Nodes[idx].LossStale = false
				okDelays[name] = delay
			} else {
				list.Nodes[idx].Stale = true
				list.Nodes[idx].Error = "超时"
				if list.Nodes[idx].LossPct > 0 {
					list.Nodes[idx].LossStale = true
				}
				failedNames[name] = true
			}
			list.TestDone++
			if onProgress != nil {
				snap := *list
				snap.Nodes = append([]NodeItem(nil), list.Nodes...)
				onProgress(&snap)
			}
			mu.Unlock()
		}(i)
	}
	wg.Wait()

	nowStr := time.Now().Format("15:04:05")
	list.Testing = false
	list.TestedAt = nowStr

	delayCacheMu.Lock()
	dc := loadDelayCacheLocked(scope)
	validNames := make(map[string]bool, len(list.Nodes))
	for _, n := range list.Nodes {
		validNames[n.Name] = true
	}
	for k := range dc.Delays {
		if !validNames[k] {
			delete(dc.Delays, k)
		}
	}
	for k := range dc.Losses {
		if !validNames[k] {
			delete(dc.Losses, k)
		}
	}
	for k := range dc.LossStale {
		if !validNames[k] {
			delete(dc.LossStale, k)
		}
	}
	for name, d := range okDelays {
		dc.Delays[name] = d
		delete(dc.Losses, name)
		delete(dc.LossStale, name)
	}
	for name := range failedNames {
		if dc.Losses[name] > 0 {
			dc.LossStale[name] = true
		}
	}
	dc.TestedAt = nowStr
	saveDelayCacheLocked(dc)
	delayCacheMu.Unlock()

	sort.SliceStable(list.Nodes, func(i, j int) bool {
		a, b := list.Nodes[i], list.Nodes[j]
		aOK := a.Delay > 0 && !a.Stale
		bOK := b.Delay > 0 && !b.Stale
		if aOK != bOK {
			return aOK
		}
		if aOK && bOK {
			return a.Delay < b.Delay
		}
		return a.Name < b.Name
	})
	return list, nil
}

func portListening(port int) bool {
	if ok, available := tcpPortListeningInProc(port, []string{"/proc/net/tcp", "/proc/net/tcp6"}); available {
		return ok
	}
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// tcpPortListeningInProc checks /proc/net/tcp{,6} for a socket in TCP_LISTEN ("0A") state
// on the given local port, avoiding loopback dial probes into redir listeners (17894/17895)
// that otherwise trigger mihomo "reject loopback connection" warnings every watchdog tick.
func tcpPortListeningInProc(port int, paths []string) (listening bool, procAvailable bool) {
	if port <= 0 || port > 65535 {
		return false, false
	}
	hexPort := fmt.Sprintf(":%04X", port)
	for _, f := range paths {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		procAvailable = true
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 4 && strings.EqualFold(fields[3], "0A") && strings.HasSuffix(strings.ToUpper(fields[1]), hexPort) {
				return true, true
			}
		}
	}
	return false, procAvailable
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	_, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	return err == nil
}
