package apps

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flowgate/internal/config"
)

type AppInfo struct {
	Package string `json:"package"`
	Name    string `json:"name"`
	UIDs    []int  `json:"uids"`
	System  bool   `json:"system"`
	Icon    bool   `json:"icon"`
}

type SystemInfo struct {
	Model   string `json:"model"`
	Android string `json:"android"`
	ABI     string `json:"abi"`
}

type SystemProxy struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

var builtinAppNames = map[string]string{
	"com.android.vending":                     "Google Play 商店",
	"com.google.android.gms":                  "Google Play 服务",
	"com.google.android.gsf":                  "Google 服务框架",
	"com.google.android.googlequicksearchbox": "Google",
	"com.google.android.apps.bard":            "Gemini",
	"com.google.android.youtube":              "YouTube",
	"com.google.android.apps.youtube.music":   "YouTube Music",
	"com.google.android.gm":                   "Gmail",
	"com.google.android.apps.maps":            "Google 地图",
	"com.google.android.apps.photos":          "Google 相册",
	"com.google.android.apps.authenticator2":  "Google 身份验证器",
	"com.android.chrome":                      "Chrome",
	"org.telegram.messenger":                  "Telegram",
	"org.telegram.messenger.web":              "Telegram Web",
	"org.thunderdog.challegram":               "Telegram X",
	"tw.nekomimi.nekogram":                    "Nekogram",
	"com.twitter.android":                     "X (Twitter)",
	"com.openai.chatgpt":                      "ChatGPT",
	"com.anthropic.claude":                    "Claude",
	"ai.x.grok":                               "Grok",
	"com.discord":                             "Discord",
	"com.instagram.android":                   "Instagram",
	"com.facebook.katana":                     "Facebook",
	"com.whatsapp":                            "WhatsApp",
	"com.reddit.frontpage":                    "Reddit",
	"com.spotify.music":                       "Spotify",
	"com.netflix.mediaclient":                 "Netflix",
	"com.zhiliaoapp.musically":                "TikTok",
	"com.ss.android.ugc.trill":                "TikTok",
	"com.github.android":                      "GitHub",
	"org.mozilla.firefox":                     "Firefox",
	"com.microsoft.emmx":                      "Microsoft Edge",
	"com.brave.browser":                       "Brave",
}

func AppsStamp() string {
	st, err := os.Stat("/data/system/packages.list")
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d-%d", st.ModTime().UnixNano(), st.Size())
}

func ResolveIconPath(pkg string) string {
	safe := filepath.Base(strings.TrimSpace(pkg))
	if safe == "" || safe == "." || safe == ".." {
		return ""
	}
	for _, dir := range []string{
		filepath.Join(config.RuntimeDir(), "icons"),
		filepath.Join(config.DataDir(), "icons"),
	} {
		p := filepath.Join(dir, safe+".png")
		if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Size() > 0 {
			return p
		}
	}
	return ""
}

func loadCachedAppLabels() map[string]string {
	labels := make(map[string]string)
	for _, p := range []string{
		filepath.Join(config.RuntimeDir(), "appmeta.json"),
		filepath.Join(config.DataDir(), "appmeta.json"),
	} {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		// Support either {"apps": {"pkg": {"name": "..."}}} or {"pkg": {"name": "..."}} or {"pkg": "Label"}
		var generic map[string]any
		if json.Unmarshal(raw, &generic) != nil {
			continue
		}
		if inner, ok := generic["apps"].(map[string]any); ok {
			generic = inner
		}
		for k, v := range generic {
			switch val := v.(type) {
			case string:
				if val != "" {
					labels[k] = val
				}
			case map[string]any:
				for _, field := range []string{"name", "label", "app_name"} {
					if s, ok := val[field].(string); ok && s != "" {
						labels[k] = s
						break
					}
				}
			}
		}
	}
	return labels
}

// ListInstalled reads /data/system/packages.list (falling back to `pm list packages -U`)
// and augments multi-user UIDs + cached/built-in display labels.
func ListInstalled() []AppInfo {
	byPkg := make(map[string]*AppInfo)
	cachedLabels := loadCachedAppLabels()

	// 1. Fast path: /data/system/packages.list
	if f, err := os.Open("/data/system/packages.list"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 2 {
				continue
			}
			pkg := fields[0]
			uid, err := strconv.Atoi(fields[1])
			if err != nil || uid <= 0 {
				continue
			}
			isSys := uid < 10000
			if len(fields) >= 5 {
				seinfo := strings.ToLower(fields[4])
				if strings.Contains(seinfo, "platform") || strings.Contains(seinfo, "privapp") || strings.Contains(seinfo, "system") {
					isSys = true
				}
			}
			byPkg[pkg] = &AppInfo{
				Package: pkg,
				Name:    resolveAppName(pkg, cachedLabels),
				UIDs:    []int{uid},
				System:  isSys,
				Icon:    ResolveIconPath(pkg) != "",
			}
		}
		f.Close()
	}

	// Fallback if packages.list was empty/unreadable: query user 0 via pm
	usersToQuery := listExtraUserIDs()
	if len(byPkg) == 0 {
		usersToQuery = append([]int{0}, usersToQuery...)
	}

	for _, userID := range usersToQuery {
		out := runCmdShort("pm", "list", "packages", "-U", "--user", strconv.Itoa(userID))
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "package:") {
				continue
			}
			rest := strings.TrimPrefix(line, "package:")
			parts := strings.Fields(rest)
			if len(parts) < 2 {
				continue
			}
			pkg := parts[0]
			uidStr := strings.TrimPrefix(parts[1], "uid:")
			uid, err := strconv.Atoi(uidStr)
			if err != nil || uid <= 0 {
				continue
			}
			if existing, ok := byPkg[pkg]; ok {
				if !containsInt(existing.UIDs, uid) {
					existing.UIDs = append(existing.UIDs, uid)
				}
			} else {
				byPkg[pkg] = &AppInfo{
					Package: pkg,
					Name:    resolveAppName(pkg, cachedLabels),
					UIDs:    []int{uid},
					System:  (uid % 100000) < 10000,
					Icon:    ResolveIconPath(pkg) != "",
				}
			}
		}
	}

	// Refine third-party vs system classification via `pm list packages -3`
	if out3 := runCmdShort("pm", "list", "packages", "-3"); out3 != "" {
		thirdParty := make(map[string]bool)
		for _, line := range strings.Split(out3, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "package:") {
				thirdParty[strings.TrimPrefix(line, "package:")] = true
			}
		}
		if len(thirdParty) > 0 {
			for pkg, info := range byPkg {
				info.System = !thirdParty[pkg]
			}
		}
	}

	res := make([]AppInfo, 0, len(byPkg))
	for _, info := range byPkg {
		sort.Ints(info.UIDs)
		res = append(res, *info)
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].System != res[j].System {
			return !res[i].System
		}
		return res[i].Package < res[j].Package
	})
	return res
}

func resolveAppName(pkg string, cached map[string]string) string {
	if s := cached[pkg]; s != "" {
		return s
	}
	if s := builtinAppNames[pkg]; s != "" {
		return s
	}
	return pkg
}

func ResolveUIDs(packages []string) ([]int, map[string][]int) {
	if len(packages) == 0 {
		return nil, map[string][]int{}
	}
	want := make(map[string]bool, len(packages)+1)
	hasGoogleApp := false
	for _, p := range packages {
		want[p] = true
		if p == "com.android.vending" || strings.HasPrefix(p, "com.google.android.") {
			hasGoogleApp = true
		}
	}
	// Automatically include Google Services Framework (GSF) when any Google app
	// (Play Store, YouTube, GMS, etc.) is proxied, preventing Play/YouTube auth & checkin failures.
	if hasGoogleApp {
		want["com.google.android.gsf"] = true
	}
	installed := ListInstalled()
	uidSet := make(map[int]struct{})
	perPkg := make(map[string][]int)
	for _, a := range installed {
		if !want[a.Package] {
			continue
		}
		perPkg[a.Package] = append([]int{}, a.UIDs...)
		for _, u := range a.UIDs {
			if u > 0 {
				uidSet[u] = struct{}{}
			}
		}
	}
	uids := make([]int, 0, len(uidSet))
	for u := range uidSet {
		uids = append(uids, u)
	}
	sort.Ints(uids)
	return uids, perPkg
}

var bypassModeProtectedPackages = map[string]bool{
	"io.github.vvb2060.magisk":    true,
	"com.topjohnwu.magisk":        true,
	"me.weishu.kernelsu":          true,
	"com.sukisu.ultra":            true,
	"me.bmax.apatch":              true,
	"io.github.a13e300.ksuwebui":  true,
	"com.dergoogler.mmrl":         true,
	"moe.shizuku.privileged.api":  true,
}

// ResolveTargetUIDs resolves the effective proxied UIDs for cfg:
// - In "selected" mode (default): proxies only cfg.SelectedPackages (+ GSF when Google apps are selected).
// - In "bypass" mode: proxies all installed non-system user apps (plus Google apps if installed)
//   EXCEPT cfg.SelectedPackages, root/WebUI manager packages, and core Android system UIDs (< 10000).
func ResolveTargetUIDs(cfg *config.Config) ([]int, map[string][]int) {
	if cfg == nil {
		return nil, map[string][]int{}
	}
	if !cfg.IsBypassAppMode() {
		return ResolveUIDs(cfg.SelectedPackages)
	}
	bypass := make(map[string]bool, len(cfg.SelectedPackages)+len(bypassModeProtectedPackages))
	for k := range bypassModeProtectedPackages {
		bypass[k] = true
	}
	for _, p := range cfg.SelectedPackages {
		p = strings.TrimSpace(p)
		if p != "" {
			bypass[p] = true
		}
	}

	installed := ListInstalled()
	uidSet := make(map[int]struct{})
	perPkg := make(map[string][]int)
	for _, a := range installed {
		if bypass[a.Package] {
			continue
		}
		isGoogle := a.Package == "com.android.vending" || strings.HasPrefix(a.Package, "com.google.android.")
		if a.System && !isGoogle {
			continue
		}
		var validUIDs []int
		for _, u := range a.UIDs {
			if (u % 100000) >= 10000 {
				validUIDs = append(validUIDs, u)
				uidSet[u] = struct{}{}
			}
		}
		if len(validUIDs) > 0 {
			perPkg[a.Package] = validUIDs
		}
	}
	uids := make([]int, 0, len(uidSet))
	for u := range uidSet {
		uids = append(uids, u)
	}
	sort.Ints(uids)
	return uids, perPkg
}

type AppRouteMatch struct {
	Package string `json:"package"`
	Name    string `json:"name"`
	Action  string `json:"action"` // "proxy" or "direct"
	Reason  string `json:"reason"`
	Mode    string `json:"mode"`
	UIDs    []int  `json:"uids,omitempty"`
	Exempt  bool   `json:"exempt,omitempty"`
}

// FindPackageByQuery matches an installed or configured package by exact package name,
// exact display name, or (when query has no dot/slash) case-insensitive substring of display name.
func FindPackageByQuery(cfg *config.Config, query string) string {
	q := strings.TrimSpace(query)
	if q == "" {
		return ""
	}
	low := strings.ToLower(q)
	installed := ListInstalled()
	for _, a := range installed {
		if strings.ToLower(a.Package) == low {
			return a.Package
		}
	}
	for _, a := range installed {
		if strings.ToLower(a.Name) == low {
			return a.Package
		}
	}
	if !strings.ContainsAny(q, "./:") {
		for _, a := range installed {
			if strings.Contains(strings.ToLower(a.Name), low) {
				return a.Package
			}
		}
	}
	if cfg != nil {
		for _, p := range cfg.SelectedPackages {
			if strings.ToLower(p) == low {
				return p
			}
		}
	}
	for pkg, label := range builtinAppNames {
		if strings.ToLower(pkg) == low || strings.ToLower(label) == low {
			return pkg
		}
	}
	if !strings.ContainsAny(q, "./:") {
		for pkg, label := range builtinAppNames {
			if strings.Contains(strings.ToLower(label), low) {
				return pkg
			}
		}
	}
	return ""
}

// ExplainAppRoute evaluates how a specific package is routed under cfg.
func ExplainAppRoute(cfg *config.Config, pkg string) AppRouteMatch {
	pkg = strings.TrimSpace(pkg)
	res := AppRouteMatch{
		Package: pkg,
		Name:    pkg,
		Action:  "direct",
		Mode:    "selected",
	}
	if cfg != nil && cfg.IsBypassAppMode() {
		res.Mode = "bypass"
	}
	if pkg == "" {
		res.Reason = "未指定应用包名"
		return res
	}
	var found *AppInfo
	for _, a := range ListInstalled() {
		if a.Package == pkg {
			cp := a
			found = &cp
			break
		}
	}
	if found != nil {
		res.Name = found.Name
		res.UIDs = append([]int(nil), found.UIDs...)
	} else if label := builtinAppNames[pkg]; label != "" {
		res.Name = label
	}
	inList := false
	hasGoogleSelected := false
	if cfg != nil {
		for _, p := range cfg.SelectedPackages {
			if p == pkg {
				inList = true
			}
			if p == "com.android.vending" || strings.HasPrefix(p, "com.google.android.") {
				hasGoogleSelected = true
			}
		}
	}
	if cfg == nil || !cfg.Enabled {
		res.Action = "direct"
		res.Reason = "代理总开关未开启，所有应用保持直连"
		return res
	}
	if !cfg.IsBypassAppMode() {
		if inList {
			res.Action = "proxy"
			res.Reason = "命中白名单：已勾选走代理"
			return res
		}
		if pkg == "com.google.android.gsf" && hasGoogleSelected {
			res.Action = "proxy"
			res.Reason = "已选 Google 套件，自动联动代理 Google 服务框架 (GSF)"
			return res
		}
		res.Action = "direct"
		res.Reason = "白名单模式下未勾选，保持本机直连"
		return res
	}
	if bypassModeProtectedPackages[pkg] {
		res.Action = "direct"
		res.Exempt = true
		res.Reason = "Root / WebUI 管理器已自动豁免直连（防死锁）"
		return res
	}
	if inList {
		res.Action = "direct"
		res.Reason = "命中反选绕过名单：已勾选保持本机直连"
		return res
	}
	isGoogle := pkg == "com.android.vending" || strings.HasPrefix(pkg, "com.google.android.")
	if found != nil && found.System && !isGoogle {
		res.Action = "direct"
		res.Exempt = true
		res.Reason = "Android 系统核心应用已自动豁免直连"
		return res
	}
	if found != nil && len(found.UIDs) > 0 {
		hasUserUID := false
		for _, u := range found.UIDs {
			if (u % 100000) >= 10000 {
				hasUserUID = true
				break
			}
		}
		if !hasUserUID {
			res.Action = "direct"
			res.Exempt = true
			res.Reason = "系统低位 UID (<10000) 已自动豁免直连"
			return res
		}
	}
	res.Action = "proxy"
	res.Reason = "反选模式：未在绕过名单中的用户应用自动走代理"
	return res
}

// UIDsSignature produces a deterministic string signature for a UID set so watchdog
// only reloads iptables when the effective proxied UID set actually changes.
func UIDsSignature(uids []int) string {
	if len(uids) == 0 {
		return "none"
	}
	cp := append([]int(nil), uids...)
	sort.Ints(cp)
	var b strings.Builder
	for i, u := range cp {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(u))
	}
	return b.String()
}

var (
	uidLookupMu    sync.Mutex
	uidLookupStamp string
	uidLookupAt    time.Time
	uidLookupMap   map[int]AppInfo
)

// LookupAppsByUID returns a fast cached map from Android UID (including multi-user/dual-app UIDs)
// to AppInfo for connection attribution without running `pm` on every poll.
func LookupAppsByUID() map[int]AppInfo {
	uidLookupMu.Lock()
	defer uidLookupMu.Unlock()

	stamp := AppsStamp()
	now := time.Now()
	if uidLookupMap != nil && (stamp != "" && stamp == uidLookupStamp || now.Sub(uidLookupAt) < 45*time.Second) {
		return uidLookupMap
	}

	m := make(map[int]AppInfo)
	cachedLabels := loadCachedAppLabels()
	if f, err := os.Open("/data/system/packages.list"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 2 {
				continue
			}
			pkg := fields[0]
			uid, err := strconv.Atoi(fields[1])
			if err != nil || uid <= 0 {
				continue
			}
			info := AppInfo{
				Package: pkg,
				Name:    resolveAppName(pkg, cachedLabels),
				UIDs:    []int{uid},
				System:  uid < 10000,
				Icon:    ResolveIconPath(pkg) != "",
			}
			m[uid] = info
			// Also pre-populate common dual-app / work-profile user offsets (10, 999)
			for _, userID := range []int{10, 999} {
				m[userID*100000+uid] = info
			}
		}
		f.Close()
	}
	uidLookupStamp = stamp
	uidLookupAt = now
	uidLookupMap = m
	return m
}

// IsScreenInteractive reports whether the Android device display is awake/interactive.
// Defaults fail-open to true when undetermined so desktop tests or headless devices behave normally.
func IsScreenInteractive() bool {
	if os.PathSeparator != '/' {
		return true
	}
	for _, p := range []string{
		"/sys/class/leds/lcd-backlight/brightness",
		"/sys/class/backlight/panel0-backlight/brightness",
		"/sys/class/backlight/backlight/brightness",
	} {
		if b, err := os.ReadFile(p); err == nil {
			v, perr := strconv.Atoi(strings.TrimSpace(string(b)))
			if perr == nil {
				return v > 0
			}
		}
	}
	out := runCmdShort("dumpsys", "power")
	if out == "" {
		return true
	}
	if strings.Contains(out, "mWakefulness=Asleep") || strings.Contains(out, "mWakefulness=Dozing") ||
		strings.Contains(out, "Display Power: state=OFF") {
		return false
	}
	return true
}

// DefaultRouteSignature reads /proc/net/route directly (zero subprocess overhead)
// to detect Wi-Fi <-> Cellular default gateway changes.
func DefaultRouteSignature() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	var routes []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 3 && fields[1] == "00000000" {
			routes = append(routes, fields[0]+":"+fields[2])
		}
	}
	sort.Strings(routes)
	return strings.Join(routes, ",")
}

// IsUIDFrozen checks Android cgroup v2 freeze state for a given UID.
func IsUIDFrozen(uid int) bool {
	if uid <= 0 {
		return false
	}
	uidDir := fmt.Sprintf("/sys/fs/cgroup/uid_%d", uid)
	entries, err := os.ReadDir(uidDir)
	if err != nil {
		return false
	}
	sawPid := false
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "pid_") {
			continue
		}
		sawPid = true
		b, err := os.ReadFile(filepath.Join(uidDir, e.Name(), "cgroup.freeze"))
		if err != nil || strings.TrimSpace(string(b)) != "1" {
			return false
		}
	}
	return sawPid
}

func listExtraUserIDs() []int {
	out := runCmdShort("pm", "list", "users")
	var ids []int
	for _, line := range strings.Split(out, "\n") {
		idx := strings.Index(line, "UserInfo{")
		if idx < 0 {
			continue
		}
		rest := line[idx+len("UserInfo{"):]
		colon := strings.IndexByte(rest, ':')
		if colon <= 0 {
			continue
		}
		id, err := strconv.Atoi(rest[:colon])
		if err == nil && id > 0 {
			ids = append(ids, id)
		}
	}
	return ids
}

func GetSystemInfo() SystemInfo {
	return SystemInfo{
		Model:   getProp("ro.product.model", "Android"),
		Android: getProp("ro.build.version.release", "—"),
		ABI:     getProp("ro.product.cpu.abi", "arm64-v8a"),
	}
}

func DetectSystemProxy() *SystemProxy {
	raw := strings.TrimSpace(runCmdShort("settings", "get", "global", "http_proxy"))
	if raw == "" || raw == "null" || raw == ":0" {
		return nil
	}
	host, portStr, ok := strings.Cut(raw, ":")
	if !ok {
		return nil
	}
	port, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || port <= 0 || strings.TrimSpace(host) == "" {
		return nil
	}
	return &SystemProxy{
		Host: strings.TrimSpace(host),
		Port: port,
	}
}

func PrivateDNSStatus() (mode string, specifier string) {
	mode = strings.TrimSpace(runCmdShort("settings", "get", "global", "private_dns_mode"))
	specifier = strings.TrimSpace(runCmdShort("settings", "get", "global", "private_dns_specifier"))
	if mode == "null" {
		mode = ""
	}
	if specifier == "null" {
		specifier = ""
	}
	return mode, specifier
}

func getProp(key, fallback string) string {
	v := strings.TrimSpace(runCmdShort("getprop", key))
	if v == "" {
		return fallback
	}
	return v
}

func runCmdShort(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return ""
	}
	return out.String()
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
