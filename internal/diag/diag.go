package diag

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"flowgate/internal/apps"
	"flowgate/internal/config"
	"flowgate/internal/mihomo"
	"flowgate/internal/netrules"
	"flowgate/internal/sub"
)

type FeedbackRequest struct {
	Category string   `json:"category"`
	Package  string   `json:"package"`
	Packages []string `json:"packages"`
	Domain   string   `json:"domain"`
	Note     string   `json:"note"`
}

type FeedbackResult struct {
	Report     string   `json:"report"`
	Filename   string   `json:"filename"`
	SavedPath  string   `json:"saved_path"`
	Size       int      `json:"size"`
	Highlights []string `json:"highlights"`
}

type BackupSubEntry struct {
	config.SubMeta
	Content string `json:"content,omitempty"`
}

type BackupPayload struct {
	Format        string            `json:"format"`
	SchemaVersion int               `json:"schema_version"`
	FormatVersion int               `json:"format_version,omitempty"`
	ExportedAt    string            `json:"exported_at"`
	AppVersion    string            `json:"app_version"`
	Config        *config.Config    `json:"config"`
	Subs          []BackupSubEntry  `json:"subs,omitempty"`
	SubContents   map[string]string `json:"sub_contents,omitempty"`
}

type ExportBackupResult struct {
	Content      string `json:"content"`
	Filename     string `json:"filename"`
	SavedPath    string `json:"saved_path"`
	Size         int    `json:"size"`
	AppCount     int    `json:"app_count"`
	DomainCount  int    `json:"domain_count"`
	IncludesSubs bool   `json:"includes_subs"`
	SubCount     int    `json:"sub_count"`
}

type ImportBackupRequest struct {
	FilePath       string `json:"file_path"`
	Content        string `json:"content"`
	MergeApps      bool   `json:"merge_apps"`
	ImportSettings bool   `json:"import_settings"`
	ImportSubs     bool   `json:"import_subs"`
}

type ImportBackupResult struct {
	MergeMode       bool   `json:"merge_mode"`
	TotalApps       int    `json:"total_apps"`
	InstalledApps   int    `json:"installed_apps"`
	UninstalledApps int    `json:"uninstalled_apps"`
	DomainRules     int    `json:"domain_rules"`
	ImportedSubs    int    `json:"imported_subs"`
	Warning         string `json:"warning,omitempty"`
	Status          any    `json:"status,omitempty"`
}

var (
	urlSecretRe  = regexp.MustCompile(`(?i)([?&](?:token|key|passwd|password|auth|secret|access_token)=)[^&\s"']+`)
	jsonSecretRe = regexp.MustCompile(`(?i)("(?:panel_token|controller_secret|password|secret|token|access_token|authorization)"\s*:\s*")[^"]*(")`)
)

func Redact(s string) string {
	s = urlSecretRe.ReplaceAllString(s, "${1}***")
	s = jsonSecretRe.ReplaceAllString(s, "${1}***${2}")
	return s
}

func BuildFeedback(cfg *config.Config, req FeedbackRequest) *FeedbackResult {
	meta := config.ReadModuleMeta(config.ModuleDir())
	sysInfo := apps.GetSystemInfo()
	pdMode, pdSpec := apps.PrivateDNSStatus()
	hasNat6 := netrules.HasIP6TableNat()
	coreRunning, corePID := mihomo.IsRunning()
	rulesApplied := netrules.IsApplied()

	pkgs := req.Packages
	if len(pkgs) == 0 && req.Package != "" {
		pkgs = []string{req.Package}
	}
	selectedSet := make(map[string]bool, len(cfg.SelectedPackages))
	for _, p := range cfg.SelectedPackages {
		selectedSet[p] = true
	}
	allUIDs, uidMap := apps.ResolveUIDs(cfg.SelectedPackages)
	_, fbUIDMap := apps.ResolveUIDs(pkgs)

	var highlights []string
	if conflicts := DetectConflictModules(); len(conflicts) > 0 {
		highlights = append(highlights, fmt.Sprintf("检测到可能冲突的透明代理模块：%s（请卸载或停用后重启，避免端口冲突）", strings.Join(conflicts, ", ")))
	}
	if !coreRunning && cfg.Enabled {
		highlights = append(highlights, "代理已启用，但 mihomo 内核当前未运行")
	}
	if cfg.Enabled && !rulesApplied {
		highlights = append(highlights, "iptables 分流链 ASH_FLW_NAT 未生效")
	}
	if !hasNat6 {
		highlights = append(highlights, "内核不支持 ip6table_nat，已启用 ASH_FLW_BLOCK6 (icmp6-no-route) 防泄漏模式（无 pref 150 路由冲突）")
	}
	if !cfg.DNSIntercept && pdMode != "hostname" {
		highlights = append(highlights, "未开启 DNS 53 劫持且未配置系统私密 DNS，若路由器污染为 127.0.0.1 可能导致 Google/X 无法加载")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# FlowGate 分流代理 诊断反馈报告 (by %s)\n", meta.Author)
	fmt.Fprintf(&b, "生成时间: %s\n", time.Now().Format(time.RFC3339))
	fmt.Fprintf(&b, "模块版本: v%s (%s)\n", meta.Version, meta.ID)
	fmt.Fprintf(&b, "设备环境: %s · Android %s · %s\n", sysInfo.Model, sysInfo.Android, sysInfo.ABI)
	fmt.Fprintf(&b, "问题分类: %s\n", req.Category)
	if req.Domain != "" {
		fmt.Fprintf(&b, "反馈域名: %s\n", req.Domain)
	}
	if req.Note != "" {
		fmt.Fprintf(&b, "用户备注: %s\n", Redact(req.Note))
	}
	b.WriteString("\n## 运行状态\n")
	fmt.Fprintf(&b, "- 代理启用: %v\n", cfg.Enabled)
	fmt.Fprintf(&b, "- mihomo 运行: %v (PID %d, 内存 %.1f MB, 运行 %s)\n", coreRunning, corePID, mihomo.MemoryMB(corePID), mihomo.Uptime())
	fmt.Fprintf(&b, "- 规则生效: %v | 策略路由 20230: %v\n", rulesApplied, netrules.PolicyRouteHealthy(len(allUIDs) > 0))
	fmt.Fprintf(&b, "- IPv6 开关: %v | 内核 ip6table_nat: %v\n", cfg.IPv6, hasNat6)
	fmt.Fprintf(&b, "- DNS 53 劫持: %v | 内存档位: %s\n", cfg.DNSIntercept, cfg.MemoryProfile)
	fmt.Fprintf(&b, "- 系统私密 DNS: mode=%q specifier=%q\n", pdMode, pdSpec)
	fmt.Fprintf(&b, "- 已选应用数: %d (已解析 %d 个 UID) | 域名分流: %v (%d 条)\n",
		len(cfg.SelectedPackages), len(allUIDs), cfg.DomainProxyEnabled, len(cfg.DomainRules))

	if len(pkgs) > 0 {
		b.WriteString("\n## 反馈应用诊断\n")
		for _, p := range pkgs {
			inList := selectedSet[p]
			uids := fbUIDMap[p]
			if len(uids) == 0 {
				uids = uidMap[p]
			}
			fmt.Fprintf(&b, "- %s | 在代理名单: %v | UIDs: %v\n", p, inList, uids)
			if !inList {
				highlights = append(highlights, fmt.Sprintf("应用 %s 未在已选代理名单中", p))
			}
			if len(uids) == 0 {
				highlights = append(highlights, fmt.Sprintf("应用 %s 未在本机找到已安装 UID", p))
			}
		}
	}

	b.WriteString("\n## 规则快照\n")
	b.WriteString(netrules.DumpRules())

	b.WriteString("## 最近内核日志\n")
	b.WriteString(Redact(ReadLogTail(mihomo.CoreLogPath(), 60)))
	b.WriteString("\n\n## 最近守护进程日志\n")
	b.WriteString(Redact(ReadLogTail(filepath.Join(config.RuntimeDir(), "boot.log"), 50)))
	b.WriteString("\n")

	report := b.String()
	ts := time.Now().Format("20060102-150405")
	filename := fmt.Sprintf("ashflow-feedback-%s.txt", ts)
	savedPath := ""
	dlPath := filepath.Join("/sdcard/Download", filename)
	if err := os.WriteFile(dlPath, []byte(report), 0o644); err == nil {
		savedPath = dlPath
	}

	return &FeedbackResult{
		Report:     report,
		Filename:   filename,
		SavedPath:  savedPath,
		Size:       len(report),
		Highlights: highlights,
	}
}

func ExportBackup(cfg *config.Config, includeSubs bool) (*ExportBackupResult, error) {
	meta := config.ReadModuleMeta(config.ModuleDir())
	copyCfg := *cfg
	// Strip local runtime secrets so backup is safe to share/migrate
	copyCfg.PanelToken = ""
	copyCfg.ControllerSecret = ""
	if !includeSubs {
		copyCfg.Subs = []config.SubMeta{}
		copyCfg.ActiveSubID = ""
	}

	payload := BackupPayload{
		Format:        "ashflow_backup",
		SchemaVersion: 1,
		FormatVersion: 1,
		ExportedAt:    time.Now().Format(time.RFC3339),
		AppVersion:    meta.Version,
		Config:        &copyCfg,
	}
	subCount := 0
	if includeSubs && len(cfg.Subs) > 0 {
		payload.SubContents = make(map[string]string, len(cfg.Subs))
		for _, s := range cfg.Subs {
			if raw, err := os.ReadFile(cfg.ResolveSubPath(s.ID)); err == nil {
				content := string(raw)
				payload.SubContents[s.ID] = content
				payload.Subs = append(payload.Subs, BackupSubEntry{
					SubMeta: s,
					Content: content,
				})
				subCount++
			}
		}
	}

	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}
	content := string(data)
	ts := time.Now().Format("20060102-150405")
	filename := fmt.Sprintf("ashflow-backup-%s.json", ts)
	savedPath := ""
	dlPath := filepath.Join("/sdcard/Download", filename)
	if err := os.WriteFile(dlPath, data, 0o644); err == nil {
		savedPath = dlPath
	}

	return &ExportBackupResult{
		Content:      content,
		Filename:     filename,
		SavedPath:    savedPath,
		Size:         len(data),
		AppCount:     len(cfg.SelectedPackages),
		DomainCount:  len(cfg.DomainRules) + len(cfg.DirectDomainRules) + len(cfg.RejectDomainRules),
		IncludesSubs: includeSubs,
		SubCount:     subCount,
	}, nil
}

func ImportBackup(cfg *config.Config, req ImportBackupRequest) (*ImportBackupResult, error) {
	raw := req.Content
	if req.FilePath != "" {
		b, err := os.ReadFile(req.FilePath)
		if err != nil {
			return nil, fmt.Errorf("读取备份文件失败: %w", err)
		}
		raw = string(b)
	}
	if len(raw) > 32*1024*1024 {
		return nil, fmt.Errorf("备份文件过大（超过 32MB）")
	}
	var payload BackupPayload
	if err := json.Unmarshal([]byte(raw), &payload); err != nil || payload.Config == nil {
		return nil, fmt.Errorf("备份 JSON 格式无效")
	}
	if payload.Format != "" && payload.Format != "ashflow_backup" && !strings.Contains(payload.Format, "backup") {
		return nil, fmt.Errorf("备份格式不受支持: %s", payload.Format)
	}

	src := payload.Config
	// 写盘/改配置前先做基本校验，避免坏备份污染现有配置。
	for _, pkg := range src.SelectedPackages {
		if strings.ContainsAny(pkg, " /\\\t\n") {
			return nil, fmt.Errorf("备份中的应用包名无效: %q", pkg)
		}
	}
	for _, list := range [][]string{src.DomainRules, src.DirectDomainRules, src.RejectDomainRules} {
		for _, d := range list {
			dd := strings.TrimRight(strings.TrimLeft(strings.ToLower(strings.TrimSpace(d)), "+*."), ".")
			if dd != "" && !config.ValidDomain(dd) {
				return nil, fmt.Errorf("备份中的域名规则无效: %q", d)
			}
		}
	}
	validatedSubContents := map[string]string{}
	if req.ImportSubs {
		contents := map[string]string{}
		for k, v := range payload.SubContents {
			contents[k] = v
		}
		var metas []config.SubMeta
		if len(payload.Subs) > 0 {
			for _, e := range payload.Subs {
				metas = append(metas, e.SubMeta)
				if e.Content != "" {
					contents[e.ID] = e.Content
				}
			}
		} else {
			metas = src.Subs
		}
		for _, m := range metas {
			if m.ID == "" || strings.ContainsAny(m.ID, "/\\.") {
				return nil, fmt.Errorf("备份中的订阅 ID 无效: %q", m.ID)
			}
			if m.URL != "" && !strings.HasPrefix(m.URL, "http://") && !strings.HasPrefix(m.URL, "https://") && !sub.IsShareURI(m.URL) {
				return nil, fmt.Errorf("备份中的订阅链接协议无效: %s", m.Name)
			}
			if content, ok := contents[m.ID]; ok && content != "" {
				parsed, err := sub.ParseContent([]byte(content))
				if err != nil || len(parsed.Proxies) == 0 {
					return nil, fmt.Errorf("备份中的订阅「%s」内容无法解析，已拒绝导入", m.Name)
				}
				validatedSubContents[m.ID] = content
			}
		}
	}
	if req.MergeApps {
		cfg.SelectedPackages = append(cfg.SelectedPackages, src.SelectedPackages...)
	} else {
		cfg.SelectedPackages = append([]string{}, src.SelectedPackages...)
	}

	if req.ImportSettings {
		if src.AppRoutingMode != "" {
			cfg.AppRoutingMode = src.AppRoutingMode
		}
		cfg.DomainProxyEnabled = src.DomainProxyEnabled
		if len(src.DomainRules) > 0 {
			cfg.DomainRules = append([]string{}, src.DomainRules...)
		}
		if len(src.DirectDomainRules) > 0 {
			cfg.DirectDomainRules = append([]string{}, src.DirectDomainRules...)
		}
		if len(src.RejectDomainRules) > 0 {
			cfg.RejectDomainRules = append([]string{}, src.RejectDomainRules...)
		}
		cfg.IPv6 = src.IPv6
		cfg.DNSIntercept = src.DNSIntercept
		if src.MemoryProfile != "" {
			cfg.MemoryProfile = src.MemoryProfile
		}
		cfg.UseSystemProxy = src.UseSystemProxy
		cfg.BypassSystemProxy = src.BypassSystemProxy
	}

	importedSubs := 0
	if req.ImportSubs {
		var subList []config.SubMeta
		if len(payload.Subs) > 0 {
			for _, entry := range payload.Subs {
				subList = append(subList, entry.SubMeta)
			}
		} else {
			subList = src.Subs
		}

		existing := make(map[string]int)
		for i, s := range cfg.Subs {
			existing[s.ID] = i
		}
		for _, s := range subList {
			if s.ID == "" {
				continue
			}
			if content, ok := validatedSubContents[s.ID]; ok && content != "" {
				if err := config.WriteFileAtomic(config.SubFilePath(s.ID), []byte(content), 0o600); err != nil {
					return nil, fmt.Errorf("写入订阅「%s」失败: %w", s.Name, err)
				}
			}
			if idx, ok := existing[s.ID]; ok {
				cfg.Subs[idx] = s
			} else {
				existing[s.ID] = len(cfg.Subs)
				cfg.Subs = append(cfg.Subs, s)
			}
			importedSubs++
		}
		if src.ActiveSubID != "" {
			if _, ok := existing[src.ActiveSubID]; ok {
				cfg.ActiveSubID = src.ActiveSubID
			}
		}
	}

	config.Normalize(cfg)
	if err := config.Save(cfg); err != nil {
		return nil, err
	}

	_, uidMap := apps.ResolveUIDs(cfg.SelectedPackages)
	installedCount := 0
	for _, p := range cfg.SelectedPackages {
		if len(uidMap[p]) > 0 {
			installedCount++
		}
	}

	return &ImportBackupResult{
		MergeMode:       req.MergeApps,
		TotalApps:       len(cfg.SelectedPackages),
		InstalledApps:   installedCount,
		UninstalledApps: len(cfg.SelectedPackages) - installedCount,
		DomainRules:     len(cfg.DomainRules) + len(cfg.DirectDomainRules) + len(cfg.RejectDomainRules),
		ImportedSubs:    importedSubs,
	}, nil
}

// ReadLogTail 只读文件尾部（最多约 2MB），不全文件读入。
func ReadLogTail(path string, maxLines int) string {
	if maxLines <= 0 {
		maxLines = 100
	}
	if maxLines > 2000 {
		maxLines = 2000
	}
	f, err := os.Open(path)
	if err != nil {
		return "（暂无日志）"
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return "（暂无日志）"
	}
	const maxBytes = 2 * 1024 * 1024
	start := info.Size() - maxBytes
	partial := false
	if start < 0 {
		start = 0
	} else {
		partial = true
	}
	if _, err := f.Seek(start, 0); err != nil {
		return "（暂无日志）"
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil && len(raw) == 0 {
		return "（暂无日志）"
	}
	text := string(raw)
	if partial {
		if idx := strings.IndexByte(text, '\n'); idx >= 0 {
			text = text[idx+1:]
		}
	}
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.Join(lines, "\n")
}

const MaxLogBytes = 512 * 1024

// TruncateLogFile 日志超过上限时截断，只保留尾部一半。
func TruncateLogFile(path string) {
	info, err := os.Stat(path)
	if err != nil || info.Size() <= MaxLogBytes {
		return
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	keep := int64(MaxLogBytes / 2)
	if _, err := f.Seek(info.Size()-keep, 0); err != nil {
		return
	}
	tail, err := io.ReadAll(io.LimitReader(f, keep))
	if err != nil || len(tail) == 0 {
		return
	}
	if idx := indexByte(tail, '\n'); idx >= 0 {
		tail = tail[idx+1:]
	}
	if _, err := f.Seek(0, 0); err != nil {
		return
	}
	if _, err := f.Write(tail); err != nil {
		return
	}
	if err := f.Truncate(int64(len(tail))); err != nil {
		return
	}
	_ = f.Sync()
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

var conflictModuleKeywords = []string{
	"ksu_proxy",
	"box_for_root",
	"box4magisk",
	"box4ksu",
	"clash",
	"mihomo",
	"sing-box",
	"singbox",
	"surfboard",
	"flowgate",
	"tproxy",
	"v2ray",
	"xray",
}

// DetectConflictModules scans /data/adb/modules for other enabled transparent proxy modules
// that may bind the same ports or conflict with FlowGate's iptables rules.
func DetectConflictModules() []string {
	return detectConflictModulesInDir("/data/adb/modules")
}

func detectConflictModulesInDir(modulesDir string) []string {
	entries, err := os.ReadDir(modulesDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		id := e.Name()
		if id == config.DefaultModuleID {
			continue
		}
		modPath := filepath.Join(modulesDir, id)
		if _, err := os.Stat(filepath.Join(modPath, "disable")); err == nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(modPath, "remove")); err == nil {
			continue
		}
		lowID := strings.ToLower(id)
		propName := ""
		lowProp := ""
		if raw, err := os.ReadFile(filepath.Join(modPath, "module.prop")); err == nil {
			lowProp = strings.ToLower(string(raw))
			for _, line := range strings.Split(string(raw), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "name=") {
					propName = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "name="))
					break
				}
			}
		}
		matched := false
		for _, kw := range conflictModuleKeywords {
			if strings.Contains(lowID, kw) || strings.Contains(lowProp, kw) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if propName != "" && propName != id {
			out = append(out, fmt.Sprintf("%s (%s)", propName, id))
		} else {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// CleanupStaleJobs deletes job_*.json files older than maxAge and trims excess files
// beyond the newest maxKeep entries so runtime/jobs never grows unboundedly.
func CleanupStaleJobs(dir string, maxAge time.Duration, maxKeep int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type jobFile struct {
		path    string
		modTime time.Time
	}
	cutoff := time.Now().Add(-maxAge)
	var kept []jobFile
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "job_") || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		full := filepath.Join(dir, e.Name())
		info, err := e.Info()
		if err != nil {
			continue
		}
		if maxAge > 0 && info.ModTime().Before(cutoff) {
			_ = os.Remove(full)
			continue
		}
		kept = append(kept, jobFile{path: full, modTime: info.ModTime()})
	}
	if maxKeep > 0 && len(kept) > maxKeep {
		sort.Slice(kept, func(i, j int) bool {
			return kept[i].modTime.After(kept[j].modTime)
		})
		for _, old := range kept[maxKeep:] {
			_ = os.Remove(old.path)
		}
	}
}
