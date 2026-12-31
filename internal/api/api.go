package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"flowgate/internal/apps"
	"flowgate/internal/config"
	"flowgate/internal/diag"
	"flowgate/internal/logx"
	"flowgate/internal/mihomo"
	"flowgate/internal/netrules"
	"flowgate/internal/sub"
)

type Envelope struct {
	OK    bool   `json:"ok"`
	Data  any    `json:"data,omitempty"`
	Error string `json:"error,omitempty"`
}

type JobRecord struct {
	ID      string          `json:"id"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload,omitempty"`
	State   string          `json:"state"` // "running", "done", "error"
	Result  any             `json:"result,omitempty"`
	Error   string          `json:"error,omitempty"`
}

type PanelStatus struct {
	Enabled bool     `json:"enabled"`
	Bind    string   `json:"bind"`
	Port    int      `json:"port"`
	Token   string   `json:"token"`
	URLs    []string `json:"urls"`
}

type StatusResponse struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	Version            string            `json:"version"`
	Author             string            `json:"author"`
	MihomoVersion      string            `json:"mihomo_version"`
	Enabled            bool              `json:"enabled"`
	CoreRunning        bool              `json:"core_running"`
	CorePID            int               `json:"core_pid"`
	CoreMemoryMB       float64           `json:"core_memory_mb"`
	CoreUptime         string            `json:"core_uptime"`
	CoreUptimeSec      int64             `json:"core_uptime_sec"`
	Connections        int               `json:"connections"`
	UploadTotal        int64             `json:"upload_total"`
	DownloadTotal      int64             `json:"download_total"`
	DaemonRunning      bool              `json:"daemon_running"`
	RulesApplied       bool              `json:"rules_applied"`
	AppRoutingMode     string            `json:"app_routing_mode"`
	SelectedPackages   []string          `json:"selected_packages"`
	SelectedCount      int               `json:"selected_count"`
	AppliedUIDCount    int               `json:"applied_uid_count"`
	DomainProxyEnabled bool              `json:"domain_proxy_enabled"`
	DomainRules        []string          `json:"domain_rules"`
	DirectDomainRules  []string          `json:"direct_domain_rules"`
	RejectDomainRules  []string          `json:"reject_domain_rules"`
	DomainCount        int               `json:"domain_count"`
	IPv6               bool              `json:"ipv6"`
	DNSIntercept       bool              `json:"dns_intercept"`
	MemoryProfile      string            `json:"memory_profile"`
	UseSystemProxy     bool              `json:"use_system_proxy"`
	BypassSystemProxy  bool              `json:"bypass_system_proxy"`
	ActiveSub             *config.SubMeta   `json:"active_sub"`
	Node                  string            `json:"node"`
	ProxyNodes            []string          `json:"proxy_nodes"`
	FavoriteNodes         []string          `json:"favorite_nodes"`
	SubAutoUpdateDisabled bool              `json:"sub_auto_update_disabled"`
	SubAutoUpdateHours    int               `json:"sub_auto_update_hours"`
	AutoSelectEnabled     bool              `json:"auto_select_enabled"`
	AutoSelectIntervalMin int               `json:"auto_select_interval_min"`
	AutoSelectThresholdMs int               `json:"auto_select_threshold_ms"`
	PinCurrentNode        bool              `json:"pin_current_node"`
	AutoSelect            AutoSelectStatus  `json:"auto_select"`
	Watchdog              WatchdogStatus    `json:"watchdog"`
	SystemProxy           *apps.SystemProxy `json:"system_proxy"`
	SystemInfo         apps.SystemInfo   `json:"system_info"`
	Panel              PanelStatus       `json:"panel"`
	TProxyPort         int               `json:"tproxy_port"`
	MixedPort          int               `json:"mixed_port"`
	ControllerPort     int               `json:"controller_port"`
	ModuleDir          string            `json:"module_dir"`
	DataDir            string            `json:"data_dir"`
	AppsStamp          string            `json:"apps_stamp"`
	Warnings           []string          `json:"warnings"`
	LastError          string            `json:"last_error,omitempty"`
}

func DaemonPIDPath() string     { return filepath.Join(config.RuntimeDir(), "daemon.pid") }
func DaemonVersionPath() string { return filepath.Join(config.RuntimeDir(), "daemon.version") }
func BootLogPath() string       { return filepath.Join(config.RuntimeDir(), "boot.log") }
func LastErrorPath() string     { return filepath.Join(config.RuntimeDir(), "last_error.txt") }

// TruncateRuntimeLogs 截断 boot/core 日志到 512KB 以内，并清理过期临时任务文件。
func TruncateRuntimeLogs() {
	diag.TruncateLogFile(BootLogPath())
	diag.TruncateLogFile(mihomo.CoreLogPath())
	diag.CleanupStaleJobs(config.JobsDir(), 2*time.Hour, 15)
}

func recordLastError(err error) {
	if err == nil {
		_ = os.Remove(LastErrorPath())
		return
	}
	_ = os.WriteFile(LastErrorPath(), []byte(err.Error()), 0o600)
}

func readLastError() string {
	b, err := os.ReadFile(LastErrorPath())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func ReadDaemonPID() int {
	b, err := os.ReadFile(DaemonPIDPath())
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return 0
	}
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
		return 0
	}
	if cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
		s := string(cmdline)
		if !strings.Contains(s, "flowgate") && !strings.Contains(s, "ashflow") && !strings.Contains(s, "ksu-proxy") {
			return 0
		}
	}
	return pid
}

func IsDaemonRunning() bool {
	return ReadDaemonPID() > 0
}

// EnsureLatestDaemon hot-replaces an older background daemon when the module is updated without rebooting.
func EnsureLatestDaemon() {
	pid := ReadDaemonPID()
	if pid <= 0 || pid == os.Getpid() {
		return
	}
	meta := config.ReadModuleMeta(config.ModuleDir())
	verBytes, err := os.ReadFile(DaemonVersionPath())
	if err == nil && strings.TrimSpace(string(verBytes)) == meta.Version {
		return
	}
	// Version mismatch -> restart daemon seamlessly
	if proc, err := os.FindProcess(pid); err == nil {
		_ = proc.Signal(syscall.SIGTERM)
		time.Sleep(250 * time.Millisecond)
	}
	if exe, err := os.Executable(); err == nil {
		diag.TruncateLogFile(BootLogPath())
		logFile, openErr := os.OpenFile(BootLogPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		cmd := exec.Command(exe, "service")
		mihomo.ConfigureDetachedProc(cmd)
		if openErr == nil && logFile != nil {
			cmd.Stdout = logFile
			cmd.Stderr = logFile
		}
		if startErr := cmd.Start(); startErr == nil {
			go func() { _ = cmd.Wait() }()
		}
		if logFile != nil {
			_ = logFile.Close()
		}
	}
}

func BuildStatus(cfg *config.Config) *StatusResponse {
	meta := config.ReadModuleMeta(config.ModuleDir())
	coreRunning, corePID := mihomo.IsRunning()
	daemonRunning := IsDaemonRunning()
	rulesApplied := netrules.IsApplied()
	uids, _ := apps.ResolveTargetUIDs(cfg)
	sysProxy := apps.DetectSystemProxy()
	sysInfo := apps.GetSystemInfo()

	var nodeNow string
	var proxyNodes []string
	var coreUptimeSec int64
	var conns int
	var upTotal, downTotal int64
	if coreRunning {
		coreUptimeSec = mihomo.UptimeSeconds()
		if ts := mihomo.GetTrafficStats(cfg.ControllerSecret); ts != nil {
			conns = ts.Connections
			upTotal = ts.UploadTotal
			downTotal = ts.DownloadTotal
		}
		if nl := mihomo.GetNodeList(cfg.ControllerSecret); nl != nil {
			nodeNow = nl.Now
			if len(nl.Nodes) > 0 {
				proxyNodes = append(proxyNodes, nl.Auto)
				for _, n := range nl.Nodes {
					proxyNodes = append(proxyNodes, n.Name)
				}
			}
		}
	}

	lastErr := readLastError()
	autoSt := LoadAutoSelectState()
	autoSt.Enabled = cfg.AutoSelectEnabled
	autoSt.IntervalMin = cfg.AutoSelectIntervalMin
	autoSt.ThresholdMs = cfg.AutoSelectThresholdMs
	autoSt.Pinned = cfg.PinCurrentNode
	if autoSt.CurrentNode == "" && nodeNow != "" {
		autoSt.CurrentNode = nodeNow
	}
	wdSt := LoadWatchdogState()
	var warnings []string
	if wdSt.Halted && wdSt.Alert != "" {
		warnings = append(warnings, wdSt.Alert)
	}
	if lastErr != "" {
		warnings = append(warnings, "最近一次启用/重载失败: "+lastErr)
	}
	if cfg.Enabled && !coreRunning {
		warnings = append(warnings, "代理已启用，但 mihomo 内核未运行，请点击「重载」或检查内核日志。")
	}
	if cfg.Enabled && coreRunning && !rulesApplied && (len(uids) > 0 || cfg.HasWebDomainRules()) {
		warnings = append(warnings, "内核已运行，但透明代理规则未生效，请点击「重载」重新下发。")
	}
	if cfg.Enabled && !cfg.IsBypassAppMode() && len(cfg.SelectedPackages) == 0 && !cfg.HasWebDomainRules() {
		warnings = append(warnings, "尚未选择任何代理应用或网站域名。")
	}
	if cfg.ActiveSub() == nil && !(cfg.UseSystemProxy && sysProxy != nil) {
		warnings = append(warnings, "尚未导入可用订阅，请在「订阅」页导入机场链接或本地配置。")
	}
	if conflicts := diag.DetectConflictModules(); len(conflicts) > 0 {
		warnings = append(warnings, fmt.Sprintf("检测到可能冲突的透明代理模块：%s，建议停用或卸载冲突模块后重启，以免占用相同端口。", strings.Join(conflicts, "、")))
	}
	if oemWarns := netrules.CheckLiveOEMFirewallWarnings(cfg, uids); len(oemWarns) > 0 {
		warnings = append(warnings, oemWarns...)
	}

	pInfo := cfg.PanelInfo()
	urls := panelURLs(pInfo)
	domTotal := len(cfg.DomainRules) + len(cfg.DirectDomainRules) + len(cfg.RejectDomainRules)
	mode := cfg.AppRoutingMode
	if mode != "bypass" {
		mode = "selected"
	}
	return &StatusResponse{
		ID:                 meta.ID,
		Name:               meta.Name,
		Version:            meta.Version,
		Author:             meta.Author,
		MihomoVersion:      mihomo.Version(),
		Enabled:            cfg.Enabled,
		CoreRunning:        coreRunning,
		CorePID:            corePID,
		CoreMemoryMB:       mihomo.MemoryMB(corePID),
		CoreUptime:         mihomo.Uptime(),
		CoreUptimeSec:      coreUptimeSec,
		Connections:        conns,
		UploadTotal:        upTotal,
		DownloadTotal:      downTotal,
		DaemonRunning:      daemonRunning,
		RulesApplied:       rulesApplied,
		AppRoutingMode:     mode,
		SelectedPackages:   cfg.SelectedPackages,
		SelectedCount:      len(cfg.SelectedPackages),
		AppliedUIDCount:    len(uids),
		DomainProxyEnabled: cfg.DomainProxyEnabled,
		DomainRules:        cfg.DomainRules,
		DirectDomainRules:  cfg.DirectDomainRules,
		RejectDomainRules:  cfg.RejectDomainRules,
		DomainCount:        domTotal,
		IPv6:               cfg.IPv6,
		DNSIntercept:       cfg.DNSIntercept,
		MemoryProfile:      cfg.MemoryProfile,
		UseSystemProxy:     cfg.UseSystemProxy,
		BypassSystemProxy:  cfg.BypassSystemProxy,
		ActiveSub:             cfg.ActiveSub(),
		Node:                  nodeNow,
		ProxyNodes:            proxyNodes,
		FavoriteNodes:         cfg.FavoriteNodes,
		SubAutoUpdateDisabled: cfg.SubAutoUpdateDisabled,
		SubAutoUpdateHours:    cfg.SubAutoUpdateHours,
		AutoSelectEnabled:     cfg.AutoSelectEnabled,
		AutoSelectIntervalMin: cfg.AutoSelectIntervalMin,
		AutoSelectThresholdMs: cfg.AutoSelectThresholdMs,
		PinCurrentNode:        cfg.PinCurrentNode,
		AutoSelect:            autoSt,
		Watchdog:              wdSt,
		SystemProxy:           sysProxy,
		SystemInfo:            sysInfo,
		Panel: PanelStatus{
			Enabled: pInfo.Enabled,
			Bind:    pInfo.Bind,
			Port:    pInfo.Port,
			Token:   pInfo.Token,
			URLs:    urls,
		},
		TProxyPort:     config.TProxyPort,
		MixedPort:      config.MixedPort,
		ControllerPort: config.ControllerPort,
		ModuleDir:      config.ModuleDir(),
		DataDir:        config.DataDir(),
		AppsStamp:      apps.AppsStamp(),
		Warnings:       warnings,
		LastError:      lastErr,
	}
}

func panelURLs(p config.PanelConfig) []string {
	if !p.Enabled {
		return []string{}
	}
	urls := []string{fmt.Sprintf("http://127.0.0.1:%d/?token=%s", p.Port, p.Token)}
	if p.Bind == "0.0.0.0" || p.Bind == "::" {
		if ifaces, err := net.InterfaceAddrs(); err == nil {
			for _, a := range ifaces {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP.IsLoopback() {
					continue
				}
				if v4 := ipNet.IP.To4(); v4 != nil {
					urls = append(urls, fmt.Sprintf("http://%s:%d/?token=%s", v4.String(), p.Port, p.Token))
				}
			}
		}
	}
	return urls
}

// ApplyRuntime reconciles mihomo + iptables to match cfg.Enabled.
// 失败时撤除分流规则兜底直连（fail-open），并把错误落盘供状态页展示。
func ApplyRuntime(cfg *config.Config) error {
	err := applyRuntime(cfg)
	recordLastError(err)
	SyncModulePropDescription(cfg, true)
	return err
}

func applyRuntime(cfg *config.Config) error {
	if !cfg.Enabled {
		netrules.Clear()
		_ = mihomo.Stop()
		return nil
	}
	// Clear existing rules before restarting mihomo so netd DNS (53 -> 1053) is never
	// blackholed during the brief core restart window.
	netrules.Clear()
	sysProxy := apps.DetectSystemProxy()
	if err := mihomo.Start(cfg, sysProxy); err != nil {
		netrules.Clear()
		return err
	}
	uids, _ := apps.ResolveTargetUIDs(cfg)
	if err := netrules.Apply(cfg, uids, sysProxy); err != nil {
		netrules.Clear()
		return err
	}
	return nil
}

func withLockedConfig(fn func(*config.Config) (any, error)) (any, error) {
	var out any
	err := config.WithLock(func() error {
		cfg, loadErr := config.Load()
		if loadErr != nil {
			return loadErr
		}
		res, fnErr := fn(cfg)
		out = res
		return fnErr
	})
	return out, err
}

// Dispatch handles any of the 28 WebUI / CLI API actions.
func Dispatch(action string, rawPayload []byte) (any, error) {
	if len(rawPayload) == 0 {
		rawPayload = []byte("{}")
	}
	if os.PathSeparator == '/' && action != "sub_job_status" {
		EnsureLatestDaemon()
	}

	switch action {
	case "status":
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		return BuildStatus(cfg), nil

	case "traffic":
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		coreRunning, corePID := mihomo.IsRunning()
		var memMB float64
		var uptime string
		var uptimeSec int64
		var conns int
		var upTotal, downTotal int64
		if coreRunning {
			memMB = mihomo.MemoryMB(corePID)
			uptime = mihomo.Uptime()
			uptimeSec = mihomo.UptimeSeconds()
			if ts := mihomo.GetTrafficStats(cfg.ControllerSecret); ts != nil {
				conns = ts.Connections
				upTotal = ts.UploadTotal
				downTotal = ts.DownloadTotal
			}
		}
		return map[string]any{
			"core_running":    coreRunning,
			"core_pid":        corePID,
			"core_memory_mb":  memMB,
			"core_uptime":     uptime,
			"core_uptime_sec": uptimeSec,
			"connections":     conns,
			"upload_total":    upTotal,
			"download_total":  downTotal,
			"ts_ms":           time.Now().UnixMilli(),
		}, nil

	case "enable":
		return withLockedConfig(func(cfg *config.Config) (any, error) {
			ResetWatchdogState()
			cfg.Enabled = true
			if err := config.Save(cfg); err != nil {
				return nil, err
			}
			if err := ApplyRuntime(cfg); err != nil {
				// 拒绝启用：回滚开关，规则已被 ApplyRuntime 撤除。
				cfg.Enabled = false
				_ = config.Save(cfg)
				return nil, err
			}
			logx.Info("api", "代理已启用")
			return BuildStatus(cfg), nil
		})

	case "disable":
		return withLockedConfig(func(cfg *config.Config) (any, error) {
			ResetWatchdogState()
			cfg.Enabled = false
			if err := config.Save(cfg); err != nil {
				return nil, err
			}
			if err := ApplyRuntime(cfg); err != nil {
				logx.Warn("api", "停用清理时出现异常", "err", err.Error())
			}
			logx.Info("api", "代理已停用并清除分流规则")
			return BuildStatus(cfg), nil
		})

	case "reload", "restart":
		return withLockedConfig(func(cfg *config.Config) (any, error) {
			ResetWatchdogState()
			if err := ApplyRuntime(cfg); err != nil {
				logx.Error("api", "服务重启/重载失败", "action", action, "err", err.Error())
				return nil, err
			}
			logx.Info("api", "服务已重载/重启", "action", action)
			return BuildStatus(cfg), nil
		})

	case "rules":
		var req struct {
			Packages       []string `json:"packages"`
			AppRoutingMode *string  `json:"app_routing_mode"`
		}
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		return withLockedConfig(func(cfg *config.Config) (any, error) {
			if req.Packages != nil {
				cfg.SelectedPackages = req.Packages
			}
			if req.AppRoutingMode != nil {
				cfg.AppRoutingMode = *req.AppRoutingMode
			}
			if err := config.Save(cfg); err != nil {
				return nil, err
			}
			if cfg.Enabled {
				domActive := cfg.HasWebDomainRules()
				running, _ := mihomo.IsRunning()
				if !running || !mihomo.PortsHealthy(domActive) {
					// 内核死了先尝试拉起（含新名单规则），拉不起来不下规则并报错。
					if err := ApplyRuntime(cfg); err != nil {
						return nil, fmt.Errorf("内核未运行且拉起失败，未下发规则: %w", err)
					}
				} else {
					uids, _ := apps.ResolveTargetUIDs(cfg)
					sysProxy := apps.DetectSystemProxy()
					if err := netrules.Apply(cfg, uids, sysProxy); err != nil {
						netrules.Clear()
						recordLastError(err)
						return nil, err
					}
					recordLastError(nil)
					ResetWatchdogState()
				}
			}
			SyncModulePropDescription(cfg, true)
			return BuildStatus(cfg), nil
		})

	case "domain_rules":
		var req struct {
			DomainProxyEnabled *bool     `json:"domain_proxy_enabled"`
			DomainRules        *[]string `json:"domain_rules"`
			DirectDomainRules  *[]string `json:"direct_domain_rules"`
			RejectDomainRules  *[]string `json:"reject_domain_rules"`
		}
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		return withLockedConfig(func(cfg *config.Config) (any, error) {
			if req.DomainProxyEnabled != nil {
				cfg.DomainProxyEnabled = *req.DomainProxyEnabled
			}
			if req.DomainRules != nil {
				cfg.DomainRules = *req.DomainRules
			}
			if req.DirectDomainRules != nil {
				cfg.DirectDomainRules = *req.DirectDomainRules
			}
			if req.RejectDomainRules != nil {
				cfg.RejectDomainRules = *req.RejectDomainRules
			}
			if err := config.Save(cfg); err != nil {
				return nil, err
			}
			if cfg.Enabled {
				if err := ApplyRuntime(cfg); err != nil {
					return nil, err
				}
			} else {
				SyncModulePropDescription(cfg, true)
			}
			return BuildStatus(cfg), nil
		})

	case "domain_rule_quick":
		var req struct {
			Domain string `json:"domain"`
			Target string `json:"target"` // "proxy", "direct", "reject"
		}
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		d := strings.ToLower(strings.TrimSpace(req.Domain))
		d = strings.TrimLeft(d, "+*.")
		d = strings.TrimRight(d, ".")
		if !config.ValidDomain(d) {
			return nil, errors.New("域名格式无效")
		}
		target := strings.ToLower(strings.TrimSpace(req.Target))
		if target != "proxy" && target != "direct" && target != "reject" {
			return nil, errors.New("规则动作必须为 proxy / direct / reject")
		}
		return withLockedConfig(func(cfg *config.Config) (any, error) {
			strip := func(list []string) []string {
				out := make([]string, 0, len(list))
				for _, item := range list {
					if !strings.EqualFold(item, d) {
						out = append(out, item)
					}
				}
				return out
			}
			cfg.DomainRules = strip(cfg.DomainRules)
			cfg.DirectDomainRules = strip(cfg.DirectDomainRules)
			cfg.RejectDomainRules = strip(cfg.RejectDomainRules)
			switch target {
			case "direct":
				cfg.DirectDomainRules = append(cfg.DirectDomainRules, d)
			case "reject":
				cfg.RejectDomainRules = append(cfg.RejectDomainRules, d)
			default:
				cfg.DomainRules = append(cfg.DomainRules, d)
			}
			cfg.DomainProxyEnabled = true
			if err := config.Save(cfg); err != nil {
				return nil, err
			}
			if cfg.Enabled {
				if err := ApplyRuntime(cfg); err != nil {
					return nil, err
				}
			} else {
				SyncModulePropDescription(cfg, true)
			}
			return BuildStatus(cfg), nil
		})

	case "config_set":
		var req struct {
			IPv6                  *bool   `json:"ipv6"`
			DNSIntercept          *bool   `json:"dns_intercept"`
			MemoryProfile         *string `json:"memory_profile"`
			UseSystemProxy        *bool   `json:"use_system_proxy"`
			BypassSystemProxy     *bool   `json:"bypass_system_proxy"`
			SubAutoUpdateDisabled *bool   `json:"sub_auto_update_disabled"`
			SubAutoUpdateHours    *int    `json:"sub_auto_update_hours"`
			AutoSelectEnabled     *bool   `json:"auto_select_enabled"`
			AutoSelectIntervalMin *int    `json:"auto_select_interval_min"`
			AutoSelectThresholdMs *int    `json:"auto_select_threshold_ms"`
			PinCurrentNode        *bool   `json:"pin_current_node"`
		}
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		return withLockedConfig(func(cfg *config.Config) (any, error) {
			needRuntimeReload := false
			if req.IPv6 != nil && *req.IPv6 != cfg.IPv6 {
				cfg.IPv6 = *req.IPv6
				needRuntimeReload = true
			}
			if req.DNSIntercept != nil && *req.DNSIntercept != cfg.DNSIntercept {
				cfg.DNSIntercept = *req.DNSIntercept
				needRuntimeReload = true
			}
			if req.MemoryProfile != nil && *req.MemoryProfile != cfg.MemoryProfile {
				cfg.MemoryProfile = *req.MemoryProfile
				needRuntimeReload = true
			}
			if req.UseSystemProxy != nil && *req.UseSystemProxy != cfg.UseSystemProxy {
				cfg.UseSystemProxy = *req.UseSystemProxy
				needRuntimeReload = true
			}
			if req.BypassSystemProxy != nil && *req.BypassSystemProxy != cfg.BypassSystemProxy {
				cfg.BypassSystemProxy = *req.BypassSystemProxy
				needRuntimeReload = true
			}
			if req.SubAutoUpdateDisabled != nil {
				cfg.SubAutoUpdateDisabled = *req.SubAutoUpdateDisabled
			}
			if req.SubAutoUpdateHours != nil {
				cfg.SubAutoUpdateHours = *req.SubAutoUpdateHours
			}
			if req.AutoSelectEnabled != nil {
				cfg.AutoSelectEnabled = *req.AutoSelectEnabled
			}
			if req.AutoSelectIntervalMin != nil {
				cfg.AutoSelectIntervalMin = *req.AutoSelectIntervalMin
			}
			if req.AutoSelectThresholdMs != nil {
				cfg.AutoSelectThresholdMs = *req.AutoSelectThresholdMs
			}
			if req.PinCurrentNode != nil {
				cfg.PinCurrentNode = *req.PinCurrentNode
				st := LoadAutoSelectState()
				st.Pinned = cfg.PinCurrentNode
				if cfg.PinCurrentNode {
					st.ConsecutiveBad = 0
				}
				SaveAutoSelectState(st)
			}
			if err := config.Save(cfg); err != nil {
				return nil, err
			}
			if cfg.Enabled && needRuntimeReload {
				ResetWatchdogState()
				if err := ApplyRuntime(cfg); err != nil {
					return nil, err
				}
			}
			return BuildStatus(cfg), nil
		})

	case "auto_select_dismiss":
		return DismissAutoSelectNotice(), nil

	case "apps":
		list := apps.ListInstalled()
		return map[string]any{
			"apps":          list,
			"apps_stamp":    apps.AppsStamp(),
			"meta_building": false,
		}, nil

	case "subs":
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		out := make([]config.SubMeta, 0, len(cfg.Subs))
		for _, s := range cfg.Subs {
			s.Active = (s.ID == cfg.ActiveSubID)
			out = append(out, s)
		}
		return map[string]any{"subs": out}, nil

	case "sub_local_files":
		return map[string]any{"files": sub.ScanLocalFiles(false)}, nil

	case "sub_probe":
		var req struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		return handleSubProbe(req.URL)

	case "sub_import", "import":
		var req struct {
			URL      string `json:"url"`
			FilePath string `json:"file_path"`
			Content  string `json:"content"`
			Name     string `json:"name"`
		}
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		// Fetch/parse outside the global lock so slow network fetches don't block UI status polling!
		return handleSubImport(req.URL, req.FilePath, req.Content, req.Name)

	case "sub_select":
		var req struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		return withLockedConfig(func(cfg *config.Config) (any, error) {
			found := false
			for _, s := range cfg.Subs {
				if s.ID == req.ID {
					found = true
					break
				}
			}
			if !found {
				return nil, errors.New("订阅不存在")
			}
			cfg.ActiveSubID = req.ID
			if err := config.Save(cfg); err != nil {
				return nil, err
			}
			mihomo.ResetDelayCache(mihomo.SubScopeFromConfig(cfg))
			if cfg.Enabled {
				if err := ApplyRuntime(cfg); err != nil {
					return nil, err
				}
			}
			return BuildStatus(cfg), nil
		})

	case "sub_update":
		var req struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			URL  string `json:"url"`
		}
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		return handleSubUpdate(req.ID, req.Name, req.URL)

	case "sub_refresh":
		var req struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		return handleSubRefresh(req.ID)

	case "sub_update_all":
		return handleSubUpdateAll()

	case "sub_delete":
		var req struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		return withLockedConfig(func(cfg *config.Config) (any, error) {
			next := make([]config.SubMeta, 0, len(cfg.Subs))
			for _, s := range cfg.Subs {
				if s.ID == req.ID {
					_ = os.Remove(cfg.ResolveSubPath(s.ID))
					continue
				}
				next = append(next, s)
			}
			cfg.Subs = next
			wasActive := cfg.ActiveSubID == req.ID
			if wasActive {
				if len(next) > 0 {
					cfg.ActiveSubID = next[0].ID
				} else {
					cfg.ActiveSubID = ""
				}
			}
			if err := config.Save(cfg); err != nil {
				return nil, err
			}
			if wasActive || len(next) == 0 {
				mihomo.ResetDelayCache(mihomo.SubScopeFromConfig(cfg))
			}
			if cfg.Enabled {
				ResetWatchdogState()
				if err := ApplyRuntime(cfg); err != nil {
					logx.Warn("api", "删除订阅后重载失败（已 fail-open 撤除规则）", "err", err.Error())
				}
			}
			return BuildStatus(cfg), nil
		})

	case "node_list":
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		return mihomo.GetNodeList(cfg.ControllerSecret), nil

	case "node_test":
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		var req struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(rawPayload, &req)
		name := strings.TrimSpace(req.Name)
		if name == "" {
			if nl := mihomo.GetNodeList(cfg.ControllerSecret); nl != nil {
				name = nl.Now
			}
		}
		if name == "" {
			return nil, errors.New("当前没有可测试的节点")
		}
		delay, cached, testedAt, testErr := mihomo.TestSingleNodeWithCache(cfg.ControllerSecret, name)
		lossPct, lossStale := mihomo.GetCachedNodeLoss(name)
		res := map[string]any{
			"name":         name,
			"delay":        delay,
			"cached_delay": cached,
			"tested_at":    testedAt,
			"loss_pct":     lossPct,
			"loss_stale":   lossStale,
		}
		if testErr != nil {
			res["stale"] = true
			res["error"] = testErr.Error()
		}
		return res, nil

	case "node_test_all":
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		return mihomo.TestAllNodes(cfg.ControllerSecret, nil)

	case "node_select":
		var req struct {
			Node string `json:"node"`
		}
		if err := json.Unmarshal(rawPayload, &req); err != nil || strings.TrimSpace(req.Node) == "" {
			return nil, errors.New("节点名称不能为空")
		}
		return withLockedConfig(func(cfg *config.Config) (any, error) {
			if err := mihomo.SelectProxy(cfg.ControllerSecret, mihomo.GroupMain, req.Node); err != nil {
				return nil, err
			}
			cfg.SelectedNode = req.Node
			if err := config.Save(cfg); err != nil {
				return nil, err
			}
			ClearAutoSelectNotice(req.Node)
			SyncModulePropDescription(cfg, true)
			return BuildStatus(cfg), nil
		})

	case "node_favorite":
		var req struct {
			Node     string `json:"node"`
			Favorite *bool  `json:"favorite"`
		}
		if err := json.Unmarshal(rawPayload, &req); err != nil || strings.TrimSpace(req.Node) == "" {
			return nil, errors.New("节点名称不能为空")
		}
		target := strings.TrimSpace(req.Node)
		return withLockedConfig(func(cfg *config.Config) (any, error) {
			idx := -1
			for i, n := range cfg.FavoriteNodes {
				if n == target {
					idx = i
					break
				}
			}
			wantFav := idx < 0
			if req.Favorite != nil {
				wantFav = *req.Favorite
			}
			if wantFav && idx < 0 {
				cfg.FavoriteNodes = append(cfg.FavoriteNodes, target)
			} else if !wantFav && idx >= 0 {
				cfg.FavoriteNodes = append(cfg.FavoriteNodes[:idx], cfg.FavoriteNodes[idx+1:]...)
			}
			if err := config.Save(cfg); err != nil {
				return nil, err
			}
			return map[string]any{
				"node":           target,
				"favorite":       wantFav,
				"favorite_nodes": cfg.FavoriteNodes,
			}, nil
		})

	case "net_check":
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		coreRunning, _ := mihomo.IsRunning()
		nodeNow := ""
		if coreRunning {
			if nl := mihomo.GetNodeList(cfg.ControllerSecret); nl != nil {
				nodeNow = nl.Now
			}
		}
		return diag.RunNetCheck(config.MixedPort, coreRunning, nodeNow), nil

	case "route_test":
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		var req struct {
			Query  string `json:"query"`
			Domain string `json:"domain"`
			Pkg    string `json:"pkg"`
		}
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		out := map[string]any{}
		if q := strings.TrimSpace(req.Query); q != "" && strings.TrimSpace(req.Domain) == "" && strings.TrimSpace(req.Pkg) == "" {
			if matchedPkg := apps.FindPackageByQuery(cfg, q); matchedPkg != "" {
				out["app"] = apps.ExplainAppRoute(cfg, matchedPkg)
			} else {
				out["domain"] = mihomo.ExplainDomainRoute(cfg, q)
			}
		} else {
			if strings.TrimSpace(req.Domain) != "" {
				out["domain"] = mihomo.ExplainDomainRoute(cfg, req.Domain)
			}
			if strings.TrimSpace(req.Pkg) != "" {
				out["app"] = apps.ExplainAppRoute(cfg, req.Pkg)
			}
		}
		if len(out) == 0 {
			return nil, errors.New("请输入要测试的域名或选择应用")
		}
		return out, nil

	case "connections":
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		return mihomo.GetConnections(cfg.ControllerSecret), nil

	case "connection_close":
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		var req struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(rawPayload, &req)
		if err := mihomo.CloseConnection(cfg.ControllerSecret, req.ID); err != nil {
			return nil, err
		}
		return map[string]any{"closed": true}, nil

	case "logs":
		var req struct {
			Source string `json:"source"`
			Lines  int    `json:"lines"`
		}
		_ = json.Unmarshal(rawPayload, &req)
		if req.Lines <= 0 {
			req.Lines = 120
		}
		if req.Lines > 2000 {
			req.Lines = 2000
		}
		src := req.Source
		var text string
		switch src {
		case "daemon":
			text = diag.Redact(diag.ReadLogTail(BootLogPath(), req.Lines))
		case "rules":
			text = netrules.DumpRules()
		default:
			src = "core"
			text = diag.Redact(diag.ReadLogTail(mihomo.CoreLogPath(), req.Lines))
		}
		entries := logx.ParseLines(text, src)
		lineList := make([]string, 0, len(entries))
		for _, e := range entries {
			lineList = append(lineList, e.Raw)
		}
		return map[string]any{
			"source":  src,
			"text":    text,
			"lines":   lineList,
			"entries": entries,
		}, nil

	case "sysproxy_refresh":
		return map[string]any{"system_proxy": apps.DetectSystemProxy()}, nil

	case "token_reset":
		return withLockedConfig(func(cfg *config.Config) (any, error) {
			cfg.PanelToken = config.RandomHex(16)
			if err := config.Save(cfg); err != nil {
				return nil, err
			}
			return map[string]any{"token": cfg.PanelToken}, nil
		})

	case "feedback_export":
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		var req diag.FeedbackRequest
		_ = json.Unmarshal(rawPayload, &req)
		return diag.BuildFeedback(cfg, req), nil

	case "config_backup_files":
		return map[string]any{"files": sub.ScanLocalFiles(true)}, nil

	case "config_export":
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		var req struct {
			IncludeSubs bool `json:"include_subs"`
		}
		_ = json.Unmarshal(rawPayload, &req)
		return diag.ExportBackup(cfg, req.IncludeSubs)

	case "config_import":
		var req diag.ImportBackupRequest
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		return withLockedConfig(func(cfg *config.Config) (any, error) {
			res, err := diag.ImportBackup(cfg, req)
			if err != nil {
				return nil, err
			}
			if cfg.Enabled {
				if err := ApplyRuntime(cfg); err != nil {
					res.Warning = err.Error()
				}
			}
			res.Status = BuildStatus(cfg)
			return res, nil
		})

	case "sub_job_start":
		return StartAsyncJob(rawPayload)

	case "sub_job_status":
		var req struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawPayload, &req); err != nil || strings.TrimSpace(req.ID) == "" {
			return nil, errors.New("任务 ID 无效")
		}
		return ReadJobStatus(req.ID)

	case "open_qr_scanner":
		return handleOpenQRScanner(rawPayload)

	default:
		return nil, fmt.Errorf("未知操作: %s", action)
	}
}

func handleSubProbe(rawURL string) (map[string]any, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, errors.New("请输入订阅链接")
	}
	if sub.IsShareURI(rawURL) {
		parsed, err := sub.ParseContent([]byte(rawURL))
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"format":   parsed.Format,
			"count":    len(parsed.Proxies),
			"route":    "本地解析",
			"size":     len(rawURL),
			"warnings": parsed.Warnings,
		}, nil
	}
	running, _ := mihomo.IsRunning()
	proxyPort := 0
	if running {
		proxyPort = config.MixedPort
	}
	fetched, err := sub.FetchURL(rawURL, proxyPort)
	if err != nil {
		return nil, err
	}
	parsed, err := sub.ParseContent(fetched.Content)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"format":       parsed.Format,
		"count":        len(parsed.Proxies),
		"route":        fetched.Route,
		"status":       fetched.StatusCode,
		"content_type": fetched.ContentType,
		"size":         len(fetched.Content),
		"warnings":     parsed.Warnings,
	}, nil
}

func handleSubImport(rawURL, filePath, content, name string) (map[string]any, error) {
	var raw []byte
	var route, finalURL, userInfo, sourceFile string
	storedURL := ""

	switch {
	case strings.TrimSpace(filePath) != "":
		b, err := os.ReadFile(filePath)
		if err != nil {
			return nil, fmt.Errorf("读取本地文件失败: %w", err)
		}
		raw = b
		sourceFile = filePath
		route = "本地文件"
		if name == "" {
			base := filepath.Base(filePath)
			name = strings.TrimSuffix(base, filepath.Ext(base))
		}
	case strings.TrimSpace(content) != "":
		raw = []byte(content)
		route = "手动粘贴"
		if name == "" {
			name = "手动配置 " + time.Now().Format("01-02 15:04")
		}
	case strings.TrimSpace(rawURL) != "":
		rawURL = strings.TrimSpace(rawURL)
		if sub.IsShareURI(rawURL) {
			raw = []byte(rawURL)
			route = "分享链接"
			if name == "" {
				name = "节点分享 " + time.Now().Format("01-02 15:04")
			}
		} else {
			running, _ := mihomo.IsRunning()
			proxyPort := 0
			if running {
				proxyPort = config.MixedPort
			}
			fetched, err := sub.FetchURL(rawURL, proxyPort)
			if err != nil {
				return nil, err
			}
			raw = fetched.Content
			route = fetched.Route
			finalURL = fetched.FinalURL
			userInfo = fetched.UserInfo
			resolvedURL, deepName := sub.ResolveDeepLinkWithName(rawURL)
			storedURL = resolvedURL
			if name == "" {
				if fetched.SuggestedName != "" {
					name = fetched.SuggestedName
				} else if deepName != "" {
					name = deepName
				} else {
					name = "机场订阅 " + time.Now().Format("01-02 15:04")
				}
			}
		}
	default:
		return nil, errors.New("请提供订阅链接、本地文件或配置内容")
	}

	parsed, err := sub.ParseContent(raw)
	if err != nil {
		return nil, err
	}

	res, err := withLockedConfig(func(cfg *config.Config) (any, error) {
		id := "sub_" + config.RandomHex(6)
		filename := id + ".yaml"
		subPath := filepath.Join(config.SubsDir(), filename)
		if err := sub.SaveNormalizedProxies(subPath, parsed.Proxies); err != nil {
			return nil, err
		}
		meta := config.SubMeta{
			ID:         id,
			Name:       strings.TrimSpace(name),
			Filename:   filename,
			URL:        storedURL,
			SourceFile: sourceFile,
			Format:     parsed.Format,
			Count:      len(parsed.Proxies),
			UpdatedAt:  time.Now().Format(time.RFC3339),
			UserInfo:   userInfo,
			Active:     true,
		}
		cfg.Subs = append(cfg.Subs, meta)
		cfg.ActiveSubID = id
		if err := config.Save(cfg); err != nil {
			_ = os.Remove(subPath)
			return nil, err
		}
		mihomo.ResetDelayCache(mihomo.SubScopeFromConfig(cfg))
		var applyErrMsg string
		if cfg.Enabled {
			if applyErr := ApplyRuntime(cfg); applyErr != nil {
				applyErrMsg = applyErr.Error()
				meta.LastError = "内核重载失败: " + applyErrMsg
				meta.LastErrorAt = time.Now().Format(time.RFC3339)
				cfg.Subs[len(cfg.Subs)-1] = meta
				_ = config.Save(cfg)
			}
		}
		out := map[string]any{
			"sub":       meta,
			"route":     route,
			"final_url": finalURL,
			"warnings":  parsed.Warnings,
		}
		if applyErrMsg != "" {
			out["apply_error"] = applyErrMsg
		}
		return out, nil
	})
	if err != nil {
		return nil, err
	}
	return res.(map[string]any), nil
}

// RefreshSubByID 供 daemon 每日自动更新复用手动刷新逻辑（下载在锁外，落盘/重载在锁内）。
func RefreshSubByID(id string) error {
	_, err := handleSubRefresh(id)
	return err
}

func recordSubError(id string, subErr error) {
	if id == "" || subErr == nil {
		return
	}
	_, _ = withLockedConfig(func(cfg *config.Config) (any, error) {
		for i, s := range cfg.Subs {
			if s.ID == id {
				cfg.Subs[i].LastError = subErr.Error()
				cfg.Subs[i].LastErrorAt = time.Now().Format(time.RFC3339)
				return nil, config.Save(cfg)
			}
		}
		return nil, nil
	})
}

func handleSubRefresh(id string) (map[string]any, error) {
	cfgSnap, err := config.Load()
	if err != nil {
		return nil, err
	}
	var targetURL string
	found := false
	for _, s := range cfgSnap.Subs {
		if s.ID == id {
			targetURL = s.URL
			found = true
			break
		}
	}
	if !found {
		return nil, errors.New("订阅不存在")
	}
	if targetURL == "" {
		return nil, errors.New("该订阅没有远程链接，无法在线更新")
	}

	running, _ := mihomo.IsRunning()
	proxyPort := 0
	if running {
		proxyPort = config.MixedPort
	}
	fetched, err := sub.FetchURL(targetURL, proxyPort)
	if err != nil {
		recordSubError(id, err)
		return nil, err
	}
	parsed, err := sub.ParseContent(fetched.Content)
	if err != nil {
		recordSubError(id, err)
		return nil, err
	}

	res, err := withLockedConfig(func(cfg *config.Config) (any, error) {
		idx := -1
		for i, s := range cfg.Subs {
			if s.ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, errors.New("订阅已被删除")
		}
		target := cfg.Subs[idx]
		dstPath := cfg.ResolveSubPath(target.ID)
		if err := sub.SaveNormalizedProxies(dstPath, parsed.Proxies); err != nil {
			target.LastError = err.Error()
			target.LastErrorAt = time.Now().Format(time.RFC3339)
			cfg.Subs[idx] = target
			_ = config.Save(cfg)
			return nil, err
		}
		target.Format = parsed.Format
		target.Count = len(parsed.Proxies)
		target.UpdatedAt = time.Now().Format(time.RFC3339)
		target.LastError = ""
		target.LastErrorAt = ""
		if fetched.UserInfo != "" {
			target.UserInfo = fetched.UserInfo
		}
		cfg.Subs[idx] = target
		if err := config.Save(cfg); err != nil {
			return nil, err
		}
		if cfg.ActiveSubID == target.ID {
			mihomo.ResetDelayCache(mihomo.SubScopeFromConfig(cfg))
		}
		if cfg.Enabled && cfg.ActiveSubID == target.ID {
			if err := ApplyRuntime(cfg); err != nil {
				target.LastError = "节点已更新，但内核重载失败: " + err.Error()
				target.LastErrorAt = time.Now().Format(time.RFC3339)
				cfg.Subs[idx] = target
				_ = config.Save(cfg)
				return nil, errors.New(target.LastError)
			}
		}
		return map[string]any{
			"sub":      target,
			"route":    fetched.Route,
			"warnings": parsed.Warnings,
		}, nil
	})
	if err != nil {
		return nil, err
	}
	return res.(map[string]any), nil
}

func handleSubUpdateAll() (map[string]any, error) {
	cfgSnap, err := config.Load()
	if err != nil {
		return nil, err
	}
	type subUpdateResult struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		OK    bool   `json:"ok"`
		Count int    `json:"count,omitempty"`
		Error string `json:"error,omitempty"`
	}
	var targets []config.SubMeta
	for _, s := range cfgSnap.Subs {
		if strings.TrimSpace(s.URL) != "" {
			targets = append(targets, s)
		}
	}
	if len(targets) == 0 {
		return map[string]any{
			"total":   0,
			"updated": 0,
			"failed":  0,
			"results": []subUpdateResult{},
		}, nil
	}

	running, _ := mihomo.IsRunning()
	proxyPort := 0
	if running {
		proxyPort = config.MixedPort
	}

	results := make([]subUpdateResult, 0, len(targets))
	updatedCount := 0
	failedCount := 0
	activeUpdated := false

	for _, s := range targets {
		fetched, ferr := sub.FetchURL(s.URL, proxyPort)
		if ferr != nil {
			recordSubError(s.ID, ferr)
			failedCount++
			results = append(results, subUpdateResult{ID: s.ID, Name: s.Name, OK: false, Error: ferr.Error()})
			continue
		}
		parsed, perr := sub.ParseContent(fetched.Content)
		if perr != nil {
			recordSubError(s.ID, perr)
			failedCount++
			results = append(results, subUpdateResult{ID: s.ID, Name: s.Name, OK: false, Error: perr.Error()})
			continue
		}
		_, saveErr := withLockedConfig(func(cfg *config.Config) (any, error) {
			idx := -1
			for i, cur := range cfg.Subs {
				if cur.ID == s.ID {
					idx = i
					break
				}
			}
			if idx < 0 {
				return nil, nil
			}
			target := cfg.Subs[idx]
			dstPath := cfg.ResolveSubPath(target.ID)
			if err := sub.SaveNormalizedProxies(dstPath, parsed.Proxies); err != nil {
				target.LastError = err.Error()
				target.LastErrorAt = time.Now().Format(time.RFC3339)
				cfg.Subs[idx] = target
				_ = config.Save(cfg)
				return nil, err
			}
			target.Format = parsed.Format
			target.Count = len(parsed.Proxies)
			target.UpdatedAt = time.Now().Format(time.RFC3339)
			target.LastError = ""
			target.LastErrorAt = ""
			if fetched.UserInfo != "" {
				target.UserInfo = fetched.UserInfo
			}
			cfg.Subs[idx] = target
			if cfg.ActiveSubID == target.ID {
				activeUpdated = true
			}
			return nil, config.Save(cfg)
		})
		if saveErr != nil {
			failedCount++
			results = append(results, subUpdateResult{ID: s.ID, Name: s.Name, OK: false, Error: saveErr.Error()})
			continue
		}
		updatedCount++
		results = append(results, subUpdateResult{ID: s.ID, Name: s.Name, OK: true, Count: len(parsed.Proxies)})
	}

	var applyErrMsg string
	if activeUpdated {
		_, _ = withLockedConfig(func(cfg *config.Config) (any, error) {
			mihomo.ResetDelayCache(mihomo.SubScopeFromConfig(cfg))
			if cfg.Enabled {
				if err := ApplyRuntime(cfg); err != nil {
					applyErrMsg = err.Error()
				}
			}
			return nil, nil
		})
	}
	out := map[string]any{
		"total":   len(targets),
		"updated": updatedCount,
		"failed":  failedCount,
		"results": results,
	}
	if applyErrMsg != "" {
		out["apply_error"] = applyErrMsg
	}
	return out, nil
}

func handleSubUpdate(id, name, rawURL string) (map[string]any, error) {
	rawURL = strings.TrimSpace(rawURL)
	name = strings.TrimSpace(name)
	if id == "" {
		return nil, errors.New("订阅不存在")
	}
	cfgSnap, err := config.Load()
	if err != nil {
		return nil, err
	}
	found := false
	for _, s := range cfgSnap.Subs {
		if s.ID == id {
			found = true
			break
		}
	}
	if !found {
		return nil, errors.New("订阅不存在")
	}
	var raw []byte
	var route, userInfo, storedURL string
	if sub.IsShareURI(rawURL) {
		raw = []byte(rawURL)
		route = "分享链接"
	} else {
		if rawURL == "" {
			return nil, errors.New("请填写新的订阅链接")
		}
		running, _ := mihomo.IsRunning()
		proxyPort := 0
		if running {
			proxyPort = config.MixedPort
		}
		fetched, err := sub.FetchURL(rawURL, proxyPort)
		if err != nil {
			recordSubError(id, err)
			return nil, err
		}
		raw = fetched.Content
		route = fetched.Route
		userInfo = fetched.UserInfo
		storedURL = sub.ResolveDeepLink(rawURL)
	}
	parsed, err := sub.ParseContent(raw)
	if err != nil {
		recordSubError(id, err)
		return nil, err
	}
	res, err := withLockedConfig(func(cfg *config.Config) (any, error) {
		idx := -1
		for i, s := range cfg.Subs {
			if s.ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, errors.New("订阅已被删除")
		}
		target := cfg.Subs[idx]
		if err := sub.SaveNormalizedProxies(cfg.ResolveSubPath(target.ID), parsed.Proxies); err != nil {
			target.LastError = err.Error()
			target.LastErrorAt = time.Now().Format(time.RFC3339)
			cfg.Subs[idx] = target
			_ = config.Save(cfg)
			return nil, err
		}
		if name != "" {
			target.Name = name
		}
		target.URL = storedURL
		target.SourceFile = ""
		target.Format = parsed.Format
		target.Count = len(parsed.Proxies)
		target.UpdatedAt = time.Now().Format(time.RFC3339)
		target.LastError = ""
		target.LastErrorAt = ""
		if userInfo != "" {
			target.UserInfo = userInfo
		}
		cfg.Subs[idx] = target
		if err := config.Save(cfg); err != nil {
			return nil, err
		}
		if cfg.ActiveSubID == target.ID {
			mihomo.ResetDelayCache(mihomo.SubScopeFromConfig(cfg))
		}
		if cfg.Enabled && cfg.ActiveSubID == target.ID {
			if err := ApplyRuntime(cfg); err != nil {
				target.LastError = "节点已更新，但内核重载失败: " + err.Error()
				target.LastErrorAt = time.Now().Format(time.RFC3339)
				cfg.Subs[idx] = target
				_ = config.Save(cfg)
				return nil, errors.New(target.LastError)
			}
		}
		return map[string]any{"sub": target, "route": route, "warnings": parsed.Warnings}, nil
	})
	if err != nil {
		return nil, err
	}
	return res.(map[string]any), nil
}

// --- Async Jobs ---

func jobPath(id string) string {
	safe := filepath.Base(id)
	return filepath.Join(config.JobsDir(), safe+".json")
}

func cleanupStaleJobs() {
	diag.CleanupStaleJobs(config.JobsDir(), 2*time.Hour, 15)
}

func writeJob(rec *JobRecord) error {
	if err := config.EnsureDirs(); err != nil {
		return err
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(jobPath(rec.ID), b, 0o600)
}

var (
	openBrowserURLFn = launchAndroidBrowser
	panelReachableFn = isLocalPanelListening
)

func isLocalPanelListening(port int) bool {
	if port <= 0 {
		port = 8077
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 400*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func launchAndroidBrowser(targetURL string) error {
	amBin := "/system/bin/am"
	if _, err := os.Stat(amBin); err != nil {
		if found, lerr := exec.LookPath("am"); lerr == nil {
			amBin = found
		}
	}
	attempts := [][]string{
		{"start", "--user", "current", "-a", "android.intent.action.VIEW", "-d", targetURL},
		{"start", "--user", "0", "-a", "android.intent.action.VIEW", "-d", targetURL},
		{"start", "-a", "android.intent.action.VIEW", "-d", targetURL},
	}
	var lastErr error
	for _, args := range attempts {
		out, err := exec.Command(amBin, args...).CombinedOutput()
		text := strings.TrimSpace(string(out))
		if err == nil && !strings.Contains(text, "Error:") && !strings.Contains(text, "unable to resolve") {
			return nil
		}
		if text != "" {
			lastErr = fmt.Errorf("%s", text)
		} else if err != nil {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("未找到可用的系统浏览器")
	}
	return lastErr
}

func handleOpenQRScanner(rawPayload []byte) (any, error) {
	var req struct {
		Mode    string `json:"mode"`
		SubID   string `json:"sub_id"`
		SubName string `json:"sub_name"`
	}
	_ = json.Unmarshal(rawPayload, &req)
	mode := "import"
	subID := strings.TrimSpace(req.SubID)
	subName := strings.TrimSpace(req.SubName)
	if strings.EqualFold(strings.TrimSpace(req.Mode), "update") && subID != "" {
		mode = "update"
	}

	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	if !cfg.PanelEnabled {
		return nil, errors.New("浏览器面板未开启，请先在「设置 → 浏览器面板」中启用后再调用浏览器扫码")
	}
	port := cfg.PanelPort
	if port <= 0 {
		port = 8077
	}
	if !panelReachableFn(port) {
		return nil, errors.New("本地面板服务未监听，请先重启 FlowGate 服务后再试")
	}

	q := url.Values{}
	if strings.TrimSpace(cfg.PanelToken) != "" {
		q.Set("token", strings.TrimSpace(cfg.PanelToken))
	}
	q.Set("qr_scan", mode)
	if mode == "update" {
		q.Set("sub_id", subID)
		if subName != "" {
			q.Set("sub_name", subName)
		}
	}
	targetURL := fmt.Sprintf("http://127.0.0.1:%d/?%s", port, q.Encode())
	res := map[string]any{
		"url":      targetURL,
		"launched": true,
	}
	if launchErr := openBrowserURLFn(targetURL); launchErr != nil {
		res["launched"] = false
		res["error"] = launchErr.Error()
	}
	return res, nil
}

func ReadJobStatus(id string) (*JobRecord, error) {
	if strings.ContainsAny(id, `/\..`) {
		return nil, errors.New("任务 ID 无效")
	}
	b, err := os.ReadFile(jobPath(id))
	if err != nil {
		return nil, errors.New("任务不存在")
	}
	var rec JobRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func StartAsyncJob(rawPayload []byte) (map[string]any, error) {
	cleanupStaleJobs()
	var meta struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(rawPayload, &meta); err != nil || meta.Kind == "" {
		return nil, errors.New("缺少任务类型")
	}
	id := "job_" + config.RandomHex(6)
	rec := &JobRecord{
		ID:      id,
		Kind:    meta.Kind,
		Payload: append([]byte(nil), rawPayload...),
		State:   "running",
	}
	if err := writeJob(rec); err != nil {
		return nil, err
	}

	exe, err := os.Executable()
	if err == nil {
		cmd := exec.Command(exe, "_job", id)
		mihomo.ConfigureDetachedProc(cmd)
		if startErr := cmd.Start(); startErr == nil {
			go func() { _ = cmd.Wait() }()
			return map[string]any{"id": id}, nil
		}
	}
	go RunJobByID(id)
	return map[string]any{"id": id}, nil
}

func RunJobByID(id string) {
	rec, err := ReadJobStatus(id)
	if err != nil {
		return
	}
	action := rec.Kind
	switch action {
	case "probe":
		action = "sub_probe"
	case "import":
		action = "sub_import"
	}

	if action == "node_test_all" {
		cfg, err := config.Load()
		if err != nil {
			rec.State = "error"
			rec.Error = err.Error()
			_ = writeJob(rec)
			return
		}
		res, err := mihomo.TestAllNodes(cfg.ControllerSecret, func(prog *mihomo.NodeListResult) {
			rec.State = "running"
			rec.Result = prog
			_ = writeJob(rec)
		})
		if err != nil {
			rec.State = "error"
			rec.Error = err.Error()
		} else {
			rec.State = "done"
			rec.Result = res
		}
		_ = writeJob(rec)
		return
	}

	res, err := Dispatch(action, rec.Payload)
	if err != nil {
		rec.State = "error"
		rec.Error = err.Error()
	} else {
		rec.State = "done"
		rec.Result = res
	}
	_ = writeJob(rec)
}
