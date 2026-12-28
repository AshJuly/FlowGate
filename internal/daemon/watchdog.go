package daemon

import (
	"fmt"
	"strings"
	"time"

	"flowgate/internal/api"
	"flowgate/internal/apps"
	"flowgate/internal/config"
	"flowgate/internal/logx"
	"flowgate/internal/mihomo"
	"flowgate/internal/netrules"
)

const (
	MaxWatchdogRepairFails = 3
	DefaultBootSettle      = 5 * time.Second
	MinSystemServerAge     = 15 * time.Second
)

// IsBootCompleted reports whether Android has finished booting (sys.boot_completed == "1").
func IsBootCompleted() bool {
	return config.IsBootCompleted()
}

// SystemServerPID returns the current Android system_server PID (>0 when alive).
func SystemServerPID() int {
	return config.SystemServerPID()
}

// SystemServerAge returns how long system_server (pid) has been alive.
func SystemServerAge(pid int) time.Duration {
	return config.SystemServerAge(pid)
}

// IsSystemReady reports whether boot_completed==1 and system_server is alive.
func IsSystemReady() bool {
	return config.IsSystemReady()
}

// BootWaiter coordinates fail-open cleanup (rules + residual mihomo) and waits for boot_completed + stable system_server.
type BootWaiter struct {
	IsBootCompleted  func() bool
	SystemServerPID  func() int
	SystemServerAge  func(int) time.Duration
	IsCoreRunning    func() (bool, int)
	ClearRules       func()
	KillResidualCore func() []int
	LoadState        func() api.WatchdogStatus
	SaveState        func(api.WatchdogStatus)
	PollInterval     time.Duration
	SettleDuration   time.Duration
	MinSystemAge     time.Duration
}

func NewDefaultBootWaiter() *BootWaiter {
	return &BootWaiter{
		IsBootCompleted:  IsBootCompleted,
		SystemServerPID:  SystemServerPID,
		SystemServerAge:  SystemServerAge,
		IsCoreRunning:    mihomo.IsRunning,
		ClearRules:       netrules.ClearIfPresent,
		KillResidualCore: mihomo.KillAllResidual,
		LoadState:        api.LoadWatchdogState,
		SaveState:        api.SaveWatchdogState,
		PollInterval:     1 * time.Second,
		SettleDuration:   DefaultBootSettle,
		MinSystemAge:     MinSystemServerAge,
	}
}

// WaitUntilReady ensures:
//  1. Before boot_completed=1 or while system_server is still young (age < MinSystemAge),
//     residual rules are cleared fail-open AND any residual mihomo processes are terminated immediately.
//  2. NEVER times out and proceeds prematurely while boot_completed != 1 or system_server is missing.
//  3. Requires boot_completed=1, system_server alive with age >= MinSystemAge, and stable PID across SettleDuration.
//
// Returns (ready, stableSystemServerPID). ready is false only if stopCh is closed.
func (bw *BootWaiter) WaitUntilReady(stopCh <-chan struct{}) (bool, int) {
	poll := bw.PollInterval
	if poll <= 0 {
		poll = 1 * time.Second
	}
	settle := bw.SettleDuration
	if settle < 0 {
		settle = 0
	}
	minAge := bw.MinSystemAge
	if minAge < 0 {
		minAge = 0
	}
	ageFn := bw.SystemServerAge
	if ageFn == nil {
		ageFn = func(int) time.Duration { return 60 * time.Second }
	}

	// Fast path: system already booted AND system_server has been stable >= MinSystemAge (normal hot-upgrade/action.sh).
	if bw.IsBootCompleted() {
		if pid := bw.SystemServerPID(); pid > 0 && ageFn(pid) >= minAge {
			if running, _ := bw.IsCoreRunning(); !running {
				bw.ClearRules()
			}
			st := bw.LoadState()
			st.BootCompleted = true
			bw.SaveState(st)
			return true, pid
		}
	}

	// Boot / soft-reboot path: immediately fail-open clear residual rules AND kill any surviving old mihomo
	// (including orphans launched from /data/adb/modules_update/ashflow before soft reboot!).
	bw.ClearRules()
	if bw.KillResidualCore != nil {
		if killed := bw.KillResidualCore(); len(killed) > 0 {
			logx.Warn("daemon", "开机/软重启阶段已终止残留 mihomo 进程", "pids", fmt.Sprint(killed))
		}
	}
	st := bw.LoadState()
	st.BootCompleted = false
	bw.SaveState(st)
	logx.Info("daemon", "boot_completed 或 system_server 未就绪，已 fail-open 清理残留规则与内核，等待系统启动稳定")

	ticker := time.NewTicker(poll)
	defer ticker.Stop()

	stablePID := 0
	var stableSince time.Time

	for {
		select {
		case <-stopCh:
			return false, 0
		case <-ticker.C:
			if !bw.IsBootCompleted() {
				stablePID = 0
				continue
			}
			pid := bw.SystemServerPID()
			if pid <= 0 {
				stablePID = 0
				continue
			}
			age := ageFn(pid)
			if pid != stablePID {
				stablePID = pid
				stableSince = time.Now()
				logx.Info("daemon", "检测到 boot_completed=1 与 system_server 存活，等待其稳定",
					"system_server_pid", pid, "age_sec", int(age.Seconds()), "min_age_sec", int(minAge.Seconds()))
				if settle > 0 || age < minAge {
					continue
				}
			}
			if age < minAge {
				continue
			}
			if settle == 0 || time.Since(stableSince) >= settle {
				st := bw.LoadState()
				st.BootCompleted = true
				bw.SaveState(st)
				logx.Info("daemon", "系统启动完成且 system_server 已稳定，允许加载分流规则",
					"system_server_pid", stablePID, "age_sec", int(age.Seconds()))
				return true, stablePID
			}
		}
	}
}

// WaitForBootCompleted is a convenience wrapper using default probes and 5s system_server settle window.
func WaitForBootCompleted(stopCh <-chan struct{}) (bool, int) {
	return NewDefaultBootWaiter().WaitUntilReady(stopCh)
}

// SelfChecker performs 1-minute watchdog checks on mihomo, iptables/TPROXY rules, and DNS interception,
// while remaining strictly compatible with cold-boot and soft-reboot timing.
type SelfChecker struct {
	WithLock          func(func() error) error
	IsBootCompleted   func() bool
	SystemServerPID   func() int
	LoadConfig        func() (*config.Config, error)
	IsCoreRunning     func() (bool, int)
	IsInAppCgroup     func(int) bool
	EscapeCgroup      func(int)
	PortsHealthy      func(bool) bool
	DNSListening      func() bool
	APIResponsive     func(string) bool
	ResolveUIDs       func([]string) ([]int, map[string][]int)
	ResolveTargetUIDs func(*config.Config) ([]int, map[string][]int)
	CheckRules        func(*config.Config, bool) netrules.RuleHealth
	AppsStamp         func() string
	DetectSystemProxy func() *apps.SystemProxy
	ApplyRuntime      func(*config.Config) error
	ApplyRules        func(*config.Config, []int, *apps.SystemProxy) error
	ClearOEMNetBlocks func(*config.Config, []int) int
	SyncModuleProp    func(*config.Config, bool)
	ClearRules        func()
	KillResidualCore  func() []int
	LoadState         func() api.WatchdogStatus
	SaveState         func(api.WatchdogStatus)
	Now               func() time.Time
	SettleDuration    time.Duration

	lastStamp          string
	lastUIDSig         string
	lastSystemPID      int
	softRebootPending  bool
	softRebootCleared  bool
	softRebootNewPID   int
	softRebootStableAt time.Time
}

func NewDefaultSelfChecker(initialSystemPID int) *SelfChecker {
	return &SelfChecker{
		WithLock:          config.WithLock,
		IsBootCompleted:   IsBootCompleted,
		SystemServerPID:   SystemServerPID,
		LoadConfig:        config.Load,
		IsCoreRunning:     mihomo.IsRunning,
		IsInAppCgroup:     mihomo.IsInAppCgroup,
		EscapeCgroup:      mihomo.EscapeCgroup,
		PortsHealthy:      mihomo.PortsHealthy,
		DNSListening:      mihomo.DNSListening,
		APIResponsive:     mihomo.APIResponsive,
		ResolveUIDs:       apps.ResolveUIDs,
		ResolveTargetUIDs: apps.ResolveTargetUIDs,
		CheckRules:        netrules.CheckHealth,
		AppsStamp:         apps.AppsStamp,
		DetectSystemProxy: apps.DetectSystemProxy,
		ApplyRuntime:      api.ApplyRuntime,
		ApplyRules:        netrules.Apply,
		ClearOEMNetBlocks: netrules.ClearOEMNetBlocks,
		SyncModuleProp:    api.SyncModulePropDescription,
		ClearRules:        netrules.Clear,
		KillResidualCore:  mihomo.KillAllResidual,
		LoadState:         api.LoadWatchdogState,
		SaveState:         api.SaveWatchdogState,
		Now:               time.Now,
		SettleDuration:    DefaultBootSettle,
		lastStamp:         apps.AppsStamp(),
		lastSystemPID:     initialSystemPID,
	}
}

// GuardSoftReboot detects mid-flight soft reboot (boot_completed != 1 or system_server PID change/loss).
// Returns true if the system is fully ready and stable for rule operations; false if soft-reboot/boot is active.
func (sc *SelfChecker) GuardSoftReboot() bool {
	bootOK := sc.IsBootCompleted()
	curSysPID := sc.SystemServerPID()

	// Detect start of soft reboot: boot_completed dropped, system_server gone, or system_server PID changed.
	if !bootOK || curSysPID <= 0 {
		if !sc.softRebootCleared {
			sc.ClearRules()
			if sc.KillResidualCore != nil {
				if killed := sc.KillResidualCore(); len(killed) > 0 {
					logx.Warn("watchdog", "软重启阶段已终止残留 mihomo 进程", "pids", fmt.Sprint(killed))
				}
			}
			sc.softRebootCleared = true
			logx.Warn("watchdog", "检测到系统未就绪或正在软重启，已 fail-open 清理规则与内核并暂停自检")
		}
		sc.softRebootPending = true
		sc.softRebootNewPID = 0
		st := sc.LoadState()
		st.BootCompleted = false
		sc.SaveState(st)
		return false
	}

	if sc.lastSystemPID > 0 && curSysPID != sc.lastSystemPID && !sc.softRebootPending {
		// system_server restarted with a brand new PID (soft reboot!)
		sc.ClearRules()
		if sc.KillResidualCore != nil {
			if killed := sc.KillResidualCore(); len(killed) > 0 {
				logx.Warn("watchdog", "检测到 system_server 重建，已终止残留 mihomo 进程", "pids", fmt.Sprint(killed))
			}
		}
		sc.softRebootPending = true
		sc.softRebootCleared = true
		sc.softRebootNewPID = curSysPID
		sc.softRebootStableAt = sc.Now()
		logx.Warn("watchdog", "检测到 system_server PID 变更（软重启），已 fail-open 清理残留规则并等待稳定",
			"old_pid", sc.lastSystemPID, "new_pid", curSysPID)
		st := sc.LoadState()
		st.BootCompleted = false
		sc.SaveState(st)
		return false
	}

	if sc.softRebootPending {
		if curSysPID != sc.softRebootNewPID {
			sc.softRebootNewPID = curSysPID
			sc.softRebootStableAt = sc.Now()
			return false
		}
		settle := sc.SettleDuration
		if settle > 0 && sc.Now().Sub(sc.softRebootStableAt) < settle {
			return false
		}
		// Soft reboot finished and new system_server is stable!
		sc.lastSystemPID = curSysPID
		sc.softRebootPending = false
		sc.softRebootCleared = false
		st := sc.LoadState()
		st.BootCompleted = true
		sc.SaveState(st)
		logx.Info("watchdog", "软重启后 system_server 已稳定，恢复看门狗自检", "system_server_pid", curSysPID)
		return true
	}

	if sc.lastSystemPID == 0 {
		sc.lastSystemPID = curSysPID
	}
	return true
}

// CheckOnce runs one self-check + auto-repair cycle with 3-strike circuit breaker.
func (sc *SelfChecker) CheckOnce() {
	if !sc.GuardSoftReboot() {
		return
	}
	_ = sc.WithLock(func() error {
		nowStr := sc.Now().Format(time.RFC3339)
		cfg, err := sc.LoadConfig()
		if err != nil {
			logx.Error("watchdog", "读取配置失败", "err", err.Error())
			return nil
		}
		st := sc.LoadState()
		st.BootCompleted = true
		st.LastCheckAt = nowStr

		if !cfg.Enabled {
			st.CoreOK = false
			st.RulesOK = false
			st.DNSOK = false
			st.MissingRules = nil
			st.RepairFails = 0
			st.Halted = false
			st.Alert = ""
			sc.SaveState(st)
			return nil
		}

		// Already halted after 3 consecutive failures: never loop or spam logs until user resets.
		if st.Halted {
			return nil
		}

		domActive := cfg.HasWebDomainRules()
		var uids []int
		if sc.ResolveTargetUIDs != nil {
			uids, _ = sc.ResolveTargetUIDs(cfg)
		} else if sc.ResolveUIDs != nil {
			uids, _ = sc.ResolveUIDs(cfg.SelectedPackages)
		}
		hasUIDs := len(uids) > 0

		running, corePID := sc.IsCoreRunning()
		if running && sc.IsInAppCgroup(corePID) {
			logx.Warn("watchdog", "检测到 mihomo 位于应用 cgroup，正在移出", "pid", corePID)
			sc.EscapeCgroup(corePID)
		}

		portsOK := running && sc.PortsHealthy(domActive)
		apiOK := running && sc.APIResponsive(cfg.ControllerSecret)
		coreOK := running && portsOK && apiOK

		needDNS := cfg.DNSIntercept && (hasUIDs || domActive)
		dnsPortOK := !needDNS || sc.DNSListening()

		ruleHealth := sc.CheckRules(cfg, hasUIDs)
		rulesOK := ruleHealth.AllOK()
		dnsOK := !needDNS || (dnsPortOK && ruleHealth.DNSRuleOK)

		curStamp := sc.AppsStamp()
		if curStamp != "" {
			sc.lastStamp = curStamp
		}
		curUIDSig := apps.UIDsSignature(uids)
		if sc.lastUIDSig == "" {
			sc.lastUIDSig = curUIDSig
		}
		uidSetChanged := sc.lastUIDSig != "" && curUIDSig != sc.lastUIDSig

		st.CoreOK = coreOK
		st.RulesOK = rulesOK
		st.DNSOK = dnsOK
		st.MissingRules = ruleHealth.Missing

		if coreOK && rulesOK && dnsOK && !uidSetChanged {
			if hasUIDs && sc.ClearOEMNetBlocks != nil {
				sc.ClearOEMNetBlocks(cfg, uids)
			}
			if sc.SyncModuleProp != nil {
				sc.SyncModuleProp(cfg, false)
			}
			st.RepairFails = 0
			st.Alert = ""
			sc.SaveState(st)
			return nil
		}

		// Final guard before any rule/runtime mutation
		if !sc.IsBootCompleted() || sc.SystemServerPID() <= 0 {
			sc.ClearRules()
			return nil
		}

		// Repair needed
		var action string
		var repairErr error
		if !coreOK || !dnsPortOK {
			action = "拉起 mihomo 内核并重装规则"
			logx.Warn("watchdog", "自检发现内核或 DNS 端口异常，尝试自动修复",
				"running", running, "ports_ok", portsOK, "api_ok", apiOK, "dns_port_ok", dnsPortOK)
			repairErr = sc.ApplyRuntime(cfg)
		} else {
			action = "重装透明代理与 DNS 规则"
			reason := "规则缺失"
			if uidSetChanged && rulesOK {
				reason = "分流应用 UID 变动"
			}
			logx.Warn("watchdog", "自检发现规则需修复，正在重装",
				"reason", reason, "missing", strings.Join(ruleHealth.Missing, ","))
			sysProxy := sc.DetectSystemProxy()
			repairErr = sc.ApplyRules(cfg, uids, sysProxy)
		}

		st.LastRepairAt = nowStr
		if repairErr == nil {
			sc.lastUIDSig = curUIDSig
			if sc.SyncModuleProp != nil {
				sc.SyncModuleProp(cfg, true)
			}
			st.RepairFails = 0
			st.Halted = false
			st.Alert = ""
			st.CoreOK = true
			st.RulesOK = true
			st.DNSOK = true
			st.MissingRules = nil
			st.LastRepairAction = action + "（已恢复）"
			logx.Info("watchdog", "自检自动修复成功", "action", action)
			sc.SaveState(st)
			return nil
		}

		// Fail-Open: clear partial/broken rules to avoid traffic blackhole, then track consecutive failures.
		sc.ClearRules()
		st.RepairFails++
		st.CoreOK = false
		st.RulesOK = false
		st.DNSOK = false
		st.LastRepairAction = action + "失败"
		if st.RepairFails >= MaxWatchdogRepairFails {
			st.Halted = true
			st.Alert = fmt.Sprintf("看门狗连续修复失败 %d 次已停止重试，已撤除规则防断网（最近错误：%s），请排查日志后手动重启服务。", MaxWatchdogRepairFails, repairErr.Error())
			logx.Error("watchdog", "连续修复失败达到上限，停止自动重试", "fails", st.RepairFails, "err", repairErr.Error())
		} else {
			st.Alert = fmt.Sprintf("规则自检修复失败（%d/%d）：%s", st.RepairFails, MaxWatchdogRepairFails, repairErr.Error())
			logx.Warn("watchdog", "自检修复失败，等待下轮重试", "fails", st.RepairFails, "err", repairErr.Error())
		}
		sc.SaveState(st)
		if sc.SyncModuleProp != nil {
			sc.SyncModuleProp(cfg, true)
		}
		return nil
	})
}
