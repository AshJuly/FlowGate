package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"flowgate/internal/config"
	"flowgate/internal/mihomo"
)

// AutoSelectStatus persists runtime telemetry and switch notices for automatic node optimization.
type AutoSelectStatus struct {
	Enabled          bool   `json:"enabled"`
	IntervalMin      int    `json:"interval_min"`
	ThresholdMs      int    `json:"threshold_ms"`
	Pinned           bool   `json:"pinned"`
	LastCheckAt      string `json:"last_check_at,omitempty"`
	CurrentNode      string `json:"current_node,omitempty"`
	CurrentDelayMs   int    `json:"current_delay_ms,omitempty"`
	CurrentLossPct   int    `json:"current_loss_pct"`
	ConsecutiveBad   int    `json:"consecutive_bad"`
	LastSwitchAt     string `json:"last_switch_at,omitempty"`
	LastSwitchFrom   string `json:"last_switch_from,omitempty"`
	LastSwitchTo     string `json:"last_switch_to,omitempty"`
	LastSwitchReason string `json:"last_switch_reason,omitempty"`
	Notice           string `json:"notice,omitempty"`
	NoticeDismissed  bool   `json:"notice_dismissed,omitempty"`
}

// WatchdogStatus persists 1-minute self-check health and 3-strike circuit breaker alerts.
type WatchdogStatus struct {
	BootCompleted    bool     `json:"boot_completed"`
	LastCheckAt      string   `json:"last_check_at,omitempty"`
	CoreOK           bool     `json:"core_ok"`
	RulesOK          bool     `json:"rules_ok"`
	DNSOK            bool     `json:"dns_ok"`
	MissingRules     []string `json:"missing_rules,omitempty"`
	RepairFails      int      `json:"repair_fails"`
	Halted           bool     `json:"halted"`
	Alert            string   `json:"alert,omitempty"`
	LastRepairAt     string   `json:"last_repair_at,omitempty"`
	LastRepairAction string   `json:"last_repair_action,omitempty"`
}

var runtimeStateMu sync.Mutex

func AutoSelectStatePath() string { return filepath.Join(config.RuntimeDir(), "auto_select_state.json") }
func WatchdogStatePath() string   { return filepath.Join(config.RuntimeDir(), "watchdog_state.json") }

func LoadAutoSelectState() AutoSelectStatus {
	runtimeStateMu.Lock()
	defer runtimeStateMu.Unlock()
	var s AutoSelectStatus
	if raw, err := os.ReadFile(AutoSelectStatePath()); err == nil {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

func SaveAutoSelectState(s AutoSelectStatus) {
	runtimeStateMu.Lock()
	defer runtimeStateMu.Unlock()
	if b, err := json.Marshal(s); err == nil {
		_ = config.WriteFileAtomic(AutoSelectStatePath(), b, 0o600)
	}
}

func ClearAutoSelectNotice(newNode string) {
	s := LoadAutoSelectState()
	s.Notice = ""
	s.NoticeDismissed = false
	s.ConsecutiveBad = 0
	if newNode != "" {
		s.CurrentNode = newNode
	}
	SaveAutoSelectState(s)
}

func DismissAutoSelectNotice() AutoSelectStatus {
	s := LoadAutoSelectState()
	s.NoticeDismissed = true
	SaveAutoSelectState(s)
	return s
}

func LoadWatchdogState() WatchdogStatus {
	runtimeStateMu.Lock()
	defer runtimeStateMu.Unlock()
	s := WatchdogStatus{BootCompleted: true}
	if raw, err := os.ReadFile(WatchdogStatePath()); err == nil {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

func SaveWatchdogState(s WatchdogStatus) {
	runtimeStateMu.Lock()
	defer runtimeStateMu.Unlock()
	if b, err := json.Marshal(s); err == nil {
		_ = config.WriteFileAtomic(WatchdogStatePath(), b, 0o600)
	}
}

func ResetWatchdogState() {
	s := LoadWatchdogState()
	s.RepairFails = 0
	s.Halted = false
	s.Alert = ""
	s.MissingRules = nil
	SaveWatchdogState(s)
}

var (
	modPropMu      sync.Mutex
	lastModPropSync time.Time
)

func formatBytesShort(b int64) string {
	const (
		KB = 1024
		MB = 1024 * KB
		GB = 1024 * MB
	)
	switch {
	case b >= GB:
		return fmt.Sprintf("%.2f GB", float64(b)/float64(GB))
	case b >= MB:
		return fmt.Sprintf("%.1f MB", float64(b)/float64(MB))
	case b >= KB:
		return fmt.Sprintf("%d KB", b/KB)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func truncateRunes(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\n", " "), "\r", " "))
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

// BuildModuleDescription constructs a live single-line status summary for Magisk / KernelSU module cards.
func BuildModuleDescription(cfg *config.Config, coreRunning bool, halted bool, activeNode string, totalBytes int64) string {
	if cfg == nil || !cfg.Enabled {
		return "⚪ 已停用 · 按应用与网站域名分流的透明代理（mihomo + TPROXY，不占系统 VPN 通道）"
	}
	if halted || !coreRunning {
		return "🔴 异常（已回退直连）· 内核未运行，请打开 FlowGate WebUI 查看告警日志"
	}
	parts := []string{"🟢 运行中"}
	if cfg.IsBypassAppMode() {
		parts = append(parts, fmt.Sprintf("绕过 %d 个国内应用", len(cfg.SelectedPackages)))
	} else {
		parts = append(parts, fmt.Sprintf("接管 %d 个应用", len(cfg.SelectedPackages)))
	}
	if cfg.DomainProxyEnabled {
		nDom := len(cfg.DomainRules) + len(cfg.DirectDomainRules) + len(cfg.RejectDomainRules)
		if nDom > 0 {
			parts = append(parts, fmt.Sprintf("域名 %d 条", nDom))
		}
	}
	node := truncateRunes(activeNode, 20)
	if node != "" {
		parts = append(parts, "节点: "+node)
	}
	if totalBytes > 0 {
		parts = append(parts, "流量 "+formatBytesShort(totalBytes))
	}
	return strings.Join(parts, " · ")
}

// SyncModulePropDescription atomically updates the `description=` line in module.prop (0644)
// when state changes (force=true) or at most once every 3 minutes for periodic traffic updates.
func SyncModulePropDescription(cfg *config.Config, force bool) {
	if cfg == nil {
		return
	}
	modPropMu.Lock()
	if !force && !lastModPropSync.IsZero() && time.Since(lastModPropSync) < 3*time.Minute {
		modPropMu.Unlock()
		return
	}
	lastModPropSync = time.Now()
	modPropMu.Unlock()

	propPath := filepath.Join(config.ModuleDir(), "module.prop")
	raw, err := os.ReadFile(propPath)
	if err != nil || len(raw) == 0 {
		return
	}

	running, _ := mihomo.IsRunning()
	wd := LoadWatchdogState()
	activeNode := strings.TrimSpace(cfg.SelectedNode)
	var totalBytes int64
	if running {
		if nl := mihomo.GetNodeList(cfg.ControllerSecret); nl != nil && nl.Now != "" {
			activeNode = nl.Now
		}
		if ts := mihomo.GetTrafficStats(cfg.ControllerSecret); ts != nil {
			totalBytes = ts.UploadTotal + ts.DownloadTotal
		}
	}
	desc := BuildModuleDescription(cfg, running, wd.Halted, activeNode, totalBytes)

	modPropMu.Lock()
	defer modPropMu.Unlock()
	// Re-read inside lock to avoid clobbering concurrent edits
	raw, err = os.ReadFile(propPath)
	if err != nil || len(raw) == 0 {
		return
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	found := false
	for i, line := range lines {
		if strings.HasPrefix(line, "description=") {
			lines[i] = "description=" + desc
			found = true
			break
		}
	}
	if !found {
		return
	}
	updated := []byte(strings.Join(lines, "\n"))
	if bytes.Equal(raw, updated) {
		return
	}
	_ = config.WriteFileAtomic(propPath, updated, 0o644)
}
