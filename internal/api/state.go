package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"flowgate/internal/config"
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
