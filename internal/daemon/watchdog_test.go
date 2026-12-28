package daemon

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"flowgate/internal/api"
	"flowgate/internal/apps"
	"flowgate/internal/config"
	"flowgate/internal/netrules"
)

func newTestSelfChecker(cfg *config.Config) (*SelfChecker, *api.WatchdogStatus) {
	st := &api.WatchdogStatus{BootCompleted: true}
	now := time.Date(2026, 12, 23, 16, 0, 0, 0, time.UTC)
	sc := &SelfChecker{
		WithLock:        func(fn func() error) error { return fn() },
		IsBootCompleted: func() bool { return true },
		SystemServerPID: func() int { return 1000 },
		LoadConfig:      func() (*config.Config, error) { return cfg, nil },
		IsCoreRunning:   func() (bool, int) { return true, 1234 },
		IsInAppCgroup:   func(int) bool { return false },
		EscapeCgroup:    func(int) {},
		PortsHealthy:    func(bool) bool { return true },
		DNSListening:    func() bool { return true },
		APIResponsive:   func(string) bool { return true },
		ResolveUIDs:     func([]string) ([]int, map[string][]int) { return []int{10145}, nil },
		CheckRules: func(*config.Config, bool) netrules.RuleHealth {
			return netrules.RuleHealth{NATOK: true, MangleOutOK: true, ManglePreOK: true, FilterOK: true, PolicyRouteOK: true, DNSRuleOK: true, IPv6OK: true}
		},
		AppsStamp:         func() string { return "stamp-1" },
		DetectSystemProxy: func() *apps.SystemProxy { return nil },
		ApplyRuntime:      func(*config.Config) error { return nil },
		ApplyRules:        func(*config.Config, []int, *apps.SystemProxy) error { return nil },
		ClearOEMNetBlocks: func(*config.Config, []int) int { return 0 },
		ClearRules:        func() {},
		LoadState:         func() api.WatchdogStatus { return *st },
		SaveState:         func(s api.WatchdogStatus) { *st = s },
		Now:               func() time.Time { return now },
		SettleDuration:    5 * time.Second,
		lastStamp:         "stamp-1",
		lastSystemPID:     1000,
	}
	return sc, st
}

func TestWatchdogSkipsBeforeBootCompleted(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.SelectedPackages = []string{"com.example.app"}
	sc, _ := newTestSelfChecker(cfg)
	sc.IsBootCompleted = func() bool { return false }

	applyCalls := 0
	sc.IsCoreRunning = func() (bool, int) { return false, 0 }
	sc.ApplyRuntime = func(*config.Config) error { applyCalls++; return nil }

	sc.CheckOnce()
	if applyCalls != 0 {
		t.Fatalf("watchdog must not trigger before boot_completed, got %d calls", applyCalls)
	}
}

func TestWatchdogRepairsMissingRulesAndDeadCore(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.SelectedPackages = []string{"com.example.app"}
	sc, st := newTestSelfChecker(cfg)

	// Case 1: Rules lost -> reinstall rules without restarting mihomo
	ruleApplies := 0
	runtimeApplies := 0
	sc.CheckRules = func(*config.Config, bool) netrules.RuleHealth {
		return netrules.RuleHealth{NATOK: false, Missing: []string{"IPv4 NAT OUTPUT"}}
	}
	sc.ApplyRules = func(*config.Config, []int, *apps.SystemProxy) error {
		ruleApplies++
		return nil
	}
	sc.ApplyRuntime = func(*config.Config) error {
		runtimeApplies++
		return nil
	}
	sc.CheckOnce()
	if ruleApplies != 1 || runtimeApplies != 0 || !st.RulesOK || st.Halted {
		t.Fatalf("expected 1 rule reapply and 0 core restart, got rules=%d runtime=%d st=%+v", ruleApplies, runtimeApplies, *st)
	}

	// Case 2: Core dead -> restart runtime
	sc.IsCoreRunning = func() (bool, int) { return false, 0 }
	sc.CheckOnce()
	if runtimeApplies != 1 || !st.CoreOK || st.Halted {
		t.Fatalf("expected 1 core restart, got runtime=%d st=%+v", runtimeApplies, *st)
	}
}

func TestWatchdogHaltsAfterThreeConsecutiveRepairFailures(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.SelectedPackages = []string{"com.example.app"}
	sc, st := newTestSelfChecker(cfg)

	sc.IsCoreRunning = func() (bool, int) { return false, 0 }
	attempts := 0
	clears := 0
	sc.ApplyRuntime = func(*config.Config) error {
		attempts++
		return errors.New("mihomo crashed")
	}
	sc.ClearRules = func() { clears++ }

	for i := 1; i <= 5; i++ {
		sc.CheckOnce()
	}
	if attempts != 3 {
		t.Fatalf("watchdog must halt after 3 failed repairs and stop retrying, got %d attempts", attempts)
	}
	if clears != 3 {
		t.Fatalf("expected fail-open ClearRules on each failed repair, got %d", clears)
	}
	if !st.Halted || st.RepairFails != 3 || !strings.Contains(st.Alert, "3 次") {
		t.Fatalf("expected Halted=true with 3-strike alert, got %+v", *st)
	}

	// Manual reset resumes watchdog
	st.Halted = false
	st.RepairFails = 0
	st.Alert = ""
	sc.ApplyRuntime = func(*config.Config) error { attempts++; return nil }
	sc.CheckOnce()
	if attempts != 4 || st.Halted || st.RepairFails != 0 {
		t.Fatalf("expected resumed repair to succeed after reset, attempts=%d st=%+v", attempts, *st)
	}
}

func TestBootWaiterClearsFailOpenAndWaitsForStableSystemServer(t *testing.T) {
	var cleared atomic.Int32
	var killed atomic.Int32
	var bootDone atomic.Bool
	var sysPID atomic.Int32
	var sysAgeSec atomic.Int32
	var savedBoot atomic.Bool

	bw := &BootWaiter{
		IsBootCompleted:  func() bool { return bootDone.Load() },
		SystemServerPID:  func() int { return int(sysPID.Load()) },
		SystemServerAge:  func(int) time.Duration { return time.Duration(sysAgeSec.Load()) * time.Second },
		IsCoreRunning:    func() (bool, int) { return false, 0 },
		ClearRules:       func() { cleared.Add(1) },
		KillResidualCore: func() []int { killed.Add(1); return []int{8615} },
		LoadState:        func() api.WatchdogStatus { return api.WatchdogStatus{BootCompleted: savedBoot.Load()} },
		SaveState:        func(s api.WatchdogStatus) { savedBoot.Store(s.BootCompleted) },
		PollInterval:     5 * time.Millisecond,
		SettleDuration:   25 * time.Millisecond,
		MinSystemAge:     15 * time.Second,
	}

	stopCh := make(chan struct{})
	defer close(stopCh)

	done := make(chan struct{})
	var ready bool
	var gotPID int
	go func() {
		defer close(done)
		ready, gotPID = bw.WaitUntilReady(stopCh)
	}()

	time.Sleep(15 * time.Millisecond)
	if cleared.Load() != 1 || killed.Load() != 1 {
		t.Fatalf("expected immediate fail-open ClearRules and KillResidualCore on boot wait, got cleared=%d killed=%d", cleared.Load(), killed.Load())
	}
	select {
	case <-done:
		t.Fatal("WaitUntilReady returned before boot_completed=1")
	default:
	}

	// boot_completed=1 appears with young system_server PID 500 (age=3s < 15s) -> must keep waiting
	bootDone.Store(true)
	sysPID.Store(500)
	sysAgeSec.Store(3)
	time.Sleep(35 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("WaitUntilReady returned while system_server age < MinSystemAge")
	default:
	}

	// system_server restarts to PID 600 and matures to age=16s
	sysPID.Store(600)
	sysAgeSec.Store(16)

	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
		t.Fatal("WaitUntilReady timed out after system_server stabilized")
	}
	if !ready || gotPID != 600 || !savedBoot.Load() {
		t.Fatalf("expected ready=true pid=600 BootCompleted=true, got ready=%v pid=%d savedBoot=%v", ready, gotPID, savedBoot.Load())
	}
}

func TestWatchdogDetectsMidRunSoftRebootFailOpenAndRecovers(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.SelectedPackages = []string{"com.example.app"}
	sc, st := newTestSelfChecker(cfg)

	now := time.Date(2026, 12, 23, 17, 0, 0, 0, time.UTC)
	sc.Now = func() time.Time { return now }
	bootDone := true
	sysPID := 1000
	sc.IsBootCompleted = func() bool { return bootDone }
	sc.SystemServerPID = func() int { return sysPID }

	clears := 0
	kills := 0
	repairs := 0
	sc.ClearRules = func() { clears++ }
	sc.KillResidualCore = func() []int { kills++; return []int{8615} }
	sc.IsCoreRunning = func() (bool, int) { return false, 0 }
	sc.ApplyRuntime = func(*config.Config) error { repairs++; return nil }

	// Soft reboot begins: boot_completed drops to 0 and system_server dies
	bootDone = false
	sysPID = 0
	sc.CheckOnce()
	sc.CheckOnce()
	if clears != 1 || kills != 1 || repairs != 0 || st.RepairFails != 0 || st.Halted || st.BootCompleted {
		t.Fatalf("soft reboot must fail-open clear+kill once and never repair/count fails: clears=%d kills=%d repairs=%d st=%+v", clears, kills, repairs, *st)
	}

	// boot_completed returns with new system_server PID 2000, still inside 5s settle window
	bootDone = true
	sysPID = 2000
	sc.CheckOnce()
	if repairs != 0 {
		t.Fatalf("must wait for system_server settle window before repairing, got repairs=%d", repairs)
	}

	// 6 seconds later with same PID 2000 -> stable -> normal repair runs once!
	now = now.Add(6 * time.Second)
	sc.CheckOnce()
	if repairs != 1 || !st.BootCompleted || st.RepairFails != 0 {
		t.Fatalf("expected recovery after soft-reboot settle, repairs=%d st=%+v", repairs, *st)
	}
}

func TestWatchdogIgnoresUnrelatedAppStampAndReloadsOnlyOnTargetUIDChange(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.SelectedPackages = []string{"com.example.proxied"}
	sc, _ := newTestSelfChecker(cfg)

	curStamp := "stamp-1"
	curUIDs := []int{10145}
	ruleApplies := 0
	sc.AppsStamp = func() string { return curStamp }
	sc.ResolveTargetUIDs = func(*config.Config) ([]int, map[string][]int) { return curUIDs, nil }
	sc.ApplyRules = func(*config.Config, []int, *apps.SystemProxy) error {
		ruleApplies++
		return nil
	}

	// Initial baseline check -> 0 reloads
	sc.CheckOnce()
	if ruleApplies != 0 {
		t.Fatalf("expected 0 reloads on baseline check, got %d", ruleApplies)
	}

	// Unrelated app updates in Play Store (packages.list mtime changes, target UIDs unchanged) -> MUST NOT reload iptables!
	curStamp = "stamp-2"
	sc.CheckOnce()
	curStamp = "stamp-3"
	sc.CheckOnce()
	if ruleApplies != 0 {
		t.Fatalf("unrelated package updates must NOT reload iptables, got %d reloads", ruleApplies)
	}

	// Selected app is dual-opened or reinstalled with new UID -> MUST reload iptables once!
	curUIDs = []int{10145, 99910145}
	sc.CheckOnce()
	if ruleApplies != 1 {
		t.Fatalf("expected 1 reload when target UID set changed, got %d", ruleApplies)
	}

	// Subsequent check with new UID set stays steady -> 0 extra reloads
	sc.CheckOnce()
	if ruleApplies != 1 {
		t.Fatalf("expected steady UID set not to reload again, got %d", ruleApplies)
	}
}
