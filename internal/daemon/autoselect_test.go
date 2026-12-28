package daemon

import (
	"testing"
	"time"

	"flowgate/internal/api"
	"flowgate/internal/config"
	"flowgate/internal/mihomo"
)

func TestAutoSelectThreeDegradesDebounceAndPin(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.AutoSelectEnabled = true
	cfg.AutoSelectIntervalMin = 5
	cfg.AutoSelectThresholdMs = 800
	cfg.PinCurrentNode = false
	cfg.SelectedNode = "HK-01"

	st := &api.AutoSelectStatus{}
	now := time.Date(2026, 12, 23, 16, 0, 0, 0, time.UTC)
	activeNode := "HK-01"
	probes := map[string]mihomo.ProbeResult{
		"HK-01": {Name: "HK-01", AvgDelayMs: 1200, LossPct: 0, Success: 3, Total: 3},
		"SG-01": {Name: "SG-01", AvgDelayMs: 120, LossPct: 0, Success: 3, Total: 3},
		"JP-01": {Name: "JP-01", AvgDelayMs: 90, LossPct: 33, Success: 2, Total: 3},
	}
	switches := []string{}

	sel := &AutoSelector{
		WithLock:   func(fn func() error) error { return fn() },
		LoadConfig: func() (*config.Config, error) { return cfg, nil },
		SaveConfig: func(c *config.Config) error { cfg = c; return nil },
		GetNodeList: func(string) *mihomo.NodeListResult {
			return &mihomo.NodeListResult{
				CoreRunning: true,
				Group:       mihomo.GroupMain,
				Now:         activeNode,
				Nodes: []mihomo.NodeItem{
					{Name: "HK-01", Current: activeNode == "HK-01"},
					{Name: "SG-01", Current: activeNode == "SG-01"},
					{Name: "JP-01", Current: activeNode == "JP-01"},
				},
			}
		},
		ProbeNode: func(_, name string, _ int, _ int) mihomo.ProbeResult {
			return probes[name]
		},
		SelectProxy: func(_, _, node string) error {
			activeNode = node
			switches = append(switches, node)
			return nil
		},
		UpdateDelayCache: func(map[string]int, map[string]int) {},
		LoadState:        func() api.AutoSelectStatus { return *st },
		SaveState:        func(s api.AutoSelectStatus) { *st = s },
		Now:              func() time.Time { return now },
	}

	stopCh := make(chan struct{})
	defer close(stopCh)

	// 1st and 2nd degraded checks must NOT switch yet
	sel.RunOnce(stopCh)
	sel.RunOnce(stopCh)
	if len(switches) != 0 || st.ConsecutiveBad != 2 {
		t.Fatalf("expected 0 switches after 2 bad checks, got switches=%v bad=%d", switches, st.ConsecutiveBad)
	}

	// 3rd degraded check triggers switch to SG-01 (0% loss beats JP-01 33% loss!)
	now = now.Add(5 * time.Minute)
	sel.RunOnce(stopCh)
	if len(switches) != 1 || switches[0] != "SG-01" || cfg.SelectedNode != "SG-01" {
		t.Fatalf("expected switch to SG-01, got switches=%v selected=%q", switches, cfg.SelectedNode)
	}
	if st.Notice != "已自动切换到 SG-01（原节点劣化）" {
		t.Fatalf("unexpected notice: %q", st.Notice)
	}

	// Now SG-01 degrades 3 times within 10-minute debounce window -> MUST NOT switch
	probes["SG-01"] = mihomo.ProbeResult{Name: "SG-01", AvgDelayMs: 0, LossPct: 100, Success: 0, Total: 3}
	probes["HK-01"] = mihomo.ProbeResult{Name: "HK-01", AvgDelayMs: 80, LossPct: 0, Success: 3, Total: 3}
	now = now.Add(3 * time.Minute)
	sel.RunOnce(stopCh)
	sel.RunOnce(stopCh)
	sel.RunOnce(stopCh)
	if len(switches) != 1 {
		t.Fatalf("10-minute debounce violated: switches=%v", switches)
	}

	// After 10 minutes pass, pin current node -> MUST NOT switch even after cooldown
	now = now.Add(11 * time.Minute)
	cfg.PinCurrentNode = true
	sel.RunOnce(stopCh)
	if len(switches) != 1 || !st.Pinned {
		t.Fatalf("pinned node must never auto-switch: switches=%v st=%+v", switches, *st)
	}

	// Unpin -> 3 degraded checks now switch back to HK-01
	cfg.PinCurrentNode = false
	sel.RunOnce(stopCh)
	sel.RunOnce(stopCh)
	sel.RunOnce(stopCh)
	if len(switches) != 2 || switches[1] != "HK-01" {
		t.Fatalf("expected switch to HK-01 after unpin+cooldown, got switches=%v", switches)
	}
}

func TestAutoSelectTwoStageSkipsCandidateProbesWhenHealthyAndEscapesFakeNode(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.AutoSelectEnabled = true
	cfg.AutoSelectThresholdMs = 800
	cfg.SelectedNode = "SG-01"

	st := &api.AutoSelectStatus{}
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	activeNode := "SG-01"
	probeCalls := map[string]int{}
	probes := map[string]mihomo.ProbeResult{
		"SG-01": {Name: "SG-01", AvgDelayMs: 110, LossPct: 0, Success: 3, Total: 3},
		"JP-01": {Name: "JP-01", AvgDelayMs: 85, LossPct: 0, Success: 3, Total: 3},
		"US-01": {Name: "US-01", AvgDelayMs: 210, LossPct: 0, Success: 3, Total: 3},
	}

	sel := &AutoSelector{
		WithLock:   func(fn func() error) error { return fn() },
		LoadConfig: func() (*config.Config, error) { return cfg, nil },
		SaveConfig: func(c *config.Config) error { cfg = c; return nil },
		GetNodeList: func(string) *mihomo.NodeListResult {
			return &mihomo.NodeListResult{
				CoreRunning: true,
				Group:       mihomo.GroupMain,
				Now:         activeNode,
				Nodes: []mihomo.NodeItem{
					{Name: "使用的设备过多", Current: activeNode == "使用的设备过多"},
					{Name: "SG-01", Current: activeNode == "SG-01"},
					{Name: "JP-01", Current: activeNode == "JP-01"},
					{Name: "US-01", Current: activeNode == "US-01"},
				},
			}
		},
		ProbeNode: func(_, name string, _ int, _ int) mihomo.ProbeResult {
			probeCalls[name]++
			return probes[name]
		},
		SelectProxy: func(_, _, node string) error {
			activeNode = node
			return nil
		},
		UpdateDelayCache: func(map[string]int, map[string]int) {},
		LoadState:        func() api.AutoSelectStatus { return *st },
		SaveState:        func(s api.AutoSelectStatus) { *st = s },
		Now:              func() time.Time { return now },
	}

	stopCh := make(chan struct{})
	defer close(stopCh)

	// Healthy current node -> ONLY SG-01 is probed (JP-01 and US-01 must have 0 probe calls!)
	sel.RunOnce(stopCh)
	if probeCalls["SG-01"] != 1 || probeCalls["JP-01"] != 0 || probeCalls["US-01"] != 0 {
		t.Fatalf("healthy check must only probe current node once, got calls=%v", probeCalls)
	}

	// Fake banner node accidentally active -> immediate 1-shot escape to JP-01 (85ms) without waiting 3 strikes!
	activeNode = "使用的设备过多"
	sel.RunOnce(stopCh)
	if activeNode != "JP-01" {
		t.Fatalf("expected immediate escape from fake node to JP-01, got activeNode=%q", activeNode)
	}
}
