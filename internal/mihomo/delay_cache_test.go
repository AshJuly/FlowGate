package mihomo

import (
	"errors"
	"testing"

	"flowgate/internal/config"
)

func TestManualSpeedTestsClearLossAndMarkTimeoutStale(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASHFLOW_DATA_DIR", tmp)
	t.Setenv("ASHFLOW_MODULE_DIR", tmp)

	cfg := config.DefaultConfig()
	cfg.ActiveSubID = "sub_a"
	cfg.Subs = []config.SubMeta{{ID: "sub_a", Name: "SubA", UpdatedAt: "2026-12-27T10:00:00+08:00", Active: true}}
	if err := config.Save(cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}

	// 1. Auto-select probe writes 100% loss for two nodes; verify readable via GetNodeList.
	UpdateDelayCache(
		map[string]int{"SG-01": 80, "JP-01": 90},
		map[string]int{"SG-01": 100, "JP-01": 100, "US-01": 66},
	)

	origRunning := isRunningFn
	origProxies := getProxiesFn
	origDelay := testDelayFn
	defer func() {
		isRunningFn = origRunning
		getProxiesFn = origProxies
		testDelayFn = origDelay
	}()

	isRunningFn = func() (bool, int) { return true, 1234 }
	getProxiesFn = func(string) (map[string]controllerProxy, error) {
		return map[string]controllerProxy{
			GroupMain: {Name: GroupMain, Now: "SG-01", All: []string{"SG-01", "JP-01", "US-01"}},
			"SG-01":   {Name: "SG-01", Type: "Trojan"},
			"JP-01":   {Name: "JP-01", Type: "VLESS"},
			"US-01":   {Name: "US-01", Type: "Shadowsocks"},
		}, nil
	}

	nl := GetNodeList("secret")
	if len(nl.Nodes) != 3 || nl.Nodes[0].LossPct != 100 || nl.Nodes[0].LossStale {
		t.Fatalf("expected fresh 100%% loss from auto-select probe, got %+v", nl.Nodes)
	}

	// 2. Single-node manual test succeeds for SG-01 -> clears old 100% loss immediately!
	testDelayFn = func(_ string, node string, _ int) (int, error) {
		if node == "SG-01" {
			return 70, nil
		}
		return 0, errors.New("测速超时")
	}
	delay, _, _, err := TestSingleNodeWithCache("secret", "SG-01")
	if err != nil || delay != 70 {
		t.Fatalf("expected SG-01 single test 70ms, got delay=%d err=%v", delay, err)
	}
	if loss, stale := GetCachedNodeLoss("SG-01"); loss != 0 || stale {
		t.Fatalf("expected SG-01 loss cleared on success, got loss=%d stale=%v", loss, stale)
	}

	// Single-node manual test fails for US-01 -> keeps historical 66% loss but marks LossStale=true.
	if _, _, _, err := TestSingleNodeWithCache("secret", "US-01"); err == nil {
		t.Fatal("expected US-01 test error")
	}
	if loss, stale := GetCachedNodeLoss("US-01"); loss != 66 || !stale {
		t.Fatalf("expected US-01 historical loss=66 stale=true, got loss=%d stale=%v", loss, stale)
	}

	// 3. Full TestAllNodes: JP-01 succeeds (clears 100% loss), US-01 fails (retains historical stale loss).
	testDelayFn = func(_ string, node string, _ int) (int, error) {
		switch node {
		case "SG-01":
			return 68, nil
		case "JP-01":
			return 89, nil
		default:
			return 0, errors.New("测速超时")
		}
	}
	res, err := TestAllNodes("secret", nil)
	if err != nil {
		t.Fatalf("TestAllNodes failed: %v", err)
	}
	byName := map[string]NodeItem{}
	for _, n := range res.Nodes {
		byName[n.Name] = n
	}
	if byName["JP-01"].Delay != 89 || byName["JP-01"].LossPct != 0 || byName["JP-01"].LossStale {
		t.Fatalf("JP-01 succeeded so loss must be cleared, got %+v", byName["JP-01"])
	}
	if byName["SG-01"].Delay != 68 || byName["SG-01"].LossPct != 0 || byName["SG-01"].LossStale {
		t.Fatalf("SG-01 succeeded so loss must be cleared, got %+v", byName["SG-01"])
	}
	if !byName["US-01"].Stale || byName["US-01"].LossPct != 66 || !byName["US-01"].LossStale {
		t.Fatalf("US-01 failed so historical loss should remain with LossStale=true, got %+v", byName["US-01"])
	}

	// Verify persisted cache agrees via GetNodeList
	nlAfter := GetNodeList("secret")
	for _, n := range nlAfter.Nodes {
		if (n.Name == "SG-01" || n.Name == "JP-01") && n.LossPct != 0 {
			t.Fatalf("persisted cache leaked loss for %s: %+v", n.Name, n)
		}
		if n.Name == "US-01" && (n.LossPct != 66 || !n.LossStale) {
			t.Fatalf("persisted cache expected stale loss=66 for US-01, got %+v", n)
		}
	}

	// 4. Auto-select probe runs again and writes fresh loss for SG-01 -> readable and LossStale cleared!
	UpdateDelayCache(map[string]int{"SG-01": 150}, map[string]int{"SG-01": 33})
	if loss, stale := GetCachedNodeLoss("SG-01"); loss != 33 || stale {
		t.Fatalf("expected fresh probe loss=33 stale=false, got loss=%d stale=%v", loss, stale)
	}
}

func TestDelayCacheDoesNotLeakAcrossSubscriptionChangeOrReset(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASHFLOW_DATA_DIR", tmp)
	t.Setenv("ASHFLOW_MODULE_DIR", tmp)

	// Old subscription with node "AWS新加坡01" having 100% loss
	cfg := config.DefaultConfig()
	cfg.ActiveSubID = "sub_old"
	cfg.Subs = []config.SubMeta{
		{ID: "sub_old", Name: "OldSub", UpdatedAt: "2026-12-27T09:00:00+08:00", Active: true},
	}
	if err := config.Save(cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
	UpdateDelayCache(map[string]int{"AWS新加坡01": 95}, map[string]int{"AWS新加坡01": 100})
	if loss, _ := GetCachedNodeLoss("AWS新加坡01"); loss != 100 {
		t.Fatalf("expected 100%% loss on old sub, got %d", loss)
	}

	// Switch to a brand new subscription that has the EXACT same node name "AWS新加坡01"
	cfg.ActiveSubID = "sub_new"
	cfg.Subs = append(cfg.Subs, config.SubMeta{ID: "sub_new", Name: "NewSub", UpdatedAt: "2026-12-27T10:00:00+08:00", Active: true})
	if err := config.Save(cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
	// Even BEFORE calling ResetDelayCache explicitly, sub_scope mismatch invalidates the old cache!
	if loss, _ := GetCachedNodeLoss("AWS新加坡01"); loss != 0 {
		t.Fatalf("new subscription must NOT inherit loss for identically named node, got %d", loss)
	}

	// Probe writes fresh loss on sub_new, then sub_new is updated/reset (UpdatedAt changes)
	UpdateDelayCache(map[string]int{"AWS新加坡01": 80}, map[string]int{"AWS新加坡01": 100})
	if loss, _ := GetCachedNodeLoss("AWS新加坡01"); loss != 100 {
		t.Fatalf("expected 100%% loss on sub_new before reset, got %d", loss)
	}
	cfg.Subs[1].UpdatedAt = "2026-12-27T11:00:00+08:00"
	if err := config.Save(cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
	if loss, _ := GetCachedNodeLoss("AWS新加坡01"); loss != 0 {
		t.Fatalf("reset/updated subscription must NOT inherit loss for same node name, got %d", loss)
	}

	// Explicit ResetDelayCache wipes cache even within the same second
	UpdateDelayCache(map[string]int{"AWS新加坡01": 75}, map[string]int{"AWS新加坡01": 100})
	ResetDelayCache(SubScopeFromConfig(cfg))
	if loss, _ := GetCachedNodeLoss("AWS新加坡01"); loss != 0 {
		t.Fatalf("ResetDelayCache must clear loss immediately, got %d", loss)
	}
}
