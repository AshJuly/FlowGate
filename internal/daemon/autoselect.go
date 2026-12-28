package daemon

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"flowgate/internal/api"
	"flowgate/internal/config"
	"flowgate/internal/logx"
	"flowgate/internal/mihomo"
)

const (
	AutoSelectDegradeLimit = 3
	AutoSelectDebounce     = 10 * time.Minute
	AutoSelectProbeRounds  = 3
	AutoSelectLossBadPct   = 50
)

// AutoSelector periodically tests delay + packet loss via mihomo's API using a power-saving
// two-stage strategy: routine checks only probe the current active node (3 requests); full
// candidate-pool probing runs ONLY when the current node degrades and an automatic switch is due.
type AutoSelector struct {
	WithLock         func(func() error) error
	IsSystemReady    func() bool
	LoadConfig       func() (*config.Config, error)
	SaveConfig       func(*config.Config) error
	GetNodeList      func(string) *mihomo.NodeListResult
	ProbeNode        func(secret, name string, rounds int, timeoutMs int) mihomo.ProbeResult
	SelectProxy      func(secret, group, node string) error
	UpdateDelayCache func(delays map[string]int, losses map[string]int)
	SyncModuleProp   func(*config.Config, bool)
	LoadState        func() api.AutoSelectStatus
	SaveState        func(api.AutoSelectStatus)
	Now              func() time.Time
}

func NewDefaultAutoSelector() *AutoSelector {
	return &AutoSelector{
		WithLock:         config.WithLock,
		IsSystemReady:    IsSystemReady,
		LoadConfig:       config.Load,
		SaveConfig:       config.Save,
		GetNodeList:      mihomo.GetNodeList,
		ProbeNode:        mihomo.ProbeNode,
		SelectProxy:      mihomo.SelectProxy,
		UpdateDelayCache: mihomo.UpdateDelayCache,
		SyncModuleProp:   api.SyncModulePropDescription,
		LoadState:        api.LoadAutoSelectState,
		SaveState:        api.SaveAutoSelectState,
		Now:              time.Now,
	}
}

func isNodeDegraded(p mihomo.ProbeResult, thresholdMs int) bool {
	if p.Success == 0 {
		return true
	}
	if p.LossPct >= AutoSelectLossBadPct {
		return true
	}
	if thresholdMs > 0 && p.AvgDelayMs > thresholdMs {
		return true
	}
	return false
}

// RunOnce executes one delay + loss evaluation cycle without interrupting existing connections.
func (a *AutoSelector) RunOnce(stopCh <-chan struct{}) {
	if a.IsSystemReady != nil && !a.IsSystemReady() {
		return
	}
	cfg, err := a.LoadConfig()
	if err != nil || !cfg.Enabled || !cfg.AutoSelectEnabled {
		return
	}

	now := a.Now()
	st := a.LoadState()
	st.Enabled = cfg.AutoSelectEnabled
	st.IntervalMin = cfg.AutoSelectIntervalMin
	st.ThresholdMs = cfg.AutoSelectThresholdMs
	st.Pinned = cfg.PinCurrentNode

	if cfg.PinCurrentNode {
		st.ConsecutiveBad = 0
		a.SaveState(st)
		return
	}

	nl := a.GetNodeList(cfg.ControllerSecret)
	if nl == nil || !nl.CoreRunning || len(nl.Nodes) == 0 {
		return
	}

	curNode := nl.Now
	if curNode == "" {
		return
	}

	// Stage 1: Probe ONLY the current active node (or immediately flag airport banner/info fake nodes).
	// Avoids probing 50-100+ nodes every 5 minutes when the current node is healthy.
	curIsFake := mihomo.IsInfoNodeName(curNode)
	var curProbe mihomo.ProbeResult
	if curIsFake {
		curProbe = mihomo.ProbeResult{
			Name:       curNode,
			AvgDelayMs: 0,
			LossPct:    100,
			Success:    0,
			Total:      AutoSelectProbeRounds,
		}
	} else {
		select {
		case <-stopCh:
			return
		default:
		}
		curProbe = a.ProbeNode(cfg.ControllerSecret, curNode, AutoSelectProbeRounds, 3000)
		if a.UpdateDelayCache != nil {
			dMap := map[string]int{}
			if curProbe.AvgDelayMs > 0 {
				dMap[curNode] = curProbe.AvgDelayMs
			}
			a.UpdateDelayCache(dMap, map[string]int{curNode: curProbe.LossPct})
		}
	}

	select {
	case <-stopCh:
		return
	default:
	}

	// Reload state in case user switched node or pinned while Stage 1 probe ran
	st = a.LoadState()
	st.Enabled = cfg.AutoSelectEnabled
	st.IntervalMin = cfg.AutoSelectIntervalMin
	st.ThresholdMs = cfg.AutoSelectThresholdMs
	st.Pinned = cfg.PinCurrentNode
	st.LastCheckAt = now.Format(time.RFC3339)

	if st.CurrentNode != "" && st.CurrentNode != curNode {
		st.ConsecutiveBad = 0
	}
	st.CurrentNode = curNode
	st.CurrentDelayMs = curProbe.AvgDelayMs
	st.CurrentLossPct = curProbe.LossPct

	degraded := curIsFake || isNodeDegraded(curProbe, cfg.AutoSelectThresholdMs)
	if !degraded {
		st.ConsecutiveBad = 0
		a.SaveState(st)
		return
	}

	if curIsFake {
		st.ConsecutiveBad = AutoSelectDegradeLimit
		logx.Warn("autoselect", "当前节点为机场状态提示伪节点，立即触发自动逃逸切换", "node", curNode)
	} else {
		st.ConsecutiveBad++
		logx.Warn("autoselect", "当前节点测速劣化",
			"node", curNode,
			"delay_ms", curProbe.AvgDelayMs,
			"loss_pct", curProbe.LossPct,
			"consecutive_bad", st.ConsecutiveBad,
			"threshold_ms", cfg.AutoSelectThresholdMs,
		)
	}

	if st.ConsecutiveBad < AutoSelectDegradeLimit {
		a.SaveState(st)
		return
	}

	// Re-check live config before running Stage 2 candidate election
	latestCfg, loadErr := a.LoadConfig()
	if loadErr == nil && (latestCfg.PinCurrentNode || !latestCfg.AutoSelectEnabled || !latestCfg.Enabled) {
		st.Pinned = latestCfg.PinCurrentNode
		if latestCfg.PinCurrentNode {
			st.ConsecutiveBad = 0
		}
		a.SaveState(st)
		return
	}

	// 10-minute debounce between automatic switches (bypassed if escaping an airport fake/banner node)
	if !curIsFake && st.LastSwitchAt != "" {
		if lastSw, perr := time.Parse(time.RFC3339, st.LastSwitchAt); perr == nil {
			if left := AutoSelectDebounce - now.Sub(lastSw); left > 0 {
				logx.Info("autoselect", "当前节点连续劣化，但处于 10 分钟防抖冷却期，暂不切换",
					"node", curNode, "cooldown_left_sec", int(left.Seconds()))
				a.SaveState(st)
				return
			}
		}
	}

	// Stage 2: Current node is confirmed degraded and ready to switch -> probe non-info candidates in same group.
	otherCandidates := make([]string, 0, len(nl.Nodes))
	seen := map[string]bool{curNode: true}
	for _, n := range nl.Nodes {
		if n.Name == "" || seen[n.Name] || mihomo.IsInfoNodeName(n.Name) {
			continue
		}
		seen[n.Name] = true
		otherCandidates = append(otherCandidates, n.Name)
	}

	results := make(map[string]mihomo.ProbeResult, len(otherCandidates)+1)
	results[curNode] = curProbe
	var resMu sync.Mutex
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup

	for _, name := range otherCandidates {
		select {
		case <-stopCh:
			return
		default:
		}
		wg.Add(1)
		go func(nodeName string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-stopCh:
				return
			}
			defer func() { <-sem }()
			r := a.ProbeNode(cfg.ControllerSecret, nodeName, AutoSelectProbeRounds, 3000)
			resMu.Lock()
			results[nodeName] = r
			resMu.Unlock()
		}(name)
	}
	wg.Wait()

	select {
	case <-stopCh:
		return
	default:
	}

	delays := make(map[string]int, len(results))
	losses := make(map[string]int, len(results))
	for name, r := range results {
		if r.AvgDelayMs > 0 {
			delays[name] = r.AvgDelayMs
		}
		losses[name] = r.LossPct
	}
	if a.UpdateDelayCache != nil {
		a.UpdateDelayCache(delays, losses)
	}

	best, found := pickBestCandidate(curNode, curProbe, results, cfg.AutoSelectThresholdMs)
	if !found {
		logx.Warn("autoselect", "当前节点连续劣化，但同组暂无更优可用节点", "node", curNode)
		a.SaveState(st)
		return
	}

	// Switch via mihomo controller API without flushing connections
	if err := a.SelectProxy(cfg.ControllerSecret, mihomo.GroupMain, best.Name); err != nil {
		logx.Error("autoselect", "自动切换节点失败", "from", curNode, "to", best.Name, "err", err.Error())
		a.SaveState(st)
		return
	}

	_ = a.WithLock(func() error {
		c, err := a.LoadConfig()
		if err != nil {
			return err
		}
		if c.PinCurrentNode {
			return nil
		}
		c.SelectedNode = best.Name
		return a.SaveConfig(c)
	})

	reason := fmt.Sprintf("原节点延迟 %dms / 丢包 %d%%", curProbe.AvgDelayMs, curProbe.LossPct)
	if curProbe.Success == 0 {
		reason = "原节点连续测速失败"
	}
	notice := fmt.Sprintf("已自动切换到 %s（原节点劣化）", best.Name)
	st.LastSwitchAt = now.Format(time.RFC3339)
	st.LastSwitchFrom = curNode
	st.LastSwitchTo = best.Name
	st.LastSwitchReason = reason
	st.Notice = notice
	st.NoticeDismissed = false
	st.ConsecutiveBad = 0
	st.CurrentNode = best.Name
	st.CurrentDelayMs = best.AvgDelayMs
	st.CurrentLossPct = best.LossPct

	logx.Warn("autoselect", notice,
		"from", curNode,
		"to", best.Name,
		"reason", reason,
		"to_delay_ms", best.AvgDelayMs,
		"to_loss_pct", best.LossPct,
	)
	a.SaveState(st)
	if a.SyncModuleProp != nil {
		if latest, err := a.LoadConfig(); err == nil {
			a.SyncModuleProp(latest, true)
		}
	}
}

func pickBestCandidate(curNode string, curProbe mihomo.ProbeResult, results map[string]mihomo.ProbeResult, thresholdMs int) (mihomo.ProbeResult, bool) {
	var viable []mihomo.ProbeResult
	for name, r := range results {
		if name == curNode || r.Success == 0 || r.LossPct >= AutoSelectLossBadPct {
			continue
		}
		// Candidate should be healthy (below threshold) or clearly better when current completely failed/lost packets
		if r.AvgDelayMs <= thresholdMs || curProbe.Success == 0 || r.LossPct < curProbe.LossPct {
			viable = append(viable, r)
		}
	}
	if len(viable) == 0 {
		return mihomo.ProbeResult{}, false
	}
	sort.Slice(viable, func(i, j int) bool {
		if viable[i].LossPct != viable[j].LossPct {
			return viable[i].LossPct < viable[j].LossPct
		}
		if viable[i].AvgDelayMs != viable[j].AvgDelayMs {
			return viable[i].AvgDelayMs < viable[j].AvgDelayMs
		}
		return viable[i].Name < viable[j].Name
	})
	return viable[0], true
}
