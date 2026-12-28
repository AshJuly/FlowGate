package netrules

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"flowgate/internal/apps"
	"flowgate/internal/config"
	"flowgate/internal/logx"
)

const (
	colorosNetControlService = "networking_control"
	// android.net.IOplusNetworkingControlManager$Stub transaction codes:
	colorosTxSetUidPolicy      = "1" // void setUidPolicy(int uid, int policy)
	colorosTxGetUidsWithPolicy = "3" // int[] getUidsWithPolicy(int policy)
)

// ColorOS OplusNetworkingControlManager restriction policies:
// 1 = POLICY_REJECT_MOBILEDATA_AllOW_WIFI
// 2 = POLICY_AllOW_MOBILEDATA_REJECT_WIFI
// 4 = POLICY_REJECT_ALL
var colorosBlockedPolicies = []int{1, 2, 4}

// ColorOS CN ROMs commonly hide Google core services from the network-control UI
// while keeping them in policy=1 or policy=4 (blocking cellular/all network access).
var colorosGoogleCorePackages = []string{
	"com.android.vending",
	"com.google.android.gms",
	"com.google.android.gsf",
	"com.google.android.configupdater",
}

type colorosNetControlOps struct {
	Available         func() bool
	GetUidsWithPolicy func(policy int) ([]int, bool)
	SetUidPolicy      func(uid, policy int) error
	ResolvePackages   func([]string) ([]int, map[string][]int)
}

func defaultColorOSOps() colorosNetControlOps {
	return colorosNetControlOps{
		Available: func() bool {
			out, err := runServiceCmd(false, "check", colorosNetControlService)
			if err != nil {
				return false
			}
			low := strings.ToLower(out)
			return strings.Contains(low, "found") && !strings.Contains(low, "not found")
		},
		GetUidsWithPolicy: func(policy int) ([]int, bool) {
			out, err := runServiceCmd(false, "call", colorosNetControlService, colorosTxGetUidsWithPolicy, "i32", strconv.Itoa(policy))
			if err != nil {
				return nil, false
			}
			return ParseParcelInt32Array(out)
		},
		SetUidPolicy: func(uid, policy int) error {
			out, err := runServiceCmd(true, "call", colorosNetControlService, colorosTxSetUidPolicy, "i32", strconv.Itoa(uid), "i32", strconv.Itoa(policy))
			if err != nil {
				return fmt.Errorf("%w (%s)", err, strings.TrimSpace(out))
			}
			if !ParseParcelVoidOK(out) {
				return fmt.Errorf("unexpected binder reply: %s", strings.TrimSpace(out))
			}
			return nil
		},
		ResolvePackages: apps.ResolveUIDs,
	}
}

func runServiceCmd(asSystem bool, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "service", args...)
	if asSystem {
		setSystemCredential(cmd)
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

// HasGooglePackages reports whether the package list contains Play Store or any com.google.android.* app.
func HasGooglePackages(packages []string) bool {
	for _, p := range packages {
		if p == "com.android.vending" || strings.HasPrefix(p, "com.google.android.") {
			return true
		}
	}
	return false
}

// BuildOEMUnblockUIDs returns the deduplicated, sorted set of UIDs that FlowGate should
// ensure are not blocked by OEM per-app network restrictions (only FlowGate-proxied apps
// plus Google core services when any Google app is selected; never touches unrelated apps).
func BuildOEMUnblockUIDs(cfg *config.Config, selectedUIDs []int, resolvePkgs func([]string) ([]int, map[string][]int)) []int {
	set := make(map[int]struct{}, len(selectedUIDs)+8)
	for _, u := range selectedUIDs {
		if u > 0 {
			set[u] = struct{}{}
		}
	}
	if cfg != nil && HasGooglePackages(cfg.SelectedPackages) && resolvePkgs != nil {
		coreUIDs, _ := resolvePkgs(colorosGoogleCorePackages)
		for _, u := range coreUIDs {
			if u > 0 {
				set[u] = struct{}{}
			}
		}
	}
	out := make([]int, 0, len(set))
	for u := range set {
		out = append(out, u)
	}
	sort.Ints(out)
	return out
}

// ClearOEMNetBlocks checks ColorOS's OplusNetworkingControlManager and Android/HyperOS/OriginOS
// NetworkPolicyManager restrict-background blacklists for hidden cellular/network blocks on
// FlowGate's proxied UIDs (and Google core UIDs when Google apps are selected) and lifts them.
// Safe no-op on unaffected ROMs or before boot_completed.
func ClearOEMNetBlocks(cfg *config.Config, selectedUIDs []int) int {
	if cfg == nil || !cfg.Enabled || !config.IsSystemReady() {
		return 0
	}
	cleared := clearColorOSNetBlocksWith(cfg, selectedUIDs, defaultColorOSOps())
	cleared += clearNetPolicyBlocksWith(cfg, selectedUIDs, defaultNetPolicyOps())
	return cleared
}

type netPolicyOps struct {
	ListRestrictedUIDs func() ([]int, bool)
	UnblockUID         func(uid int) error
	ResolvePackages    func([]string) ([]int, map[string][]int)
}

func defaultNetPolicyOps() netPolicyOps {
	return netPolicyOps{
		ListRestrictedUIDs: func() ([]int, bool) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, "cmd", "netpolicy", "list", "restrict-background-blacklist").CombinedOutput()
			if err != nil {
				return nil, false
			}
			return ParseNetPolicyUIDList(string(out)), true
		},
		UnblockUID: func(uid int) error {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			uStr := strconv.Itoa(uid)
			out, err := exec.CommandContext(ctx, "cmd", "netpolicy", "remove", "restrict-background-blacklist", uStr).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%w (%s)", err, strings.TrimSpace(string(out)))
			}
			_, _ = exec.CommandContext(ctx, "cmd", "netpolicy", "add", "restrict-background-whitelist", uStr).CombinedOutput()
			return nil
		},
		ResolvePackages: apps.ResolveUIDs,
	}
}

// ParseNetPolicyUIDList parses `cmd netpolicy list restrict-background-blacklist` output
// (e.g. "Restrict background blacklisted UIDs: 10123 10245" or newline-separated UIDs).
func ParseNetPolicyUIDList(out string) []int {
	if idx := strings.IndexByte(out, ':'); idx >= 0 {
		out = out[idx+1:]
	}
	var uids []int
	seen := make(map[int]struct{})
	for _, tok := range strings.Fields(out) {
		u, err := strconv.Atoi(strings.TrimSpace(tok))
		if err == nil && u >= 10000 {
			if _, ok := seen[u]; !ok {
				seen[u] = struct{}{}
				uids = append(uids, u)
			}
		}
	}
	sort.Ints(uids)
	return uids
}

func clearNetPolicyBlocksWith(cfg *config.Config, selectedUIDs []int, ops netPolicyOps) int {
	if cfg == nil || !cfg.Enabled || ops.ListRestrictedUIDs == nil || ops.UnblockUID == nil {
		return 0
	}
	// Focus automatic netpolicy unblocking on Google core services (when Google apps are proxied)
	// plus explicitly selected packages so user-configured battery/data savers on unrelated apps stay untouched.
	var targets []int
	if cfg.IsBypassAppMode() {
		if ops.ResolvePackages != nil {
			targets, _ = ops.ResolvePackages(colorosGoogleCorePackages)
		}
	} else {
		targets = BuildOEMUnblockUIDs(cfg, selectedUIDs, ops.ResolvePackages)
	}
	if len(targets) == 0 {
		return 0
	}
	want := make(map[int]struct{}, len(targets))
	for _, u := range targets {
		want[u] = struct{}{}
	}
	restricted, ok := ops.ListRestrictedUIDs()
	if !ok || len(restricted) == 0 {
		return 0
	}
	cleared := 0
	for _, u := range restricted {
		if _, match := want[u]; !match {
			continue
		}
		if err := ops.UnblockUID(u); err != nil {
			logx.Warn("netrules", "解除系统 netpolicy 流量限制失败", "uid", u, "err", err.Error())
			continue
		}
		cleared++
		logx.Info("netrules", "已自动解除系统 netpolicy 后台流量限制（兼容 HyperOS/MIUI/OriginOS）", "uid", u)
	}
	return cleared
}

// DetectOEMFirewallBlocks non-destructively inspects iptables filter rules (such as Xiaomi HyperOS/MIUI
// `fw_OUTPUT`/`miui_*` or vivo OriginOS `oem_out`/`pem_*`) for explicit per-UID DROP/REJECT rules on
// proxied UIDs, returning blocked UIDs so WebUI & diagnostics can alert the user clearly.
func DetectOEMFirewallBlocks(iptablesSaveOutput string, targetUIDs []int) []int {
	if iptablesSaveOutput == "" || len(targetUIDs) == 0 {
		return nil
	}
	want := make(map[int]struct{}, len(targetUIDs))
	for _, u := range targetUIDs {
		if u >= 10000 {
			want[u] = struct{}{}
		}
	}
	if len(want) == 0 {
		return nil
	}
	blocked := make(map[int]struct{})
	inFilter := false
	for _, rawLine := range strings.Split(iptablesSaveOutput, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "*") {
			inFilter = (line == "*filter")
			continue
		}
		if !inFilter || !strings.HasPrefix(line, "-A ") {
			continue
		}
		// Skip FlowGate's own chains and standard Android Doze chains (`fw_dozable`, `fw_standby`, `fw_powersave`)
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		chain := fields[1]
		if strings.HasPrefix(chain, "ASH_FLW_") || strings.HasPrefix(chain, "KSU_PXY_") ||
			chain == "fw_dozable" || chain == "fw_standby" || chain == "fw_powersave" {
			continue
		}
		if !strings.Contains(line, " -j DROP") && !strings.Contains(line, " -j REJECT") {
			continue
		}
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "--uid-owner" {
				if u, err := strconv.Atoi(fields[i+1]); err == nil {
					if _, ok := want[u]; ok {
						blocked[u] = struct{}{}
					}
				}
			}
		}
	}
	if len(blocked) == 0 {
		return nil
	}
	res := make([]int, 0, len(blocked))
	for u := range blocked {
		res = append(res, u)
	}
	sort.Ints(res)
	return res
}

// CheckLiveOEMFirewallWarnings checks live `iptables-save` on HyperOS/MIUI/OriginOS for OEM cellular blocks.
func CheckLiveOEMFirewallWarnings(cfg *config.Config, selectedUIDs []int) []string {
	if os.PathSeparator != '/' || cfg == nil || !cfg.Enabled || len(selectedUIDs) == 0 {
		return nil
	}
	out, err := run("iptables-save", "-t", "filter")
	if err != nil || out == "" {
		return nil
	}
	targets := BuildOEMUnblockUIDs(cfg, selectedUIDs, apps.ResolveUIDs)
	blocked := DetectOEMFirewallBlocks(out, targets)
	if len(blocked) == 0 {
		return nil
	}
	uidMap := apps.LookupAppsByUID()
	names := make([]string, 0, len(blocked))
	for _, u := range blocked {
		if info, ok := uidMap[u]; ok && info.Name != "" {
			names = append(names, info.Name)
		} else {
			names = append(names, fmt.Sprintf("UID %d", u))
		}
	}
	return []string{fmt.Sprintf("检测到系统管家/防火墙拦截了已分流应用的联网权限（%s），若移动数据下无法访问，请在手机管家「联网控制」中放行。", strings.Join(names, "、"))}
}

func clearColorOSNetBlocksWith(cfg *config.Config, selectedUIDs []int, ops colorosNetControlOps) int {
	if cfg == nil || !cfg.Enabled {
		return 0
	}
	if ops.Available == nil || !ops.Available() {
		return 0
	}

	targets := BuildOEMUnblockUIDs(cfg, selectedUIDs, ops.ResolvePackages)
	if len(targets) == 0 {
		return 0
	}
	targetSet := make(map[int]struct{}, len(targets))
	for _, u := range targets {
		targetSet[u] = struct{}{}
	}

	blocked := make(map[int]int)
	for _, policy := range colorosBlockedPolicies {
		uids, ok := ops.GetUidsWithPolicy(policy)
		if !ok {
			continue
		}
		for _, u := range uids {
			if _, want := targetSet[u]; want {
				blocked[u] = policy
			}
		}
	}
	if len(blocked) == 0 {
		return 0
	}

	toClear := make([]int, 0, len(blocked))
	for u := range blocked {
		toClear = append(toClear, u)
	}
	sort.Ints(toClear)

	cleared := 0
	for _, u := range toClear {
		oldPolicy := blocked[u]
		if err := ops.SetUidPolicy(u, 0); err != nil {
			logx.Warn("netrules", "解除 ColorOS 联网限制失败", "uid", u, "old_policy", oldPolicy, "err", err.Error())
			continue
		}
		cleared++
		logx.Info("netrules", "已自动解除 ColorOS 联网限制", "uid", u, "old_policy", oldPolicy, "new_policy", 0)
	}
	return cleared
}

// ParseParcelInt32s extracts 32-bit hex words from Android `service call` Parcel(...) output,
// handling both single-line and multi-line offset-prefixed dumps.
func ParseParcelInt32s(out string) ([]int32, bool) {
	idx := strings.Index(out, "Parcel(")
	if idx < 0 {
		return nil, false
	}
	body := out[idx+len("Parcel("):]
	if end := strings.LastIndexByte(body, ')'); end >= 0 {
		body = body[:end]
	}

	var words []int32
	for _, line := range strings.Split(body, "\n") {
		if q := strings.IndexByte(line, '\''); q >= 0 {
			line = line[:q]
		}
		for _, tok := range strings.Fields(line) {
			if strings.HasSuffix(tok, ":") {
				continue
			}
			if len(tok) != 8 {
				continue
			}
			v, err := strconv.ParseUint(tok, 16, 32)
			if err != nil {
				continue
			}
			words = append(words, int32(v))
		}
	}
	return words, len(words) > 0
}

// ParseParcelInt32Array parses an int[] Binder reply (word0=0 status, word1=length, word2..=elements).
func ParseParcelInt32Array(out string) ([]int, bool) {
	words, ok := ParseParcelInt32s(out)
	if !ok || len(words) < 2 || words[0] != 0 {
		return nil, false
	}
	n := int(words[1])
	if n < 0 || 2+n > len(words) {
		return nil, false
	}
	res := make([]int, n)
	for i := 0; i < n; i++ {
		res[i] = int(words[2+i])
	}
	return res, true
}

// ParseParcelVoidOK checks that a void Binder reply returned status word 0 (NO_ERROR).
func ParseParcelVoidOK(out string) bool {
	words, ok := ParseParcelInt32s(out)
	return ok && len(words) >= 1 && words[0] == 0
}
