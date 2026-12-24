package netrules

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"

	"flowgate/internal/apps"
	"flowgate/internal/config"
	"flowgate/internal/logx"
)

const (
	ChainNAT     = "ASH_FLW_NAT"
	ChainOUT     = "ASH_FLW_OUT"
	ChainPRE     = "ASH_FLW_PRE"
	ChainFLT     = "ASH_FLW_FLT"
	ChainNAT6    = "ASH_FLW_NAT6"
	ChainOUT6    = "ASH_FLW_OUT6"
	ChainPRE6    = "ASH_FLW_PRE6"
	ChainBLOCK6  = "ASH_FLW_BLOCK6"
	ChainWEB6FLT = "ASH_FLW_WEB6"
	ChainDNS6    = "ASH_FLW_DNS6"
)

var bypassCIDRsV4 = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
}

var bypassCIDRsV6 = []string{
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
}

// Domestic CN ISP & cloud IPv6 prefixes kept direct when domain-proxy web6 fast-fallback is active
var cnDirectCIDRsV6 = []string{
	"2408::/16",      // China Unicom
	"2409::/16",      // China Mobile
	"240e::/16",      // China Telecom
	"240a::/16",      // China Broadnet
	"2402:4e00::/32", // Tencent
	"2400:3200::/32", // Alibaba
	"2400:da00::/32", // Baidu
	"2001:da8::/32",  // CERNET
}

func HasIP6TableNat() bool {
	_, err := run("ip6tables", "-w", "-t", "nat", "-L", "-n")
	return err == nil
}

// HasAnyOwnRules performs a fast read-only check (without xtables write locks) to determine
// whether any ASH_FLW_* / KSU_PXY_* chains or FlowGate policy routing rules currently exist.
// Returns true on probe errors so callers always fail-open safely.
func HasAnyOwnRules() bool {
	for _, bin := range []string{"iptables-save", "ip6tables-save"} {
		out, err := run(bin)
		if err != nil {
			return true
		}
		if strings.Contains(out, "ASH_FLW_") || strings.Contains(out, "KSU_PXY_") {
			return true
		}
	}
	for _, args := range [][]string{{"rule", "show"}, {"-6", "rule", "show"}} {
		out, err := run("ip", args...)
		if err != nil {
			return true
		}
		if strings.Contains(out, "lookup "+config.RouteTable) || len(parseLegacyPref150UIDRanges(out)) > 0 {
			return true
		}
	}
	return false
}

// ClearIfPresent avoids contending with netd's xtables locks during early boot / soft reboot
// when no FlowGate chains or policy routes exist (e.g. cold boot or after emulated-soft-reboot.sh).
func ClearIfPresent() {
	if !HasAnyOwnRules() {
		return
	}
	Clear()
}

// Clear removes all ASH_FLW_* (and any legacy KSU_PXY_*) chains and policy routing rules cleanly.
func Clear() {
	for _, c := range []string{ChainNAT, "KSU_PXY_NAT"} {
		delJump("iptables", "nat", "OUTPUT", c)
		flushDelete("iptables", "nat", c)
	}
	for _, c := range []string{ChainOUT, "KSU_PXY_OUT"} {
		delJump("iptables", "mangle", "OUTPUT", c)
		flushDelete("iptables", "mangle", c)
	}
	for _, c := range []string{ChainPRE, "KSU_PXY_PRE"} {
		delJump("iptables", "mangle", "PREROUTING", c)
		flushDelete("iptables", "mangle", c)
	}
	for _, c := range []string{ChainFLT, "KSU_PXY_FLT"} {
		delJump("iptables", "filter", "OUTPUT", c)
		flushDelete("iptables", "filter", c)
	}
	for _, c := range []string{ChainDNS6, ChainBLOCK6, ChainWEB6FLT, "KSU_PXY_BLOCK6", "KSU_PXY_WEB6_FLT"} {
		delJump("ip6tables", "filter", "OUTPUT", c)
		flushDelete("ip6tables", "filter", c)
	}
	if HasIP6TableNat() {
		for _, c := range []string{ChainNAT6, "KSU_PXY_NAT6"} {
			delJump("ip6tables", "nat", "OUTPUT", c)
			flushDelete("ip6tables", "nat", c)
		}
	}
	for _, c := range []string{ChainOUT6} {
		delJump("ip6tables", "mangle", "OUTPUT", c)
		flushDelete("ip6tables", "mangle", c)
	}
	for _, c := range []string{ChainPRE6} {
		delJump("ip6tables", "mangle", "PREROUTING", c)
		flushDelete("ip6tables", "mangle", c)
	}
	for i := 0; i < 8; i++ {
		if _, err := run("ip", "-6", "rule", "del", "fwmark", config.FwMark, "lookup", config.RouteTable); err != nil {
			break
		}
	}
	_, _ = run("ip", "-6", "route", "flush", "table", config.RouteTable)

	for i := 0; i < 8; i++ {
		if _, err := run("ip", "rule", "del", "fwmark", config.FwMark, "lookup", config.RouteTable); err != nil {
			break
		}
	}
	_, _ = run("ip", "route", "flush", "table", config.RouteTable)
	CleanLegacyIPv6Pref150()
}

// CleanLegacyIPv6Pref150 只删除本模块旧版特征的 pref 150 规则
// （uidrange 形式 + unreachable），不碰系统/其他模块的 pref 150 规则。
func CleanLegacyIPv6Pref150() {
	out, err := run("ip", "-6", "rule", "show")
	if err != nil {
		return
	}
	for _, uidRange := range parseLegacyPref150UIDRanges(out) {
		_, _ = run("ip", "-6", "rule", "del", "pref", "150", "uidrange", uidRange, "unreachable")
	}
}

// parseLegacyPref150UIDRanges 从 `ip -6 rule show` 输出中提取
// "150:\tuidrange <lo>-<hi> unreachable" 形式的 uidrange。
func parseLegacyPref150UIDRanges(out string) []string {
	var ranges []string
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != "150:" {
			continue
		}
		uidRange := ""
		unreachable := false
		for i, f := range fields {
			if f == "uidrange" && i+1 < len(fields) {
				uidRange = fields[i+1]
			}
			if f == "unreachable" {
				unreachable = true
			}
		}
		if uidRange != "" && unreachable {
			ranges = append(ranges, uidRange)
		}
	}
	return ranges
}

// hasIP6TProxy 探测内核是否支持 ip6tables mangle TPROXY 目标。
func hasIP6TProxy() bool {
	const probe = "ASH_FLW_PROBE"
	_, _ = run("ip6tables", "-w", "-t", "mangle", "-N", probe)
	defer flushDelete("ip6tables", "mangle", probe)
	_, err := run("ip6tables", "-w", "-t", "mangle", "-A", probe,
		"-p", "udp", "-j", "TPROXY", "--on-ip", "::1", "--on-port",
		fmt.Sprint(config.TProxyPort), "--tproxy-mark", config.FwMark)
	return err == nil
}

// ErrSystemNotReady is returned by Apply when Android boot_completed / system_server is not ready yet.
var ErrSystemNotReady = errors.New("系统尚未完成启动（boot_completed / system_server 未就绪），保持 fail-open 暂不下发规则")

// Apply installs transparent proxy rules atomically (via iptables-restore --noflush with per-rule fallback).
// 任一步失败都返回错误，调用方据此撤规则 fail-open，不留半套规则静默泄漏。
// 开机/软重启保护：boot_completed=1 且 system_server 就绪前绝不下发规则，仅做 fail-open 清理。
func Apply(cfg *config.Config, uids []int, sysProxy *apps.SystemProxy) error {
	Clear()

	if !cfg.Enabled {
		return nil
	}
	if !config.IsSystemReady() {
		logx.Warn("netrules", "boot_completed 或 system_server 未就绪，已 fail-open 清理残留规则并拒绝下发新规则")
		return ErrSystemNotReady
	}
	domActive := cfg.DomainProxyEnabled && len(cfg.DomainRules) > 0
	if len(uids) == 0 && !domActive {
		return nil
	}

	// 1. Policy routing for IPv4 UDP TPROXY
	if len(uids) > 0 {
		if _, err := run("ip", "rule", "add", "fwmark", config.FwMark, "lookup", config.RouteTable, "pref", "100"); err != nil {
			return fmt.Errorf("配置 ip rule 失败: %w", err)
		}
		if _, err := run("ip", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", config.RouteTable); err != nil {
			return fmt.Errorf("配置 ip route 失败: %w", err)
		}
	}

	// 2. Apply IPv4 tables (fast atomic iptables-restore --noflush, fallback to iptables -w)
	v4Batch := BuildIPv4RestorePayload(cfg, uids, sysProxy)
	if err := runRestore("iptables-restore", v4Batch); err != nil {
		if err2 := applyIPv4Fallback(cfg, uids, sysProxy); err2 != nil {
			return err2
		}
	} else if err := hookIPv4Chains(len(uids) > 0); err != nil {
		return err
	}

	// 3. Apply IPv6 tables (NEVER using ip -6 rule pref 150!)
	hasNat6 := HasIP6TableNat()
	tproxy6 := cfg.IPv6 && hasNat6 && len(uids) > 0 && hasIP6TProxy()
	if cfg.IPv6 && hasNat6 && len(uids) > 0 && !tproxy6 {
		// 无法 TPROXY 时 payload 改为 icmp6-no-route 阻断已选应用 IPv6 UDP，防直连泄漏。
		logx.Warn("netrules", "内核不支持 IPv6 TPROXY，已选应用 IPv6 UDP 改为 icmp6-no-route 阻断")
	}
	if tproxy6 {
		if _, err := run("ip", "-6", "rule", "add", "fwmark", config.FwMark, "lookup", config.RouteTable, "pref", "100"); err != nil {
			return fmt.Errorf("配置 ip -6 rule 失败: %w", err)
		}
		if _, err := run("ip", "-6", "route", "replace", "local", "::/0", "dev", "lo", "table", config.RouteTable); err != nil {
			return fmt.Errorf("配置 ip -6 route 失败: %w", err)
		}
	}
	v6Batch := buildIPv6RestorePayload(cfg, uids, hasNat6, tproxy6)
	if v6Batch != "" {
		if err := runRestore("ip6tables-restore", v6Batch); err != nil {
			if err2 := applyIPv6Fallback(cfg, uids, hasNat6, tproxy6); err2 != nil {
				return err2
			}
		} else if err := hookIPv6Chains(cfg, uids, hasNat6, tproxy6, domActive); err != nil {
			return err
		}
	}

	// 4. Lift ColorOS hidden per-UID cellular/network blocks (e.g. Play Store / GMS policy=4)
	// strictly after IsSystemReady() has been verified above.
	ClearOEMNetBlocks(cfg, uids)

	return nil
}

func hookIPv4Chains(hasUIDs bool) error {
	var errs []error
	if _, err := run("iptables", "-w", "-t", "nat", "-I", "OUTPUT", "1", "-j", ChainNAT); err != nil {
		errs = append(errs, fmt.Errorf("挂载 IPv4 NAT 链失败: %w", err))
	}
	if hasUIDs {
		if _, err := run("iptables", "-w", "-t", "mangle", "-I", "OUTPUT", "1", "-j", ChainOUT); err != nil {
			errs = append(errs, fmt.Errorf("挂载 IPv4 mangle OUTPUT 链失败: %w", err))
		}
		if _, err := run("iptables", "-w", "-t", "mangle", "-I", "PREROUTING", "1", "-j", ChainPRE); err != nil {
			errs = append(errs, fmt.Errorf("挂载 IPv4 mangle PREROUTING 链失败: %w", err))
		}
		if _, err := run("iptables", "-w", "-t", "filter", "-I", "OUTPUT", "1", "-j", ChainFLT); err != nil {
			errs = append(errs, fmt.Errorf("挂载 IPv4 filter 链失败: %w", err))
		}
	}
	return errors.Join(errs...)
}

func hookIPv6Chains(cfg *config.Config, uids []int, hasNat6, tproxy6, domActive bool) error {
	var errs []error
	hook := func(table, parent, chain string) {
		if _, err := run("ip6tables", "-w", "-t", table, "-I", parent, "1", "-j", chain); err != nil {
			errs = append(errs, fmt.Errorf("挂载 IPv6 %s %s 链失败: %w", table, chain, err))
		}
	}
	if cfg.IPv6 && hasNat6 && (len(uids) > 0 || domActive) {
		hook("nat", "OUTPUT", ChainNAT6)
	}
	if tproxy6 {
		hook("mangle", "OUTPUT", ChainOUT6)
		hook("mangle", "PREROUTING", ChainPRE6)
	}
	if len(uids) > 0 {
		hook("filter", "OUTPUT", ChainBLOCK6)
	}
	if domActive && !(cfg.IPv6 && hasNat6) {
		hook("filter", "OUTPUT", ChainWEB6FLT)
	}
	if cfg.DNSIntercept && (len(uids) > 0 || domActive) {
		hook("filter", "OUTPUT", ChainDNS6)
	}
	return errors.Join(errs...)
}

// BuildIPv4RestorePayload generates an atomic `iptables-restore --noflush` specification.
func BuildIPv4RestorePayload(cfg *config.Config, uids []int, sysProxy *apps.SystemProxy) string {
	domActive := cfg.DomainProxyEnabled && len(cfg.DomainRules) > 0
	bypassHost, bypassPort := validBypassProxy(cfg, sysProxy)

	var b strings.Builder

	// *nat
	b.WriteString("*nat\n")
	fmt.Fprintf(&b, ":%s - [0:0]\n", ChainNAT)
	fmt.Fprintf(&b, "-A %s -m mark --mark %s -j RETURN\n", ChainNAT, config.FwMark)
	// Exclude mihomo itself (uid=0, gid=CoreGID) BEFORE global DNS 53 redirect to avoid DNS loops,
	// while still catching Android netd (uid=0, gid=0 or uid=1051) and all app DNS queries.
	fmt.Fprintf(&b, "-A %s -m owner --uid-owner 0 --gid-owner %d -j RETURN\n", ChainNAT, config.CoreGID)
	if bypassHost != "" {
		fmt.Fprintf(&b, "-A %s -d %s -p tcp --dport %d -j RETURN\n", ChainNAT, bypassHost, bypassPort)
	}
	if cfg.DNSIntercept && (len(uids) > 0 || domActive) {
		fmt.Fprintf(&b, "-A %s -p udp --dport 53 -j REDIRECT --to-ports %d\n", ChainNAT, config.DNSPort)
		fmt.Fprintf(&b, "-A %s -p tcp --dport 53 -j REDIRECT --to-ports %d\n", ChainNAT, config.DNSPort)
	}
	fmt.Fprintf(&b, "-A %s -m owner --uid-owner 0 -j RETURN\n", ChainNAT)
	if len(uids) > 0 {
		for _, uid := range uids {
			if cfg.DNSIntercept {
				fmt.Fprintf(&b, "-A %s -p tcp --dport 123 -m owner --uid-owner %d -j ACCEPT\n", ChainNAT, uid)
			} else {
				// 关闭 DNS 拦截时 TCP 53/123 与 UDP 一致豁免直连，不进代理。
				fmt.Fprintf(&b, "-A %s -p tcp -m multiport --dports 53,123 -m owner --uid-owner %d -j ACCEPT\n", ChainNAT, uid)
			}
		}
	}
	for _, cidr := range bypassCIDRsV4 {
		fmt.Fprintf(&b, "-A %s -d %s -j RETURN\n", ChainNAT, cidr)
	}
	for _, uid := range uids {
		fmt.Fprintf(&b, "-A %s -p tcp -m owner --uid-owner %d -j REDIRECT --to-ports %d\n", ChainNAT, uid, config.RedirPort)
	}
	if domActive {
		fmt.Fprintf(&b, "-A %s -p tcp -m multiport --dports 80,443 -j REDIRECT --to-ports %d\n", ChainNAT, config.WebRedirPort)
	}
	b.WriteString("COMMIT\n")

	if len(uids) > 0 {
		// *mangle
		b.WriteString("*mangle\n")
		fmt.Fprintf(&b, ":%s - [0:0]\n", ChainOUT)
		fmt.Fprintf(&b, ":%s - [0:0]\n", ChainPRE)
		fmt.Fprintf(&b, "-A %s -m mark --mark %s -j RETURN\n", ChainOUT, config.FwMark)
		fmt.Fprintf(&b, "-A %s -m owner --uid-owner 0 -j RETURN\n", ChainOUT)
		if bypassHost != "" {
			fmt.Fprintf(&b, "-A %s -d %s -p tcp --dport %d -j RETURN\n", ChainOUT, bypassHost, bypassPort)
		}
		for _, cidr := range bypassCIDRsV4 {
			fmt.Fprintf(&b, "-A %s -d %s -j RETURN\n", ChainOUT, cidr)
		}
		for _, uid := range uids {
			fmt.Fprintf(&b, "-A %s -p tcp -m owner --uid-owner %d -j ACCEPT\n", ChainOUT, uid)
			fmt.Fprintf(&b, "-A %s -p udp -m multiport --dports 53,80,123,443 -m owner --uid-owner %d -j ACCEPT\n", ChainOUT, uid)
			fmt.Fprintf(&b, "-A %s -p udp -m owner --uid-owner %d -j MARK --set-mark %s\n", ChainOUT, uid, config.FwMark)
			fmt.Fprintf(&b, "-A %s -p udp -m owner --uid-owner %d -j ACCEPT\n", ChainOUT, uid)
		}
		fmt.Fprintf(&b, "-A %s -p udp -m mark --mark %s -j TPROXY --on-ip 127.0.0.1 --on-port %d --tproxy-mark %s\n",
			ChainPRE, config.FwMark, config.TProxyPort, config.FwMark)
		b.WriteString("COMMIT\n")

		// *filter
		b.WriteString("*filter\n")
		fmt.Fprintf(&b, ":%s - [0:0]\n", ChainFLT)
		fmt.Fprintf(&b, "-A %s -m mark --mark %s -j RETURN\n", ChainFLT, config.FwMark)
		fmt.Fprintf(&b, "-A %s -m owner --uid-owner 0 -j RETURN\n", ChainFLT)
		fmt.Fprintf(&b, "-A %s -p tcp --dport %d -j ACCEPT\n", ChainFLT, config.RedirPort)
		if domActive {
			fmt.Fprintf(&b, "-A %s -p tcp --dport %d -j ACCEPT\n", ChainFLT, config.WebRedirPort)
		}
		if cfg.DNSIntercept {
			fmt.Fprintf(&b, "-A %s -p udp --dport %d -j ACCEPT\n", ChainFLT, config.DNSPort)
			fmt.Fprintf(&b, "-A %s -p tcp --dport %d -j ACCEPT\n", ChainFLT, config.DNSPort)
		}
		for _, cidr := range bypassCIDRsV4 {
			fmt.Fprintf(&b, "-A %s -d %s -j RETURN\n", ChainFLT, cidr)
		}
		for _, uid := range uids {
			fmt.Fprintf(&b, "-A %s -p udp -m multiport --dports 80,443 -m owner --uid-owner %d -j REJECT --reject-with icmp-port-unreachable\n", ChainFLT, uid)
		}
		b.WriteString("COMMIT\n")
	}

	return b.String()
}

// BuildIPv6RestorePayload generates an atomic `ip6tables-restore --noflush` specification.
// 默认按支持 IPv6 TPROXY 生成；Apply 探测不支持时走 buildIPv6RestorePayload 的阻断分支。
func BuildIPv6RestorePayload(cfg *config.Config, uids []int, hasNat6 bool) string {
	return buildIPv6RestorePayload(cfg, uids, hasNat6, true)
}

func buildIPv6RestorePayload(cfg *config.Config, uids []int, hasNat6, tproxy6 bool) string {
	domActive := cfg.DomainProxyEnabled && len(cfg.DomainRules) > 0
	if len(uids) == 0 && !domActive {
		return ""
	}

	var b strings.Builder
	if cfg.IPv6 && hasNat6 {
		b.WriteString("*nat\n")
		fmt.Fprintf(&b, ":%s - [0:0]\n", ChainNAT6)
		fmt.Fprintf(&b, "-A %s -m mark --mark %s -j RETURN\n", ChainNAT6, config.FwMark)
		fmt.Fprintf(&b, "-A %s -m owner --uid-owner 0 -j RETURN\n", ChainNAT6)
		for _, uid := range uids {
			// TCP 53 豁免不进 redir 入口：开启 DNS 拦截时由 ASH_FLW_DNS6 立即拒绝并回退到 IPv4 1053；
			// 关闭 DNS 拦截时直连放行。
			fmt.Fprintf(&b, "-A %s -p tcp -m multiport --dports 53,123 -m owner --uid-owner %d -j ACCEPT\n", ChainNAT6, uid)
		}
		for _, cidr := range bypassCIDRsV6 {
			fmt.Fprintf(&b, "-A %s -d %s -j RETURN\n", ChainNAT6, cidr)
		}
		for _, uid := range uids {
			fmt.Fprintf(&b, "-A %s -p tcp -m owner --uid-owner %d -j REDIRECT --to-ports %d\n", ChainNAT6, uid, config.RedirPort)
		}
		if domActive {
			fmt.Fprintf(&b, "-A %s -p tcp -m multiport --dports 80,443 -j REDIRECT --to-ports %d\n", ChainNAT6, config.WebRedirPort)
		}
		b.WriteString("COMMIT\n")

		if len(uids) > 0 && tproxy6 {
			// 已选应用 IPv6 UDP 经 mangle 打标 + PREROUTING TPROXY 入内核，不再直连泄漏。
			// UDP 53 始终不走 TPROXY（防把运营商 IPv6 DNS 发到境外节点），开启 DNS 拦截时由 ASH_FLW_DNS6 触发快速回退 IPv4 1053。
			b.WriteString("*mangle\n")
			fmt.Fprintf(&b, ":%s - [0:0]\n", ChainOUT6)
			fmt.Fprintf(&b, ":%s - [0:0]\n", ChainPRE6)
			fmt.Fprintf(&b, "-A %s -m mark --mark %s -j RETURN\n", ChainOUT6, config.FwMark)
			fmt.Fprintf(&b, "-A %s -m owner --uid-owner 0 -j RETURN\n", ChainOUT6)
			for _, cidr := range bypassCIDRsV6 {
				fmt.Fprintf(&b, "-A %s -d %s -j RETURN\n", ChainOUT6, cidr)
			}
			for _, uid := range uids {
				fmt.Fprintf(&b, "-A %s -p tcp -m owner --uid-owner %d -j ACCEPT\n", ChainOUT6, uid)
				fmt.Fprintf(&b, "-A %s -p udp -m multiport --dports 53,80,123,443 -m owner --uid-owner %d -j ACCEPT\n", ChainOUT6, uid)
				fmt.Fprintf(&b, "-A %s -p udp -m owner --uid-owner %d -j MARK --set-mark %s\n", ChainOUT6, uid, config.FwMark)
				fmt.Fprintf(&b, "-A %s -p udp -m owner --uid-owner %d -j ACCEPT\n", ChainOUT6, uid)
			}
			fmt.Fprintf(&b, "-A %s -p udp -m mark --mark %s -j TPROXY --on-ip ::1 --on-port %d --tproxy-mark %s\n",
				ChainPRE6, config.FwMark, config.TProxyPort, config.FwMark)
			b.WriteString("COMMIT\n")
		}
		if len(uids) > 0 || cfg.DNSIntercept {
			b.WriteString("*filter\n")
			if cfg.DNSIntercept {
				writeDNS6Chain(&b)
			}
			if len(uids) > 0 {
				fmt.Fprintf(&b, ":%s - [0:0]\n", ChainBLOCK6)
				fmt.Fprintf(&b, "-A %s -m mark --mark %s -j RETURN\n", ChainBLOCK6, config.FwMark)
				fmt.Fprintf(&b, "-A %s -m owner --uid-owner 0 -j RETURN\n", ChainBLOCK6)
				for _, cidr := range bypassCIDRsV6 {
					fmt.Fprintf(&b, "-A %s -d %s -j RETURN\n", ChainBLOCK6, cidr)
				}
				for _, uid := range uids {
					// QUIC 快速回退到 TCP；无 TPROXY 时其余 UDP 全部阻断防泄漏
					// （53 仅在关闭 DNS 拦截时放行，123 NTP 放行）。
					fmt.Fprintf(&b, "-A %s -p udp -m multiport --dports 80,443 -m owner --uid-owner %d -j REJECT --reject-with icmp6-port-unreachable\n", ChainBLOCK6, uid)
					if !tproxy6 {
						if !cfg.DNSIntercept {
							fmt.Fprintf(&b, "-A %s -p udp --dport 53 -m owner --uid-owner %d -j ACCEPT\n", ChainBLOCK6, uid)
						}
						fmt.Fprintf(&b, "-A %s -p udp --dport 123 -m owner --uid-owner %d -j ACCEPT\n", ChainBLOCK6, uid)
						fmt.Fprintf(&b, "-A %s -p udp -m owner --uid-owner %d -j REJECT --reject-with icmp6-no-route\n", ChainBLOCK6, uid)
					}
				}
			}
			b.WriteString("COMMIT\n")
		}
		return b.String()
	}

	// IPv6 disabled OR kernel lacks ip6table_nat:
	b.WriteString("*filter\n")
	if cfg.DNSIntercept {
		writeDNS6Chain(&b)
	}
	if len(uids) > 0 {
		fmt.Fprintf(&b, ":%s - [0:0]\n", ChainBLOCK6)
		fmt.Fprintf(&b, "-A %s -m mark --mark %s -j RETURN\n", ChainBLOCK6, config.FwMark)
		fmt.Fprintf(&b, "-A %s -m owner --uid-owner 0 -j RETURN\n", ChainBLOCK6)
		for _, cidr := range bypassCIDRsV6 {
			fmt.Fprintf(&b, "-A %s -d %s -j RETURN\n", ChainBLOCK6, cidr)
		}
		for _, uid := range uids {
			fmt.Fprintf(&b, "-A %s -m owner --uid-owner %d -j REJECT --reject-with icmp6-no-route\n", ChainBLOCK6, uid)
		}
	}
	if domActive {
		// Fast-reject non-domestic IPv6 80/443 so browsers fall back to IPv4 web-redir:17895 in <1ms
		// while preserving full native IPv6 for domestic CN networks!
		fmt.Fprintf(&b, ":%s - [0:0]\n", ChainWEB6FLT)
		fmt.Fprintf(&b, "-A %s -m mark --mark %s -j RETURN\n", ChainWEB6FLT, config.FwMark)
		fmt.Fprintf(&b, "-A %s -m owner --uid-owner 0 -j RETURN\n", ChainWEB6FLT)
		for _, cidr := range bypassCIDRsV6 {
			fmt.Fprintf(&b, "-A %s -d %s -j RETURN\n", ChainWEB6FLT, cidr)
		}
		for _, cidr := range cnDirectCIDRsV6 {
			fmt.Fprintf(&b, "-A %s -d %s -j RETURN\n", ChainWEB6FLT, cidr)
		}
		fmt.Fprintf(&b, "-A %s -p tcp -m multiport --dports 80,443 -j REJECT --reject-with icmp6-no-route\n", ChainWEB6FLT)
		fmt.Fprintf(&b, "-A %s -p udp -m multiport --dports 80,443 -j REJECT --reject-with icmp6-port-unreachable\n", ChainWEB6FLT)
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

func writeDNS6Chain(b *strings.Builder) {
	// Reject non-mihomo IPv6 DNS (port 53, e.g. carrier 2408:8888::8) with instant icmp6-port-unreachable
	// so Android netd falls back in <1ms to IPv4 DNS -> ASH_FLW_NAT -> mihomo 127.0.0.1:1053,
	// preventing carrier IPv6 DNS poisoning while preserving native IPv6 data for unselected domestic apps.
	fmt.Fprintf(b, ":%s - [0:0]\n", ChainDNS6)
	fmt.Fprintf(b, "-A %s -m mark --mark %s -j RETURN\n", ChainDNS6, config.FwMark)
	fmt.Fprintf(b, "-A %s -m owner --uid-owner 0 --gid-owner %d -j RETURN\n", ChainDNS6, config.CoreGID)
	fmt.Fprintf(b, "-A %s -d ::1/128 -j RETURN\n", ChainDNS6)
	fmt.Fprintf(b, "-A %s -p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable\n", ChainDNS6)
	fmt.Fprintf(b, "-A %s -p tcp --dport 53 -j REJECT --reject-with icmp6-port-unreachable\n", ChainDNS6)
}

func validBypassProxy(cfg *config.Config, sysProxy *apps.SystemProxy) (string, int) {
	if !cfg.BypassSystemProxy || sysProxy == nil || sysProxy.Port <= 0 {
		return "", 0
	}
	ip := net.ParseIP(strings.TrimSpace(sysProxy.Host))
	if ip == nil || ip.To4() == nil || ip.IsLoopback() {
		return "", 0
	}
	return ip.To4().String(), sysProxy.Port
}

func applyIPv4Fallback(cfg *config.Config, uids []int, sysProxy *apps.SystemProxy) error {
	payload := BuildIPv4RestorePayload(cfg, uids, sysProxy)
	if err := execPayloadLineByLine("iptables", payload); err != nil {
		return err
	}
	return hookIPv4Chains(len(uids) > 0)
}

func applyIPv6Fallback(cfg *config.Config, uids []int, hasNat6, tproxy6 bool) error {
	payload := buildIPv6RestorePayload(cfg, uids, hasNat6, tproxy6)
	if err := execPayloadLineByLine("ip6tables", payload); err != nil {
		return err
	}
	domActive := cfg.DomainProxyEnabled && len(cfg.DomainRules) > 0
	return hookIPv6Chains(cfg, uids, hasNat6, tproxy6, domActive)
}

// execPayloadLineByLine 逐行下发 payload，收集并汇总所有错误（链已存在不算错误）。
func execPayloadLineByLine(bin, payload string) error {
	curTable := ""
	var errs []error
	for _, line := range strings.Split(payload, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line == "COMMIT" {
			continue
		}
		if strings.HasPrefix(line, "*") {
			curTable = line[1:]
			continue
		}
		if strings.HasPrefix(line, ":") {
			chain := strings.Fields(line[1:])[0]
			if _, err := run(bin, "-w", "-t", curTable, "-N", chain); err != nil &&
				!strings.Contains(err.Error(), "already exists") && !strings.Contains(err.Error(), "Chain already exists") {
				errs = append(errs, fmt.Errorf("创建链 %s/%s 失败: %w", curTable, chain, err))
			}
			if _, err := run(bin, "-w", "-t", curTable, "-F", chain); err != nil {
				errs = append(errs, fmt.Errorf("清空链 %s/%s 失败: %w", curTable, chain, err))
			}
			continue
		}
		args := append([]string{"-w", "-t", curTable}, strings.Fields(line)...)
		if _, err := run(bin, args...); err != nil {
			errs = append(errs, fmt.Errorf("%s %s 失败: %w", bin, line, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("规则逐行下发有 %d 条失败: %w", len(errs), errors.Join(errs...))
	}
	return nil
}

func runRestore(bin, payload string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--noflush")
	cmd.Stdin = strings.NewReader(payload)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %s", err, strings.TrimSpace(errBuf.String()))
	}
	return nil
}

// RuleHealth captures detailed iptables/TPROXY/DNS rule verification state for watchdog self-checks.
type RuleHealth struct {
	NATOK         bool
	MangleOutOK   bool
	ManglePreOK   bool
	FilterOK      bool
	PolicyRouteOK bool
	DNSRuleOK     bool
	IPv6OK        bool
	Missing       []string
}

func (h RuleHealth) AllOK() bool {
	return len(h.Missing) == 0
}

// CheckHealth performs a full self-check of iptables, TPROXY mangle/PREROUTING, policy routes,
// DNS 53 interception, and IPv6 fallback chains for the active configuration.
func CheckHealth(cfg *config.Config, hasUIDs bool) RuleHealth {
	h := RuleHealth{
		NATOK:         true,
		MangleOutOK:   true,
		ManglePreOK:   true,
		FilterOK:      true,
		PolicyRouteOK: true,
		DNSRuleOK:     true,
		IPv6OK:        true,
	}
	domActive := cfg.DomainProxyEnabled && len(cfg.DomainRules) > 0
	if !hasUIDs && !domActive {
		return h
	}
	if !chainJumped("iptables", "nat", "OUTPUT", ChainNAT) {
		h.NATOK = false
		h.Missing = append(h.Missing, "IPv4 NAT OUTPUT")
	}
	if hasUIDs {
		if !chainJumped("iptables", "mangle", "OUTPUT", ChainOUT) {
			h.MangleOutOK = false
			h.Missing = append(h.Missing, "IPv4 mangle OUTPUT")
		}
		if !chainJumped("iptables", "mangle", "PREROUTING", ChainPRE) {
			h.ManglePreOK = false
			h.Missing = append(h.Missing, "IPv4 TPROXY PREROUTING")
		}
		if !chainJumped("iptables", "filter", "OUTPUT", ChainFLT) {
			h.FilterOK = false
			h.Missing = append(h.Missing, "IPv4 filter OUTPUT")
		}
		if !PolicyRouteHealthy(true) {
			h.PolicyRouteOK = false
			h.Missing = append(h.Missing, "策略路由 table "+config.RouteTable)
		}
		if !chainJumped("ip6tables", "filter", "OUTPUT", ChainBLOCK6) {
			h.IPv6OK = false
			h.Missing = append(h.Missing, "IPv6 filter "+ChainBLOCK6)
		}
	}
	if cfg.DNSIntercept && (hasUIDs || domActive) {
		if !DNSInterceptApplied() {
			h.DNSRuleOK = false
			h.Missing = append(h.Missing, "DNS 53 劫持规则")
		}
		if !chainJumped("ip6tables", "filter", "OUTPUT", ChainDNS6) {
			h.DNSRuleOK = false
			h.Missing = append(h.Missing, "IPv6 DNS 回退链 "+ChainDNS6)
		}
	}
	if domActive && !(cfg.IPv6 && HasIP6TableNat()) {
		if !chainJumped("ip6tables", "filter", "OUTPUT", ChainWEB6FLT) {
			h.IPv6OK = false
			h.Missing = append(h.Missing, "IPv6 web fallback "+ChainWEB6FLT)
		}
	}
	return h
}

// DNSInterceptApplied verifies that ASH_FLW_NAT actively redirects port 53 to local DNS port.
func DNSInterceptApplied() bool {
	out, err := run("iptables", "-w", "-t", "nat", "-S", ChainNAT)
	if err != nil {
		return false
	}
	return strings.Contains(out, "--dport 53") && strings.Contains(out, fmt.Sprintf("--to-ports %d", config.DNSPort))
}

// IsApplied 检查 NAT 跳转已挂载，且 mangle/filter 链存在时其 OUTPUT/PREROUTING 跳转也已挂载。
func IsApplied() bool {
	if !chainJumped("iptables", "nat", "OUTPUT", ChainNAT) {
		return false
	}
	if chainExists("iptables", "mangle", ChainOUT) && !chainJumped("iptables", "mangle", "OUTPUT", ChainOUT) {
		return false
	}
	if chainExists("iptables", "mangle", ChainPRE) && !chainJumped("iptables", "mangle", "PREROUTING", ChainPRE) {
		return false
	}
	if chainExists("iptables", "filter", ChainFLT) && !chainJumped("iptables", "filter", "OUTPUT", ChainFLT) {
		return false
	}
	return true
}

func chainJumped(bin, table, parent, chain string) bool {
	out, err := run(bin, "-w", "-t", table, "-S", parent)
	if err != nil {
		return false
	}
	return strings.Contains(out, "-j "+chain)
}

func chainExists(bin, table, chain string) bool {
	_, err := run(bin, "-w", "-t", table, "-S", chain)
	return err == nil
}

func PolicyRouteHealthy(needUIDRoute bool) bool {
	if !needUIDRoute {
		return true
	}
	out, err := run("ip", "rule", "show")
	if err != nil || !strings.Contains(out, config.RouteTable) {
		return false
	}
	routeOut, err := run("ip", "route", "show", "table", config.RouteTable)
	if err != nil {
		return false
	}
	return strings.Contains(routeOut, "local") && strings.Contains(routeOut, "lo")
}

func DumpRules() string {
	var b strings.Builder
	sections := []struct {
		title string
		cmd   []string
	}{
		{"iptables -t nat -L ASH_FLW_NAT -n -v", []string{"iptables", "-w", "-t", "nat", "-L", ChainNAT, "-n", "-v"}},
		{"iptables -t mangle -L ASH_FLW_OUT -n -v", []string{"iptables", "-w", "-t", "mangle", "-L", ChainOUT, "-n", "-v"}},
		{"iptables -t filter -L ASH_FLW_FLT -n -v", []string{"iptables", "-w", "-t", "filter", "-L", ChainFLT, "-n", "-v"}},
		{"ip6tables -t filter -L ASH_FLW_DNS6 -n -v", []string{"ip6tables", "-w", "-t", "filter", "-L", ChainDNS6, "-n", "-v"}},
		{"ip6tables -t filter -L ASH_FLW_BLOCK6 -n -v", []string{"ip6tables", "-w", "-t", "filter", "-L", ChainBLOCK6, "-n", "-v"}},
		{"ip6tables -t filter -L ASH_FLW_WEB6 -n -v", []string{"ip6tables", "-w", "-t", "filter", "-L", ChainWEB6FLT, "-n", "-v"}},
		{"ip rule show", []string{"ip", "rule", "show"}},
		{"ip -6 rule show", []string{"ip", "-6", "rule", "show"}},
	}
	for _, s := range sections {
		b.WriteString("### " + s.title + "\n")
		out, err := run(s.cmd[0], s.cmd[1:]...)
		if err != nil {
			b.WriteString("(unavailable: " + err.Error() + ")\n\n")
		} else {
			b.WriteString(strings.TrimSpace(out) + "\n\n")
		}
	}
	return b.String()
}

func delJump(bin, table, parent, target string) {
	for i := 0; i < 4; i++ {
		if _, err := run(bin, "-w", "-t", table, "-D", parent, "-j", target); err != nil {
			break
		}
	}
}

func flushDelete(bin, table, chain string) {
	_, _ = run(bin, "-w", "-t", table, "-F", chain)
	_, _ = run(bin, "-w", "-t", table, "-X", chain)
}

func run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.String(), fmt.Errorf("%s", msg)
	}
	return out.String(), nil
}
