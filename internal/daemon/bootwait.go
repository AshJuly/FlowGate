package daemon

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// 开机/软重启时序防护：
//
// service.sh 在 late_start 阶段拉起 daemon，此时 zygote/system_server
// 可能正在重建（软重启）。若 daemon 立即装 iptables/ip rule 规则，
// 被选应用（含系统组件 uid）的流量会被劫持到尚未就绪的 mihomo，
// DNS 53 也被 REDIRECT，system_server 开机阶段依赖网络/DNS 的服务
// 超时，表现为卡开机动画。硬重启时序不同所以不复现。
//
// 因此装规则前必须同时满足：
//  1. sys.boot_completed=1（硬重启；软重启该属性不重置，恒为 1，
//     单靠它不够，所以还要第 2 条）；
//  2. system_server 稳定：pid 连续采样不变且存活足够久
//     （进程年龄 >=15s 直接判稳定，热切换/手动重启 daemon 时
//     不必白等；否则观察同一 pid 持续 10s）。
//
// 总等待上限 180s，超时记录日志后继续装规则，避免代理永久不生效。

const (
	bootWaitTimeout    = 180 * time.Second
	bootPollInterval   = 2 * time.Second
	sysServerMinAge    = 15 * time.Second
	sysServerStableFor = 10 * time.Second
	clkTck             = 100 // Android/Linux USER_HZ，/proc/<pid>/stat starttime 单位
)

// waitSystemReady 阻塞等待系统就绪（见上）。stopCh 关闭时提前返回 false。
func waitSystemReady(stopCh <-chan struct{}) bool {
	// 非 Android 环境（开发机测试）：无 getprop、无 /proc，直接放行。
	if !isAndroid() {
		return true
	}
	start := time.Now()
	deadline := start.Add(bootWaitTimeout)
	lastPID := 0
	var stableSince time.Time
	loggedWait := false

	for {
		bootDone := bootCompleted()
		pid, age := systemServerInfo()
		now := time.Now()

		sysStable := false
		if pid > 0 {
			if age >= sysServerMinAge {
				sysStable = true
			} else {
				if pid != lastPID {
					lastPID = pid
					stableSince = now
				} else if now.Sub(stableSince) >= sysServerStableFor {
					sysStable = true
				}
			}
		} else {
			lastPID = 0
		}

		if bootDone && sysStable {
			if loggedWait {
				fmt.Printf("[daemon] system ready (boot_completed=1, system_server pid=%d age=%s), waited %s\n",
					pid, age.Round(time.Second), now.Sub(start).Round(time.Second))
			}
			return true
		}

		if now.After(deadline) {
			fmt.Fprintf(os.Stderr,
				"[daemon] wait system ready timeout after %s (boot_completed=%v system_server pid=%d age=%s), applying rules anyway\n",
				bootWaitTimeout, bootDone, pid, age.Round(time.Second))
			return true
		}

		if !loggedWait {
			fmt.Printf("[daemon] waiting for system ready before applying rules (boot_completed=%v system_server pid=%d age=%s)\n",
				bootDone, pid, age.Round(time.Second))
			loggedWait = true
		}

		select {
		case <-stopCh:
			return false
		case <-time.After(bootPollInterval):
		}
	}
}

func isAndroid() bool {
	if _, err := os.Stat("/system/build.prop"); err == nil {
		return true
	}
	_, err := os.Stat("/system/bin/getprop")
	return err == nil
}

func bootCompleted() bool {
	for _, bin := range []string{"/system/bin/getprop", "getprop"} {
		out, err := exec.Command(bin, "sys.boot_completed").Output()
		if err == nil {
			return strings.TrimSpace(string(out)) == "1"
		}
	}
	// getprop 不可用时不阻断，靠 system_server 稳定检测兜底。
	return true
}

// systemServerInfo 返回 system_server 的 pid 与进程年龄；找不到返回 0。
func systemServerInfo() (int, time.Duration) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, 0
	}
	uptime := procUptime()
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		raw, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err != nil {
			continue
		}
		cmd := strings.TrimRight(string(raw), "\x00")
		if cmd != "system_server" {
			continue
		}
		return pid, processAge(pid, uptime)
	}
	return 0, 0
}

func procUptime() float64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(fields[0], 64)
	return v
}

// processAge 用 /proc/<pid>/stat 的 starttime（字段 22，自开机起的
// clock ticks）与 /proc/uptime 算进程年龄。解析失败返回 0（按不稳定处理，
// 走观察同一 pid 持续时间的路径）。
func processAge(pid int, uptime float64) time.Duration {
	if uptime <= 0 {
		return 0
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	startTicks, ok := parseStatStartTicks(string(raw))
	if !ok {
		return 0
	}
	ageSec := uptime - float64(startTicks)/clkTck
	if ageSec < 0 {
		return 0
	}
	return time.Duration(ageSec * float64(time.Second))
}

// parseStatStartTicks 提取 stat 字段 22 starttime。comm 字段在括号内
// 且可能含空格/括号，从最后一个 ')' 之后开始数：其后第一个字段是
// state（字段 3），starttime 是其后第 20 个字段。
func parseStatStartTicks(stat string) (uint64, bool) {
	idx := strings.LastIndex(stat, ")")
	if idx < 0 {
		return 0, false
	}
	fields := strings.Fields(stat[idx+1:])
	// fields[0]=state(3) ... fields[19]=starttime(22)
	if len(fields) < 20 {
		return 0, false
	}
	v, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
