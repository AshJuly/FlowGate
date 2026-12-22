//go:build !windows

package mihomo

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

func configureProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
}

// EscapeCgroup moves pid out of any Android app cgroup (e.g. SukiSU Nova's uid_10xxx
// cgroup that ColorOS HANS / Android freezer freezes when the manager app is backgrounded)
// into the root cgroup and protects it from LMKD.
func EscapeCgroup(pid int) {
	if pid <= 0 {
		return
	}
	// 已不在 app cgroup 时不重复写 cgroup.procs（watchdog 每 45s 会调一次，
	// 重复写既无意义又可能触发 OEM freezer 的异常路径）；仅保 oom 保护。
	if !IsInAppCgroup(pid) {
		_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", pid), []byte("-900"), 0o644)
		return
	}
	pidBytes := []byte(strconv.Itoa(pid))
	targets := []string{
		"/sys/fs/cgroup/cgroup.procs",
		"/sys/fs/cgroup/freezer/cgroup.procs",
		"/dev/freezer/cgroup.procs",
		"/dev/cpuset/cgroup.procs",
		"/dev/cpuctl/cgroup.procs",
		"/dev/blkio/cgroup.procs",
		"/acct/cgroup.procs",
	}
	for _, p := range targets {
		if _, err := os.Stat(p); err == nil {
			_ = os.WriteFile(p, pidBytes, 0o644)
		}
	}
	// Protect core/daemon from Android LMKD background kills
	_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", pid), []byte("-900"), 0o644)
}

// IsInAppCgroup reports whether pid is still trapped inside an Android app uid_ cgroup
// (which can be frozen by OEM freezer like ColorOS HANS).
func IsInAppCgroup(pid int) bool {
	if pid <= 0 {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return false
	}
	// 只看每行第三段的 cgroup 路径。注意不能匹配 "freezer" 字样：它出现在
	// 层级名里（如 "5:freezer:/"），逃逸成功后依然存在，会导致 watchdog
	// 每轮都误判“还在 app cgroup”并刷屏 escaping 日志。
	for _, line := range strings.Split(string(b), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) == 3 && strings.Contains(parts[2], "/uid_") {
			return true
		}
	}
	return false
}
