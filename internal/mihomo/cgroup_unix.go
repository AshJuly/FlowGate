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

func ConfigureDetachedProc(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
}

func configureProcAttr(cmd *exec.Cmd) {
	ConfigureDetachedProc(cmd)
}

// EscapeCgroup moves pid out of any Android app cgroup (e.g. SukiSU Nova's uid_10xxx
// cgroup that ColorOS HANS / Android freezer freezes when the manager app is backgrounded)
// into the root cgroup and protects it from LMKD.
func EscapeCgroup(pid int) {
	if pid <= 0 {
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

// IsInAppCgroup reports whether pid is trapped inside an Android app uid_ cgroup
// or a non-root freezer cgroup (e.g. ColorOS HANS). Root cgroup lines like "2:freezer:/"
// must NOT be treated as trapped.
func IsInAppCgroup(pid int) bool {
	if pid <= 0 {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return false
	}
	return isTrappedCgroupContent(string(b))
}

func isTrappedCgroupContent(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		ctrl, cgPath := parts[1], parts[2]
		if strings.Contains(cgPath, "/uid_") {
			return true
		}
		if strings.Contains(ctrl, "freezer") && cgPath != "" && cgPath != "/" {
			return true
		}
	}
	return false
}
