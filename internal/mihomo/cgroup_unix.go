//go:build !windows

package mihomo

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"flowgate/internal/config"
)

func ConfigureDetachedProc(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
}

func configureProcAttr(cmd *exec.Cmd) {
	attr := &syscall.SysProcAttr{
		Setsid: true,
	}
	// Run mihomo as uid=0, gid=CoreGID (3005 / AID_NET_ADMIN) under root so iptables can
	// exclude mihomo's own sockets via `-m owner --uid-owner 0 --gid-owner 3005 -j RETURN`
	// while still globally intercepting Android netd DNS (uid=0, gid=0 or uid=1051).
	if os.Geteuid() == 0 {
		attr.Credential = &syscall.Credential{
			Uid:    0,
			Gid:    config.CoreGID,
			Groups: []uint32{3003, 3004, config.CoreGID},
		}
	}
	cmd.SysProcAttr = attr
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
