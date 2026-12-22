// Package procs 扫描 /proc 定位并清理 FlowGate 残留进程。
//
// 软重启（zygote 重启）时 setsid 脱离的旧 daemon / mihomo 不会随系统服务
// 一起死，service.sh 又拉起新实例，于是多实例并发抢端口、重复加 iptables
// 规则、watchdog 互相重启对方的内核，最终卡开机动画。这里按 cmdline
// 精确匹配清理所有残留，而不是只信 pid 文件（pid 文件只记录最后一个实例）。
package procs

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Alive 判断进程是否存活（僵尸进程视为已死，其 /proc 目录仍存在但 cmdline 为空）。
func Alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	// stat 格式：pid (comm) state ...，comm 可含空格/括号，取最后一个 ')' 之后。
	s := string(stat)
	i := strings.LastIndex(s, ")")
	if i < 0 || i+2 >= len(s) {
		return true
	}
	return s[i+2] != 'Z' && s[i+2] != 'X'
}

// Cmdline 返回进程参数列表；读不到返回 nil。
func Cmdline(pid int) []string {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || len(raw) == 0 {
		return nil
	}
	parts := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
	out := parts[:0]
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func baseIs(argv0, name string) bool {
	return filepath.Base(argv0) == name
}

// IsDaemonArgs 判断参数是否为 flowgate 守护进程（service 子命令）。
// 必须带子命令匹配，避免误杀 WebUI 桥接的 `flowgate api ...`、
// `_job`、`init` 等短命 CLI 进程。argv0 兼容 modules/ 与 modules_update/
// 两种模块路径（热切换时新版在 modules_update 下运行）。
func IsDaemonArgs(args []string) bool {
	return len(args) >= 2 && baseIs(args[0], "flowgate") && args[1] == "service"
}

// IsMihomoArgs 判断参数是否为本模块的 mihomo 内核。
func IsMihomoArgs(args []string) bool {
	return len(args) >= 1 && baseIs(args[0], "mihomo")
}

func scan(match func([]string) bool) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if args := Cmdline(pid); args != nil && match(args) && Alive(pid) {
			pids = append(pids, pid)
		}
	}
	return pids
}

// DaemonPIDs 返回所有 flowgate service 进程（含调用者自身）。
func DaemonPIDs() []int { return scan(IsDaemonArgs) }

// MihomoPIDs 返回所有 mihomo 进程。
func MihomoPIDs() []int { return scan(IsMihomoArgs) }

// KillPIDs 对给定 pid 先 SIGTERM、等最多 2s、仍存活再 SIGKILL 并等最多 1s。
// exclude 中的 pid（通常是自己）跳过。返回实际发出信号的 pid 列表。
func KillPIDs(pids []int, exclude ...int) []int {
	skip := map[int]bool{}
	for _, p := range exclude {
		skip[p] = true
	}
	var targets []int
	for _, pid := range pids {
		if pid > 0 && !skip[pid] && Alive(pid) {
			targets = append(targets, pid)
		}
	}
	if len(targets) == 0 {
		return nil
	}
	for _, pid := range targets {
		if proc, err := os.FindProcess(pid); err == nil {
			_ = proc.Signal(syscall.SIGTERM)
		}
	}
	waitDead(targets, 2*time.Second)
	for _, pid := range targets {
		if Alive(pid) {
			if proc, err := os.FindProcess(pid); err == nil {
				_ = proc.Signal(syscall.SIGKILL)
			}
		}
	}
	waitDead(targets, time.Second)
	return targets
}

func waitDead(pids []int, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		anyAlive := false
		for _, pid := range pids {
			if Alive(pid) {
				anyAlive = true
				break
			}
		}
		if !anyAlive {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// PortOccupied 判断 TCP 端口是否仍被监听（查 /proc/net/tcp{,6} 的 LISTEN
// 状态，覆盖 :: 双栈监听；无 /proc 时退回拨号探测）。
func PortOccupied(port int) bool {
	hexPort := fmt.Sprintf(":%04X", port)
	foundProc := false
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		foundProc = true
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			// fields[1]=local_address, fields[3]=state(0A=LISTEN)
			if len(fields) >= 4 && strings.HasSuffix(fields[1], hexPort) && fields[3] == "0A" {
				return true
			}
		}
	}
	if foundProc {
		return false
	}
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// WaitPortsFree 轮询等待端口全部释放，最多 timeout；全部释放返回 true。
func WaitPortsFree(ports []int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		occupied := false
		for _, p := range ports {
			if p > 0 && PortOccupied(p) {
				occupied = true
				break
			}
		}
		if !occupied {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}
