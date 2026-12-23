package config

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Injectable probes for deterministic unit testing across platforms.
var (
	IsBootCompletedFunc = defaultIsBootCompleted
	SystemServerPIDFunc = defaultSystemServerPID
	SystemServerAgeFunc = defaultSystemServerAge
)

// IsBootCompleted reports whether Android has finished booting (sys.boot_completed == "1").
// On non-Linux hosts or Linux environments without getprop, it returns true.
func IsBootCompleted() bool {
	return IsBootCompletedFunc()
}

// SystemServerPID returns the live PID of Android's system_server process (>0 when alive).
// On non-Linux hosts or non-Android Linux environments (without /system/build.prop), returns 1.
func SystemServerPID() int {
	return SystemServerPIDFunc()
}

// SystemServerAge returns how long system_server (pid) has been running.
// On non-Linux hosts or non-Android Linux environments, returns 60s so tests/dev hosts are treated as ready.
func SystemServerAge(pid int) time.Duration {
	return SystemServerAgeFunc(pid)
}

// IsSystemReady reports whether both sys.boot_completed==1 and system_server are ready.
func IsSystemReady() bool {
	return IsBootCompleted() && SystemServerPID() > 0
}

func defaultIsBootCompleted() bool {
	if runtime.GOOS != "linux" {
		return true
	}
	if _, err := exec.LookPath("getprop"); err != nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "getprop", "sys.boot_completed").Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "1"
}

func defaultSystemServerPID() int {
	if runtime.GOOS != "linux" {
		return 1
	}
	if _, err := os.Stat("/system/build.prop"); err != nil {
		// Non-Android Linux environment (e.g. CI container)
		return 1
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		// cmdline is NUL-delimited; first argv token for system_server is exactly "system_server".
		first := raw
		if idx := bytes.IndexByte(raw, 0); idx >= 0 {
			first = raw[:idx]
		}
		if string(first) == "system_server" {
			return pid
		}
	}
	return 0
}

func defaultSystemServerAge(pid int) time.Duration {
	if runtime.GOOS != "linux" {
		return 60 * time.Second
	}
	if _, err := os.Stat("/system/build.prop"); err != nil {
		return 60 * time.Second
	}
	if pid <= 0 {
		return 0
	}
	statBytes, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0
	}
	uptimeBytes, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	return parseProcAge(string(statBytes), string(uptimeBytes))
}

// parseProcAge computes process age from /proc/<pid>/stat and /proc/uptime (Linux USER_HZ=100 on Android).
func parseProcAge(statText, uptimeText string) time.Duration {
	rparen := strings.LastIndexByte(statText, ')')
	if rparen < 0 || rparen+2 >= len(statText) {
		return 0
	}
	// Fields after ") " start at field 3 (state); field 22 (starttime) is index 19 (22-3).
	fields := strings.Fields(statText[rparen+2:])
	if len(fields) <= 19 {
		return 0
	}
	startTicks, err := strconv.ParseFloat(fields[19], 64)
	if err != nil || startTicks < 0 {
		return 0
	}
	upFields := strings.Fields(uptimeText)
	if len(upFields) == 0 {
		return 0
	}
	upSec, err := strconv.ParseFloat(upFields[0], 64)
	if err != nil || upSec <= 0 {
		return 0
	}
	ageSec := upSec - (startTicks / 100.0)
	if ageSec < 0 {
		return 0
	}
	return time.Duration(ageSec * float64(time.Second))
}
