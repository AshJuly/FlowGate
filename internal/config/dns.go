package config

import (
	"context"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	androidDNSOnce      sync.Once
	androidDNSIdx       atomic.Uint32
	androidDNSCacheMu   sync.Mutex
	androidDNSCacheList []string
	androidDNSCacheAt   time.Time
)

func init() {
	initAndroidDNS()
	initAndroidTimezone()
}

func initAndroidTimezone() {
	if runtime.GOOS != "linux" {
		return
	}
	if _, err := os.Stat("/etc/localtime"); err == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	out, err := exec.CommandContext(ctx, "getprop", "persist.sys.timezone").Output()
	cancel()
	if err != nil {
		return
	}
	tz := strings.TrimSpace(string(out))
	if tz == "" {
		return
	}
	if loc, err := time.LoadLocation(tz); err == nil {
		time.Local = loc
		return
	}
	offsets := map[string]int{
		"Asia/Shanghai":  8 * 3600,
		"Asia/Chongqing": 8 * 3600,
		"Asia/Hong_Kong": 8 * 3600,
		"Asia/Taipei":    8 * 3600,
		"Asia/Singapore": 8 * 3600,
		"Asia/Tokyo":     9 * 3600,
		"Asia/Seoul":     9 * 3600,
	}
	if off, ok := offsets[tz]; ok {
		time.Local = time.FixedZone(tz, off)
	}
}

// initAndroidDNS installs a fallback pure-Go DNS resolver on Android where
// /etc/resolv.conf does not exist (otherwise CGO_ENABLED=0 binaries default to
// [::1]:53 / 127.0.0.1:53 and fail with "connection refused").
func initAndroidDNS() {
	if runtime.GOOS != "linux" {
		return
	}
	if hasUsableResolvConf("/etc/resolv.conf") {
		return
	}
	androidDNSOnce.Do(func() {
		dialer := &net.Dialer{Timeout: 3 * time.Second}
		net.DefaultResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				host, _, err := net.SplitHostPort(address)
				if err == nil && host != "127.0.0.1" && host != "::1" {
					return dialer.DialContext(ctx, network, address)
				}
				servers := androidUpstreamDNS()
				idx := int(androidDNSIdx.Add(1)-1) % len(servers)
				return dialer.DialContext(ctx, network, servers[idx])
			},
		}
	})
}

func hasUsableResolvConf(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			ip := net.ParseIP(fields[1])
			if ip != nil && !ip.IsLoopback() {
				return true
			}
		}
	}
	return false
}

func androidUpstreamDNS() []string {
	androidDNSCacheMu.Lock()
	if len(androidDNSCacheList) > 0 && time.Since(androidDNSCacheAt) < 30*time.Second {
		cached := androidDNSCacheList
		androidDNSCacheMu.Unlock()
		return cached
	}
	androidDNSCacheMu.Unlock()

	// Prefer reliable public DNS first (avoids LAN router DNS poisoning to 127.0.0.1),
	// then append Android's active net.dns1/net.dns2 for campus/enterprise networks.
	servers := []string{
		"223.5.5.5:53",
		"119.29.29.29:53",
		"8.8.8.8:53",
		"1.1.1.1:53",
	}
	seen := map[string]bool{
		"223.5.5.5:53":    true,
		"119.29.29.29:53": true,
		"8.8.8.8:53":      true,
		"1.1.1.1:53":      true,
	}
	for _, prop := range []string{"net.dns1", "net.dns2"} {
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		out, err := exec.CommandContext(ctx, "getprop", prop).Output()
		cancel()
		if err != nil {
			continue
		}
		val := strings.TrimSpace(string(out))
		ip := net.ParseIP(val)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		addr := net.JoinHostPort(ip.String(), "53")
		if !seen[addr] {
			seen[addr] = true
			servers = append(servers, addr)
		}
	}

	androidDNSCacheMu.Lock()
	androidDNSCacheList = servers
	androidDNSCacheAt = time.Now()
	androidDNSCacheMu.Unlock()
	return servers
}
