package daemon

import (
	"bytes"
	"compress/gzip"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"flowgate/internal/api"
	"flowgate/internal/apps"
	"flowgate/internal/config"
	"flowgate/internal/mihomo"
	"flowgate/internal/netrules"
	"flowgate/internal/procs"
)

// runtimeReady 在首次装规则流程完成（等系统就绪 + ApplyRuntime）后置位。
// watchdog 在此之前不重启 mihomo、不重装规则，避免开机/软重启阶段
// 与 netd/system_server 抢网络规则。
var runtimeReady atomic.Bool

func Run(indexHTML []byte) error {
	if err := config.EnsureDirs(); err != nil {
		return err
	}

	// 单实例保证：软重启后旧 daemon（setsid 脱离）可能仍在跑，service.sh
	// 又拉起新实例，多实例并发抢 17894/8077、重复加规则会卡开机动画。
	// 先抢 daemon.lock；被旧实例占用时清理残留 daemon 再重试，5s 内仍
	// 拿不到锁说明已有实例在正常接管，本实例直接退出。
	lockFile, proceed := acquireSingleInstance()
	if !proceed {
		fmt.Println("[daemon] another instance holds daemon.lock, exiting")
		return nil
	}
	if lockFile != nil {
		defer lockFile.Close()
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}

	cleanupResiduals(cfg)
	// 立即撤掉残留分流规则（fail-open）：软重启时旧规则还挂在
	// OUTPUT 链头、指向已被清理的旧 mihomo，流量黑洞会拖死
	// 正在重建的 system_server，卡开机动画。先直连，等系统
	// 就绪后再重新装规则（见 initialApply）。
	netrules.Clear()
	mihomo.EscapeCgroup(os.Getpid())

	meta := config.ReadModuleMeta(config.ModuleDir())
	_ = os.WriteFile(api.DaemonPIDPath(), []byte(strconv.Itoa(os.Getpid())), 0o600)
	_ = os.WriteFile(api.DaemonVersionPath(), []byte(meta.Version), 0o600)
	defer func() {
		_ = os.Remove(api.DaemonPIDPath())
		_ = os.Remove(api.DaemonVersionPath())
	}()

	// Clean any legacy pref 150 IPv6 rules on boot
	netrules.CleanLegacyIPv6Pref150()

	stopCh := make(chan struct{})
	// 面板先起，装规则延后到系统就绪（boot_completed + system_server
	// 稳定），避免开机/软重启阶段劫持系统流量卡开机动画。
	go initialApply(stopCh)

	var srv *http.Server
	if cfg.PanelEnabled {
		var gzBuf bytes.Buffer
		if gw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression); err == nil {
			_, _ = gw.Write(indexHTML)
			_ = gw.Close()
		}
		indexGZ := gzBuf.Bytes()
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" && r.URL.Path != "/index.html" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			if len(indexGZ) > 0 && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				w.Header().Set("Content-Encoding", "gzip")
				_, _ = w.Write(indexGZ)
				return
			}
			_, _ = w.Write(indexHTML)
		})
		mux.HandleFunc("/api/icon", func(w http.ResponseWriter, r *http.Request) {
			pkg := r.URL.Query().Get("pkg")
			if iconPath := apps.ResolveIconPath(pkg); iconPath != "" {
				w.Header().Set("Content-Type", "image/png")
				w.Header().Set("Cache-Control", "public, max-age=86400")
				http.ServeFile(w, r, iconPath)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
			handleHTTPAPI(w, r)
		})

		addr := fmt.Sprintf("%s:%d", cfg.PanelBind, cfg.PanelPort)
		srv = &http.Server{
			Addr:              addr,
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			fmt.Printf("[daemon] web panel v%s listening on %s\n", meta.Version, addr)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				fmt.Fprintf(os.Stderr, "[daemon] panel error: %v\n", err)
			}
		}()
	}

	go watchdogLoop(stopCh)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	close(stopCh)
	if srv != nil {
		_ = srv.Close()
	}
	return nil
}

func handleHTTPAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	cfg, err := config.Load()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, api.Envelope{OK: false, Error: err.Error()})
		return
	}

	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" {
		token = strings.TrimSpace(r.Header.Get("X-Auth-Token"))
	}
	if token == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		token = strings.TrimPrefix(auth, "Bearer ")
	}
	if cfg.PanelToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(cfg.PanelToken)) != 1 {
		writeJSON(w, http.StatusUnauthorized, api.Envelope{OK: false, Error: "unauthorized"})
		return
	}

	action := strings.TrimPrefix(r.URL.Path, "/api/")
	action = strings.Trim(action, "/")
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8*1024*1024))

	data, err := api.Dispatch(action, body)
	if err != nil {
		writeJSON(w, http.StatusOK, api.Envelope{OK: false, Error: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, api.Envelope{OK: true, Data: data})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// initialApply 等系统就绪后首次装规则。等待期间规则已撤除（直连），
// 面板可用。失败时 ApplyRuntime 内部已撤规则 fail-open，这里再清
// 一遍兜底。无论成败都置位 runtimeReady，watchdog 随后接管重试。
func initialApply(stopCh <-chan struct{}) {
	defer runtimeReady.Store(true)
	if !waitSystemReady(stopCh) {
		return
	}
	_ = config.WithLock(func() error {
		cfg, err := config.Load()
		if err != nil {
			fmt.Fprintf(os.Stderr, "[daemon] initial load config failed: %v\n", err)
			return nil
		}
		if !cfg.Enabled {
			return nil
		}
		// 装前先清一遍残留，避免与 netd 重置后的规则叠加重复链。
		netrules.Clear()
		if startErr := api.ApplyRuntime(cfg); startErr != nil {
			fmt.Fprintf(os.Stderr, "[daemon] initial start failed (fail-open, rules cleared): %v\n", startErr)
			netrules.Clear()
		} else {
			fmt.Println("[daemon] initial rules applied")
		}
		return nil
	})
}

func watchdogLoop(stopCh <-chan struct{}) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "[watchdog] recovered panic: %v\n", r)
		}
	}()

	routeTicker := time.NewTicker(12 * time.Second)
	healthTicker := time.NewTicker(45 * time.Second)
	subTicker := time.NewTicker(time.Hour)
	subFirst := time.NewTimer(2 * time.Minute)
	defer routeTicker.Stop()
	defer healthTicker.Stop()
	defer subTicker.Stop()
	defer subFirst.Stop()

	lastRoute := apps.DefaultRouteSignature()
	lastStamp := apps.AppsStamp()
	// 健康检查状态：连续 3 次失败才重启，重启后 5 分钟冷却（进程完全不存在除外）。
	healthFails := 0
	var lastRestart time.Time
	lastEscapedPID := 0                   // escaping 日志去重：同一内核 pid 只打一次
	subAttempts := map[string]time.Time{} // 订阅自动更新失败重试间隔控制

	for {
		select {
		case <-stopCh:
			return

		case <-subFirst.C:
			if runtimeReady.Load() {
				autoRefreshSubs(subAttempts)
			}
		case <-subTicker.C:
			if runtimeReady.Load() {
				autoRefreshSubs(subAttempts)
			}

		case <-routeTicker.C:
			if !runtimeReady.Load() {
				continue
			}
			curRoute := apps.DefaultRouteSignature()
			if curRoute != "" && lastRoute != "" && curRoute != lastRoute {
				lastRoute = curRoute
				if cfg, err := config.Load(); err == nil && cfg.Enabled {
					fmt.Printf("[watchdog] network route changed (%s), flushing stale connections\n", curRoute)
					mihomo.FlushAllConnections(cfg.ControllerSecret)
				}
			} else if curRoute != "" {
				lastRoute = curRoute
			}

		case <-healthTicker.C:
			if !runtimeReady.Load() {
				continue
			}
			api.TruncateRuntimeLogs()
			_ = config.WithLock(func() error {
				cfg, err := config.Load()
				if err != nil || !cfg.Enabled {
					healthFails = 0
					return nil
				}
				domActive := cfg.DomainProxyEnabled && len(cfg.DomainRules) > 0
				running, corePID := mihomo.IsRunning()
				if running && mihomo.IsInAppCgroup(corePID) {
					if corePID != lastEscapedPID {
						fmt.Printf("[watchdog] escaping mihomo (pid=%d) from app cgroup\n", corePID)
						lastEscapedPID = corePID
					}
					mihomo.EscapeCgroup(corePID)
				} else if !running {
					lastEscapedPID = 0
				}
				healthy := running && mihomo.PortsHealthy(domActive) && mihomo.APIResponsive(cfg.ControllerSecret)
				if !healthy {
					if running {
						healthFails++
						if healthFails < 3 {
							fmt.Printf("[watchdog] mihomo 健康检查失败 %d/3，暂不重启\n", healthFails)
							return nil
						}
						if time.Since(lastRestart) < 5*time.Minute {
							fmt.Println("[watchdog] mihomo 仍不健康，但处于重启冷却期，跳过")
							return nil
						}
					}
					fmt.Println("[watchdog] mihomo unhealthy or frozen, restarting...")
					lastRestart = time.Now()
					healthFails = 0
					if err := api.ApplyRuntime(cfg); err != nil {
						// Fail-Open：重启失败撤除分流规则兜底直连，避免流量黑洞。
						fmt.Fprintf(os.Stderr, "[watchdog] restart failed, clearing rules (fail-open): %v\n", err)
						netrules.Clear()
					}
					return nil
				}
				healthFails = 0
				curStamp := apps.AppsStamp()
				uids, _ := apps.ResolveUIDs(cfg.SelectedPackages)
				needRules := (len(uids) > 0 || domActive) &&
					(!netrules.IsApplied() || !netrules.PolicyRouteHealthy(len(uids) > 0) || (curStamp != "" && curStamp != lastStamp))
				if needRules {
					lastStamp = curStamp
					sysProxy := apps.DetectSystemProxy()
					if err := netrules.Apply(cfg, uids, sysProxy); err != nil {
						fmt.Fprintf(os.Stderr, "[watchdog] reapply rules failed: %v\n", err)
						netrules.Clear()
					}
				}
				return nil
			})
			debug.FreeOSMemory()
		}
	}
}

// autoRefreshSubs 每日自动更新在线订阅：满 24h 刷新，失败后 6h 内不重试。
// 下载在 config 锁外进行（RefreshSubByID 内部仅落盘/重载时持锁）。
func autoRefreshSubs(attempts map[string]time.Time) {
	cfg, err := config.Load()
	if err != nil {
		return
	}
	now := time.Now()
	for _, s := range cfg.Subs {
		if s.URL == "" {
			continue
		}
		if last, ok := attempts[s.ID]; ok && now.Sub(last) < 6*time.Hour {
			continue
		}
		updated, perr := time.Parse(time.RFC3339, s.UpdatedAt)
		if perr == nil && now.Sub(updated) < 24*time.Hour {
			continue
		}
		fmt.Printf("[watchdog] 订阅「%s」已满 24h，自动更新...\n", s.Name)
		if err := api.RefreshSubByID(s.ID); err != nil {
			fmt.Fprintf(os.Stderr, "[watchdog] 订阅「%s」自动更新失败（6h 后重试）: %v\n", s.Name, err)
			attempts[s.ID] = now
		} else {
			delete(attempts, s.ID)
			fmt.Printf("[watchdog] 订阅「%s」自动更新完成\n", s.Name)
		}
	}
}

// acquireSingleInstance 抢 daemon.lock 排他锁。锁被旧实例占用时，按
// cmdline 扫描清理全部残留 daemon（不只 pid 文件记录的那一个）后轮询
// 重试最多 5s；仍拿不到返回 proceed=false，调用方应直接退出。
func acquireSingleInstance() (lockFile *os.File, proceed bool) {
	f, err := os.OpenFile(config.RuntimeDir()+"/daemon.lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		// 锁文件都打不开时不阻断启动，退化为旧行为（清理残留后继续）。
		fmt.Fprintf(os.Stderr, "[daemon] open daemon.lock failed: %v\n", err)
		procs.KillPIDs(procs.DaemonPIDs(), os.Getpid())
		return nil, true
	}
	if tryFlock(f) {
		return f, true
	}
	fmt.Println("[daemon] daemon.lock held by previous instance, cleaning residuals")
	procs.KillPIDs(procs.DaemonPIDs(), os.Getpid())
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if tryFlock(f) {
			return f, true
		}
		time.Sleep(100 * time.Millisecond)
	}
	f.Close()
	return nil, false
}

// cleanupResiduals 在拿到单实例锁后清理一切残留：其他 daemon、全部
// mihomo 内核，并等透明代理/面板端口释放后再继续启动，避免新内核因
// 17894 被残留进程占用而回滚、watchdog 反复重启。
func cleanupResiduals(cfg *config.Config) {
	if killed := procs.KillPIDs(procs.DaemonPIDs(), os.Getpid()); len(killed) > 0 {
		fmt.Printf("[daemon] killed residual daemon pids %v\n", killed)
	}
	if killed := procs.KillPIDs(procs.MihomoPIDs()); len(killed) > 0 {
		fmt.Printf("[daemon] killed residual mihomo pids %v\n", killed)
	}
	panelPort := cfg.PanelPort
	if panelPort <= 0 {
		panelPort = config.DefaultPanel
	}
	if !procs.WaitPortsFree([]int{config.RedirPort, panelPort}, 5*time.Second) {
		fmt.Fprintf(os.Stderr, "[daemon] ports %d/%d still occupied after cleanup, continuing anyway\n", config.RedirPort, panelPort)
	}
}
