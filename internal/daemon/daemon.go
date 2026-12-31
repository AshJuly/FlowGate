package daemon

import (
	"bytes"
	"compress/gzip"
	"context"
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
	"syscall"
	"time"

	"flowgate/internal/api"
	"flowgate/internal/apps"
	"flowgate/internal/config"
	"flowgate/internal/logx"
	"flowgate/internal/mihomo"
	"flowgate/internal/netrules"
)

func Run(indexHTML []byte) error {
	if err := config.EnsureDirs(); err != nil {
		return err
	}

	lockFile, heldPrev, lockErr := acquireDaemonLock()
	if lockErr != nil {
		logx.Warn("daemon", "获取 daemon.lock 异常，继续清理旧实例", "err", lockErr.Error())
		StopExistingDaemon()
	} else {
		defer releaseDaemonLock(lockFile)
		if heldPrev {
			logx.Warn("daemon", "daemon.lock 被旧实例占用，正在清理残留规则与内核")
		}
	}
	if killed := mihomo.KillAllResidual(); len(killed) > 0 {
		logx.Info("daemon", "已清理残留 mihomo 进程", "pids", fmt.Sprint(killed))
	}
	mihomo.EscapeCgroup(os.Getpid())

	meta := config.ReadModuleMeta(config.ModuleDir())
	if err := config.WriteFileAtomic(api.DaemonPIDPath(), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		logx.Warn("daemon", "写入 daemon.pid 失败", "err", err.Error())
	}
	if err := config.WriteFileAtomic(api.DaemonVersionPath(), []byte(meta.Version), 0o600); err != nil {
		logx.Warn("daemon", "写入 daemon.version 失败", "err", err.Error())
	}
	defer func() {
		_ = os.Remove(api.DaemonPIDPath())
		_ = os.Remove(api.DaemonVersionPath())
	}()

	cfg, err := config.Load()
	if err != nil {
		return err
	}

	stopCh := make(chan struct{})
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	go func() {
		<-sigCh
		close(stopCh)
	}()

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
			logx.Info("daemon", "Web 面板已启动", "version", meta.Version, "addr", addr)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logx.Error("daemon", "Web 面板监听异常", "err", err.Error())
			}
		}()
	}

	// Soft-reboot compatibility: clear stale rules fail-open and wait until sys.boot_completed=1
	// AND system_server is stable BEFORE installing iptables rules or starting watchdog self-checks.
	bootReady, initialSystemPID := WaitForBootCompleted(stopCh)
	if !bootReady {
		shutdownServer(srv)
		return nil
	}

	// Clean any legacy pref 150 IPv6 rules after boot
	netrules.CleanLegacyIPv6Pref150()

	// Re-load config in case it changed during boot wait
	if freshCfg, loadErr := config.Load(); loadErr == nil {
		cfg = freshCfg
	}
	api.ResetWatchdogState()
	if cfg.Enabled {
		_ = config.WithLock(func() error {
			if startErr := api.ApplyRuntime(cfg); startErr != nil {
				logx.Error("daemon", "开机启动代理失败（已 fail-open 清理）", "err", startErr.Error())
			} else {
				logx.Info("daemon", "代理初始启动完成")
			}
			return nil
		})
	}

	watchdogDone := make(chan struct{})
	go func() {
		defer close(watchdogDone)
		watchdogLoop(stopCh, initialSystemPID)
	}()

	<-stopCh
	logx.Info("daemon", "收到退出信号，正在优雅停止并 fail-open 清理")
	netrules.Clear()
	if killed := mihomo.KillAllResidual(); len(killed) > 0 {
		logx.Info("daemon", "退出时已停止 mihomo 进程", "pids", fmt.Sprint(killed))
	}
	shutdownServer(srv)
	select {
	case <-watchdogDone:
	case <-time.After(3 * time.Second):
	}
	return nil
}

func shutdownServer(srv *http.Server) {
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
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
	const maxBody = 8 * 1024 * 1024
	body, readErr := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if readErr != nil {
		writeJSON(w, http.StatusBadRequest, api.Envelope{OK: false, Error: "读取请求体失败"})
		return
	}
	if len(body) > maxBody {
		writeJSON(w, http.StatusRequestEntityTooLarge, api.Envelope{OK: false, Error: "请求体超过 8MB 限制"})
		return
	}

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

func watchdogLoop(stopCh <-chan struct{}, initialSystemPID int) {
	defer func() {
		if r := recover(); r != nil {
			logx.Error("watchdog", "看门狗循环捕获 panic", "panic", fmt.Sprint(r))
		}
	}()

	checker := NewDefaultSelfChecker(initialSystemPID)
	selector := NewDefaultAutoSelector()

	routeTicker := time.NewTicker(12 * time.Second)
	healthTicker := time.NewTicker(60 * time.Second)
	autoSelectTicker := time.NewTicker(30 * time.Second)
	subTicker := time.NewTicker(time.Hour)
	subFirst := time.NewTimer(2 * time.Minute)
	defer routeTicker.Stop()
	defer healthTicker.Stop()
	defer autoSelectTicker.Stop()
	defer subTicker.Stop()
	defer subFirst.Stop()

	lastRoute := apps.DefaultRouteSignature()
	lastAutoRun := time.Time{}
	subAttempts := map[string]time.Time{} // 订阅自动更新失败重试间隔控制

	for {
		select {
		case <-stopCh:
			return

		case <-subFirst.C:
			if IsSystemReady() {
				autoRefreshSubs(subAttempts)
			}
		case <-subTicker.C:
			if IsSystemReady() {
				autoRefreshSubs(subAttempts)
			}

		case <-routeTicker.C:
			// Early soft-reboot detection every 12s: if boot_completed drops or system_server restarts,
			// immediately fail-open clear stale rules before traffic blackholes!
			if !checker.GuardSoftReboot() {
				continue
			}
			curRoute := apps.DefaultRouteSignature()
			if curRoute != "" && lastRoute != "" && curRoute != lastRoute {
				lastRoute = curRoute
				if cfg, err := config.Load(); err == nil && cfg.Enabled {
					logx.Info("watchdog", "检测到网络路由切换，清理失效连接", "route", curRoute)
					mihomo.FlushAllConnections(cfg.ControllerSecret)
				}
			} else if curRoute != "" {
				lastRoute = curRoute
			}

		case <-healthTicker.C:
			api.TruncateRuntimeLogs()
			checker.CheckOnce()
			debug.FreeOSMemory()

		case <-autoSelectTicker.C:
			if !IsSystemReady() {
				continue
			}
			cfg, err := config.Load()
			if err != nil || !cfg.Enabled || !cfg.AutoSelectEnabled {
				continue
			}
			interval := time.Duration(cfg.AutoSelectIntervalMin) * time.Minute
			if interval < time.Minute {
				interval = 5 * time.Minute
			}
			// Screen-off Doze power optimization: when the display is off and there are no active
			// connections, stretch background patrol interval to 30m so radio/CPU can sleep undisturbed.
			if !apps.IsScreenInteractive() {
				ts := mihomo.GetTrafficStats(cfg.ControllerSecret)
				if (ts == nil || ts.Connections == 0) && !lastAutoRun.IsZero() && time.Since(lastAutoRun) < 30*time.Minute {
					continue
				}
			}
			if !lastAutoRun.IsZero() && time.Since(lastAutoRun) < interval {
				continue
			}
			lastAutoRun = time.Now()
			selector.RunOnce(stopCh)
		}
	}
}

// autoRefreshSubs 按配置周期自动更新在线订阅（默认 24h，可关闭或设为 12h/24h/72h），失败后 6h 内不重试。
// 下载在 config 锁外进行（RefreshSubByID 内部仅落盘/重载时持锁）。
func autoRefreshSubs(attempts map[string]time.Time) {
	cfg, err := config.Load()
	if err != nil {
		return
	}
	interval := cfg.EffectiveSubAutoUpdateInterval()
	if interval <= 0 {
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
		if perr == nil && now.Sub(updated) < interval {
			continue
		}
		logx.Info("watchdog", "在线订阅到达自动更新周期，开始刷新", "sub", s.Name, "interval_h", int(interval/time.Hour))
		if err := api.RefreshSubByID(s.ID); err != nil {
			logx.Warn("watchdog", "订阅自动更新失败（6h 后重试）", "sub", s.Name, "err", err.Error())
			attempts[s.ID] = now
		} else {
			delete(attempts, s.ID)
			logx.Info("watchdog", "订阅自动更新完成", "sub", s.Name)
		}
	}
}

// StopExistingDaemon sends SIGTERM (falling back to SIGKILL) to any running daemon recorded in daemon.pid.
func StopExistingDaemon() {
	pid := api.ReadDaemonPID()
	if pid <= 0 || pid == os.Getpid() {
		return
	}
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Signal(syscall.SIGTERM)
		deadline := time.Now().Add(2500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		_ = p.Signal(syscall.SIGKILL)
		time.Sleep(150 * time.Millisecond)
	}
}
