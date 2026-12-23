//go:build unix

package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"flowgate/internal/config"
)

func daemonLockPath() string {
	return filepath.Join(config.RuntimeDir(), "daemon.lock")
}

// acquireDaemonLock takes an exclusive flock on runtime/daemon.lock.
// Returns (lockFile, wasHeldByPreviousInstance, err).
func acquireDaemonLock() (*os.File, bool, error) {
	if err := config.EnsureDirs(); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(daemonLockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
		return f, false, nil
	} else if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
		_ = f.Close()
		return nil, false, err
	}

	// Lock is currently held by a previous daemon instance (e.g. soft reboot or hot switch).
	stopExistingDaemon()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return f, true, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = f.Close()
			return nil, true, err
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = f.Close()
	return nil, true, errors.New("timeout waiting for previous daemon.lock")
}

func releaseDaemonLock(f *os.File) {
	if f == nil {
		return
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
}
