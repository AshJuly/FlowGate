//go:build unix

package config

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// WithLock serializes mutating config and netfilter/mihomo operations across CLI and daemon processes.
func WithLock(fn func() error) error {
	if err := EnsureDirs(); err != nil {
		return fmt.Errorf("create runtime dir failed: %w", err)
	}
	f, err := os.OpenFile(OpLockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open op lock failed: %w", err)
	}
	defer f.Close()
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("acquire op lock failed: %w", err)
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	return fn()
}
