//go:build unix

package config

import (
	"os"
	"syscall"
)

// WithLock serializes mutating config and netfilter/mihomo operations across CLI and daemon processes.
func WithLock(fn func() error) error {
	_ = EnsureDirs()
	f, err := os.OpenFile(OpLockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err == nil {
		defer f.Close()
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	}
	return fn()
}
