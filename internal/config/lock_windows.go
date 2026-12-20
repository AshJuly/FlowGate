//go:build windows

package config

import "sync"

var winMu sync.Mutex

func WithLock(fn func() error) error {
	winMu.Lock()
	defer winMu.Unlock()
	return fn()
}
