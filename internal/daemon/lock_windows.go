//go:build windows

package daemon

import "os"

// Windows 仅用于开发机编译/测试，无单实例锁语义。
func tryFlock(f *os.File) bool { return true }
