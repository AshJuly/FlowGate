//go:build unix

package daemon

import (
	"os"
	"syscall"
)

// tryFlock 非阻塞尝试拿排他锁；拿到返回 true。锁随 fd 关闭/进程退出自动释放，
// 软重启残留的旧 daemon 持有锁时新实例拿不到，先清理旧实例再重试。
func tryFlock(f *os.File) bool {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil
}
