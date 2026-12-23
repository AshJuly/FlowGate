//go:build windows

package daemon

import "os"

func acquireDaemonLock() (*os.File, bool, error) { return nil, false, nil }
func releaseDaemonLock(*os.File)                 {}
