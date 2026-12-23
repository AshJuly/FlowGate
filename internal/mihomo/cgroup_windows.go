//go:build windows

package mihomo

import "os/exec"

func ConfigureDetachedProc(cmd *exec.Cmd) {}

func configureProcAttr(cmd *exec.Cmd) {}

func EscapeCgroup(pid int) {}

func IsInAppCgroup(pid int) bool { return false }
