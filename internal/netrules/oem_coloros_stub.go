//go:build !unix

package netrules

import "os/exec"

func setSystemCredential(_ *exec.Cmd) {}
