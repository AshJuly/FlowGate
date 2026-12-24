//go:build unix

package netrules

import (
	"os"
	"os/exec"
	"syscall"
)

const androidSystemUID = 1000

// setSystemCredential executes `service call networking_control` under Android system UID (1000),
// which owns com.android.settings / com.oplus.trafficmonitor and is whitelisted by
// OplusNetworkingControlManagerService.setUidPolicy.
func setSystemCredential(cmd *exec.Cmd) {
	if os.Geteuid() != 0 {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid: androidSystemUID,
			Gid: androidSystemUID,
		},
	}
}
