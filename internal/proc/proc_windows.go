// Package proc starts background processes that outlive the command that launched them.
package proc

import (
	"os/exec"

	"golang.org/x/sys/windows"
)

// Detach makes cmd survive its parent and its console. CREATE_NO_WINDOW gives it a hidden console of
// its own, which the git and sops processes it starts inherit: a DETACHED_PROCESS has no console,
// so each console child would open (and flash) a new window.
func Detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &windows.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_NO_WINDOW,
		HideWindow:    true,
	}
}
