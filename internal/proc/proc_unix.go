//go:build !windows

// Package proc starts background processes that outlive the command that launched them.
package proc

import (
	"os/exec"
	"syscall"
)

// Detach makes cmd survive its parent and its terminal session.
func Detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
