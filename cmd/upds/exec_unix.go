//go:build unix

package main

import (
	"os/exec"
	"syscall"
)

// ownProcessGroup starts the child in its own process group, so signals reach it only through upds.
func ownProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}
