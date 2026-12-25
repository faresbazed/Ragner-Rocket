//go:build !windows

package winvpn

import (
	"errors"
	"os/exec"
)

func available() error           { return errors.New("Windows VPN mode requires Windows") }
func setupConsole(cmd *exec.Cmd) {}
func interrupt(pid int) bool     { return false }
func prepare(dir string)         {}
