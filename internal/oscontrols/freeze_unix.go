//go:build linux || darwin || freebsd || openbsd || netbsd

package oscontrols

import (
	"fmt"
	"syscall"
)

// SuspendProcess sends SIGSTOP to pid.
func SuspendProcess(pid int) error {
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		return fmt.Errorf("failed to suspend PID %d (root privileges may be required): %w", pid, err)
	}
	return nil
}

// ResumeProcess sends SIGCONT to pid.
func ResumeProcess(pid int) error {
	if err := syscall.Kill(pid, syscall.SIGCONT); err != nil {
		return fmt.Errorf("failed to resume PID %d (root privileges may be required): %w", pid, err)
	}
	return nil
}
