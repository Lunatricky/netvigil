//go:build windows

package oscontrols

import (
	"fmt"
	"syscall"
)

const processSuspendResume = 0x0800

var (
	ntdll         = syscall.NewLazyDLL("ntdll.dll")
	procNtSuspend = ntdll.NewProc("NtSuspendProcess")
	procNtResume  = ntdll.NewProc("NtResumeProcess")
)

func ntProcessOp(pid int, op *syscall.LazyProc, label string) error {
	h, err := syscall.OpenProcess(processSuspendResume, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("failed to open PID %d for %s (Administrator privileges may be required): %w", pid, label, err)
	}
	defer syscall.CloseHandle(h)
	r1, _, _ := op.Call(uintptr(h))
	if r1 != 0 {
		return fmt.Errorf("Nt%sProcess failed for PID %d (NTSTATUS 0x%x)", label, pid, uint32(r1))
	}
	return nil
}

// SuspendProcess suspends all threads of pid via ntdll!NtSuspendProcess.
func SuspendProcess(pid int) error {
	return ntProcessOp(pid, procNtSuspend, "Suspend")
}

// ResumeProcess resumes all threads of pid via ntdll!NtResumeProcess.
func ResumeProcess(pid int) error {
	return ntProcessOp(pid, procNtResume, "Resume")
}
