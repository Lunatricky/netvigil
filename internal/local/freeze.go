package local

import "netvigil/internal/oscontrols"

// CanFreezeProcess enforces safety guards against suspending system processes or NetVigil itself.
func CanFreezeProcess(pid int, name string) error {
	return oscontrols.CanFreezeProcess(pid, name)
}

// SuspendProcess freezes all threads of pid cleanly and reversibly.
func SuspendProcess(pid int) error {
	return oscontrols.SuspendProcess(pid)
}

// ResumeProcess resumes a previously suspended process.
func ResumeProcess(pid int) error {
	return oscontrols.ResumeProcess(pid)
}
