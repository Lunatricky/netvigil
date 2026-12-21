package oscontrols

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

const KindProcessSuspend = "process_suspend"

var criticalUnfreezable = map[string]bool{
	"system":              true,
	"system idle process": true,
	"registry":            true,
	"memory compression":  true,
	"smss.exe":            true,
	"csrss.exe":           true,
	"wininit.exe":         true,
	"services.exe":        true,
	"lsass.exe":           true,
	"winlogon.exe":        true,
}

// CanFreezeProcess enforces safety guards so critical OS processes or NetVigil itself cannot be suspended.
func CanFreezeProcess(pid int, name string) error {
	if pid <= 4 {
		return fmt.Errorf("refusing to suspend system PID %d", pid)
	}
	if pid == os.Getpid() {
		return fmt.Errorf("refusing to suspend NetVigil itself (PID %d)", pid)
	}
	n := strings.ToLower(strings.TrimSpace(name))
	if criticalUnfreezable[n] {
		return fmt.Errorf("refusing to suspend critical OS process %q (PID %d)", name, pid)
	}
	return nil
}

// RecordProcessSuspend appends a process_suspend entry to changes.jsonl.
func RecordProcessSuspend(dataDir string, pid int, name string) (ChangeRecord, error) {
	if strings.TrimSpace(name) == "" {
		name = "process"
	}
	return AppendChange(dataDir, ChangeRecord{
		Kind:          KindProcessSuspend,
		TargetID:      strconv.Itoa(pid),
		Label:         fmt.Sprintf("Suspended %s (PID %d)", name, pid),
		PreviousState: "running",
		NewState:      "suspended",
		RevertHint:    fmt.Sprintf("Resume PID %d from NetVigil", pid),
	})
}

// MarkProcessResumed marks the latest active process_suspend record for pid as reverted.
func MarkProcessResumed(dataDir string, pid int) ([]ChangeRecord, error) {
	hist, err := LoadHistory(dataDir)
	if err != nil {
		return nil, err
	}
	pidStr := strconv.Itoa(pid)
	for _, h := range hist {
		if h.Kind == KindProcessSuspend && h.TargetID == pidStr && !h.Reverted {
			return MarkReverted(dataDir, h.ID, ChangeRecord{
				Kind:          KindProcessSuspend,
				TargetID:      pidStr,
				Label:         fmt.Sprintf("Resumed PID %d", pid),
				PreviousState: "suspended",
				NewState:      "running",
			})
		}
	}
	return hist, nil
}
