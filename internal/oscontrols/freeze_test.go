package oscontrols

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCanFreezeProcessSafetyGuards(t *testing.T) {
	blocked := []struct {
		pid  int
		name string
	}{
		{0, "System Idle Process"},
		{4, "System"},
		{os.Getpid(), "netvigil"},
		{500, "lsass.exe"},
		{501, "csrss.exe"},
		{502, "wininit.exe"},
		{503, "services.exe"},
		{504, "smss.exe"},
		{505, "winlogon.exe"},
		{506, "Registry"},
	}
	for _, c := range blocked {
		if err := CanFreezeProcess(c.pid, c.name); err == nil {
			t.Errorf("CanFreezeProcess(%d, %q) should have been blocked", c.pid, c.name)
		}
	}
	if err := CanFreezeProcess(54321, "notepad.exe"); err != nil {
		t.Errorf("CanFreezeProcess(54321, notepad.exe) should succeed, got %v", err)
	}
}

func TestLiveSuspendResumeAndRevertOnLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only live SIGSTOP/SIGCONT test")
	}
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		_ = ResumeProcess(pid)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	dir := t.TempDir()
	if err := SuspendProcess(pid); err != nil {
		t.Fatalf("SuspendProcess: %v", err)
	}
	// Verify Linux kernel put process in stopped state ('T')
	waitState := func(want string) bool {
		for i := 0; i < 30; i++ {
			b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
			if err == nil {
				s := string(b)
				if idx := strings.LastIndex(s, ") "); idx > 0 && idx+2 < len(s) {
					if string(s[idx+2]) == want {
						return true
					}
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		return false
	}
	if !waitState("T") {
		t.Fatalf("PID %d did not enter stopped state T after SuspendProcess", pid)
	}

	rec, err := RecordProcessSuspend(dir, pid, "sleep")
	if err != nil {
		t.Fatal(err)
	}
	// Revert via oscontrols.Revert -> must call ResumeProcess and mark reverted in changes.jsonl
	_, hist, err := Revert(context.Background(), dir, rec.ID)
	if err != nil {
		t.Fatalf("Revert process_suspend: %v", err)
	}
	if !waitState("S") {
		t.Fatalf("PID %d did not return to sleeping state S after Revert", pid)
	}
	foundReverted := false
	for _, h := range hist {
		if h.ID == rec.ID && h.Reverted {
			foundReverted = true
		}
	}
	if !foundReverted {
		t.Fatalf("record %s not marked reverted: %+v", rec.ID, hist)
	}
}
