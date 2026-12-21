package score

import "testing"

func TestEvaluateAndSeverityBuckets(t *testing.T) {
	pts, sev, reasons := Evaluate([]Signal{
		{Code: "risky_dir", Weight: 35, Reason: "Risky dir"},
		{Code: "unsigned", Weight: 20, Reason: "Unsigned"},
		{Code: "network", Weight: 20, Reason: "Outbound connection"},
	})
	if pts != 75 || sev != SeverityHigh || len(reasons) != 3 {
		t.Fatalf("expected 75/HIGH/3, got %d/%s/%d", pts, sev, len(reasons))
	}
	ptsHigh, sevHigh, _ := Evaluate([]Signal{{Code: "a", Weight: 95, Reason: "a"}, {Code: "b", Weight: 50, Reason: "b"}})
	if ptsHigh != 100 || sevHigh != SeverityCritical {
		t.Fatalf("expected 100/CRITICAL, got %d/%s", ptsHigh, sevHigh)
	}
	ptsLow, sevLow, _ := Evaluate([]Signal{{Code: "a", Weight: 10, Reason: "a"}, {Code: "b", Weight: -35, Reason: "b"}})
	if ptsLow != 0 || sevLow != SeverityInfo {
		t.Fatalf("expected 0/INFO, got %d/%s", ptsLow, sevLow)
	}
}

func TestTrustAndPathHelpers(t *testing.T) {
	if !IsTrustedVendor("CN=Microsoft Corporation, O=Microsoft Corporation") {
		t.Fatal("expected Microsoft Corporation to be trusted")
	}
	if IsTrustedVendor("CN=Random Unknown Publisher") {
		t.Fatal("expected unknown publisher not to be trusted")
	}
	if !IsStandardSystemPath("/usr/bin/sshd") || !IsStandardSystemPath(`C:\Windows\System32\svchost.exe`) {
		t.Fatal("expected standard system paths to match")
	}
	if !IsRiskyExecPath("/tmp/dropper") || !IsRiskyExecPath(`C:\Users\Alice\AppData\Local\Temp\evil.exe`) {
		t.Fatal("expected risky exec paths to match")
	}
}

func TestBindScopeAndAncestryWithCycles(t *testing.T) {
	if ClassifyBindScope("127.0.0.1") != "loopback" || ClassifyBindScope("::1") != "loopback" {
		t.Fatal("expected loopback classification")
	}
	if ClassifyBindScope("0.0.0.0") != "lan-exposed" || ClassifyBindScope("::") != "lan-exposed" || ClassifyBindScope("192.168.1.50") != "lan-exposed" {
		t.Fatal("expected lan-exposed classification")
	}

	tree := map[int]struct {
		ppid int
		name string
	}{
		1:   {0, "init"},
		100: {1, "explorer.exe"},
		200: {100, "pwsh.exe"},
		300: {200, "app.exe"},
		400: {401, "cycA"},
		401: {400, "cycB"},
	}
	lookup := func(pid int) (int, string, string, string, bool) {
		n, ok := tree[pid]
		return n.ppid, n.name, "", "", ok
	}
	chain := BuildAncestry(300, lookup)
	if len(chain) != 4 || chain[0].PID != 1 || chain[3].PID != 300 {
		t.Fatalf("unexpected ancestry chain: %+v", chain)
	}
	if got := ClassifyLaunchContext(chain, false, ""); got != "interactive" {
		t.Fatalf("expected interactive launch context, got %q", got)
	}
	if got := ClassifyLaunchContext(chain, true, ""); got != "persistence" {
		t.Fatalf("expected persistence launch context, got %q", got)
	}

	cyc := BuildAncestry(400, lookup)
	if len(cyc) != 2 {
		t.Fatalf("expected cycle chain of len 2, got %d: %+v", len(cyc), cyc)
	}
}
