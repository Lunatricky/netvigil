package score

import "testing"

func TestEvaluateAndSeverityBuckets(t *testing.T) {
	pts, sev, reasons := Evaluate([]Signal{
		{Code: "risky_dir", Weight: 35, Reason: "Risky dir"},
		{Code: "unsigned", Weight: 20, Reason: "Unsigned"},
		{Code: "network", Weight: 20, Reason: "Outbound connection"},
	})
	if pts != 75 {
		t.Fatalf("expected 75, got %d", pts)
	}
	if sev != SeverityHigh {
		t.Fatalf("expected HIGH, got %s", sev)
	}
	if len(reasons) != 3 {
		t.Fatalf("expected 3 reasons, got %d", len(reasons))
	}

	// Clamping upper and lower bounds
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
