package watchdog

import (
	"testing"
	"time"

	"netvigil/internal/score"
)

func TestDeduplicationAndAlertsPersistence(t *testing.T) {
	dir := t.TempDir()
	f1 := score.Finding{
		Category: "baseline-diff",
		Severity: score.SeverityHigh,
		Title:    "New lan-exposed listening port since baseline: 4444/tcp",
		Target:   score.Target{IP: "0.0.0.0", Port: 4444, Protocol: "tcp"},
	}
	fp1 := FingerprintFinding(f1)
	if fp1 == "" {
		t.Fatal("expected non-empty fingerprint")
	}

	candidates := []Alert{
		{ID: "a1", Fingerprint: fp1, Timestamp: time.Now().UTC(), Severity: score.SeverityHigh, Category: f1.Category, Title: f1.Title},
		{ID: "a2", Fingerprint: fp1, Timestamp: time.Now().UTC(), Severity: score.SeverityHigh, Category: f1.Category, Title: f1.Title},
	}

	fresh1, sup1 := DeduplicateAlerts(candidates, map[string]bool{})
	if len(fresh1) != 1 || sup1 != 1 {
		t.Fatalf("expected 1 fresh and 1 suppressed, got %d/%d", len(fresh1), sup1)
	}

	fresh2, sup2 := DeduplicateAlerts(candidates, map[string]bool{fp1: true})
	if len(fresh2) != 0 || sup2 != 2 {
		t.Fatalf("expected 0 fresh and 2 suppressed on repeat tick, got %d/%d", len(fresh2), sup2)
	}

	if err := SaveAlerts(dir, fresh1); err != nil {
		t.Fatalf("SaveAlerts: %v", err)
	}
	loaded, err := LoadAlerts(dir)
	if err != nil || len(loaded) != 1 || loaded[0].Acknowledged {
		t.Fatalf("unexpected loaded alerts: %+v err=%v", loaded, err)
	}
	changed, err := AcknowledgeAlert(dir, "a1")
	if err != nil || changed != 1 {
		t.Fatalf("AcknowledgeAlert failed: changed=%d err=%v", changed, err)
	}
	loaded2, _ := LoadAlerts(dir)
	if !loaded2[0].Acknowledged {
		t.Fatal("expected alert a1 to be acknowledged")
	}
}
