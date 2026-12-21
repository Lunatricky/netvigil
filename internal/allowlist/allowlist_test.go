package allowlist

import (
	"strings"
	"testing"

	"netguard/internal/score"
)

func TestStrictHashAndPathEnforcement(t *testing.T) {
	validHash := strings.Repeat("a", 64)
	store := &Store{}

	// Reject invalid hash
	if _, err := store.Add("notahash", "/usr/local/bin/app", "", ""); err == nil {
		t.Fatal("expected error for invalid sha256")
	}
	// Reject empty path
	if _, err := store.Add(validHash, "", "", ""); err == nil {
		t.Fatal("expected error for empty path")
	}
	// Reject filename-only path
	if _, err := store.Add(validHash, "app.exe", "", ""); err == nil {
		t.Fatal("expected error for filename-only path")
	}

	// Accept valid sha256 + full path
	e, err := store.Add(validHash, "/usr/local/bin/app", "TrustedCo", "known good")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Apply should match exact hash + path + signer and leave non-matching active
	findings := []score.Finding{
		{
			ID: "f1",
			Target: score.Target{
				SHA256: validHash,
				Path:   "/usr/local/bin/app",
				Signer: "TrustedCo",
			},
		},
		{
			ID: "f2",
			Target: score.Target{
				SHA256: validHash,
				Path:   "/tmp/app", // different path -> must NOT match
				Signer: "TrustedCo",
			},
		},
		{
			ID: "f3",
			Target: score.Target{
				SHA256: strings.Repeat("b", 64), // different hash -> must NOT match
				Path:   "/usr/local/bin/app",
				Signer: "TrustedCo",
			},
		},
	}

	n := store.Apply(findings)
	if n != 1 {
		t.Fatalf("expected 1 allowlisted finding, got %d", n)
	}
	if !findings[0].Allowlisted || findings[0].AllowlistID != e.ID {
		t.Fatal("expected f1 to be allowlisted with entry ID")
	}
	if findings[1].Allowlisted || findings[2].Allowlisted {
		t.Fatal("expected f2 and f3 to remain active")
	}

	// Persistence round-trip
	dir := t.TempDir()
	if err := store.Save(dir); err != nil {
		t.Fatalf("save failed: %v", err)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if len(loaded.Entries) != 1 || !loaded.Remove(e.ID) || len(loaded.Entries) != 0 {
		t.Fatal("round-trip load/remove failed")
	}
}
