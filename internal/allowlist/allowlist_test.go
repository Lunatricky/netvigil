package allowlist

import (
	"strings"
	"testing"

	"netvigil/internal/score"
)

func TestStrictHashAndPathEnforcement(t *testing.T) {
	validHash := strings.Repeat("a", 64)
	store := &Store{}

	if _, err := store.Add("notahash", "/usr/local/bin/app", "", ""); err == nil {
		t.Fatal("expected error for invalid sha256")
	}
	if _, err := store.Add(validHash, "", "", ""); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, err := store.Add(validHash, "app.exe", "", ""); err == nil {
		t.Fatal("expected error for filename-only path")
	}

	e, err := store.Add(validHash, "/usr/local/bin/app", "TrustedCo", "known good")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	findings := []score.Finding{
		{ID: "f1", Target: score.Target{SHA256: validHash, Path: "/usr/local/bin/app", Signer: "TrustedCo"}},
		{ID: "f2", Target: score.Target{SHA256: validHash, Path: "/tmp/app", Signer: "TrustedCo"}},
		{ID: "f3", Target: score.Target{SHA256: strings.Repeat("b", 64), Path: "/usr/local/bin/app", Signer: "TrustedCo"}},
	}

	n := store.Apply(findings)
	if n != 1 || !findings[0].Allowlisted || findings[0].AllowlistID != e.ID || findings[1].Allowlisted || findings[2].Allowlisted {
		t.Fatalf("unexpected allowlist apply results: count=%d", n)
	}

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

func TestTrustedDirsBoundaryAndCaseSafety(t *testing.T) {
	store := &Store{}

	if _, err := store.AddTrustedDir("/", "bad"); err == nil {
		t.Fatal("expected error trusting /")
	}
	if _, err := store.AddTrustedDir(`C:\`, "bad"); err == nil {
		t.Fatal("expected error trusting C:\\")
	}

	if _, err := store.AddTrustedDir("/home/dev/repos/", "my repos"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := store.AddTrustedDir(`C:\Users\[UserName]\source\repos`, "windows repos"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if _, ok := store.IsInTrustedDir("/home/dev/repos/app/bin/server"); !ok {
		t.Fatal("expected binary inside /home/dev/repos to match")
	}
	if _, ok := store.IsInTrustedDir("/home/dev/repos-evil/malware"); ok {
		t.Fatal("path boundary violation: /repos must NOT match /repos-evil")
	}
	if _, ok := store.IsInTrustedDir(`c:\users\[username]\SOURCE\REPOS\mytool\bin\tool.exe`); !ok {
		t.Fatal("expected case-insensitive Windows trusted dir match")
	}
	if _, ok := store.IsInTrustedDir(`C:\Users\[UserName]\source\repos2\evil.exe`); ok {
		t.Fatal("path boundary violation on Windows path")
	}

	dir := t.TempDir()
	if err := store.Save(dir); err != nil {
		t.Fatalf("save: %v", err)
	}
	loaded, err := Load(dir)
	if err != nil || len(loaded.TrustedDirs) != 2 {
		t.Fatalf("expected 2 trusted dirs after reload, got %d err=%v", len(loaded.TrustedDirs), err)
	}
	if !loaded.RemoveTrustedDir("/home/dev/repos") || len(loaded.TrustedDirs) != 1 {
		t.Fatal("remove trusted dir failed")
	}
}
