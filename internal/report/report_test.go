package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netguard/internal/score"
)

func TestJSONAndHTMLReportGeneration(t *testing.T) {
	findings := []score.Finding{
		{
			ID:       "f-1",
			Category: "process",
			Severity: score.SeverityHigh,
			Score:    75,
			Title:    "Suspicious process: evil.exe",
			Summary:  "Running from /tmp/evil.exe",
			Reasons:  []string{"[+75] Masquerading binary"},
			Target:   score.Target{PID: 123, ProcessName: "evil.exe", Path: "/tmp/evil.exe"},
		},
		{
			ID:          "f-2",
			Category:    "process",
			Severity:    score.SeverityMedium,
			Score:       45,
			Title:       "Allowlisted dev tool",
			Summary:     "Running from /tmp/dev",
			Allowlisted: true,
			AllowlistID: "al-1234",
		},
	}

	rpt := Build("1.0.0", "local", "testbox", "testbox", findings, []string{"test warning"}, map[string]int{"processes": 10})
	if rpt.Summary.High != 1 || rpt.Summary.Allowlisted != 1 || rpt.Summary.Active != 1 {
		t.Fatalf("unexpected summary: %+v", rpt.Summary)
	}

	var term bytes.Buffer
	WriteTerminal(&term, rpt)
	if !strings.Contains(term.String(), "Suspicious process: evil.exe") || !strings.Contains(term.String(), "allowlisted=1") {
		t.Fatalf("unexpected terminal output:\n%s", term.String())
	}

	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "out.json")
	htmlPath := filepath.Join(dir, "out.html")

	if err := WriteJSON(jsonPath, rpt); err != nil {
		t.Fatalf("WriteJSON failed: %v", err)
	}
	rawJSON, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("read JSON: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(rawJSON, &decoded); err != nil || len(decoded.Findings) != 2 {
		t.Fatalf("JSON round-trip failed: err=%v len=%d", err, len(decoded.Findings))
	}

	if err := WriteHTML(htmlPath, rpt); err != nil {
		t.Fatalf("WriteHTML failed: %v", err)
	}
	rawHTML, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("read HTML: %v", err)
	}
	htmlStr := string(rawHTML)
	if !strings.Contains(htmlStr, "<!DOCTYPE html>") || !strings.Contains(htmlStr, "Suspicious process: evil.exe") || !strings.Contains(htmlStr, "findingsTable") {
		t.Fatal("HTML report missing expected structure")
	}
}
