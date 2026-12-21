package score

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// Severity represents finding risk severity.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// SeverityRank returns a sortable numeric rank (higher is more severe).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	default:
		return 1
	}
}

// Signal is a single weighted piece of evidence contributing to a finding's score.
type Signal struct {
	Code   string `json:"code"`
	Weight int    `json:"weight"`
	Reason string `json:"reason"`
}

// Target holds contextual identifiers for a finding.
type Target struct {
	Host        string `json:"host,omitempty"`
	IP          string `json:"ip,omitempty"`
	Port        int    `json:"port,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	PID         int    `json:"pid,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
	Path        string `json:"path,omitempty"`
	CmdLine     string `json:"cmdline,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Signer      string `json:"signer,omitempty"`
	Service     string `json:"service,omitempty"`
}

// Finding represents a security audit finding with multi-signal scoring.
type Finding struct {
	ID            string   `json:"id"`
	Category      string   `json:"category"`
	Severity      Severity `json:"severity"`
	Score         int      `json:"score"`
	Title         string   `json:"title"`
	Summary       string   `json:"summary"`
	Reasons       []string `json:"reasons"`
	Signals       []Signal `json:"signals,omitempty"`
	Target        Target   `json:"target"`
	Allowlisted   bool     `json:"allowlisted,omitempty"`
	AllowlistID   string   `json:"allowlist_id,omitempty"`
	AllowlistNote string   `json:"allowlist_note,omitempty"`
}

// Evaluate computes a clamped 0..100 score, Severity, and human-readable reasons from signals.
func Evaluate(signals []Signal) (int, Severity, []string) {
	total := 0
	reasons := make([]string, 0, len(signals))
	for _, sig := range signals {
		total += sig.Weight
		sign := "+"
		if sig.Weight < 0 {
			sign = ""
		}
		reasons = append(reasons, fmt.Sprintf("[%s%d] %s", sign, sig.Weight, sig.Reason))
	}
	if total < 0 {
		total = 0
	}
	if total > 100 {
		total = 100
	}
	return total, ScoreToSeverity(total), reasons
}

// ScoreToSeverity converts a numeric score (0..100) to a Severity bucket.
func ScoreToSeverity(score int) Severity {
	switch {
	case score >= 85:
		return SeverityCritical
	case score >= 65:
		return SeverityHigh
	case score >= 40:
		return SeverityMedium
	case score >= 20:
		return SeverityLow
	default:
		return SeverityInfo
	}
}

var trustedVendors = []string{
	"microsoft corporation",
	"microsoft windows",
	"valve",
	"nvidia corporation",
	"advanced micro devices",
	"intel corporation",
	"google llc",
	"apple inc",
	"mozilla corporation",
	"canonical",
	"red hat",
	"docker inc",
	"cloudflare",
	"tailscale",
	"github",
	"jetbrains",
}

// IsTrustedVendor returns true if the signer string matches a well-known trusted publisher.
func IsTrustedVendor(signer string) bool {
	s := strings.ToLower(strings.TrimSpace(signer))
	if s == "" {
		return false
	}
	for _, v := range trustedVendors {
		if strings.Contains(s, v) {
			return true
		}
	}
	return false
}

func normSlashPath(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	return strings.ToLower(path.Clean(s))
}

// IsStandardSystemPath checks whether an executable path resides in a standard OS/program directory.
func IsStandardSystemPath(p string) bool {
	if p == "" {
		return false
	}
	norm := normSlashPath(p)
	prefixes := []string{
		"/usr/bin/",
		"/usr/sbin/",
		"/bin/",
		"/sbin/",
		"/usr/lib/",
		"/usr/libexec/",
		"/lib/",
		"c:/windows/system32/",
		"c:/windows/syswow64/",
		"c:/windows/",
		"c:/program files/",
		"c:/program files (x86)/",
	}
	for _, pref := range prefixes {
		if strings.HasPrefix(norm, pref) {
			return true
		}
	}
	return false
}

// IsRiskyExecPath checks if an executable path is in a commonly abused temporary or user-writable location.
func IsRiskyExecPath(p string) bool {
	if p == "" {
		return false
	}
	norm := normSlashPath(p)
	markers := []string{
		"/tmp/",
		"/var/tmp/",
		"/dev/shm/",
		"/downloads/",
		"/appdata/local/temp/",
		"/windows/temp/",
		"/users/public/",
		"/programdata/temp/",
	}
	for _, m := range markers {
		if strings.Contains(norm, m) || strings.HasPrefix(norm, m) {
			return true
		}
	}
	return false
}

// SortFindings sorts findings by active-first, then highest severity, highest score, then title.
func SortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Allowlisted != findings[j].Allowlisted {
			return !findings[i].Allowlisted
		}
		ri := SeverityRank(findings[i].Severity)
		rj := SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].Score != findings[j].Score {
			return findings[i].Score > findings[j].Score
		}
		return findings[i].Title < findings[j].Title
	})
}
