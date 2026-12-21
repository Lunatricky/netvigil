package score

import (
	"fmt"
	"strings"
	"time"
)

// BinaryMeta is rich, human-friendly metadata about a process binary and the
// Windows service(s) it hosts. It is embedded in Provenance (flattened JSON).
type BinaryMeta struct {
	Vendor             string `json:"vendor,omitempty"`
	ProductName        string `json:"product_name,omitempty"`
	FileDescription    string `json:"file_description,omitempty"`
	FileVersion        string `json:"file_version,omitempty"`
	Publisher          string `json:"publisher,omitempty"`
	SignatureStatus    string `json:"signature_status,omitempty"`
	SignedAt           string `json:"signed_at,omitempty"`
	FileCreatedAt      string `json:"file_created_at,omitempty"`
	FileCreatedAge     string `json:"file_created_age,omitempty"`
	FileModifiedAt     string `json:"file_modified_at,omitempty"`
	FileModifiedAge    string `json:"file_modified_age,omitempty"`
	ServiceDisplayName string `json:"service_display_name,omitempty"`
	ServiceDescription string `json:"service_description,omitempty"`
	ServiceStartMode   string `json:"service_start_mode,omitempty"`
	ServicePathName    string `json:"service_path_name,omitempty"`
	OriginNote         string `json:"origin_note,omitempty"`
}

// FormatAge renders t relative to now, e.g. "just now", "5 minutes ago", "3 days ago", "8 months ago".
func FormatAge(t, now time.Time) string {
	if t.IsZero() {
		return ""
	}
	d := now.Sub(t)
	if d < 0 {
		return "in the future"
	}
	plural := func(n int, unit string) string {
		if n == 1 {
			return fmt.Sprintf("1 %s ago", unit)
		}
		return fmt.Sprintf("%d %ss ago", n, unit)
	}
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return plural(int(d/time.Minute), "minute")
	case d < 24*time.Hour:
		return plural(int(d/time.Hour), "hour")
	case d < 30*24*time.Hour:
		return plural(int(d/(24*time.Hour)), "day")
	case d < 365*24*time.Hour:
		return plural(int(d/(30*24*time.Hour)), "month")
	default:
		return plural(int(d/(365*24*time.Hour)), "year")
	}
}

// SetFileTimes fills created/modified timestamps (RFC3339 UTC) and ages.
func (m *BinaryMeta) SetFileTimes(created, modified, now time.Time) {
	if !created.IsZero() {
		m.FileCreatedAt = created.UTC().Format(time.RFC3339)
		m.FileCreatedAge = FormatAge(created, now)
	}
	if !modified.IsZero() {
		m.FileModifiedAt = modified.UTC().Format(time.RFC3339)
		m.FileModifiedAge = FormatAge(modified, now)
	}
}

var knownOSProcs = map[string]string{
	"system":              "Windows NT Kernel & System (handles kernel networking such as SMB file sharing and HTTP.sys)",
	"system idle process": "System Idle Process (accounts for idle CPU time, not a real program)",
	"registry":            "Windows Registry process (kernel-managed registry hive memory)",
	"svchost.exe":         "Windows Service Host (runs one or more Windows services)",
	"lsass.exe":           "Local Security Authority Subsystem (logons, credentials, Kerberos/NTLM)",
	"services.exe":        "Service Control Manager (starts and stops Windows services)",
	"wininit.exe":         "Windows Start-Up Application (session 0 initialisation)",
	"csrss.exe":           "Client Server Runtime Process",
	"smss.exe":            "Windows Session Manager",
	"winlogon.exe":        "Windows Logon Application",
	"memory compression":  "Windows Memory Compression (kernel-managed)",
	"spoolsv.exe":         "Print Spooler Service",
}

// KnownOSProcess recognises built-in Windows processes by PID/name.
func KnownOSProcess(pid int, name string) (string, bool) {
	switch pid {
	case 0:
		return knownOSProcs["system idle process"], true
	case 4:
		return knownOSProcs["system"], true
	}
	d, ok := knownOSProcs[strings.ToLower(strings.TrimSpace(name))]
	return d, ok
}

// ApplyKnownOSFallback fills empty description/vendor for built-in OS processes
// and sets an OriginNote whenever the binary path could not be read.
func ApplyKnownOSFallback(pid int, name, exePath string, m *BinaryMeta) {
	desc, known := KnownOSProcess(pid, name)
	if known {
		if m.FileDescription == "" {
			m.FileDescription = desc
		}
		if m.Vendor == "" {
			m.Vendor = "Microsoft Corporation"
		}
	}
	if exePath == "" && m.OriginNote == "" {
		switch {
		case pid == 0 || pid == 4 || strings.EqualFold(name, "Registry") || strings.EqualFold(name, "Memory Compression"):
			m.OriginNote = "Built-in Windows kernel process — it has no separate executable file on disk."
		case known:
			m.OriginNote = "Protected OS process — run NetVigil as Administrator for full binary path, signature, and hash."
		default:
			m.OriginNote = "Binary path not readable by this account — run NetVigil as Administrator (Windows) or root (Linux) for full path, signature, and hash."
		}
	}
}
