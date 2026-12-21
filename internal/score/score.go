package score

import (
	"fmt"
	"net/netip"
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

// Ancestor represents one node in a process ancestry / lineage chain.
type Ancestor struct {
	PID     int    `json:"pid"`
	Name    string `json:"name"`
	Path    string `json:"path,omitempty"`
	CmdLine string `json:"cmdline,omitempty"`
}

// MOTWInfo holds parsed Windows Mark of the Web (NTFS :Zone.Identifier) metadata.
type MOTWInfo struct {
	ZoneID      int    `json:"zone_id"`
	ZoneName    string `json:"zone_name"`
	ReferrerURL string `json:"referrer_url,omitempty"`
	HostURL     string `json:"host_url,omitempty"`
}

// Provenance holds deep attribution ("who opened it" and "where it came from").
type Provenance struct {
	BinaryMeta
	User                string     `json:"user,omitempty"`
	Service             string     `json:"service,omitempty"`
	StartTime           string     `json:"start_time,omitempty"`
	Uptime              string     `json:"uptime,omitempty"`
	FileMTime           string     `json:"file_mtime,omitempty"`
	FileCTime           string     `json:"file_ctime,omitempty"`
	FileSize            int64      `json:"file_size,omitempty"`
	CWD                 string     `json:"cwd,omitempty"`
	BindScope           string     `json:"bind_scope,omitempty"` // "loopback" or "lan-exposed"
	RemotePeers         []string   `json:"remote_peers,omitempty"`
	Ancestry            []Ancestor `json:"ancestry,omitempty"`
	LaunchContext       string     `json:"launch_context,omitempty"` // interactive, persistence, suspicious-launcher, service, unknown
	MOTW                *MOTWInfo  `json:"motw,omitempty"`
	PersistenceTriggers []string   `json:"persistence_triggers,omitempty"`
	OriginLocation      string     `json:"origin_location,omitempty"`
	PackageOrSigner     string     `json:"package_or_signer,omitempty"`
	Issuer              string     `json:"issuer,omitempty"`
	IntelFeed           string     `json:"intel_feed,omitempty"`
	IntelIndicator      string     `json:"intel_indicator,omitempty"`
	ReverseDNS          string     `json:"reverse_dns,omitempty"`
	MAC                 string     `json:"mac,omitempty"`
	OUIVendor           string     `json:"oui_vendor,omitempty"`
	Banner              string     `json:"banner,omitempty"`
	InTrustedDevDir     bool       `json:"in_trusted_dev_dir,omitempty"`
	TrustedDevDir       string     `json:"trusted_dev_dir,omitempty"`
	OSControlID         string     `json:"os_control_id,omitempty"`
	IsVerifiedOS        bool       `json:"is_verified_os"`
	Category            string     `json:"category,omitempty"`
	RemediationCmds     []string   `json:"remediation_cmds,omitempty"`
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

// Finding represents a security audit finding with multi-signal scoring and provenance.
type Finding struct {
	ID            string      `json:"id"`
	Category      string      `json:"category"`
	Severity      Severity    `json:"severity"`
	Score         int         `json:"score"`
	Title         string      `json:"title"`
	Summary       string      `json:"summary"`
	Reasons       []string    `json:"reasons"`
	Signals       []Signal    `json:"signals,omitempty"`
	Target        Target      `json:"target"`
	Provenance    *Provenance `json:"provenance,omitempty"`
	Allowlisted   bool        `json:"allowlisted,omitempty"`
	AllowlistID   string      `json:"allowlist_id,omitempty"`
	AllowlistNote string      `json:"allowlist_note,omitempty"`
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

// ClassifyBindScope classifies a local bind IP as "loopback" or "lan-exposed".
func ClassifyBindScope(ipStr string) string {
	s := strings.TrimSpace(ipStr)
	if s == "" {
		return ""
	}
	if s == "0.0.0.0" || s == "::" || s == "*" {
		return "lan-exposed"
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "lan-exposed"
	}
	if addr.Unmap().IsLoopback() {
		return "loopback"
	}
	return "lan-exposed"
}

// BuildAncestry builds a root -> ... -> parent -> self process lineage chain with cycle protection.
func BuildAncestry(pid int, lookup func(int) (ppid int, name, exePath, cmdline string, ok bool)) []Ancestor {
	if pid <= 0 || lookup == nil {
		return nil
	}
	const maxDepth = 32
	visited := make(map[int]bool)
	var rev []Ancestor
	cur := pid
	for depth := 0; depth < maxDepth && cur > 0; depth++ {
		if visited[cur] {
			break
		}
		visited[cur] = true
		ppid, name, exePath, cmdline, ok := lookup(cur)
		if !ok {
			break
		}
		rev = append(rev, Ancestor{
			PID:     cur,
			Name:    name,
			Path:    exePath,
			CmdLine: cmdline,
		})
		if ppid <= 0 || ppid == cur {
			break
		}
		cur = ppid
	}
	// Reverse to root -> ... -> parent -> self order.
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

// FormatAncestry renders an ancestry chain like "explorer.exe (1204) -> powershell.exe (8812) -> app.exe (9104)".
func FormatAncestry(chain []Ancestor) string {
	if len(chain) == 0 {
		return ""
	}
	parts := make([]string, 0, len(chain))
	for _, a := range chain {
		n := a.Name
		if n == "" {
			n = "unknown"
		}
		parts = append(parts, fmt.Sprintf("%s (%d)", n, a.PID))
	}
	return strings.Join(parts, " -> ")
}

var interactiveAncestors = map[string]bool{
	"explorer.exe":        true,
	"windowsterminal.exe": true,
	"wt.exe":              true,
	"pwsh.exe":            true,
	"powershell.exe":      true,
	"cmd.exe":             true,
	"code.exe":            true,
	"code":                true,
	"cursor.exe":          true,
	"cursor":              true,
	"bash":                true,
	"zsh":                 true,
	"fish":                true,
	"sh":                  true,
	"dash":                true,
	"gnome-shell":         true,
	"plasmashell":         true,
	"tmux":                true,
	"screen":              true,
	"alacritty":           true,
	"kitty":               true,
	"wezterm":             true,
}

var suspiciousLaunchers = map[string]bool{
	"wscript.exe":     true,
	"cscript.exe":     true,
	"mshta.exe":       true,
	"rundll32.exe":    true,
	"regsvr32.exe":    true,
	"installutil.exe": true,
}

// ClassifyLaunchContext categorizes how a process was launched based on ancestry, persistence, and service info.
func ClassifyLaunchContext(ancestry []Ancestor, persistenceLinked bool, serviceName string) string {
	if persistenceLinked {
		return "persistence"
	}
	// Check immediate parent first for suspicious script/LOLBin launchers.
	if len(ancestry) >= 2 {
		parentName := strings.ToLower(strings.TrimSpace(ancestry[len(ancestry)-2].Name))
		if suspiciousLaunchers[parentName] {
			return "suspicious-launcher"
		}
	}
	// Check any ancestor (excluding self) for interactive user shell/desktop/IDE.
	for i := 0; i < len(ancestry)-1; i++ {
		n := strings.ToLower(strings.TrimSpace(ancestry[i].Name))
		if interactiveAncestors[n] {
			return "interactive"
		}
	}
	if strings.TrimSpace(serviceName) != "" {
		return "service"
	}
	return "unknown"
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

// OriginLocationHint returns a human-friendly origin location tag for an executable path.
func OriginLocationHint(p string) string {
	if strings.TrimSpace(p) == "" {
		return ""
	}
	norm := normSlashPath(p)
	switch {
	case strings.Contains(norm, "/downloads/"):
		return "Downloads"
	case strings.Contains(norm, "/appdata/local/temp/") || strings.Contains(norm, "/windows/temp/"):
		return "Temp"
	case strings.HasPrefix(norm, "/dev/shm/"):
		return "/dev/shm"
	case strings.HasPrefix(norm, "/tmp/") || strings.HasPrefix(norm, "/var/tmp/"):
		return "/tmp"
	case strings.Contains(norm, "/appdata/"):
		return "AppData"
	case strings.Contains(norm, "/users/public/"):
		return "Users/Public"
	case IsStandardSystemPath(p):
		return "Standard System Path"
	default:
		return "Custom Path"
	}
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
