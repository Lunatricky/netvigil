package rules

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"

	"netguard/internal/intel"
	"netguard/internal/score"
)

// Process represents a running process evaluated by detection rules.
type Process struct {
	PID            int    `json:"pid"`
	PPID           int    `json:"ppid"`
	Name           string `json:"name"`
	ExePath        string `json:"exe_path"`
	CmdLine        string `json:"cmdline"`
	User           string `json:"user,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
	Signed         bool   `json:"signed"`
	Signer         string `json:"signer,omitempty"`
	PackageOwner   string `json:"package_owner,omitempty"`
	InStandardPath bool   `json:"in_standard_path"`
}

// Socket represents a local TCP or UDP socket mapped to a PID.
type Socket struct {
	Protocol    string `json:"protocol"`
	LocalIP     string `json:"local_ip"`
	LocalPort   int    `json:"local_port"`
	RemoteIP    string `json:"remote_ip,omitempty"`
	RemotePort  int    `json:"remote_port,omitempty"`
	State       string `json:"state"`
	PID         int    `json:"pid"`
	ProcessName string `json:"process_name,omitempty"`
}

// Persistence represents a startup/autostart/scheduled persistence entry.
type Persistence struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Source  string `json:"source"`
	Command string `json:"command"`
	ExePath string `json:"exe_path,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}

// RiskyPortInfo describes a well-known risky exposed service port.
type RiskyPortInfo struct {
	Name   string
	Weight int
	Reason string
}

// RiskyPorts maps port numbers to risk metadata when exposed beyond loopback.
var RiskyPorts = map[int]RiskyPortInfo{
	21:    {Name: "FTP", Weight: 30, Reason: "Cleartext FTP service exposed"},
	23:    {Name: "Telnet", Weight: 55, Reason: "Cleartext Telnet service exposed"},
	135:   {Name: "MSRPC", Weight: 25, Reason: "Windows RPC endpoint mapper exposed"},
	139:   {Name: "NetBIOS-SSN", Weight: 30, Reason: "Legacy NetBIOS file sharing exposed"},
	445:   {Name: "SMB", Weight: 40, Reason: "SMB file sharing exposed on non-loopback interface"},
	1433:  {Name: "MSSQL", Weight: 35, Reason: "Microsoft SQL Server port exposed"},
	2375:  {Name: "Docker-Unauth", Weight: 70, Reason: "Unauthenticated Docker daemon API exposed (root-equivalent)"},
	3306:  {Name: "MySQL", Weight: 30, Reason: "MySQL/MariaDB database port exposed"},
	3389:  {Name: "RDP", Weight: 45, Reason: "Remote Desktop Protocol (RDP) exposed"},
	5432:  {Name: "PostgreSQL", Weight: 30, Reason: "PostgreSQL database port exposed"},
	5900:  {Name: "VNC", Weight: 45, Reason: "VNC remote desktop exposed"},
	5985:  {Name: "WinRM-HTTP", Weight: 40, Reason: "Unencrypted WinRM management port exposed"},
	5986:  {Name: "WinRM-HTTPS", Weight: 25, Reason: "WinRM management port exposed"},
	6379:  {Name: "Redis", Weight: 50, Reason: "Redis in-memory store exposed (often unauthenticated)"},
	9200:  {Name: "Elasticsearch", Weight: 45, Reason: "Elasticsearch HTTP API exposed"},
	11211: {Name: "Memcached", Weight: 45, Reason: "Memcached exposed (unauthenticated by default)"},
	27017: {Name: "MongoDB", Weight: 50, Reason: "MongoDB database port exposed"},
}

// systemBinaryPaths lists expected directory prefixes for sensitive OS binary names.
var systemBinaryPaths = map[string][]string{
	// Windows system binaries
	"svchost.exe":   {"c:/windows/system32/", "c:/windows/syswow64/"},
	"lsass.exe":     {"c:/windows/system32/"},
	"csrss.exe":     {"c:/windows/system32/"},
	"services.exe":  {"c:/windows/system32/"},
	"smss.exe":      {"c:/windows/system32/"},
	"wininit.exe":   {"c:/windows/system32/"},
	"winlogon.exe":  {"c:/windows/system32/"},
	"explorer.exe":  {"c:/windows/"},
	"spoolsv.exe":   {"c:/windows/system32/"},
	"taskhostw.exe": {"c:/windows/system32/"},
	// Linux system binaries
	"sshd":     {"/usr/sbin/", "/sbin/", "/usr/bin/"},
	"systemd":  {"/usr/lib/systemd/", "/lib/systemd/", "/usr/bin/", "/bin/", "/sbin/"},
	"cron":     {"/usr/sbin/", "/sbin/", "/usr/bin/"},
	"crond":    {"/usr/sbin/", "/sbin/", "/usr/bin/"},
	"rsyslogd": {"/usr/sbin/", "/sbin/"},
	"udevd":    {"/usr/lib/systemd/", "/lib/systemd/", "/sbin/", "/usr/sbin/"},
}

type cmdPattern struct {
	code   string
	weight int
	reason string
	re     *regexp.Regexp
}

var suspiciousCmdPatterns = []cmdPattern{
	{
		code:   "encoded_powershell",
		weight: 70,
		reason: "Encoded PowerShell command execution detected",
		re:     regexp.MustCompile(`(?i)(powershell|pwsh)(\.exe)?\b.*(\s-(e|en|enc|enco|encod|encode|encoded|encodedcommand)\s|frombase64string)`),
	},
	{
		code:   "pipe_to_shell",
		weight: 70,
		reason: "Remote script piped directly into shell (curl/wget | sh/bash)",
		re:     regexp.MustCompile(`(?i)(curl|wget)\b[^|]*\|\s*(sudo\s+)?(sh|bash|zsh|dash|python|python3)\b`),
	},
	{
		code:   "certutil_download",
		weight: 70,
		reason: "certutil used as file downloader (-urlcache)",
		re:     regexp.MustCompile(`(?i)certutil(\.exe)?\b.*(-urlcache|/urlcache|-split)`),
	},
	{
		code:   "bitsadmin_transfer",
		weight: 65,
		reason: "bitsadmin used to transfer remote payload",
		re:     regexp.MustCompile(`(?i)bitsadmin(\.exe)?\b.*/transfer\b`),
	},
	{
		code:   "mshta_remote",
		weight: 70,
		reason: "mshta executing remote or inline script",
		re:     regexp.MustCompile(`(?i)mshta(\.exe)?\b.*(https?://|javascript:|vbscript:)`),
	},
	{
		code:   "reverse_shell_idiom",
		weight: 80,
		reason: "Reverse-shell command idiom detected",
		re:     regexp.MustCompile(`(?i)(/dev/tcp/\d+\.\d+\.\d+\.\d+/|bash\s+-i\s+>&|\bnc(\.exe)?\b.*\s-e\s|\bncat\b.*\s-e\s|python[23]?\s+-c\s+.*socket\.socket.*connect)`),
	},
	{
		code:   "powershell_download_cradle",
		weight: 65,
		reason: "PowerShell in-memory download cradle (IEX / DownloadString)",
		re:     regexp.MustCompile(`(?i)(iex|invoke-expression)\b.*(downloadstring|invoke-webrequest|iwr\b|webclient)`),
	},
}

var officeParents = map[string]bool{
	"winword.exe":  true,
	"excel.exe":    true,
	"powerpnt.exe": true,
	"outlook.exe":  true,
	"msaccess.exe": true,
	"acrord32.exe": true,
	"acrobat.exe":  true,
}

var webParents = map[string]bool{
	"w3wp.exe": true,
	"httpd":    true,
	"apache2":  true,
	"nginx":    true,
	"php-fpm":  true,
}

var suspiciousShellChildren = map[string]bool{
	"cmd.exe":        true,
	"powershell.exe": true,
	"pwsh.exe":       true,
	"wscript.exe":    true,
	"cscript.exe":    true,
	"mshta.exe":      true,
	"regsvr32.exe":   true,
	"rundll32.exe":   true,
	"certutil.exe":   true,
	"sh":             true,
	"bash":           true,
	"dash":           true,
	"nc":             true,
	"ncat":           true,
}

// IsLoopbackOrLocal checks if an IP string is loopback (127.x.x.x or ::1).
func IsLoopbackOrLocal(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

// IsMasqueradingSystemBinary returns true if a process uses a sensitive OS binary name outside its expected paths.
func IsMasqueradingSystemBinary(name, exePath string) (bool, []string) {
	if exePath == "" {
		return false, nil
	}
	base := strings.ToLower(strings.TrimSpace(name))
	if base == "" {
		base = strings.ToLower(filepath.Base(strings.ReplaceAll(exePath, "\\", "/")))
	}
	allowed, ok := systemBinaryPaths[base]
	if !ok {
		return false, nil
	}
	norm := strings.ToLower(filepath.ToSlash(strings.ReplaceAll(exePath, "\\", "/")))
	// Handle Linux deleted/memfd paths or standard prefixes
	for _, pref := range allowed {
		if strings.HasPrefix(norm, pref) {
			return false, nil
		}
	}
	return true, allowed
}

// MatchSuspiciousCmdLine checks a command line against known malicious idioms.
func MatchSuspiciousCmdLine(cmdline string) []score.Signal {
	if strings.TrimSpace(cmdline) == "" {
		return nil
	}
	var out []score.Signal
	for _, p := range suspiciousCmdPatterns {
		if p.re.MatchString(cmdline) {
			out = append(out, score.Signal{
				Code:   p.code,
				Weight: p.weight,
				Reason: p.reason,
			})
		}
	}
	return out
}

// IsUnusualParentChild checks for high-risk parent -> child process pairs.
func IsUnusualParentChild(parentName, childName string) (bool, string) {
	p := strings.ToLower(strings.TrimSpace(parentName))
	c := strings.ToLower(strings.TrimSpace(childName))
	if p == "" || c == "" {
		return false, ""
	}
	if officeParents[p] && suspiciousShellChildren[c] {
		return true, fmt.Sprintf("Office/PDF application %q spawned shell/script interpreter %q", parentName, childName)
	}
	if webParents[p] && suspiciousShellChildren[c] {
		return true, fmt.Sprintf("Web server process %q spawned shell/interpreter %q", parentName, childName)
	}
	return false, ""
}

// EvaluateLocal evaluates processes, sockets, and persistence items against threat intel and heuristics.
func EvaluateLocal(procs []Process, sockets []Socket, persistence []Persistence, db *intel.Database) []score.Finding {
	var findings []score.Finding
	procByPID := make(map[int]Process, len(procs))
	for _, p := range procs {
		procByPID[p.PID] = p
	}

	// Group sockets by PID for correlation.
	outboundByPID := make(map[int][]Socket)
	listenByPID := make(map[int][]Socket)
	for _, s := range sockets {
		st := strings.ToUpper(s.State)
		if st == "LISTEN" || (strings.HasPrefix(strings.ToLower(s.Protocol), "udp") && s.RemoteIP == "") {
			listenByPID[s.PID] = append(listenByPID[s.PID], s)
		} else if s.RemoteIP != "" && !IsLoopbackOrLocal(s.RemoteIP) && s.RemoteIP != "0.0.0.0" && s.RemoteIP != "::" {
			outboundByPID[s.PID] = append(outboundByPID[s.PID], s)
		}
	}

	findingSeq := 0
	nextID := func(prefix string) string {
		findingSeq++
		return fmt.Sprintf("%s-%04d", prefix, findingSeq)
	}

	// 1. Evaluate each process.
	for _, p := range procs {
		var sigs []score.Signal
		hasThreat := false

		// Known-bad SHA-256 hash
		if matched, feed := db.MatchHash(p.SHA256); matched {
			hasThreat = true
			sigs = append(sigs, score.Signal{
				Code:   "known_bad_hash",
				Weight: 95,
				Reason: fmt.Sprintf("Executable SHA-256 matches threat feed %q", feed),
			})
		}

		// Outbound connections to known-bad IP/CIDR
		for _, sock := range outboundByPID[p.PID] {
			if matched, feed, indicator := db.MatchIP(sock.RemoteIP); matched {
				hasThreat = true
				sigs = append(sigs, score.Signal{
					Code:   "known_bad_ip",
					Weight: 85,
					Reason: fmt.Sprintf("Connection to known-bad IP %s:%d (matched %s in %q)", sock.RemoteIP, sock.RemotePort, indicator, feed),
				})
			}
		}

		// System binary masquerading
		if masq, expected := IsMasqueradingSystemBinary(p.Name, p.ExePath); masq {
			hasThreat = true
			sigs = append(sigs, score.Signal{
				Code:   "masquerading_system_binary",
				Weight: 75,
				Reason: fmt.Sprintf("System binary name %q running from unexpected path %q (expected %s)", p.Name, p.ExePath, strings.Join(expected, " or ")),
			})
		}

		// Suspicious command lines
		if cmdSigs := MatchSuspiciousCmdLine(p.CmdLine); len(cmdSigs) > 0 {
			hasThreat = true
			sigs = append(sigs, cmdSigs...)
		}

		// Unusual parent-child pair
		if parent, ok := procByPID[p.PPID]; ok {
			if unusual, msg := IsUnusualParentChild(parent.Name, p.Name); unusual {
				hasThreat = true
				sigs = append(sigs, score.Signal{
					Code:   "unusual_parent_child",
					Weight: 60,
					Reason: msg,
				})
			}
		}

		// Risky execution directory
		riskyDir := score.IsRiskyExecPath(p.ExePath)
		if riskyDir {
			sigs = append(sigs, score.Signal{
				Code:   "risky_exec_dir",
				Weight: 35,
				Reason: fmt.Sprintf("Executable running from temporary/user-writable location (%s)", p.ExePath),
			})
			if !p.Signed && p.PackageOwner == "" {
				sigs = append(sigs, score.Signal{
					Code:   "unsigned_in_risky_dir",
					Weight: 20,
					Reason: "Binary is unsigned and not owned by an OS package",
				})
			}
			if len(outboundByPID[p.PID]) > 0 {
				sigs = append(sigs, score.Signal{
					Code:   "risky_dir_network",
					Weight: 20,
					Reason: fmt.Sprintf("Process in risky directory has %d active external connection(s)", len(outboundByPID[p.PID])),
				})
			}
			if len(listenByPID[p.PID]) > 0 {
				sigs = append(sigs, score.Signal{
					Code:   "risky_dir_listener",
					Weight: 15,
					Reason: fmt.Sprintf("Process in risky directory is listening on %d port(s)", len(listenByPID[p.PID])),
				})
			}
		}

		if len(sigs) == 0 {
			continue
		}

		// False-positive reduction: trust downgrading (only when NOT a direct threat-intel match).
		if !hasThreat {
			if p.Signed && score.IsTrustedVendor(p.Signer) {
				sigs = append(sigs, score.Signal{
					Code:   "trusted_vendor_signed",
					Weight: -35,
					Reason: fmt.Sprintf("Signed by trusted vendor (%s)", p.Signer),
				})
			}
			if p.InStandardPath || score.IsStandardSystemPath(p.ExePath) {
				sigs = append(sigs, score.Signal{
					Code:   "standard_system_path",
					Weight: -20,
					Reason: "Binary resides in standard system directory",
				})
			}
			if p.PackageOwner != "" {
				sigs = append(sigs, score.Signal{
					Code:   "os_package_owned",
					Weight: -15,
					Reason: fmt.Sprintf("Binary owned by OS package %q", p.PackageOwner),
				})
			}
		}

		pts, sev, reasons := score.Evaluate(sigs)
		findings = append(findings, score.Finding{
			ID:       nextID("proc"),
			Category: "process",
			Severity: sev,
			Score:    pts,
			Title:    fmt.Sprintf("Suspicious process: %s (PID %d)", p.Name, p.PID),
			Summary:  fmt.Sprintf("%s running from %s", p.Name, nonEmpty(p.ExePath, "<unknown path>")),
			Reasons:  reasons,
			Signals:  sigs,
			Target: score.Target{
				PID:         p.PID,
				ProcessName: p.Name,
				Path:        p.ExePath,
				CmdLine:     truncate(p.CmdLine, 240),
				SHA256:      p.SHA256,
				Signer:      p.Signer,
			},
		})
	}

	// 2. Evaluate risky non-loopback listening sockets.
	seenListeners := make(map[string]bool)
	for _, s := range sockets {
		st := strings.ToUpper(s.State)
		if st != "LISTEN" && !(strings.HasPrefix(strings.ToLower(s.Protocol), "udp") && s.RemoteIP == "") {
			continue
		}
		if IsLoopbackOrLocal(s.LocalIP) {
			continue
		}
		rp, risky := RiskyPorts[s.LocalPort]
		if !risky {
			continue
		}
		key := fmt.Sprintf("%s:%s:%d:%d", s.Protocol, s.LocalIP, s.LocalPort, s.PID)
		if seenListeners[key] {
			continue
		}
		seenListeners[key] = true

		proc := procByPID[s.PID]
		sigs := []score.Signal{
			{
				Code:   "risky_exposed_port",
				Weight: rp.Weight,
				Reason: fmt.Sprintf("%s (%s %s:%d)", rp.Reason, strings.ToUpper(s.Protocol), s.LocalIP, s.LocalPort),
			},
			{
				Code:   "non_loopback_bind",
				Weight: 10,
				Reason: fmt.Sprintf("Listening on non-loopback address %s", s.LocalIP),
			},
		}
		if proc.Signed && score.IsTrustedVendor(proc.Signer) && rp.Weight < 55 {
			sigs = append(sigs, score.Signal{
				Code:   "trusted_vendor_listener",
				Weight: -15,
				Reason: fmt.Sprintf("Service binary signed by trusted vendor (%s)", proc.Signer),
			})
		}

		pts, sev, reasons := score.Evaluate(sigs)
		findings = append(findings, score.Finding{
			ID:       nextID("port"),
			Category: "network",
			Severity: sev,
			Score:    pts,
			Title:    fmt.Sprintf("Exposed %s port %d/%s", rp.Name, s.LocalPort, s.Protocol),
			Summary:  fmt.Sprintf("%s bound to %s:%d (PID %d %s)", rp.Name, s.LocalIP, s.LocalPort, s.PID, nonEmpty(proc.Name, s.ProcessName)),
			Reasons:  reasons,
			Signals:  sigs,
			Target: score.Target{
				IP:          s.LocalIP,
				Port:        s.LocalPort,
				Protocol:    s.Protocol,
				PID:         s.PID,
				ProcessName: nonEmpty(proc.Name, s.ProcessName),
				Path:        proc.ExePath,
				SHA256:      proc.SHA256,
				Signer:      proc.Signer,
				Service:     rp.Name,
			},
		})
	}

	// 3. Evaluate outbound sockets whose PID wasn't in procs (e.g. insufficient privileges) against threat intel.
	for _, s := range sockets {
		if s.RemoteIP == "" || IsLoopbackOrLocal(s.RemoteIP) {
			continue
		}
		if _, hasProc := procByPID[s.PID]; hasProc {
			continue
		}
		if matched, feed, indicator := db.MatchIP(s.RemoteIP); matched {
			sigs := []score.Signal{
				{
					Code:   "known_bad_ip",
					Weight: 85,
					Reason: fmt.Sprintf("Socket connected to known-bad IP %s:%d (matched %s in %q)", s.RemoteIP, s.RemotePort, indicator, feed),
				},
			}
			pts, sev, reasons := score.Evaluate(sigs)
			findings = append(findings, score.Finding{
				ID:       nextID("sock"),
				Category: "network",
				Severity: sev,
				Score:    pts,
				Title:    fmt.Sprintf("Connection to known-bad IP %s:%d", s.RemoteIP, s.RemotePort),
				Summary:  fmt.Sprintf("%s connection to %s:%d (PID %d)", strings.ToUpper(s.Protocol), s.RemoteIP, s.RemotePort, s.PID),
				Reasons:  reasons,
				Signals:  sigs,
				Target: score.Target{
					IP:          s.RemoteIP,
					Port:        s.RemotePort,
					Protocol:    s.Protocol,
					PID:         s.PID,
					ProcessName: s.ProcessName,
				},
			})
		}
	}

	// 4. Evaluate persistence entries.
	for _, item := range persistence {
		var sigs []score.Signal
		if matched, feed := db.MatchHash(item.SHA256); matched {
			sigs = append(sigs, score.Signal{
				Code:   "known_bad_hash",
				Weight: 95,
				Reason: fmt.Sprintf("Persistence target SHA-256 matches threat feed %q", feed),
			})
		}
		if cmdSigs := MatchSuspiciousCmdLine(item.Command); len(cmdSigs) > 0 {
			sigs = append(sigs, cmdSigs...)
		}
		if score.IsRiskyExecPath(item.ExePath) || score.IsRiskyExecPath(item.Command) {
			sigs = append(sigs, score.Signal{
				Code:   "risky_persistence_path",
				Weight: 45,
				Reason: fmt.Sprintf("Persistence entry (%s) references temporary/user-writable directory", item.Kind),
			})
		}
		if len(sigs) == 0 {
			continue
		}
		pts, sev, reasons := score.Evaluate(sigs)
		findings = append(findings, score.Finding{
			ID:       nextID("pers"),
			Category: "persistence",
			Severity: sev,
			Score:    pts,
			Title:    fmt.Sprintf("Suspicious %s persistence: %s", item.Kind, item.Name),
			Summary:  fmt.Sprintf("%s (%s)", item.Source, truncate(item.Command, 160)),
			Reasons:  reasons,
			Signals:  sigs,
			Target: score.Target{
				Path:    nonEmpty(item.ExePath, item.Source),
				CmdLine: truncate(item.Command, 240),
				SHA256:  item.SHA256,
			},
		})
	}

	score.SortFindings(findings)
	return findings
}

// EvaluateLANPort evaluates an open TCP port discovered on a LAN host.
func EvaluateLANPort(host, ip string, port int, service, banner string) *score.Finding {
	rp, risky := RiskyPorts[port]
	if !risky {
		return nil
	}
	sigs := []score.Signal{
		{
			Code:   "lan_risky_port",
			Weight: rp.Weight,
			Reason: fmt.Sprintf("%s on LAN host %s:%d", rp.Reason, ip, port),
		},
	}
	if strings.TrimSpace(banner) != "" {
		sigs = append(sigs, score.Signal{
			Code:   "banner_captured",
			Weight: 5,
			Reason: fmt.Sprintf("Service banner observed: %s", truncate(banner, 120)),
		})
	}
	pts, sev, reasons := score.Evaluate(sigs)
	svc := nonEmpty(service, rp.Name)
	return &score.Finding{
		ID:       fmt.Sprintf("lan-%s-%d", strings.ReplaceAll(ip, ".", "-"), port),
		Category: "lan-port",
		Severity: sev,
		Score:    pts,
		Title:    fmt.Sprintf("Exposed %s on %s:%d", svc, ip, port),
		Summary:  fmt.Sprintf("Host %s exposes %s (TCP/%d)", nonEmpty(host, ip), svc, port),
		Reasons:  reasons,
		Signals:  sigs,
		Target: score.Target{
			Host:     host,
			IP:       ip,
			Port:     port,
			Protocol: "tcp",
			Service:  svc,
		},
	}
}

// EvaluateUPnPMapping scores a UPnP gateway port forward exposed to the WAN.
func EvaluateUPnPMapping(gateway, protocol string, extPort int, intClient string, intPort int, desc string) score.Finding {
	sigs := []score.Signal{
		{
			Code:   "upnp_port_forward",
			Weight: 40,
			Reason: fmt.Sprintf("UPnP gateway %s forwards WAN %s/%d -> %s:%d (%s)", gateway, protocol, extPort, intClient, intPort, nonEmpty(desc, "no description")),
		},
	}
	if rp, risky := RiskyPorts[intPort]; risky {
		sigs = append(sigs, score.Signal{
			Code:   "upnp_risky_service",
			Weight: 35,
			Reason: fmt.Sprintf("Forwarded internal port %d (%s) is high-risk if exposed to the internet", intPort, rp.Name),
		})
	} else if rp, risky := RiskyPorts[extPort]; risky {
		sigs = append(sigs, score.Signal{
			Code:   "upnp_risky_ext_port",
			Weight: 25,
			Reason: fmt.Sprintf("External port %d (%s) is a high-risk service port", extPort, rp.Name),
		})
	}
	pts, sev, reasons := score.Evaluate(sigs)
	return score.Finding{
		ID:       fmt.Sprintf("upnp-%s-%d", strings.ToLower(protocol), extPort),
		Category: "upnp",
		Severity: sev,
		Score:    pts,
		Title:    fmt.Sprintf("UPnP port forward: WAN %s/%d -> %s:%d", strings.ToUpper(protocol), extPort, intClient, intPort),
		Summary:  fmt.Sprintf("Gateway %s exposes %s:%d via UPnP (%s)", gateway, intClient, intPort, nonEmpty(desc, "unnamed")),
		Reasons:  reasons,
		Signals:  sigs,
		Target: score.Target{
			Host:     gateway,
			IP:       intClient,
			Port:     extPort,
			Protocol: strings.ToLower(protocol),
			Service:  desc,
		},
	}
}

func nonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
