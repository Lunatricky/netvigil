package baseline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"netvigil/internal/allowlist"
	"netvigil/internal/score"
)

// ProcessSnap is a minimal baseline snapshot of a running process binary.
type ProcessSnap struct {
	Name    string `json:"name"`
	ExePath string `json:"exe_path"`
	SHA256  string `json:"sha256,omitempty"`
}

// ListenerSnap is a baseline snapshot of a listening local port.
type ListenerSnap struct {
	Protocol    string `json:"protocol"`
	LocalIP     string `json:"local_ip"`
	LocalPort   int    `json:"local_port"`
	BindScope   string `json:"bind_scope,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
}

// PersistenceSnap is a baseline snapshot of a persistence entry.
type PersistenceSnap struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Source  string `json:"source"`
	Command string `json:"command"`
	SHA256  string `json:"sha256,omitempty"`
}

// LocalSnapshot holds per-machine baseline state.
type LocalSnapshot struct {
	Processes   []ProcessSnap     `json:"processes"`
	Listeners   []ListenerSnap    `json:"listeners"`
	Persistence []PersistenceSnap `json:"persistence"`
}

// HostSnap holds a LAN host's open ports in a network baseline.
type HostSnap struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname,omitempty"`
	MAC      string `json:"mac,omitempty"`
	Vendor   string `json:"vendor,omitempty"`
	Ports    []int  `json:"ports"`
}

// UPnPSnap holds a UPnP port mapping in a network baseline.
type UPnPSnap struct {
	Gateway        string `json:"gateway"`
	Protocol       string `json:"protocol"`
	ExternalPort   int    `json:"external_port"`
	InternalClient string `json:"internal_client"`
	InternalPort   int    `json:"internal_port"`
	Description    string `json:"description,omitempty"`
}

// NetworkSnapshot holds LAN/NAT baseline state.
type NetworkSnapshot struct {
	CIDR  string     `json:"cidr"`
	Hosts []HostSnap `json:"hosts"`
	UPnP  []UPnPSnap `json:"upnp,omitempty"`
}

// Baseline is the top-level persisted baseline file.
type Baseline struct {
	Version   string           `json:"version"`
	Mode      string           `json:"mode"` // "local" or "net"
	Hostname  string           `json:"hostname"`
	CreatedAt time.Time        `json:"created_at"`
	Local     *LocalSnapshot   `json:"local,omitempty"`
	Network   *NetworkSnapshot `json:"network,omitempty"`
}

// Save writes a Baseline atomically to path.
func Save(path string, b Baseline) error {
	if b.Version == "" {
		b.Version = "1"
	}
	if b.CreatedAt.IsZero() {
		b.CreatedAt = time.Now().UTC()
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load reads a Baseline from path.
func Load(path string) (Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Baseline{}, err
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return Baseline{}, fmt.Errorf("parse baseline: %w", err)
	}
	return b, nil
}

// DiffLocal compares a current LocalSnapshot against a saved baseline.
func DiffLocal(base, curr LocalSnapshot) []score.Finding {
	return DiffLocalWithTrustedDirs(base, curr, nil)
}

// DiffLocalWithTrustedDirs compares a current LocalSnapshot against a saved baseline,
// suppressing hash-rebuild and new-binary noise for executables inside trusted dev folders
// while still flagging new LAN-exposed listeners and new persistence entries.
func DiffLocalWithTrustedDirs(base, curr LocalSnapshot, trustedDirs []string) []score.Finding {
	var findings []score.Finding
	seq := 0
	nextID := func() string {
		seq++
		return fmt.Sprintf("diff-local-%04d", seq)
	}

	inTrusted := func(p string) bool {
		for _, td := range trustedDirs {
			if allowlist.PathInDir(p, td) {
				return true
			}
		}
		return false
	}

	// 1. Process hashes: index baseline by normalized exe path (or name if path empty).
	baseProcByPath := make(map[string]map[string]bool)
	for _, p := range base.Processes {
		key := procKey(p.Name, p.ExePath)
		if baseProcByPath[key] == nil {
			baseProcByPath[key] = make(map[string]bool)
		}
		baseProcByPath[key][strings.ToLower(p.SHA256)] = true
	}

	seenProc := make(map[string]bool)
	for _, p := range curr.Processes {
		key := procKey(p.Name, p.ExePath)
		h := strings.ToLower(p.SHA256)
		dedup := key + "|" + h
		if seenProc[dedup] {
			continue
		}
		seenProc[dedup] = true

		// Binaries inside a trusted dev directory are expected to rebuild/change SHA-256.
		if inTrusted(p.ExePath) {
			continue
		}

		hashes, existed := baseProcByPath[key]
		if !existed {
			sigs := []score.Signal{
				{
					Code:   "baseline_new_process",
					Weight: 30,
					Reason: fmt.Sprintf("New executable not present in baseline: %s (%s)", p.Name, p.ExePath),
				},
			}
			pts, sev, reasons := score.Evaluate(sigs)
			findings = append(findings, score.Finding{
				ID:       nextID(),
				Category: "baseline-diff",
				Severity: sev,
				Score:    pts,
				Title:    fmt.Sprintf("New process since baseline: %s", p.Name),
				Summary:  fmt.Sprintf("%s (%s)", p.Name, p.ExePath),
				Reasons:  reasons,
				Signals:  sigs,
				Target: score.Target{
					ProcessName: p.Name,
					Path:        p.ExePath,
					SHA256:      p.SHA256,
				},
			})
		} else if h != "" && !hashes[h] {
			sigs := []score.Signal{
				{
					Code:   "baseline_changed_hash",
					Weight: 65,
					Reason: fmt.Sprintf("Executable SHA-256 changed since baseline for %s", p.ExePath),
				},
			}
			pts, sev, reasons := score.Evaluate(sigs)
			findings = append(findings, score.Finding{
				ID:       nextID(),
				Category: "baseline-diff",
				Severity: sev,
				Score:    pts,
				Title:    fmt.Sprintf("Changed binary hash since baseline: %s", p.Name),
				Summary:  fmt.Sprintf("Executable %s has a different SHA-256 than baseline", p.ExePath),
				Reasons:  reasons,
				Signals:  sigs,
				Target: score.Target{
					ProcessName: p.Name,
					Path:        p.ExePath,
					SHA256:      p.SHA256,
				},
			})
		}
	}

	// 2. Newly opened listening ports (LAN-exposed scores higher than loopback).
	baseListeners := make(map[string]bool)
	for _, l := range base.Listeners {
		baseListeners[listenerKey(l)] = true
	}
	seenListeners := make(map[string]bool)
	for _, l := range curr.Listeners {
		k := listenerKey(l)
		if seenListeners[k] || baseListeners[k] {
			continue
		}
		seenListeners[k] = true
		scope := l.BindScope
		if scope == "" {
			scope = score.ClassifyBindScope(l.LocalIP)
		}
		weight := 45
		if scope == "lan-exposed" {
			weight = 65
		}
		sigs := []score.Signal{
			{
				Code:   "baseline_new_listener",
				Weight: weight,
				Reason: fmt.Sprintf("Newly opened %s listening socket %s %s:%d (%s)", scope, strings.ToUpper(l.Protocol), l.LocalIP, l.LocalPort, l.ProcessName),
			},
		}
		pts, sev, reasons := score.Evaluate(sigs)
		findings = append(findings, score.Finding{
			ID:       nextID(),
			Category: "baseline-diff",
			Severity: sev,
			Score:    pts,
			Title:    fmt.Sprintf("New %s listening port since baseline: %d/%s", scope, l.LocalPort, l.Protocol),
			Summary:  fmt.Sprintf("%s:%d owned by %s", l.LocalIP, l.LocalPort, l.ProcessName),
			Reasons:  reasons,
			Signals:  sigs,
			Provenance: &score.Provenance{
				BindScope: scope,
			},
			Target: score.Target{
				IP:          l.LocalIP,
				Port:        l.LocalPort,
				Protocol:    l.Protocol,
				ProcessName: l.ProcessName,
			},
		})
	}

	// 3. New persistence entries (ALWAYS flagged).
	basePers := make(map[string]bool)
	for _, p := range base.Persistence {
		basePers[persKey(p)] = true
	}
	seenPers := make(map[string]bool)
	for _, p := range curr.Persistence {
		k := persKey(p)
		if seenPers[k] || basePers[k] {
			continue
		}
		seenPers[k] = true
		sigs := []score.Signal{
			{
				Code:   "baseline_new_persistence",
				Weight: 55,
				Reason: fmt.Sprintf("New %s persistence item %q in %s", p.Kind, p.Name, p.Source),
			},
		}
		pts, sev, reasons := score.Evaluate(sigs)
		findings = append(findings, score.Finding{
			ID:       nextID(),
			Category: "baseline-diff",
			Severity: sev,
			Score:    pts,
			Title:    fmt.Sprintf("New persistence item since baseline: %s (%s)", p.Name, p.Kind),
			Summary:  fmt.Sprintf("%s -> %s", p.Source, p.Command),
			Reasons:  reasons,
			Signals:  sigs,
			Provenance: &score.Provenance{
				LaunchContext:       "persistence",
				PersistenceTriggers: []string{fmt.Sprintf("%s: %s (%s)", p.Kind, p.Name, p.Source)},
			},
			Target: score.Target{
				Path:    p.Source,
				CmdLine: p.Command,
				SHA256:  p.SHA256,
			},
		})
	}

	score.SortFindings(findings)
	return findings
}

// DiffNetwork compares a current NetworkSnapshot against a saved baseline and returns diff findings.
func DiffNetwork(base, curr NetworkSnapshot) []score.Finding {
	var findings []score.Finding
	seq := 0
	nextID := func() string {
		seq++
		return fmt.Sprintf("diff-net-%04d", seq)
	}

	baseHosts := make(map[string]map[int]bool, len(base.Hosts))
	for _, h := range base.Hosts {
		pm := make(map[int]bool, len(h.Ports))
		for _, port := range h.Ports {
			pm[port] = true
		}
		baseHosts[h.IP] = pm
	}

	for _, h := range curr.Hosts {
		basePorts, existed := baseHosts[h.IP]
		if !existed {
			sigs := []score.Signal{
				{
					Code:   "baseline_new_host",
					Weight: 45,
					Reason: fmt.Sprintf("New LAN host %s (%s) not present in baseline", h.IP, h.Hostname),
				},
			}
			pts, sev, reasons := score.Evaluate(sigs)
			findings = append(findings, score.Finding{
				ID:       nextID(),
				Category: "baseline-diff",
				Severity: sev,
				Score:    pts,
				Title:    fmt.Sprintf("New LAN host since baseline: %s", h.IP),
				Summary:  fmt.Sprintf("Host %s (%s) with %d open port(s)", h.IP, h.Hostname, len(h.Ports)),
				Reasons:  reasons,
				Signals:  sigs,
				Provenance: &score.Provenance{
					ReverseDNS: h.Hostname,
					MAC:        h.MAC,
					OUIVendor:  h.Vendor,
				},
				Target: score.Target{
					Host: h.Hostname,
					IP:   h.IP,
				},
			})
			continue
		}

		for _, port := range h.Ports {
			if !basePorts[port] {
				sigs := []score.Signal{
					{
						Code:   "baseline_new_lan_port",
						Weight: 50,
						Reason: fmt.Sprintf("Newly opened port TCP/%d on existing LAN host %s", port, h.IP),
					},
				}
				pts, sev, reasons := score.Evaluate(sigs)
				findings = append(findings, score.Finding{
					ID:       nextID(),
					Category: "baseline-diff",
					Severity: sev,
					Score:    pts,
					Title:    fmt.Sprintf("New LAN port since baseline: %s:%d", h.IP, port),
					Summary:  fmt.Sprintf("Host %s (%s) opened TCP/%d", h.IP, h.Hostname, port),
					Reasons:  reasons,
					Signals:  sigs,
					Provenance: &score.Provenance{
						BindScope:  "lan-exposed",
						ReverseDNS: h.Hostname,
						MAC:        h.MAC,
						OUIVendor:  h.Vendor,
					},
					Target: score.Target{
						Host:     h.Hostname,
						IP:       h.IP,
						Port:     port,
						Protocol: "tcp",
					},
				})
			}
		}
	}

	// New UPnP port forwards.
	baseUPnP := make(map[string]bool)
	for _, u := range base.UPnP {
		baseUPnP[upnpKey(u)] = true
	}
	for _, u := range curr.UPnP {
		if baseUPnP[upnpKey(u)] {
			continue
		}
		sigs := []score.Signal{
			{
				Code:   "baseline_new_upnp",
				Weight: 65,
				Reason: fmt.Sprintf("New UPnP port forward WAN %s/%d -> %s:%d", strings.ToUpper(u.Protocol), u.ExternalPort, u.InternalClient, u.InternalPort),
			},
		}
		pts, sev, reasons := score.Evaluate(sigs)
		findings = append(findings, score.Finding{
			ID:       nextID(),
			Category: "baseline-diff",
			Severity: sev,
			Score:    pts,
			Title:    fmt.Sprintf("New UPnP forward since baseline: %s/%d", strings.ToUpper(u.Protocol), u.ExternalPort),
			Summary:  fmt.Sprintf("Gateway %s -> %s:%d (%s)", u.Gateway, u.InternalClient, u.InternalPort, u.Description),
			Reasons:  reasons,
			Signals:  sigs,
			Target: score.Target{
				Host:     u.Gateway,
				IP:       u.InternalClient,
				Port:     u.ExternalPort,
				Protocol: strings.ToLower(u.Protocol),
			},
		})
	}

	score.SortFindings(findings)
	return findings
}

// FormatSummary returns a human-readable summary of a Baseline for "netvigil baseline show".
func FormatSummary(b Baseline) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Baseline Mode:     %s\n", b.Mode)
	fmt.Fprintf(&sb, "Hostname:          %s\n", b.Hostname)
	fmt.Fprintf(&sb, "Created At (UTC):  %s\n", b.CreatedAt.Format(time.RFC3339))
	if b.Local != nil {
		fmt.Fprintf(&sb, "Processes:         %d\n", len(b.Local.Processes))
		fmt.Fprintf(&sb, "Listening Sockets: %d\n", len(b.Local.Listeners))
		fmt.Fprintf(&sb, "Persistence Items: %d\n", len(b.Local.Persistence))
		if len(b.Local.Listeners) > 0 {
			sb.WriteString("\nListeners:\n")
			sorted := append([]ListenerSnap(nil), b.Local.Listeners...)
			sort.Slice(sorted, func(i, j int) bool {
				if sorted[i].LocalPort != sorted[j].LocalPort {
					return sorted[i].LocalPort < sorted[j].LocalPort
				}
				return sorted[i].Protocol < sorted[j].Protocol
			})
			for _, l := range sorted {
				fmt.Fprintf(&sb, "  - %-4s %s:%d (%s)\n", strings.ToUpper(l.Protocol), l.LocalIP, l.LocalPort, l.ProcessName)
			}
		}
	}
	if b.Network != nil {
		fmt.Fprintf(&sb, "CIDR:              %s\n", b.Network.CIDR)
		fmt.Fprintf(&sb, "Hosts:             %d\n", len(b.Network.Hosts))
		fmt.Fprintf(&sb, "UPnP Mappings:     %d\n", len(b.Network.UPnP))
		for _, h := range b.Network.Hosts {
			fmt.Fprintf(&sb, "  - %s (%s) [%s] ports: %v\n", h.IP, h.Hostname, h.Vendor, h.Ports)
		}
	}
	return sb.String()
}

func procKey(name, exePath string) string {
	if strings.TrimSpace(exePath) != "" {
		return strings.ToLower(strings.ReplaceAll(exePath, "\\", "/"))
	}
	return "name:" + strings.ToLower(strings.TrimSpace(name))
}

func listenerKey(l ListenerSnap) string {
	return fmt.Sprintf("%s|%s|%d", strings.ToLower(l.Protocol), l.LocalIP, l.LocalPort)
}

func persKey(p PersistenceSnap) string {
	return fmt.Sprintf("%s|%s|%s|%s", strings.ToLower(p.Kind), strings.ToLower(p.Name), strings.ToLower(p.Source), strings.TrimSpace(p.Command))
}

func upnpKey(u UPnPSnap) string {
	return fmt.Sprintf("%s|%d|%s|%d", strings.ToLower(u.Protocol), u.ExternalPort, u.InternalClient, u.InternalPort)
}
