package local

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"netvigil/internal/baseline"
	"netvigil/internal/intel"
	"netvigil/internal/rules"
	"netvigil/internal/score"
)

// Options configures a local machine audit.
type Options struct {
	VTAPIKey    string
	VTLimit     int // max hashes to query against VirusTotal (default 4)
	SkipHash    bool
	TrustedDirs []string
	ResolveDNS  bool
	// Progress, if set, receives coarse percent/stage updates during the scan.
	Progress ProgressFunc
}

// ProgressFunc receives scan progress updates (0-100) and a human-readable stage.
type ProgressFunc func(percent int, stage string)

// Result contains the collected machine data and evaluated findings.
type Result struct {
	Hostname    string              `json:"hostname"`
	ScannedAt   time.Time           `json:"scanned_at"`
	Processes   []rules.Process     `json:"processes"`
	Sockets     []rules.Socket      `json:"sockets"`
	Persistence []rules.Persistence `json:"persistence"`
	Findings    []score.Finding     `json:"findings"`
	Warnings    []string            `json:"warnings,omitempty"`
	VTChecked   int                 `json:"vt_checked,omitempty"`
}

// Run executes a full local machine security audit.
func Run(ctx context.Context, opts Options, db *intel.Database) (*Result, error) {
	hostname, _ := os.Hostname()
	hasher := NewHashCache()

	report := func(p int, st string) {
		if opts.Progress != nil {
			opts.Progress(p, st)
		}
	}
	report(10, "Collecting processes & listening ports")
	procs, sockets, persistence, warnings, err := collectPlatform(ctx, hasher, opts.SkipHash, report)
	if err != nil {
		return nil, err
	}

	// File ages (all OSes) + known built-in OS process fallback.
	now := time.Now()
	for i := range procs {
		p := &procs[i]
		if p.ExePath != "" && p.Meta.FileModifiedAt == "" {
			if fi, err := os.Stat(p.ExePath); err == nil {
				p.Meta.SetFileTimes(fileCreated(fi), fi.ModTime(), now)
			}
		}
		score.ApplyKnownOSFallback(p.PID, p.Name, p.ExePath, &p.Meta)
		lc := ""
		if p.ServiceName != "" {
			lc = "service"
		}
		p.IsVerifiedOS = score.IsVerifiedOS(score.VerifiedInput{GOOS: runtime.GOOS, PID: p.PID, Name: p.Name, ExePath: p.ExePath, SignatureStatus: p.Meta.SignatureStatus, Publisher: p.Meta.Publisher, Vendor: p.Meta.Vendor, Service: p.ServiceName, LaunchContext: lc})
		p.Category = score.Category(p.IsVerifiedOS, p.Meta.SignatureStatus, p.PackageOwner, p.Meta.Publisher)
	}

	// Populate bind scope and user on sockets.
	procByPID := make(map[int]rules.Process, len(procs))
	for _, p := range procs {
		procByPID[p.PID] = p
	}
	for i := range sockets {
		if sockets[i].BindScope == "" && strings.ToUpper(sockets[i].State) == "LISTEN" {
			sockets[i].BindScope = score.ClassifyBindScope(sockets[i].LocalIP)
		}
		if p, ok := procByPID[sockets[i].PID]; ok {
			if sockets[i].User == "" {
				sockets[i].User = p.User
			}
			sockets[i].IsVerifiedOS = p.IsVerifiedOS
			sockets[i].Category = p.Category
			sockets[i].SignatureStatus = p.Meta.SignatureStatus
			sockets[i].Publisher = p.Meta.Publisher
			sockets[i].Vendor = p.Meta.Vendor
		} else {
			v := score.IsVerifiedOS(score.VerifiedInput{GOOS: runtime.GOOS, PID: sockets[i].PID, Name: sockets[i].ProcessName})
			sockets[i].IsVerifiedOS = v
			sockets[i].Category = score.Category(v, "", "", "")
		}
	}

	report(90, "Scoring findings & building report")
	findings := rules.EvaluateLocalWithOptions(procs, sockets, persistence, db, rules.EvalOptions{
		TrustedDirs: opts.TrustedDirs,
		ResolveDNS:  opts.ResolveDNS,
	})

	vtChecked := 0
	if strings.TrimSpace(opts.VTAPIKey) != "" {
		limit := opts.VTLimit
		if limit <= 0 {
			limit = 4
		}
		vtChecked, warnings = enrichWithVirusTotal(ctx, opts.VTAPIKey, limit, findings, db, warnings)
		score.SortFindings(findings)
	}

	return &Result{
		Hostname:    hostname,
		ScannedAt:   time.Now().UTC(),
		Processes:   procs,
		Sockets:     sockets,
		Persistence: persistence,
		Findings:    findings,
		Warnings:    warnings,
		VTChecked:   vtChecked,
	}, nil
}

func enrichWithVirusTotal(ctx context.Context, apiKey string, limit int, findings []score.Finding, db *intel.Database, warnings []string) (int, []string) {
	client := &http.Client{Timeout: 15 * time.Second}
	checked := make(map[string]intel.VTResult)
	queries := 0

	for i := range findings {
		f := &findings[i]
		if f.Severity != score.SeverityHigh && f.Severity != score.SeverityMedium {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(f.Target.SHA256))
		if h == "" {
			continue
		}
		if matched, _ := db.MatchHash(h); matched {
			continue
		}
		res, ok := checked[h]
		if !ok {
			if queries >= limit {
				continue
			}
			if queries > 0 {
				select {
				case <-ctx.Done():
					return queries, warnings
				case <-time.After(15 * time.Second):
				}
			}
			var err error
			res, err = intel.LookupVirusTotal(ctx, client, apiKey, h)
			queries++
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("VirusTotal lookup failed for %s: %v", h[:12], err))
				continue
			}
			checked[h] = res
		}
		if res.Found && res.Malicious > 0 {
			sig := score.Signal{
				Code:   "virustotal_malicious",
				Weight: 45,
				Reason: fmt.Sprintf("VirusTotal reports %d malicious / %d suspicious detections for SHA-256", res.Malicious, res.Suspicious),
			}
			f.Signals = append(f.Signals, sig)
			f.Score, f.Severity, f.Reasons = score.Evaluate(f.Signals)
		} else if res.Found && res.Malicious == 0 && res.Harmless > 10 {
			sig := score.Signal{
				Code:   "virustotal_clean",
				Weight: -15,
				Reason: fmt.Sprintf("VirusTotal reports 0 malicious (%d harmless) for SHA-256", res.Harmless),
			}
			f.Signals = append(f.Signals, sig)
			f.Score, f.Severity, f.Reasons = score.Evaluate(f.Signals)
		}
	}
	return queries, warnings
}

// ToBaselineSnapshot converts a local audit Result into a serializable Baseline.
func (r *Result) ToBaselineSnapshot() baseline.Baseline {
	snap := &baseline.LocalSnapshot{
		Processes:   make([]baseline.ProcessSnap, 0, len(r.Processes)),
		Listeners:   make([]baseline.ListenerSnap, 0),
		Persistence: make([]baseline.PersistenceSnap, 0, len(r.Persistence)),
	}
	seenProc := make(map[string]bool)
	for _, p := range r.Processes {
		key := p.Name + "|" + p.ExePath + "|" + p.SHA256
		if seenProc[key] {
			continue
		}
		seenProc[key] = true
		snap.Processes = append(snap.Processes, baseline.ProcessSnap{
			Name:    p.Name,
			ExePath: p.ExePath,
			SHA256:  p.SHA256,
		})
	}
	seenList := make(map[string]bool)
	for _, s := range r.Sockets {
		if strings.ToUpper(s.State) != "LISTEN" {
			continue
		}
		key := fmt.Sprintf("%s|%s|%d", s.Protocol, s.LocalIP, s.LocalPort)
		if seenList[key] {
			continue
		}
		seenList[key] = true
		snap.Listeners = append(snap.Listeners, baseline.ListenerSnap{
			Protocol:    s.Protocol,
			LocalIP:     s.LocalIP,
			LocalPort:   s.LocalPort,
			BindScope:   score.ClassifyBindScope(s.LocalIP),
			ProcessName: s.ProcessName,
		})
	}
	for _, p := range r.Persistence {
		snap.Persistence = append(snap.Persistence, baseline.PersistenceSnap{
			Kind:    p.Kind,
			Name:    p.Name,
			Source:  p.Source,
			Command: p.Command,
			SHA256:  p.SHA256,
		})
	}
	return baseline.Baseline{
		Version:   "1",
		Mode:      "local",
		Hostname:  r.Hostname,
		CreatedAt: r.ScannedAt,
		Local:     snap,
	}
}
