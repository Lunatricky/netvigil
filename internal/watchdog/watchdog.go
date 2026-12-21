package watchdog

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"netvigil/internal/allowlist"
	"netvigil/internal/baseline"
	"netvigil/internal/intel"
	"netvigil/internal/local"
	"netvigil/internal/network"
	"netvigil/internal/score"
)

const MaxAlerts = 500

// Alert represents a persistent watchdog anomaly event in alerts.jsonl.
type Alert struct {
	ID           string            `json:"id"`
	Fingerprint  string            `json:"fingerprint"`
	Timestamp    time.Time         `json:"timestamp"`
	Severity     score.Severity    `json:"severity"`
	Category     string            `json:"category"`
	Title        string            `json:"title"`
	Summary      string            `json:"summary"`
	Reasons      []string          `json:"reasons,omitempty"`
	Target       score.Target      `json:"target"`
	Provenance   *score.Provenance `json:"provenance,omitempty"`
	Acknowledged bool              `json:"acknowledged,omitempty"`
	AckedAt      *time.Time        `json:"acked_at,omitempty"`
}

// Config configures the watchdog engine.
type Config struct {
	DataDir    string        `json:"data_dir"`
	Interval   time.Duration `json:"interval"`
	Mode       string        `json:"mode"` // "both", "local", "net"
	CIDR       string        `json:"cidr,omitempty"`
	Notify     bool          `json:"notify"`
	WebhookURL string        `json:"webhook_url,omitempty"`
}

// Status summarizes live watchdog state for CLI and Web UI.
type Status struct {
	Running        bool      `json:"running"`
	Mode           string    `json:"mode"`
	IntervalSec    int       `json:"interval_sec"`
	CIDR           string    `json:"cidr,omitempty"`
	LastRun        time.Time `json:"last_run,omitempty"`
	NextRun        time.Time `json:"next_run,omitempty"`
	LastError      string    `json:"last_error,omitempty"`
	TotalRuns      int       `json:"total_runs"`
	UnackedAlerts  int       `json:"unacked_alerts"`
	LastRiskScore  int       `json:"last_risk_score"`
	BaselineExists bool      `json:"baseline_exists"`
}

// TickResult reports what happened in a single watchdog check.
type TickResult struct {
	RanAt       time.Time `json:"ran_at"`
	Initialized bool      `json:"initialized,omitempty"`
	NewAlerts   []Alert   `json:"new_alerts"`
	Suppressed  int       `json:"suppressed"`
	RiskScore   int       `json:"risk_score"`
	Warnings    []string  `json:"warnings,omitempty"`
}

// AlertsPath returns the path to alerts.jsonl inside dataDir.
func AlertsPath(dataDir string) string {
	return filepath.Join(dataDir, "alerts.jsonl")
}

// LocalBaselinePath returns the watchdog's managed local baseline path.
func LocalBaselinePath(dataDir string) string {
	return filepath.Join(dataDir, "watchdog-local-baseline.json")
}

// NetBaselinePath returns the watchdog's managed network baseline path.
func NetBaselinePath(dataDir string) string {
	return filepath.Join(dataDir, "watchdog-net-baseline.json")
}

// LoadAlerts reads all alerts from alerts.jsonl (stored oldest-first).
func LoadAlerts(dataDir string) ([]Alert, error) {
	f, err := os.Open(AlertsPath(dataDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []Alert{}, nil
		}
		return nil, err
	}
	defer f.Close()
	var alerts []Alert
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var a Alert
		if err := json.Unmarshal([]byte(line), &a); err == nil {
			alerts = append(alerts, a)
		}
	}
	return alerts, nil
}

// SaveAlerts writes alerts atomically to alerts.jsonl, enforcing the rolling MaxAlerts cap.
func SaveAlerts(dataDir string, alerts []Alert) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	if len(alerts) > MaxAlerts {
		alerts = alerts[len(alerts)-MaxAlerts:]
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, a := range alerts {
		if err := enc.Encode(a); err != nil {
			return err
		}
	}
	p := AlertsPath(dataDir)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// AcknowledgeAlert marks one alert (or all if id == "all") as acknowledged.
func AcknowledgeAlert(dataDir, id string) (int, error) {
	alerts, err := LoadAlerts(dataDir)
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	changed := 0
	for i := range alerts {
		if id == "all" || alerts[i].ID == id {
			if !alerts[i].Acknowledged {
				alerts[i].Acknowledged = true
				alerts[i].AckedAt = &now
				changed++
			}
		}
	}
	if changed > 0 {
		if err := SaveAlerts(dataDir, alerts); err != nil {
			return 0, err
		}
	}
	return changed, nil
}

// FingerprintFinding produces a stable deduplication key for a finding across consecutive ticks.
func FingerprintFinding(f score.Finding) string {
	rawKey := strings.Join([]string{
		f.Category,
		f.Title,
		f.Target.IP,
		fmt.Sprintf("%d", f.Target.Port),
		f.Target.Protocol,
		f.Target.Path,
		f.Target.SHA256,
	}, "|")
	sum := sha256.Sum256([]byte(strings.ToLower(rawKey)))
	return hex.EncodeToString(sum[:8])
}

// DeduplicateAlerts filters candidate alerts whose fingerprint was already active in prevFingerprints.
func DeduplicateAlerts(candidates []Alert, prevFingerprints map[string]bool) ([]Alert, int) {
	var fresh []Alert
	suppressed := 0
	seen := make(map[string]bool)
	for _, a := range candidates {
		if seen[a.Fingerprint] || prevFingerprints[a.Fingerprint] {
			suppressed++
			continue
		}
		seen[a.Fingerprint] = true
		fresh = append(fresh, a)
	}
	return fresh, suppressed
}

// Engine manages periodic or single-shot watchdog checks.
type Engine struct {
	mu               sync.Mutex
	cfg              Config
	running          bool
	cancel           context.CancelFunc
	lastRun          time.Time
	nextRun          time.Time
	lastError        string
	totalRuns        int
	lastRiskScore    int
	prevFingerprints map[string]bool
	lastLocalSnap    *baseline.Baseline
	lastNetSnap      *baseline.Baseline
}

// NewEngine creates a Watchdog Engine with validated defaults.
func NewEngine(cfg Config) *Engine {
	if cfg.Interval < time.Minute {
		cfg.Interval = 15 * time.Minute
	}
	if cfg.Mode == "" {
		cfg.Mode = "both"
	}
	return &Engine{
		cfg:              cfg,
		prevFingerprints: make(map[string]bool),
	}
}

// Configure updates watchdog settings.
func (e *Engine) Configure(cfg Config) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if cfg.DataDir != "" {
		e.cfg.DataDir = cfg.DataDir
	}
	if cfg.Interval >= time.Minute {
		e.cfg.Interval = cfg.Interval
	}
	if cfg.Mode == "local" || cfg.Mode == "net" || cfg.Mode == "both" {
		e.cfg.Mode = cfg.Mode
	}
	e.cfg.CIDR = cfg.CIDR
	e.cfg.Notify = cfg.Notify
	e.cfg.WebhookURL = cfg.WebhookURL
}

// Status returns a snapshot of the current watchdog state.
func (e *Engine) Status() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	alerts, _ := LoadAlerts(e.cfg.DataDir)
	unacked := 0
	for _, a := range alerts {
		if !a.Acknowledged && a.Severity != score.SeverityInfo {
			unacked++
		}
	}
	_, errLocal := os.Stat(LocalBaselinePath(e.cfg.DataDir))
	_, errNet := os.Stat(NetBaselinePath(e.cfg.DataDir))
	return Status{
		Running:        e.running,
		Mode:           e.cfg.Mode,
		IntervalSec:    int(e.cfg.Interval.Seconds()),
		CIDR:           e.cfg.CIDR,
		LastRun:        e.lastRun,
		NextRun:        e.nextRun,
		LastError:      e.lastError,
		TotalRuns:      e.totalRuns,
		UnackedAlerts:  unacked,
		LastRiskScore:  e.lastRiskScore,
		BaselineExists: errLocal == nil || errNet == nil,
	}
}

// Start begins periodic background watchdog scanning until Stop or parent context cancellation.
func (e *Engine) Start(parent context.Context) error {
	e.mu.Lock()
	if e.running {
		e.mu.Unlock()
		return errors.New("watchdog is already running")
	}
	ctx, cancel := context.WithCancel(parent)
	e.cancel = cancel
	e.running = true
	interval := e.cfg.Interval
	e.nextRun = time.Now().UTC()
	e.mu.Unlock()

	go func() {
		defer func() {
			e.mu.Lock()
			e.running = false
			e.nextRun = time.Time{}
			e.mu.Unlock()
		}()

		_, _ = e.RunOnce(ctx)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			e.mu.Lock()
			e.nextRun = time.Now().UTC().Add(e.cfg.Interval)
			e.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = e.RunOnce(ctx)
			}
		}
	}()
	return nil
}

// Stop stops the background watchdog loop.
func (e *Engine) Stop() {
	e.mu.Lock()
	cancel := e.cancel
	e.running = false
	e.nextRun = time.Time{}
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// AcceptCurrentIntoBaseline saves the latest scanned snapshots as the new baseline and acknowledges open alerts.
func (e *Engine) AcceptCurrentIntoBaseline(ctx context.Context) error {
	e.mu.Lock()
	dataDir := e.cfg.DataDir
	mode := e.cfg.Mode
	cidr := e.cfg.CIDR
	localSnap := e.lastLocalSnap
	netSnap := e.lastNetSnap
	e.mu.Unlock()

	if (mode == "local" || mode == "both") && localSnap == nil {
		db, _ := intel.Load(dataDir)
		al, _ := allowlist.Load(dataDir)
		res, err := local.Run(ctx, local.Options{TrustedDirs: al.TrustedDirPaths()}, db)
		if err != nil {
			return err
		}
		b := res.ToBaselineSnapshot()
		localSnap = &b
	}
	if (mode == "net" || mode == "both") && netSnap == nil {
		res, err := network.Run(ctx, network.Options{CIDR: cidr, PortsSpec: "common"})
		if err == nil {
			b := res.ToBaselineSnapshot()
			netSnap = &b
		}
	}
	if localSnap != nil {
		if err := baseline.Save(LocalBaselinePath(dataDir), *localSnap); err != nil {
			return err
		}
	}
	if netSnap != nil {
		if err := baseline.Save(NetBaselinePath(dataDir), *netSnap); err != nil {
			return err
		}
	}
	_, _ = AcknowledgeAlert(dataDir, "all")
	e.mu.Lock()
	e.prevFingerprints = make(map[string]bool)
	e.mu.Unlock()
	return nil
}

// RunOnce executes a single watchdog check, compares against baselines, and persists any new alerts.
func (e *Engine) RunOnce(ctx context.Context) (TickResult, error) {
	e.mu.Lock()
	cfg := e.cfg
	prevFP := make(map[string]bool, len(e.prevFingerprints))
	for k, v := range e.prevFingerprints {
		prevFP[k] = v
	}
	prevRisk := e.lastRiskScore
	e.mu.Unlock()

	now := time.Now().UTC()
	out := TickResult{RanAt: now}

	db, _ := intel.Load(cfg.DataDir)
	al, _ := allowlist.Load(cfg.DataDir)
	trustedDirs := al.TrustedDirPaths()

	var candidates []score.Finding
	maxRisk := 0
	initializedAny := false

	// 1. Local check
	if cfg.Mode == "local" || cfg.Mode == "both" {
		res, err := local.Run(ctx, local.Options{
			TrustedDirs: trustedDirs,
			ResolveDNS:  true,
		}, db)
		if err != nil {
			e.recordError(err)
			return out, err
		}
		out.Warnings = append(out.Warnings, res.Warnings...)
		currBase := res.ToBaselineSnapshot()
		e.mu.Lock()
		e.lastLocalSnap = &currBase
		e.mu.Unlock()

		basePath := LocalBaselinePath(cfg.DataDir)
		prevBase, err := baseline.Load(basePath)
		if err != nil {
			if saveErr := baseline.Save(basePath, currBase); saveErr != nil {
				out.Warnings = append(out.Warnings, "Failed to save initial local baseline: "+saveErr.Error())
			} else {
				initializedAny = true
			}
		} else if prevBase.Local != nil {
			diffFindings := baseline.DiffLocalWithTrustedDirs(*prevBase.Local, *currBase.Local, trustedDirs)
			candidates = append(candidates, diffFindings...)
		}

		for _, f := range res.Findings {
			if f.Allowlisted {
				continue
			}
			if f.Score > maxRisk {
				maxRisk = f.Score
			}
			if f.Severity == score.SeverityCritical || f.Severity == score.SeverityHigh {
				candidates = append(candidates, f)
			}
		}
	}

	// 2. Network check
	if cfg.Mode == "net" || cfg.Mode == "both" {
		res, err := network.Run(ctx, network.Options{
			CIDR:      cfg.CIDR,
			PortsSpec: "common",
		})
		if err != nil {
			out.Warnings = append(out.Warnings, "Network watchdog check failed: "+err.Error())
		} else {
			out.Warnings = append(out.Warnings, res.Warnings...)
			currBase := res.ToBaselineSnapshot()
			e.mu.Lock()
			e.lastNetSnap = &currBase
			e.mu.Unlock()

			basePath := NetBaselinePath(cfg.DataDir)
			prevBase, err := baseline.Load(basePath)
			if err != nil {
				if saveErr := baseline.Save(basePath, currBase); saveErr != nil {
					out.Warnings = append(out.Warnings, "Failed to save initial net baseline: "+saveErr.Error())
				} else {
					initializedAny = true
				}
			} else if prevBase.Network != nil {
				diffFindings := baseline.DiffNetwork(*prevBase.Network, *currBase.Network)
				candidates = append(candidates, diffFindings...)
			}
			for _, f := range res.Findings {
				if f.Score > maxRisk {
					maxRisk = f.Score
				}
				if f.Severity == score.SeverityCritical || f.Severity == score.SeverityHigh {
					candidates = append(candidates, f)
				}
			}
		}
	}

	al.Apply(candidates)

	if prevRisk > 0 && maxRisk >= prevRisk+25 && maxRisk >= 60 {
		candidates = append(candidates, score.Finding{
			ID:       "wd-risk-jump",
			Category: "watchdog",
			Severity: score.SeverityHigh,
			Score:    maxRisk,
			Title:    fmt.Sprintf("Risk score jumped from %d to %d", prevRisk, maxRisk),
			Summary:  "Significant increase in highest active finding risk score since previous watchdog tick",
			Reasons:  []string{fmt.Sprintf("Previous max risk=%d, current max risk=%d", prevRisk, maxRisk)},
		})
	}

	currFP := make(map[string]bool)
	var candidateAlerts []Alert
	if initializedAny {
		out.Initialized = true
		candidateAlerts = append(candidateAlerts, Alert{
			ID:          fmt.Sprintf("wd-%d-init", now.UnixNano()),
			Fingerprint: "watchdog-baseline-initialized",
			Timestamp:   now,
			Severity:    score.SeverityInfo,
			Category:    "watchdog",
			Title:       "Watchdog initial baseline saved",
			Summary:     fmt.Sprintf("Saved initial %s baseline; future ticks will alert on anomalies and diffs.", cfg.Mode),
		})
	}

	for idx, f := range candidates {
		if f.Allowlisted {
			continue
		}
		fp := FingerprintFinding(f)
		currFP[fp] = true
		candidateAlerts = append(candidateAlerts, Alert{
			ID:          fmt.Sprintf("wd-%d-%02d", now.Unix(), idx+1),
			Fingerprint: fp,
			Timestamp:   now,
			Severity:    f.Severity,
			Category:    f.Category,
			Title:       f.Title,
			Summary:     f.Summary,
			Reasons:     f.Reasons,
			Target:      f.Target,
			Provenance:  f.Provenance,
		})
	}

	fresh, suppressed := DeduplicateAlerts(candidateAlerts, prevFP)
	out.NewAlerts = fresh
	out.Suppressed = suppressed
	out.RiskScore = maxRisk

	if len(fresh) > 0 {
		existing, _ := LoadAlerts(cfg.DataDir)
		existing = append(existing, fresh...)
		if err := SaveAlerts(cfg.DataDir, existing); err != nil {
			out.Warnings = append(out.Warnings, "Failed to persist alerts.jsonl: "+err.Error())
		}
		if cfg.Notify {
			sendDesktopNotification(fresh)
		}
		if strings.TrimSpace(cfg.WebhookURL) != "" {
			if err := postWebhook(ctx, cfg.WebhookURL, fresh); err != nil {
				out.Warnings = append(out.Warnings, "Webhook POST failed: "+err.Error())
			}
		}
	}

	e.mu.Lock()
	e.lastRun = now
	e.lastError = ""
	e.totalRuns++
	e.lastRiskScore = maxRisk
	e.prevFingerprints = currFP
	e.mu.Unlock()

	return out, nil
}

func (e *Engine) recordError(err error) {
	e.mu.Lock()
	e.lastError = err.Error()
	e.lastRun = time.Now().UTC()
	e.mu.Unlock()
}

func sendDesktopNotification(alerts []Alert) {
	if len(alerts) == 0 {
		return
	}
	title := fmt.Sprintf("netvigil watchdog: %d new alert(s)", len(alerts))
	body := alerts[0].Title
	if len(alerts) > 1 {
		body = fmt.Sprintf("%s (+%d more)", alerts[0].Title, len(alerts)-1)
	}
	switch runtime.GOOS {
	case "linux":
		if p, err := exec.LookPath("notify-send"); err == nil {
			_ = exec.Command(p, title, body).Start()
		}
	case "windows":
		script := fmt.Sprintf(`Add-Type -AssemblyName System.Windows.Forms; $n = New-Object System.Windows.Forms.NotifyIcon; $n.Icon = [System.Drawing.SystemIcons]::Warning; $n.Visible = $true; $n.ShowBalloonTip(5000, '%s', '%s', [System.Windows.Forms.ToolTipIcon]::Warning)`,
			strings.ReplaceAll(title, "'", ""), strings.ReplaceAll(body, "'", ""))
		_ = exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script).Start()
	}
}

func postWebhook(ctx context.Context, webhookURL string, alerts []Alert) error {
	payload := struct {
		Source string    `json:"source"`
		SentAt time.Time `json:"sent_at"`
		Count  int       `json:"count"`
		Alerts []Alert   `json:"alerts"`
	}{
		Source: "netvigil-watchdog",
		SentAt: time.Now().UTC(),
		Count:  len(alerts),
		Alerts: alerts,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(tctx, http.MethodPost, webhookURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
