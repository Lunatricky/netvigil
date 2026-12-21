package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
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
	"netvigil/internal/oscontrols"
	"netvigil/internal/report"
	"netvigil/internal/score"
	"netvigil/internal/watchdog"
)

//go:embed static/*
var staticFS embed.FS

// Options configures the local web UI server.
type Options struct {
	Addr    string
	DataDir string
	CIDR    string
	Version string
}

// Server serves the embedded netvigil dashboard on loopback with CSRF protection.
type Server struct {
	opts          Options
	token         string
	act           activityTracker
	mu            sync.RWMutex
	lastLocal     *local.Result
	lastNet       *network.Result
	diffLocal     []score.Finding
	diffNet       []score.Finding
	suspendedPIDs map[int]bool
	wd            *watchdog.Engine
	mux           *http.ServeMux
	baseCtx       context.Context
}

// ValidateLoopbackAddr strictly refuses non-loopback bind addresses.
func ValidateLoopbackAddr(addr string) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	h := strings.ToLower(strings.Trim(host, "[]"))
	if h == "127.0.0.1" || h == "::1" || h == "localhost" {
		return nil
	}
	return fmt.Errorf("refusing non-loopback bind address %q (only 127.0.0.1, ::1, or localhost are allowed)", addr)
}

func generateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// NewServer creates a new loopback-only netvigil UI Server.
func NewServer(ctx context.Context, opts Options) (*Server, error) {
	if opts.Addr == "" {
		opts.Addr = "127.0.0.1:7420"
	}
	if err := ValidateLoopbackAddr(opts.Addr); err != nil {
		return nil, err
	}
	tok, err := generateToken()
	if err != nil {
		return nil, fmt.Errorf("generate session token: %w", err)
	}
	if opts.Version == "" {
		opts.Version = "1.5.0"
	}
	wd := watchdog.NewEngine(watchdog.Config{
		DataDir:  opts.DataDir,
		Interval: 15 * time.Minute,
		Mode:     "local",
		CIDR:     opts.CIDR,
	})
	s := &Server{
		opts:          opts,
		token:         tok,
		wd:            wd,
		mux:           http.NewServeMux(),
		baseCtx:       ctx,
		suspendedPIDs: make(map[int]bool),
	}
	s.registerRoutes()
	return s, nil
}

// Token returns the server's per-run CSRF token (useful for tests).
func (s *Server) Token() string { return s.token }

// Handler returns the HTTP handler for the UI server.
func (s *Server) Handler() http.Handler { return s.mux }

// StopWatchdog stops the embedded watchdog engine if running.
func (s *Server) StopWatchdog() { s.wd.Stop() }

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/", s.handleIndex)
	sub, _ := fs.Sub(staticFS, "static")
	fileServer := http.StripPrefix("/static/", http.FileServer(http.FS(sub)))
	s.mux.HandleFunc("/static/", func(w http.ResponseWriter, r *http.Request) {
		switch strings.ToLower(filepath.Ext(r.URL.Path)) {
		case ".js":
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		case ".css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
		}
		w.Header().Set("Cache-Control", "no-store")
		fileServer.ServeHTTP(w, r)
	})

	// Read-only GET endpoints
	s.mux.HandleFunc("/api/status", s.handleStatus)
	s.mux.HandleFunc("/api/info", s.handleInfo)
	s.mux.HandleFunc("/api/state", s.handleInfo)
	s.mux.HandleFunc("/api/activity", s.handleActivity)
	s.mux.HandleFunc("/api/oscontrols", s.handleOSControlsList)
	s.mux.HandleFunc("/api/export/html", s.handleExportHTML)
	s.mux.HandleFunc("/api/export/json", s.handleExportJSON)

	// State-changing POST endpoints (CSRF + Origin protected)
	s.mux.HandleFunc("/api/scan/local", s.requirePOSTCSRF(s.handleScanLocal))
	s.mux.HandleFunc("/api/scan/net", s.requirePOSTCSRF(s.handleScanNet))
	s.mux.HandleFunc("/api/intel/update", s.requirePOSTCSRF(s.handleIntelUpdate))
	s.mux.HandleFunc("/api/baseline/save", s.requirePOSTCSRF(s.handleBaselineSave))
	s.mux.HandleFunc("/api/baseline/diff", s.requirePOSTCSRF(s.handleBaselineDiff))
	s.mux.HandleFunc("/api/allowlist/add", s.requirePOSTCSRF(s.handleAllowlistAdd))
	s.mux.HandleFunc("/api/allowlist/remove", s.requirePOSTCSRF(s.handleAllowlistRemove))
	s.mux.HandleFunc("/api/trusted-dirs/add", s.requirePOSTCSRF(s.handleTrustedDirAdd))
	s.mux.HandleFunc("/api/trusted-dirs/remove", s.requirePOSTCSRF(s.handleTrustedDirRemove))
	s.mux.HandleFunc("/api/action/kill", s.requirePOSTCSRF(s.handleKill))
	s.mux.HandleFunc("/api/action/suspend", s.requirePOSTCSRF(s.handleSuspend))
	s.mux.HandleFunc("/api/action/resume", s.requirePOSTCSRF(s.handleResume))
	s.mux.HandleFunc("/api/action/block-ip", s.requirePOSTCSRF(s.handleBlockIP))
	s.mux.HandleFunc("/api/action/block-port", s.requirePOSTCSRF(s.handleBlockPort))
	s.mux.HandleFunc("/api/watchdog/start", s.requirePOSTCSRF(s.handleWatchdogStart))
	s.mux.HandleFunc("/api/watchdog/stop", s.requirePOSTCSRF(s.handleWatchdogStop))
	s.mux.HandleFunc("/api/watchdog/tick", s.requirePOSTCSRF(s.handleWatchdogTick))
	s.mux.HandleFunc("/api/watchdog/ack", s.requirePOSTCSRF(s.handleWatchdogAck))
	s.mux.HandleFunc("/api/watchdog/accept-baseline", s.requirePOSTCSRF(s.handleWatchdogAccept))
	s.mux.HandleFunc("/api/oscontrols/toggle", s.requirePOSTCSRF(s.handleOSControlsToggle))
	s.mux.HandleFunc("/api/oscontrols/open-settings", s.requirePOSTCSRF(s.handleOSControlsOpenSettings))
	s.mux.HandleFunc("/api/oscontrols/revert", s.requirePOSTCSRF(s.handleOSControlsRevert))
}

func (s *Server) requirePOSTCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		label := actionLabels[r.URL.Path]
		if label == "" {
			label = r.URL.Path
		}
		reject := func(code int, msg string) {
			s.act.record(label, false, "Rejected: "+msg, 0)
			writeJSONError(w, code, msg)
		}
		if r.Method != http.MethodPost {
			reject(http.StatusMethodNotAllowed, "POST required")
			return
		}
		got := r.Header.Get("X-Netvigil-Token")
		if len(got) != len(s.token) || subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			reject(http.StatusForbidden, "invalid or missing X-Netvigil-Token (reload the page: the token changes every time netvigil ui starts)")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "null" {
			if !isSameOrigin(origin, r.Host) {
				reject(http.StatusForbidden, "cross-origin request blocked (origin "+origin+")")
				return
			}
		}
		if ref := r.Header.Get("Referer"); ref != "" {
			if !isSameOrigin(ref, r.Host) {
				reject(http.StatusForbidden, "cross-origin referer blocked")
				return
			}
		}
		if longTaskPaths[r.URL.Path] {
			next(w, r)
			return
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
		next(rec, r)
		ok := rec.code < 400
		detail := "done"
		if !ok {
			detail = fmt.Sprintf("failed (HTTP %d)", rec.code)
		}
		s.act.record(label, ok, detail, time.Since(start))
	}
}

// isSameOrigin accepts exact host:port matches, and treats the loopback
// names localhost / 127.0.0.1 / [::1] as equivalent when the port matches,
// so the dashboard works however the user typed the address.
func isSameOrigin(rawURL, reqHost string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, reqHost) {
		return true
	}
	h1, p1 := splitHostPortLoose(u.Host)
	h2, p2 := splitHostPortLoose(reqHost)
	return p1 != "" && p1 == p2 && isLoopbackName(h1) && isLoopbackName(h2)
}

func splitHostPortLoose(hp string) (string, string) {
	h, p, err := net.SplitHostPort(hp)
	if err != nil {
		return strings.Trim(hp, "[]"), ""
	}
	return h, p
}

func isLoopbackName(h string) bool {
	h = strings.ToLower(strings.Trim(h, "[]"))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		http.Error(w, "missing embedded UI", http.StatusInternalServerError)
		return
	}
	page := strings.ReplaceAll(string(data), "__NETVIGIL_TOKEN__", s.token)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(page))
}

func (s *Server) combinedReport() report.Report {
	s.mu.RLock()
	lr := s.lastLocal
	nr := s.lastNet
	dl := append([]score.Finding(nil), s.diffLocal...)
	dn := append([]score.Finding(nil), s.diffNet...)
	s.mu.RUnlock()

	al, _ := allowlist.Load(s.opts.DataDir)
	hostname, _ := os.Hostname()
	var findings []score.Finding
	var warnings []string
	stats := map[string]int{}
	mode := "dashboard"
	target := hostname

	if lr != nil {
		mode = "local"
		findings = append(findings, lr.Findings...)
		warnings = append(warnings, lr.Warnings...)
		stats["processes"] = len(lr.Processes)
		stats["sockets"] = len(lr.Sockets)
		stats["persistence"] = len(lr.Persistence)
	}
	if nr != nil {
		if lr != nil {
			mode = "local+net"
			target = hostname + " / " + nr.CIDR
		} else {
			mode = "net"
			target = nr.CIDR
		}
		findings = append(findings, nr.Findings...)
		warnings = append(warnings, nr.Warnings...)
		stats["lan_hosts"] = len(nr.Hosts)
		stats["upnp_rules"] = len(nr.UPnP)
	}
	findings = append(findings, dl...)
	findings = append(findings, dn...)
	al.Apply(findings)

	return report.Build(s.opts.Version, mode, target, hostname, findings, warnings, stats)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	al, _ := allowlist.Load(s.opts.DataDir)
	meta, _ := intel.LoadMetadata(s.opts.DataDir)
	alerts, _ := watchdog.LoadAlerts(s.opts.DataDir)
	// Return newest alerts first for UI display.
	revAlerts := make([]watchdog.Alert, len(alerts))
	for i := range alerts {
		revAlerts[i] = alerts[len(alerts)-1-i]
	}

	s.mu.RLock()
	lr := s.lastLocal
	nr := s.lastNet
	s.mu.RUnlock()

	rpt := s.combinedReport()
	at, recent := s.act.snapshot()
	sys := systemInfo()
	hostname, _ := os.Hostname()
	writeJSON(w, http.StatusOK, map[string]any{
		"version":         s.opts.Version,
		"hostname":        hostname,
		"data_dir":        s.opts.DataDir,
		"cidr":            s.opts.CIDR,
		"report":          rpt,
		"local":           lr,
		"network":         nr,
		"allowlist":       al,
		"intel_meta":      meta,
		"watchdog":        s.wd.Status(),
		"alerts":          revAlerts,
		"active_task":     at,
		"recent_activity": recent,
		"is_admin":        sys["is_admin"],
		"exe_path":        sys["exe_path"],
		"os":              sys["os"],
		"admin_command":   sys["admin_command"],
		"suspended_pids":  s.suspendedPIDList(),
	})
}

// beginTask starts tracked progress or answers 409 so the UI can show who is busy.
func (s *Server) beginTask(w http.ResponseWriter, name, stage string) (int64, func(int, string), bool) {
	id, err := s.act.begin(name, stage)
	if err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return 0, nil, false
	}
	return id, func(p int, st string) { s.act.progress(id, p, st) }, true
}

func (s *Server) handleScanLocal(w http.ResponseWriter, r *http.Request) {
	id, prog, ok := s.beginTask(w, "Local scan", "Loading threat intel & allowlist")
	if !ok {
		return
	}
	db, _ := intel.Load(s.opts.DataDir)
	al, _ := allowlist.Load(s.opts.DataDir)
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()

	res, err := local.Run(ctx, local.Options{
		TrustedDirs: al.TrustedDirPaths(),
		ResolveDNS:  true,
		Progress:    prog,
	}, db)
	if err != nil {
		s.act.finish(id, false, err.Error())
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.mu.Lock()
	s.lastLocal = res
	s.diffLocal = nil
	s.mu.Unlock()
	s.act.finish(id, true, fmt.Sprintf("%d findings, %d processes, %d sockets", len(res.Findings), len(res.Processes), len(res.Sockets)))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": s.combinedReport()})
}

func (s *Server) handleScanNet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CIDR  string `json:"cidr"`
		Ports string `json:"ports"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	cidr := strings.TrimSpace(body.CIDR)
	if cidr == "" {
		cidr = s.opts.CIDR
	}
	ports := strings.TrimSpace(body.Ports)
	if ports == "" {
		ports = "top"
	}
	id, prog, ok := s.beginTask(w, "Network scan", "Preparing LAN scan")
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()

	res, err := network.Run(ctx, network.Options{
		CIDR:      cidr,
		PortsSpec: ports,
		Progress:  prog,
	})
	if err != nil {
		s.act.finish(id, false, err.Error())
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	s.lastNet = res
	s.diffNet = nil
	s.mu.Unlock()
	s.act.finish(id, true, fmt.Sprintf("%d devices found, %d findings", len(res.Hosts), len(res.Findings)))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": s.combinedReport()})
}

func (s *Server) handleIntelUpdate(w http.ResponseWriter, r *http.Request) {
	id, prog, ok := s.beginTask(w, "Update threat feeds", "Connecting to feed sources")
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	meta, err := intel.UpdateWithProgress(ctx, s.opts.DataDir, nil, nil, prog)
	if err != nil {
		s.act.finish(id, false, err.Error())
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "meta": meta})
		return
	}
	s.act.finish(id, true, fmt.Sprintf("%d feeds updated", len(meta.Feeds)))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "meta": meta})
}

func (s *Server) handleBaselineSave(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode string `json:"mode"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	mode := body.Mode
	if mode == "" {
		mode = "local"
	}
	s.mu.RLock()
	lr := s.lastLocal
	nr := s.lastNet
	s.mu.RUnlock()

	if mode == "local" {
		if lr == nil {
			writeJSONError(w, http.StatusBadRequest, "run a local scan first")
			return
		}
		p := filepath.Join(s.opts.DataDir, "ui-local-baseline.json")
		if err := baseline.Save(p, lr.ToBaselineSnapshot()); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": p})
		return
	}
	if nr == nil {
		writeJSONError(w, http.StatusBadRequest, "run a network scan first")
		return
	}
	p := filepath.Join(s.opts.DataDir, "ui-net-baseline.json")
	if err := baseline.Save(p, nr.ToBaselineSnapshot()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": p})
}

func (s *Server) handleBaselineDiff(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode string `json:"mode"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	mode := body.Mode
	if mode == "" {
		mode = "local"
	}
	al, _ := allowlist.Load(s.opts.DataDir)
	s.mu.RLock()
	lr := s.lastLocal
	nr := s.lastNet
	s.mu.RUnlock()

	if mode == "local" {
		if lr == nil {
			writeJSONError(w, http.StatusBadRequest, "run a local scan first")
			return
		}
		p := filepath.Join(s.opts.DataDir, "ui-local-baseline.json")
		prev, err := baseline.Load(p)
		if err != nil || prev.Local == nil {
			writeJSONError(w, http.StatusBadRequest, "no saved local baseline yet — click Save Baseline first")
			return
		}
		curr := lr.ToBaselineSnapshot()
		diffs := baseline.DiffLocalWithTrustedDirs(*prev.Local, *curr.Local, al.TrustedDirPaths())
		s.mu.Lock()
		s.diffLocal = diffs
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "diff_count": len(diffs)})
		return
	}
	if nr == nil {
		writeJSONError(w, http.StatusBadRequest, "run a network scan first")
		return
	}
	p := filepath.Join(s.opts.DataDir, "ui-net-baseline.json")
	prev, err := baseline.Load(p)
	if err != nil || prev.Network == nil {
		writeJSONError(w, http.StatusBadRequest, "no saved network baseline yet — click Save Baseline first")
		return
	}
	curr := nr.ToBaselineSnapshot()
	diffs := baseline.DiffNetwork(*prev.Network, *curr.Network)
	s.mu.Lock()
	s.diffNet = diffs
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "diff_count": len(diffs)})
}

func (s *Server) handleAllowlistAdd(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SHA256 string `json:"sha256"`
		Path   string `json:"path"`
		Signer string `json:"signer"`
		Note   string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	st, err := allowlist.Load(s.opts.DataDir)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	e, err := st.Add(body.SHA256, body.Path, body.Signer, body.Note)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := st.Save(s.opts.DataDir); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entry": e})
}

func (s *Server) handleAllowlistRemove(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	st, err := allowlist.Load(s.opts.DataDir)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !st.Remove(body.ID) {
		writeJSONError(w, http.StatusNotFound, "entry not found")
		return
	}
	if err := st.Save(s.opts.DataDir); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTrustedDirAdd(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path   string `json:"path"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	st, err := allowlist.Load(s.opts.DataDir)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	td, err := st.AddTrustedDir(body.Path, body.Reason)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := st.Save(s.opts.DataDir); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "trusted_dir": td})
}

func (s *Server) handleTrustedDirRemove(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path string `json:"path"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	st, err := allowlist.Load(s.opts.DataDir)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !st.RemoveTrustedDir(body.Path) {
		writeJSONError(w, http.StatusNotFound, "trusted folder not found")
		return
	}
	if err := st.Save(s.opts.DataDir); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleKill(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PID  int    `json:"pid"`
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	res := KillVerifiedProcess(r.Context(), body.PID, body.Path)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBlockIP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP      string `json:"ip"`
		Preview bool   `json:"preview"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	displayCmd, argv, err := BlockIPCommand(body.IP)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Preview {
		writeJSON(w, http.StatusOK, ActionResult{OK: true, Message: "Preview only", Command: displayCmd})
		return
	}
	writeJSON(w, http.StatusOK, ExecuteFirewallCommand(r.Context(), displayCmd, argv))
}

func (s *Server) handleBlockPort(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Port    int    `json:"port"`
		Proto   string `json:"protocol"`
		Preview bool   `json:"preview"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	displayCmd, argv, err := BlockPortCommand(body.Port, body.Proto)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Preview {
		writeJSON(w, http.StatusOK, ActionResult{OK: true, Message: "Preview only", Command: displayCmd})
		return
	}
	res := ExecuteFirewallCommand(r.Context(), displayCmd, argv)
	if res.OK {
		revertHint := ""
		if runtime.GOOS == "windows" {
			p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(body.Proto), "6"))
			if p != "tcp" && p != "udp" {
				p = "tcp"
			}
			revertHint = fmt.Sprintf("Remove-NetFirewallRule -DisplayName 'netvigil-block-port-%d-%s'", body.Port, p)
		} else {
			p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(body.Proto), "6"))
			if p != "tcp" && p != "udp" {
				p = "tcp"
			}
			revertHint = fmt.Sprintf("sudo ufw delete deny %d/%s", body.Port, p)
		}
		_, _ = oscontrols.RecordFirewallBlock(s.opts.DataDir, body.Port, body.Proto, revertHint)
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleWatchdogStart(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IntervalMin int    `json:"interval_min"`
		Mode        string `json:"mode"`
		CIDR        string `json:"cidr"`
		Notify      bool   `json:"notify"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.IntervalMin < 1 {
		body.IntervalMin = 15
	}
	if body.Mode == "" {
		body.Mode = "local"
	}
	s.wd.Configure(watchdog.Config{
		DataDir:  s.opts.DataDir,
		Interval: time.Duration(body.IntervalMin) * time.Minute,
		Mode:     body.Mode,
		CIDR:     body.CIDR,
		Notify:   body.Notify,
	})
	if err := s.wd.Start(s.baseCtx); err != nil && !errors.Is(err, context.Canceled) {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "watchdog": s.wd.Status()})
}

func (s *Server) handleWatchdogStop(w http.ResponseWriter, r *http.Request) {
	s.wd.Stop()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "watchdog": s.wd.Status()})
}

func (s *Server) handleWatchdogTick(w http.ResponseWriter, r *http.Request) {
	id, prog, ok := s.beginTask(w, "Watchdog check", "Running local scan & comparing with baseline")
	if !ok {
		return
	}
	prog(30, "Running local scan & comparing with baseline")
	res, err := s.wd.RunOnce(r.Context())
	if err != nil {
		s.act.finish(id, false, err.Error())
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.act.finish(id, true, "check complete")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tick": res, "watchdog": s.wd.Status()})
}

func (s *Server) handleWatchdogAck(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.ID == "" {
		body.ID = "all"
	}
	n, err := watchdog.AcknowledgeAlert(s.opts.DataDir, body.ID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "acknowledged": n})
}

func (s *Server) handleWatchdogAccept(w http.ResponseWriter, r *http.Request) {
	if err := s.wd.AcceptCurrentIntoBaseline(r.Context()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "watchdog": s.wd.Status()})
}

func (s *Server) handleExportHTML(w http.ResponseWriter, r *http.Request) {
	rpt := s.combinedReport()
	data, err := report.RenderHTML(rpt)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=\"netvigil-report.html\"")
	_, _ = w.Write(data)
}

func (s *Server) handleExportJSON(w http.ResponseWriter, r *http.Request) {
	rpt := s.combinedReport()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=\"netvigil-report.json\"")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rpt)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}
