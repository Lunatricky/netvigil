package ui

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// ActiveTask describes the operation currently running in the UI server.
type ActiveTask struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	Stage         string    `json:"stage"`
	Detail        string    `json:"detail,omitempty"`
	Percent       int       `json:"percent"`
	Indeterminate bool      `json:"indeterminate"`
	StartedAt     time.Time `json:"started_at"`
	ElapsedMS     int64     `json:"elapsed_ms"`
	Running       bool      `json:"running"`
}

// ActivityEntry is one completed or failed action.
type ActivityEntry struct {
	Name       string    `json:"name"`
	OK         bool      `json:"ok"`
	Detail     string    `json:"detail"`
	FinishedAt time.Time `json:"finished_at"`
	DurationMS int64     `json:"duration_ms"`
}

const maxRecent = 10

// errBusy is returned when another long-running task is already active.
var errBusy = errors.New("another task is already running")

// activityTracker has its own small mutex, never held during a scan, so
// GET /api/status and /api/activity always answer instantly.
type activityTracker struct {
	mu     sync.Mutex
	nextID int64
	active *ActiveTask
	recent []ActivityEntry
}

func (a *activityTracker) begin(name, stage string) (int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.active != nil {
		return 0, fmt.Errorf("%w: %s (%s)", errBusy, a.active.Name, a.active.Stage)
	}
	a.nextID++
	a.active = &ActiveTask{ID: a.nextID, Name: name, Stage: stage, Percent: 2, StartedAt: time.Now(), Running: true}
	return a.nextID, nil
}

func (a *activityTracker) progress(id int64, percent int, stage string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.active == nil || a.active.ID != id {
		return
	}
	if percent < a.active.Percent {
		percent = a.active.Percent // never go backwards
	}
	if percent > 99 {
		percent = 99
	}
	a.active.Percent = percent
	a.active.Stage = stage
	a.active.Indeterminate = false
}

func (a *activityTracker) finish(id int64, ok bool, detail string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.active == nil || a.active.ID != id {
		return
	}
	a.pushLocked(ActivityEntry{Name: a.active.Name, OK: ok, Detail: detail, FinishedAt: time.Now(), DurationMS: time.Since(a.active.StartedAt).Milliseconds()})
	a.active = nil
}

// record logs a quick (non-tracked) action.
func (a *activityTracker) record(name string, ok bool, detail string, dur time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pushLocked(ActivityEntry{Name: name, OK: ok, Detail: detail, FinishedAt: time.Now(), DurationMS: dur.Milliseconds()})
}

func (a *activityTracker) pushLocked(e ActivityEntry) {
	a.recent = append([]ActivityEntry{e}, a.recent...)
	if len(a.recent) > maxRecent {
		a.recent = a.recent[:maxRecent]
	}
}

// snapshot returns a copy of the active task (nil if idle) and recent log, newest first.
func (a *activityTracker) snapshot() (*ActiveTask, []ActivityEntry) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var t *ActiveTask
	if a.active != nil {
		c := *a.active
		c.ElapsedMS = time.Since(c.StartedAt).Milliseconds()
		t = &c
	}
	rec := make([]ActivityEntry, len(a.recent))
	copy(rec, a.recent)
	return t, rec
}

// statusRecorder captures the HTTP status of quick actions for the activity log.
type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (r *statusRecorder) WriteHeader(c int) { r.code = c; r.ResponseWriter.WriteHeader(c) }

// Long tasks record themselves; everything else is logged generically.
var longTaskPaths = map[string]bool{"/api/scan/local": true, "/api/scan/net": true, "/api/intel/update": true, "/api/watchdog/tick": true, "/api/oscontrols/toggle": true, "/api/oscontrols/revert": true}

var actionLabels = map[string]string{
	"/api/baseline/save": "Save baseline", "/api/baseline/diff": "Baseline diff",
	"/api/allowlist/add": "Trust binary", "/api/allowlist/remove": "Remove trust pin",
	"/api/trusted-dirs/add": "Add trusted dev folder", "/api/trusted-dirs/remove": "Remove trusted dev folder",
	"/api/action/kill": "Kill process", "/api/action/block-ip": "Firewall block IP", "/api/action/block-port": "Firewall block port",
	"/api/watchdog/start": "Start watchdog", "/api/watchdog/stop": "Stop watchdog",
	"/api/watchdog/ack": "Acknowledge alerts", "/api/watchdog/accept-baseline": "Accept into baseline",
	"/api/oscontrols/open-settings": "Open OS Settings",
	"/api/action/suspend":           "Freeze process",
	"/api/action/resume":            "Resume process",
}

func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	t, rec := s.act.snapshot()
	writeJSON(w, http.StatusOK, map[string]any{"active_task": t, "recent_activity": rec})
}
