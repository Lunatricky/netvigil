package ui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"netvigil/internal/oscontrols"
)

func (s *Server) handleOSControlsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	start := time.Now()
	ctrls, listErr := oscontrols.ListControls(r.Context())
	hist, _ := oscontrols.LoadHistory(s.opts.DataDir)
	if hist == nil {
		hist = []oscontrols.ChangeRecord{}
	}
	if ctrls == nil {
		ctrls = []oscontrols.Control{}
	}
	enabledCount := 0
	for _, c := range ctrls {
		if c.Status == oscontrols.StatusEnabled {
			enabledCount++
		}
	}
	detail := fmt.Sprintf("%d controls inspected (%d enabled)", len(ctrls), enabledCount)
	if listErr != nil {
		detail = listErr.Error()
	}
	s.act.record("Refresh OS Controls", listErr == nil, detail, time.Since(start))

	resp := map[string]any{
		"controls":      ctrls,
		"history":       hist,
		"is_admin":      IsAdmin(),
		"platform":      runtime.GOOS,
		"enabled_count": enabledCount,
	}
	if listErr != nil {
		resp["warning"] = listErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleOSControlsToggle(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID     string `json:"id"`
		Enable bool   `json:"enable"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	body.ID = strings.ToLower(strings.TrimSpace(body.ID))
	if body.ID == "" {
		writeJSONError(w, http.StatusBadRequest, "id is required")
		return
	}
	if !IsAdmin() {
		writeJSONError(w, http.StatusForbidden, "Administrator/root privileges are required to toggle OS controls. Click 'Copy Admin Command' in the banner above and relaunch NetVigil elevated.")
		return
	}

	verb := "Disable"
	if body.Enable {
		verb = "Enable"
	}
	id, prog, ok := s.beginTask(w, fmt.Sprintf("%s OS control (%s)", verb, body.ID), "Applying OS-native configuration")
	if !ok {
		return
	}
	prog(35, fmt.Sprintf("Applying %s to %s", strings.ToLower(verb), body.ID))

	ctrl, rec, err := oscontrols.Toggle(r.Context(), s.opts.DataDir, body.ID, body.Enable)
	if err != nil {
		s.act.finish(id, false, err.Error())
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	prog(80, "Refreshing live OS control status")
	ctrls, _ := oscontrols.ListControls(r.Context())
	hist, _ := oscontrols.LoadHistory(s.opts.DataDir)
	s.act.finish(id, true, rec.Label)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"control":  ctrl,
		"controls": ctrls,
		"history":  hist,
		"change":   rec,
	})
}

func (s *Server) handleOSControlsOpenSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	uri, err := oscontrols.AllowedSettingsURI(body.ID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := oscontrols.OpenSettings(body.ID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"uri":     uri,
		"message": "Opened OS Settings (" + uri + ")",
	})
}

func (s *Server) handleOSControlsRevert(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChangeID string `json:"change_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if strings.TrimSpace(body.ChangeID) == "" {
		writeJSONError(w, http.StatusBadRequest, "change_id is required")
		return
	}
	if !IsAdmin() {
		writeJSONError(w, http.StatusForbidden, "Administrator/root privileges are required to revert OS or firewall changes.")
		return
	}

	id, prog, ok := s.beginTask(w, "Revert change", "Undoing recorded change "+body.ChangeID)
	if !ok {
		return
	}
	prog(40, "Restoring previous OS / firewall state")
	ctrls, hist, err := oscontrols.Revert(r.Context(), s.opts.DataDir, body.ChangeID)
	if err != nil {
		s.act.finish(id, false, err.Error())
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, h := range hist {
		if h.ID == body.ChangeID && h.Kind == oscontrols.KindProcessSuspend {
			if pid, err := strconv.Atoi(h.TargetID); err == nil {
				s.mu.Lock()
				delete(s.suspendedPIDs, pid)
				s.mu.Unlock()
			}
			break
		}
	}
	s.act.finish(id, true, "Reverted "+body.ChangeID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"controls":       ctrls,
		"history":        hist,
		"suspended_pids": s.suspendedPIDList(),
	})
}

func (s *Server) suspendedPIDList() []int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]int, 0, len(s.suspendedPIDs))
	for pid := range s.suspendedPIDs {
		out = append(out, pid)
	}
	sort.Ints(out)
	return out
}

func (s *Server) handleSuspend(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PID         int    `json:"pid"`
		ProcessName string `json:"process_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := oscontrols.CanFreezeProcess(body.PID, body.ProcessName); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := oscontrols.SuspendProcess(body.PID); err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	s.mu.Lock()
	s.suspendedPIDs[body.PID] = true
	s.mu.Unlock()
	rec, _ := oscontrols.RecordProcessSuspend(s.opts.DataDir, body.PID, body.ProcessName)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"message":        fmt.Sprintf("Frozen %s (PID %d)", body.ProcessName, body.PID),
		"suspended_pids": s.suspendedPIDList(),
		"change":         rec,
	})
}

func (s *Server) handleResume(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PID int `json:"pid"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if body.PID <= 0 {
		writeJSONError(w, http.StatusBadRequest, "valid pid is required")
		return
	}
	if err := oscontrols.ResumeProcess(body.PID); err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	s.mu.Lock()
	delete(s.suspendedPIDs, body.PID)
	s.mu.Unlock()
	hist, _ := oscontrols.MarkProcessResumed(s.opts.DataDir, body.PID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"message":        fmt.Sprintf("Resumed PID %d", body.PID),
		"suspended_pids": s.suspendedPIDList(),
		"history":        hist,
	})
}
