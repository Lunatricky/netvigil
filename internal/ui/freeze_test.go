package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestSuspendResumeEndpoints(t *testing.T) {
	s := newTestServer(t)

	// Guard: PID 4 must be rejected with 400
	req := httptest.NewRequest(http.MethodPost, "/api/action/suspend", strings.NewReader(`{"pid":4,"process_name":"System"}`))
	req.Host = "127.0.0.1:7420"
	req.Header.Set("X-Netvigil-Token", s.Token())
	req.Header.Set("Origin", "http://127.0.0.1:7420")
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("suspend PID 4: want 400, got %d %s", rr.Code, rr.Body.String())
	}

	if runtime.GOOS != "linux" {
		return
	}
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	// Suspend via API
	req = httptest.NewRequest(http.MethodPost, "/api/action/suspend", strings.NewReader(`{"pid":`+strconv.Itoa(pid)+`,"process_name":"sleep"}`))
	req.Host = "127.0.0.1:7420"
	req.Header.Set("X-Netvigil-Token", s.Token())
	req.Header.Set("Origin", "http://127.0.0.1:7420")
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("suspend: HTTP %d %s", rr.Code, rr.Body.String())
	}

	// Verify /api/state exposes suspended_pids containing pid
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	var st struct {
		Suspended []int `json:"suspended_pids"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Suspended) != 1 || st.Suspended[0] != pid {
		t.Fatalf("expected suspended_pids=[%d], got %v", pid, st.Suspended)
	}

	// Resume via API
	req = httptest.NewRequest(http.MethodPost, "/api/action/resume", strings.NewReader(`{"pid":`+strconv.Itoa(pid)+`}`))
	req.Host = "127.0.0.1:7420"
	req.Header.Set("X-Netvigil-Token", s.Token())
	req.Header.Set("Origin", "http://127.0.0.1:7420")
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("resume: HTTP %d %s", rr.Code, rr.Body.String())
	}
	if got := s.suspendedPIDList(); len(got) != 0 {
		t.Fatalf("expected empty suspendedPIDList after resume, got %v", got)
	}
}
