package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIsSameOriginLoopbackEquivalence(t *testing.T) {
	cases := []struct {
		origin, host string
		want         bool
	}{
		{"http://127.0.0.1:7420", "127.0.0.1:7420", true},
		{"http://localhost:7420", "localhost:7420", true},
		{"http://localhost:7420", "127.0.0.1:7420", true},
		{"http://127.0.0.1:7420/", "localhost:7420", true},
		{"http://[::1]:7420", "127.0.0.1:7420", true},
		{"http://LOCALHOST:7420/x?y", "localhost:7420", true},
		{"http://localhost:9999", "127.0.0.1:7420", false},
		{"http://evil.com:7420", "127.0.0.1:7420", false},
		{"http://192.168.1.5:7420", "127.0.0.1:7420", false},
		{"not a url", "127.0.0.1:7420", false},
	}
	for _, c := range cases {
		if got := isSameOrigin(c.origin, c.host); got != c.want {
			t.Errorf("isSameOrigin(%q,%q)=%v want %v", c.origin, c.host, got, c.want)
		}
	}
}

func newTestServer(t *testing.T) *Server {
	t.Helper()
	s, err := NewServer(context.Background(), Options{DataDir: t.TempDir(), Version: "1.1.1", Addr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.StopWatchdog)
	return s
}

func TestStatusNonBlockingWithActiveTask(t *testing.T) {
	s := newTestServer(t)
	id, err := s.act.begin("Local scan", "Collecting processes & listening ports")
	if err != nil {
		t.Fatal(err)
	}
	s.act.progress(id, 45, "Hashing binaries")
	// simulate a scan holding the report lock: status/activity must still answer
	if _, err := s.act.begin("Network scan", "x"); err == nil {
		t.Fatal("expected busy error for concurrent long task")
	}
	for _, path := range []string{"/api/activity", "/api/status"} {
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			rr := httptest.NewRecorder()
			s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
			done <- rr
		}()
		select {
		case rr := <-done:
			var body struct {
				Active *ActiveTask     `json:"active_task"`
				Recent []ActivityEntry `json:"recent_activity"`
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			if body.Active == nil || !body.Active.Running || body.Active.Percent != 45 || body.Active.Stage != "Hashing binaries" {
				t.Fatalf("%s: bad active_task %+v", path, body.Active)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s blocked while task running", path)
		}
	}
	s.act.finish(id, true, "3 findings")
	tk, rec := s.act.snapshot()
	if tk != nil || len(rec) != 1 || !rec[0].OK || rec[0].Detail != "3 findings" {
		t.Fatalf("bad snapshot after finish: %+v %+v", tk, rec)
	}
}

func TestBusyReturns409AndRejectionsAreLogged(t *testing.T) {
	s := newTestServer(t)
	id, _ := s.act.begin("Local scan", "busy")
	req := httptest.NewRequest(http.MethodPost, "/api/scan/local", strings.NewReader("{}"))
	req.Host = "127.0.0.1:7420"
	req.Header.Set("Origin", "http://localhost:7420")
	req.Header.Set("X-Netvigil-Token", s.Token())
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "already running") {
		t.Fatalf("want 409, got %d %s", rr.Code, rr.Body.String())
	}
	s.act.finish(id, true, "ok")

	bad := httptest.NewRequest(http.MethodPost, "/api/baseline/save", strings.NewReader("{}"))
	bad.Host = "127.0.0.1:7420"
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, bad)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("want 403, got %d", rr.Code)
	}
	_, rec := s.act.snapshot()
	if len(rec) == 0 || rec[0].OK || !strings.Contains(rec[0].Detail, "Rejected") {
		t.Fatalf("rejection not logged: %+v", rec)
	}
}

func TestIndexHasFeedbackElementsAndJSParses(t *testing.T) {
	s := newTestServer(t)
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	html := rr.Body.String()
	for _, want := range []string{"activityBanner", "actBar", "toastStack", "recentPanel", s.Token()} {
		if !strings.Contains(html, want) {
			t.Errorf("index missing %q", want)
		}
	}
	if node, err := exec.LookPath("node"); err == nil {
		out, err := exec.Command(node, "--check", filepath.Join("static", "app.js")).CombinedOutput()
		if err != nil {
			t.Fatalf("app.js syntax error: %v\n%s", err, out)
		}
	} else if _, err := os.Stat(filepath.Join("static", "app.js")); err != nil {
		t.Fatal(err)
	}
}
