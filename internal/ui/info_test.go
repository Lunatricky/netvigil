package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIndexScriptTagAndJSContentType(t *testing.T) {
	s := newTestServer(t)
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	html := rr.Body.String()
	if !strings.Contains(html, "<script src=\"/static/app.js\"></script>") {
		t.Error("index.html missing app.js script tag")
	}
	if strings.Contains(html, "<\\/script>") {
		t.Error("index.html contains escaped <\\/script>")
	}
	if !strings.Contains(html, "adminBanner") || !strings.Contains(html, "v1.2.0") {
		t.Error("index.html missing admin banner or version")
	}
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/static/app.js", nil))
	if ct := rr.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") || rr.Code != 200 {
		t.Fatalf("app.js: code %d content-type %q", rr.Code, ct)
	}
}

func TestIsAdminExposed(t *testing.T) {
	s := newTestServer(t)
	for _, path := range []string{"/api/info", "/api/state", "/api/status"} {
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		var body map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if v, ok := body["is_admin"].(bool); !ok || v != IsAdmin() {
			t.Errorf("%s: is_admin=%v", path, body["is_admin"])
		}
		if e, _ := body["exe_path"].(string); e == "" {
			t.Errorf("%s: empty exe_path", path)
		}
		if c, _ := body["admin_command"].(string); c == "" {
			t.Errorf("%s: empty admin_command", path)
		}
	}
	w := AdminCommand("windows", "C:\\Tools\\netvigil.exe")
	if w != "Start-Process powershell -Verb RunAs -ArgumentList '-NoExit','-Command','& \"C:\\Tools\\netvigil.exe\" ui'" {
		t.Errorf("windows admin command: %s", w)
	}
}
