package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOSControlsEndpoints(t *testing.T) {
	s := newTestServer(t)

	// 1. GET /api/oscontrols
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/oscontrols", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/oscontrols: HTTP %d %s", rr.Code, rr.Body.String())
	}
	var listResp struct {
		Controls []any  `json:"controls"`
		History  []any  `json:"history"`
		IsAdmin  bool   `json:"is_admin"`
		Platform string `json:"platform"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if listResp.Platform == "" || listResp.IsAdmin != IsAdmin() {
		t.Fatalf("bad metadata: %+v", listResp)
	}

	// 2. POST /api/oscontrols/toggle without CSRF token -> 403
	req := httptest.NewRequest(http.MethodPost, "/api/oscontrols/toggle", strings.NewReader(`{"id":"ssh","enable":false}`))
	req.Host = "127.0.0.1:7420"
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("toggle without token: want 403, got %d", rr.Code)
	}

	// 3. POST /api/oscontrols/open-settings with invalid control -> 400
	req = httptest.NewRequest(http.MethodPost, "/api/oscontrols/open-settings", strings.NewReader(`{"id":"calc.exe"}`))
	req.Host = "127.0.0.1:7420"
	req.Header.Set("X-Netvigil-Token", s.Token())
	req.Header.Set("Origin", "http://127.0.0.1:7420")
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("open-settings invalid id: want 400, got %d %s", rr.Code, rr.Body.String())
	}

	// 4. POST /api/oscontrols/toggle & /revert with token when non-admin -> 403 with clear message
	if !IsAdmin() {
		for _, ep := range []struct{ path, body string }{
			{"/api/oscontrols/toggle", `{"id":"ssh","enable":false}`},
			{"/api/oscontrols/revert", `{"change_id":"chg-123"}`},
		} {
			req = httptest.NewRequest(http.MethodPost, ep.path, strings.NewReader(ep.body))
			req.Host = "127.0.0.1:7420"
			req.Header.Set("X-Netvigil-Token", s.Token())
			req.Header.Set("Origin", "http://127.0.0.1:7420")
			rr = httptest.NewRecorder()
			s.Handler().ServeHTTP(rr, req)
			if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "Administrator") {
				t.Fatalf("%s non-admin: want 403 with admin msg, got %d %s", ep.path, rr.Code, rr.Body.String())
			}
		}
	}
}
