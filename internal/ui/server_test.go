package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLoopbackEnforcementAndCSRF(t *testing.T) {
	if err := ValidateLoopbackAddr("0.0.0.0:7420"); err == nil {
		t.Fatal("expected 0.0.0.0 to be rejected")
	}
	if err := ValidateLoopbackAddr("192.168.1.5:7420"); err == nil {
		t.Fatal("expected LAN IP to be rejected")
	}
	if err := ValidateLoopbackAddr("127.0.0.1:7420"); err != nil {
		t.Fatalf("expected 127.0.0.1 to be allowed, got %v", err)
	}
	if err := ValidateLoopbackAddr("[::1]:7420"); err != nil {
		t.Fatalf("expected ::1 to be allowed, got %v", err)
	}

	dir := t.TempDir()
	srv, err := NewServer(context.Background(), Options{
		Addr:    "127.0.0.1:7420",
		DataDir: dir,
		Version: "1.1.0",
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), srv.Token()) {
		t.Fatalf("expected 200 with injected token, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/trusted-dirs/add", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET on POST route, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/trusted-dirs/add", strings.NewReader(`{"path":"/tmp/dev"}`)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without token, got %d", rec.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7420/api/trusted-dirs/add", strings.NewReader(`{"path":"/tmp/dev"}`))
	req.Header.Set("X-Netvigil-Token", srv.Token())
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin request, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7420/api/trusted-dirs/add", bytes.NewBufferString(`{"path":"/home/dev/repos","reason":"dev"}`))
	req.Header.Set("X-Netvigil-Token", srv.Token())
	req.Header.Set("Origin", "http://127.0.0.1:7420")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid POST, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /api/status, got %d", rec.Code)
	}
	var st map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || st["version"] != "1.1.0" {
		t.Fatalf("unexpected /api/status payload: %v", err)
	}

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/export/html", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<!DOCTYPE html>") {
		t.Fatalf("expected HTML export, got %d", rec.Code)
	}
}
