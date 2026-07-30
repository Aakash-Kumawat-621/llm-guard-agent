package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"llm-guard-agent/internal/config"
)

func TestDashboardRequiresBasicAuthentication(t *testing.T) {
	handler := NewDashboardHandler(config.AppConfig{DashboardToken: "dashboard-secret"})

	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/index.html", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status = %d, want %d", unauthorized.Code, http.StatusUnauthorized)
	}
	if strings.Contains(unauthorized.Body.String(), "dashboard-secret") {
		t.Fatal("authentication response leaked dashboard token")
	}
	if got := unauthorized.Header().Get("Content-Security-Policy"); !strings.Contains(got, "script-src 'self'") {
		t.Fatalf("missing strict script CSP: %q", got)
	}
	if got := unauthorized.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("dashboard authentication response cache policy = %q", got)
	}

	authorizedRequest := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	authorizedRequest.SetBasicAuth("llm-guard", "dashboard-secret")
	authorized := httptest.NewRecorder()
	handler.ServeHTTP(authorized, authorizedRequest)
	if authorized.Code != http.StatusOK {
		t.Fatalf("valid dashboard credentials status = %d", authorized.Code)
	}
	if location := authorized.Header().Get("Location"); location != "" {
		t.Fatalf("dashboard page unexpectedly redirected to %q", location)
	}
}

func TestDashboardRejectsWrongLengthCredentials(t *testing.T) {
	handler := NewDashboardHandler(config.AppConfig{DashboardToken: "dashboard-secret"})
	for _, password := range []string{"x", strings.Repeat("x", 128)} {
		request := httptest.NewRequest(http.MethodGet, "/index.html", nil)
		request.SetBasicAuth("llm-guard", password)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("password length %d status = %d", len(password), recorder.Code)
		}
	}
}

func TestDashboardDoesNotListAssetDirectories(t *testing.T) {
	handler := NewDashboardHandler(config.AppConfig{DashboardToken: "dashboard-secret"})
	for _, path := range []string{"/static/", "/static/vendor/", "/unknown"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.SetBasicAuth("llm-guard", "dashboard-secret")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d, want %d", path, recorder.Code, http.StatusNotFound)
		}
	}
}

func TestGatewayAndDashboardRoutesAreIsolated(t *testing.T) {
	cfg := config.AppConfig{
		DashboardToken: "dashboard-secret",
		ModelURL:       "https://example.invalid/v1/chat/completions",
		OnnxHealthURL:  "http://127.0.0.1:1/health",
	}

	gateway := NewGatewayHandler(cfg)
	gatewayRecorder := httptest.NewRecorder()
	gateway.ServeHTTP(gatewayRecorder, httptest.NewRequest(http.MethodGet, "/api/logs", nil))
	if gatewayRecorder.Code != http.StatusNotFound {
		t.Fatalf("gateway exposed dashboard API: status %d", gatewayRecorder.Code)
	}

	dashboardRequest := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	dashboardRequest.SetBasicAuth("llm-guard", "dashboard-secret")
	dashboardRecorder := httptest.NewRecorder()
	NewDashboardHandler(cfg).ServeHTTP(dashboardRecorder, dashboardRequest)
	if dashboardRecorder.Code != http.StatusNotFound {
		t.Fatalf("dashboard exposed gateway route: status %d", dashboardRecorder.Code)
	}
}
