package mgmt

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Security-related test constants (never production values).
const (
	testAPIToken    = "test-api-token-abc123"
	testAdminToken  = "test-admin-token-xyz789"
	testTokenLeakCH = "expected-token-must-not-be-echoed"
)

// newSecServer builds an API with an explicit security configuration.
func newSecServer(t *testing.T, cfg APIConfig) (*InstanceRegistry, *PowerManager, *AuditLog, *httptest.Server) {
	t.Helper()
	registry := NewInstanceRegistry()
	power := NewPowerManager(registry)
	audit, err := NewAuditLog(100, "")
	if err != nil {
		t.Fatalf("NewAuditLog failed: %v", err)
	}
	api, err := NewAPIWithConfig(cfg, registry, power, audit)
	if err != nil {
		t.Fatalf("NewAPIWithConfig failed: %v", err)
	}
	ts := httptest.NewServer(api.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = audit.Close()
	})
	return registry, power, audit, ts
}

// secRequest performs one HTTP call with explicit headers.
func secRequest(t *testing.T, ts *httptest.Server, method, path string, headers map[string]string, body any) (int, map[string]any, http.Header) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, ts.URL+path, reader)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	payload := map[string]any{}
	if len(raw) > 0 && strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		_ = json.Unmarshal(raw, &payload)
	}
	return resp.StatusCode, payload, resp.Header
}

// bearer builds an Authorization header map.
func bearer(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

// writeStaticAssets materialises a minimal console directory.
func writeStaticAssets(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"index.html": "<!DOCTYPE html><title>console</title>",
		"app.js":     "console.log('console');",
		"styles.css": "body{color:#1f2937}",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

func TestAuthRejectsMissingAndInvalidTokens(t *testing.T) {
	registry, _, _, ts := newSecServer(t, APIConfig{Auth: AuthConfig{APIToken: testAPIToken}})
	if _, err := registry.RegisterWithID("inst-1", "desk-1"); err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}

	cases := []struct {
		name    string
		headers map[string]string
	}{
		{"no credentials", nil},
		{"wrong bearer", bearer("nope")},
		{"wrong api key", map[string]string{"X-API-Key": "nope"}},
		{"non-bearer authorization", map[string]string{"Authorization": "Basic " + testAPIToken}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, body, header := secRequest(t, ts, http.MethodGet, "/api/instances", tc.headers, nil)
			if status != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", status)
			}
			if got := body["code"]; got != "unauthorized" {
				t.Errorf("code = %v, want unauthorized", got)
			}
			if message, _ := body["message"].(string); message == "" {
				t.Error("401 body lacks a message")
			}
			if got := header.Get("WWW-Authenticate"); !strings.HasPrefix(got, "Bearer") {
				t.Errorf("WWW-Authenticate = %q, want a Bearer challenge", got)
			}
			// A 401 must never echo the expected secret back to the caller.
			if encoded, err := json.Marshal(body); err == nil && strings.Contains(string(encoded), testAPIToken) {
				t.Errorf("401 body leaks the expected token: %s", encoded)
			}
		})
	}
}

func TestAuthAcceptsBearerAndAPIKey(t *testing.T) {
	registry, _, _, ts := newSecServer(t, APIConfig{Auth: AuthConfig{APIToken: testAPIToken}})
	if _, err := registry.RegisterWithID("inst-1", "desk-1"); err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}
	for _, headers := range []map[string]string{bearer(testAPIToken), {"X-API-Key": testAPIToken}} {
		status, body, _ := secRequest(t, ts, http.MethodGet, "/api/instances", headers, nil)
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200 (%v)", status, body)
		}
		if total, _ := body["total"].(float64); total != 1 {
			t.Errorf("total = %v, want 1", body["total"])
		}
	}
	// A valid token must authorise the mutating routes too.
	status, body, _ := secRequest(t, ts, http.MethodPost, "/api/instances/inst-1/power",
		bearer(testAPIToken), map[string]string{"action": "on", "requestId": "r-1"})
	if status != http.StatusOK {
		t.Fatalf("power status = %d, want 200 (%v)", status, body)
	}
}

func TestAuthExemptsHealthzAndStaticAssets(t *testing.T) {
	staticDir := writeStaticAssets(t)
	_, _, _, ts := newSecServer(t, APIConfig{
		StaticDir: staticDir,
		Auth:      AuthConfig{APIToken: testAPIToken, AdminToken: testAdminToken},
	})
	for _, path := range []string{"/healthz", "/", "/index.html", "/app.js", "/styles.css"} {
		status, body, _ := secRequest(t, ts, http.MethodGet, path, nil, nil)
		if status != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200 (%v)", path, status, body)
		}
	}
	// The API itself stays guarded.
	if status, _, _ := secRequest(t, ts, http.MethodGet, "/api/instances", nil, nil); status != http.StatusUnauthorized {
		t.Errorf("GET /api/instances status = %d, want 401", status)
	}
}

func TestAuthExemptsHealthzWithoutStaticDir(t *testing.T) {
	_, _, _, ts := newSecServer(t, APIConfig{Auth: AuthConfig{APIToken: testAPIToken}})
	if status, _, _ := secRequest(t, ts, http.MethodGet, "/healthz", nil, nil); status != http.StatusOK {
		t.Errorf("/healthz status = %d, want 200", status)
	}
	// "/" is exempt from auth but has no assets to serve: 404, never 401.
	if status, _, _ := secRequest(t, ts, http.MethodGet, "/", nil, nil); status != http.StatusNotFound {
		t.Errorf("/ status = %d, want 404", status)
	}
}

func TestAdminTokenGuardsAuditEndpoint(t *testing.T) {
	registry, _, audit, ts := newSecServer(t, APIConfig{
		Auth: AuthConfig{APIToken: testAPIToken, AdminToken: testAdminToken},
	})
	if _, err := registry.RegisterWithID("inst-1", "desk-1"); err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}
	audit.RecordEvent(AuditPowerOn, "inst-1", "tester", "127.0.0.1", "seed")

	if status, _, _ := secRequest(t, ts, http.MethodGet, "/api/audit", bearer(testAPIToken), nil); status != http.StatusUnauthorized {
		t.Errorf("api token on /api/audit = %d, want 401", status)
	}
	if status, _, _ := secRequest(t, ts, http.MethodGet, "/api/audit", nil, nil); status != http.StatusUnauthorized {
		t.Errorf("anonymous /api/audit = %d, want 401", status)
	}
	status, body, _ := secRequest(t, ts, http.MethodGet, "/api/audit", bearer(testAdminToken), nil)
	if status != http.StatusOK {
		t.Fatalf("admin token on /api/audit = %d, want 200 (%v)", status, body)
	}
	if total, _ := body["total"].(float64); total != 1 {
		t.Errorf("audit total = %v, want 1", body["total"])
	}
	// S-1: the admin token is an *audit* credential only. It must not become a
	// management token when a dedicated APIToken exists.
	if status, _, _ := secRequest(t, ts, http.MethodGet, "/api/instances", bearer(testAdminToken), nil); status != http.StatusUnauthorized {
		t.Errorf("admin token on /api/instances = %d, want 401", status)
	}
}

func TestAdminTokenFallsBackToAPIToken(t *testing.T) {
	_, _, audit, ts := newSecServer(t, APIConfig{Auth: AuthConfig{APIToken: testAPIToken}})
	audit.RecordEvent(AuditPowerOn, "inst-1", "tester", "127.0.0.1", "seed")
	status, body, _ := secRequest(t, ts, http.MethodGet, "/api/audit", bearer(testAPIToken), nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 when AdminToken is unset (%v)", status, body)
	}
}

func TestAuthDisabledAndDevModeAreOpen(t *testing.T) {
	for _, cfg := range []AuthConfig{
		{APIToken: testAPIToken, Disabled: true}, // explicit -auth-disabled
		{},                                       // no token configured: dev mode
	} {
		_, _, _, ts := newSecServer(t, APIConfig{Auth: cfg})
		for _, path := range []string{"/healthz", "/api/instances", "/api/audit"} {
			if status, body, _ := secRequest(t, ts, http.MethodGet, path, nil, nil); status != http.StatusOK {
				t.Fatalf("%+v: GET %s status = %d, want 200 (%v)", cfg, path, status, body)
			}
		}
	}
}

func TestCORSWhitelistEchoesExactOrigin(t *testing.T) {
	registry, _, _, ts := newSecServer(t, APIConfig{})
	if _, err := registry.RegisterWithID("inst-1", "desk-1"); err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}
	headers := map[string]string{"Origin": "http://localhost:5173"}
	status, _, header := secRequest(t, ts, http.MethodGet, "/api/instances", headers, nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if got := header.Get("Access-Control-Allow-Origin"); got != "http://localhost:5173" {
		t.Errorf("allow-origin = %q, want the exact request origin (never *)", got)
	}
	if vary := strings.Join(header.Values("Vary"), ","); !strings.Contains(vary, "Origin") {
		t.Errorf("Vary = %q, want Origin", vary)
	}
	// The 127.0.0.1 entry covers the loopback alias too.
	status, _, header = secRequest(t, ts, http.MethodGet, "/api/instances",
		map[string]string{"Origin": "http://127.0.0.1:8080"}, nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if got := header.Get("Access-Control-Allow-Origin"); got != "http://127.0.0.1:8080" {
		t.Errorf("allow-origin = %q", got)
	}
}

func TestCORSUnknownOriginGetsNoGrant(t *testing.T) {
	_, _, _, ts := newSecServer(t, APIConfig{})
	for _, origin := range []string{"https://evil.example", "http://localhost.evil.example", "http://localhost:5173.evil.example"} {
		_, _, header := secRequest(t, ts, http.MethodGet, "/api/instances", map[string]string{"Origin": origin}, nil)
		if got := header.Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("origin %q was granted %q", origin, got)
		}
		if got := header.Get("Access-Control-Allow-Methods"); got != "" {
			t.Errorf("origin %q received allow-methods %q", origin, got)
		}
	}
}

func TestCORSPreflight(t *testing.T) {
	_, _, _, ts := newSecServer(t, APIConfig{Auth: AuthConfig{APIToken: testAPIToken}})
	headers := map[string]string{
		"Origin":                        "http://localhost:5173",
		"Access-Control-Request-Method": "POST",
	}
	status, _, header := secRequest(t, ts, http.MethodOptions, "/api/instances/inst-1/power", headers, nil)
	if status != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want 204", status)
	}
	if got := header.Get("Access-Control-Allow-Origin"); got != "http://localhost:5173" {
		t.Errorf("allow-origin = %q", got)
	}
	if got := header.Get("Access-Control-Allow-Methods"); !strings.Contains(got, "POST") {
		t.Errorf("allow-methods = %q", got)
	}
	if got := header.Get("Access-Control-Allow-Headers"); !strings.Contains(got, "Authorization") {
		t.Errorf("allow-headers = %q, want Authorization", got)
	}
	if got := header.Get("Access-Control-Max-Age"); got == "" {
		t.Error("preflight lacks Access-Control-Max-Age")
	}
	// Preflights never carry credentials, so they must bypass authentication.
	if status, _, _ := secRequest(t, ts, http.MethodOptions, "/api/audit", headers, nil); status != http.StatusNoContent {
		t.Errorf("audit preflight status = %d, want 204", status)
	}
}

func TestCORSAllowAllIsExplicitOptIn(t *testing.T) {
	_, _, _, ts := newSecServer(t, APIConfig{CORS: CORSConfig{AllowAll: true}})
	_, _, header := secRequest(t, ts, http.MethodGet, "/api/instances",
		map[string]string{"Origin": "https://anywhere.example"}, nil)
	if got := header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("allow-origin = %q, want * only when AllowAll is set", got)
	}
}

func TestCORSCustomWhitelist(t *testing.T) {
	_, _, _, ts := newSecServer(t, APIConfig{CORS: CORSConfig{Origins: []string{"https://console.example"}}})
	_, _, header := secRequest(t, ts, http.MethodGet, "/api/instances",
		map[string]string{"Origin": "https://console.example"}, nil)
	if got := header.Get("Access-Control-Allow-Origin"); got != "https://console.example" {
		t.Errorf("allow-origin = %q", got)
	}
	// The default loopback entries are replaced, not merged.
	_, _, header = secRequest(t, ts, http.MethodGet, "/api/instances",
		map[string]string{"Origin": "http://localhost:5173"}, nil)
	if got := header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("allow-origin = %q, want none for a replaced whitelist", got)
	}
}
