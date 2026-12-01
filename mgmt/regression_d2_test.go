package mgmt

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRegression_D10_APIFallbackAnswersJSON pins the /api/ error contract: a
// known path with the wrong verb is 405 (with Allow), an unknown path is 404,
// and both answer the uniform JSON body instead of the static server's HTML.
func TestRegression_D10_APIFallbackAnswersJSON(t *testing.T) {
	registry, _, _, ts := newTestAPI(t, "")
	if _, err := registry.RegisterWithID("inst-1", "desk-1"); err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}

	cases := []struct {
		name        string
		method      string
		path        string
		wantStatus  int
		wantCode    string
		wantAllowed string
	}{
		{"unknown path", http.MethodGet, "/api/nope", http.StatusNotFound, "not_found", ""},
		{"unknown nested path", http.MethodGet, "/api/instances/inst-1/nope", http.StatusNotFound, "not_found", ""},
		{"trailing slash", http.MethodGet, "/api/instances/", http.StatusNotFound, "not_found", ""},
		{"wrong verb on collection", http.MethodPost, "/api/instances", http.StatusMethodNotAllowed, "method_not_allowed", "GET"},
		{"wrong verb on item", http.MethodDelete, "/api/instances/inst-1", http.StatusMethodNotAllowed, "method_not_allowed", "GET"},
		{"wrong verb on power", http.MethodGet, "/api/instances/inst-1/power", http.StatusMethodNotAllowed, "method_not_allowed", "POST"},
		{"wrong verb on audit", http.MethodPost, "/api/audit", http.StatusMethodNotAllowed, "method_not_allowed", "GET"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, body, header := doJSON(t, ts, tc.method, tc.path, nil)
			if status != tc.wantStatus {
				t.Fatalf("%s %s = %d, want %d (%v)", tc.method, tc.path, status, tc.wantStatus, body)
			}
			if got := body["code"]; got != tc.wantCode {
				t.Errorf("code = %v, want %q", got, tc.wantCode)
			}
			if message, _ := body["message"].(string); message == "" {
				t.Error("error body lacks a message")
			}
			if !strings.HasPrefix(header.Get("Content-Type"), "application/json") {
				t.Errorf("content-type = %q, want JSON", header.Get("Content-Type"))
			}
			if tc.wantAllowed == "" {
				return
			}
			allow := header.Get("Allow")
			if !strings.Contains(allow, tc.wantAllowed) {
				t.Errorf("Allow = %q, want it to contain %q", allow, tc.wantAllowed)
			}
		})
	}
}

// TestRegression_D10_StaticAssetsKeepHTMLFallback makes sure the JSON fallback
// did not swallow the console: a missing non-API file is still a normal 404
// from the static handler, and real assets are served.
func TestRegression_D10_StaticAssetsKeepHTMLFallback(t *testing.T) {
	staticDir := writeStaticAssets(t)
	_, _, _, ts := newSecServer(t, APIConfig{StaticDir: staticDir})

	status, _, header := doJSON(t, ts, http.MethodGet, "/app.js", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /app.js = %d, want 200", status)
	}
	if got := header.Get("Content-Type"); strings.Contains(got, "application/json") {
		t.Errorf("/app.js content-type = %q, want the JavaScript asset", got)
	}
	// A missing console asset must not become a JSON API error.
	status, body, _ := doJSON(t, ts, http.MethodGet, "/missing-asset.js", nil)
	if status != http.StatusNotFound {
		t.Fatalf("GET /missing-asset.js = %d, want 404", status)
	}
	if body["code"] == "not_found" {
		t.Error("a non-API miss must not be answered by the API fallback")
	}
}

// TestRegression_D10_NoStaticDirHealthzStillWorks guards the route refactor:
// with no static directory the root handler must stay reachable and healthz
// must keep answering.
func TestRegression_D10_NoStaticDirHealthzStillWorks(t *testing.T) {
	_, _, _, ts := newTestAPI(t, "")
	status, body, _ := doJSON(t, ts, http.MethodGet, "/healthz", nil)
	if status != http.StatusOK || body["status"] != "ok" {
		t.Fatalf("GET /healthz = %d %v", status, body)
	}
	status, body, _ = doJSON(t, ts, http.MethodGet, "/", nil)
	if status != http.StatusNotFound || body["code"] != "no_static_assets" {
		t.Fatalf("GET / = %d %v, want 404 no_static_assets", status, body)
	}
	// A real API call still resolves through the table.
	status, body, _ = doJSON(t, ts, http.MethodGet, "/api/instances", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /api/instances = %d %v", status, body)
	}
}

// TestRegression_D10_PatternMatching pins the helper that drives 405 detection
// (kept in the test so a future route-table edit cannot silently break it).
func TestRegression_D10_PatternMatching(t *testing.T) {
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"/api/instances", "/api/instances", true},
		{"/api/instances", "/api/instances/", true}, // trailing slashes normalised
		{"/api/instances/{id}", "/api/instances/abc", true},
		{"/api/instances/{id}", "/api/instances", false},
		{"/api/instances/{id}", "/api/instances/abc/def", false},
		{"/api/instances/{id}/power", "/api/instances/abc/power", true},
		{"/api/instances/{id}/power", "/api/instances/abc/pow", false},
		{"/api/audit", "/api/audits", false},
	}
	for _, tc := range cases {
		if got := patternMatches(tc.pattern, tc.path); got != tc.want {
			t.Errorf("patternMatches(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}

// TestRegression_D10_FallbackRejectsPathTraversalNames ensures the reflected
// path in the 404 body is JSON-encoded, never echoed as HTML.
func TestRegression_D10_FallbackEscapesReflectedPath(t *testing.T) {
	_, _, _, ts := newSecServer(t, APIConfig{})
	target := "/api/%3Cscript%3Ealert(1)%3C/script%3E"
	resp, err := http.Get(ts.URL + target)
	if err != nil {
		t.Fatalf("GET %s failed: %v", target, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	buffer := make([]byte, 4096)
	n, _ := resp.Body.Read(buffer)
	raw := string(buffer[:n])
	if strings.Contains(raw, "<script>") {
		t.Fatalf("the 404 body reflected raw HTML: %s", raw)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		t.Fatalf("404 body is not JSON: %v (%s)", err, raw)
	}
}

// TestRegression_D10_StaticDirValidation keeps the constructor contract: a bad
// static directory is still rejected before any route is served.
func TestRegression_D10_StaticDirValidation(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	registry := NewInstanceRegistry()
	power := NewPowerManager(registry)
	audit, err := NewAuditLog(10, "")
	if err != nil {
		t.Fatalf("NewAuditLog failed: %v", err)
	}
	defer func() { _ = audit.Close() }()
	if _, err := NewAPIWithConfig(APIConfig{StaticDir: file}, registry, power, audit); err == nil {
		t.Fatal("a non-directory static path must be rejected")
	}
	if _, err := NewAPIWithConfig(APIConfig{StaticDir: filepath.Join(file, "ghost")}, registry, power, audit); err == nil {
		t.Fatal("a missing static path must be rejected")
	}
}

// TestRegression_D10_APISpellingAndEscapedPaths pins the fallback consistency
// fixes: "/api" must not redirect to "/api/" (which is a 404 anyway), and
// escaped spellings such as "/api%2Finstances" must answer the API JSON error
// instead of the static handler's "no_static_assets" text.
func TestRegression_D10_APISpellingAndEscapedPaths(t *testing.T) {
	_, _, _, ts := newSecServer(t, APIConfig{StaticDir: writeStaticAssets(t)})
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for _, target := range []string{"/api", "/api/", "/api%2Finstances", "/api%2Fnope"} {
		req, err := http.NewRequest(http.MethodGet, ts.URL+target, nil)
		if err != nil {
			t.Fatalf("build request for %q: %v", target, err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s failed: %v", target, err)
		}
		raw := make([]byte, 512)
		n, _ := resp.Body.Read(raw)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404 (no redirect, no static HTML)", target, resp.StatusCode)
		}
		var body map[string]any
		if err := json.Unmarshal(raw[:n], &body); err != nil {
			t.Fatalf("GET %s body is not JSON: %v (%s)", target, err, raw[:n])
		}
		if body["code"] != "not_found" {
			t.Errorf("GET %s code = %v, want not_found", target, body["code"])
		}
	}
}
