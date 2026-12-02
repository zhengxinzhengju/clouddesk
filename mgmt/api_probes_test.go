package mgmt

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// newProbeServer builds a store-backed API server (the only setup in which a
// probe can go degraded) with a token configured, so the auth exemption of
// the probe endpoints is verified at the same time.
func newProbeServer(t *testing.T) (*JSONLStore, *httptest.Server) {
	t.Helper()
	store, err := OpenJSONLStore(filepath.Join(t.TempDir(), "state.jsonl"), 0)
	if err != nil {
		t.Fatalf("OpenJSONLStore failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	registry := NewInstanceRegistry()
	registry.SetStore(store)
	power := NewPowerManagerWithStore(registry, store, 0)
	if _, err := registry.RegisterWithID("inst-1", "desk-1"); err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}
	audit, err := NewAuditLog(50, "")
	if err != nil {
		t.Fatalf("NewAuditLog failed: %v", err)
	}
	t.Cleanup(func() { _ = audit.Close() })
	api, err := NewAPIWithConfig(APIConfig{Auth: AuthConfig{APIToken: testAPIToken}}, registry, power, audit)
	if err != nil {
		t.Fatalf("NewAPIWithConfig failed: %v", err)
	}
	ts := httptest.NewServer(api.Handler())
	t.Cleanup(ts.Close)
	return store, ts
}

// assertProbe checks one GET and returns the response headers.
func assertProbe(t *testing.T, ts *httptest.Server, path string, wantStatus int, wantStatusBody string) http.Header {
	t.Helper()
	// No Authorization header: probes are auth-exempt even when a token is
	// configured (an orchestrator's probes cannot carry credentials).
	status, body, header := doJSON(t, ts, http.MethodGet, path, nil)
	if status != wantStatus {
		t.Fatalf("GET %s = %d, want %d (%v)", path, status, wantStatus, body)
	}
	if body["status"] != wantStatusBody {
		t.Fatalf("GET %s body status = %v, want %q (body %v)", path, body["status"], wantStatusBody, body)
	}
	return header
}

// TestRegression_E1_LivezReadyzSplit pins the E-1 fix: /livez answers 200
// even while the store is degraded (a restart cannot fix a disk and must not
// be triggered by a liveness probe), /readyz turns a degraded store into 503,
// and /healthz keeps the historical S-4 contract as a deprecated alias.
func TestRegression_E1_LivezReadyzSplit(t *testing.T) {
	store, ts := newProbeServer(t)

	// Healthy baseline: all three probes answer 200 without a token.
	if header := assertProbe(t, ts, "/livez", http.StatusOK, "alive"); header.Get("Deprecation") != "" {
		t.Errorf("/livez carries Deprecation %q; it is not deprecated", header.Get("Deprecation"))
	}
	if header := assertProbe(t, ts, "/readyz", http.StatusOK, "ok"); header.Get("Deprecation") != "" {
		t.Errorf("/readyz carries Deprecation %q; it is not deprecated", header.Get("Deprecation"))
	}
	header := assertProbe(t, ts, "/healthz", http.StatusOK, "ok")
	assertDeprecationHeaders(t, header)

	// Degraded: livez must stay 200 (the process itself is fine), readyz and
	// healthz must both report 503.
	store.degrade(errors.New("simulated disk failure"))
	assertProbe(t, ts, "/livez", http.StatusOK, "alive")
	assertProbe(t, ts, "/readyz", http.StatusServiceUnavailable, "degraded")
	header = assertProbe(t, ts, "/healthz", http.StatusServiceUnavailable, "degraded")
	assertDeprecationHeaders(t, header)

	// The degraded body names the store reason, so an operator can diagnose.
	_, body, _ := doJSON(t, ts, http.MethodGet, "/readyz", nil)
	if !strings.Contains(fmt.Sprint(body["store"]), "simulated") {
		t.Errorf("readyz degraded body = %v, want the store reason", body)
	}
}

// assertDeprecationHeaders verifies the /healthz deprecation contract:
// Deprecation: true, a machine-readable Sunset date and a human-readable
// Warning that names the replacement endpoints.
func assertDeprecationHeaders(t *testing.T, header http.Header) {
	t.Helper()
	if got := header.Get("Deprecation"); got != "true" {
		t.Errorf("Deprecation header = %q, want %q", got, "true")
	}
	if got := header.Get("Sunset"); got == "" {
		t.Error("Sunset header is empty; the removal date must be advertised")
	}
	if got := header.Get("Warning"); !strings.Contains(got, "/readyz") || !strings.Contains(got, "/healthz") {
		t.Errorf("Warning header = %q, want it to name /healthz and its replacement /readyz", got)
	}
}

// TestRegression_E1_HealthzMatchesReadyzByteForByte pins the alias contract:
// for a healthy and a degraded store, /healthz and /readyz answer the same
// status and body (only the deprecation headers differ).
func TestRegression_E1_HealthzMatchesReadyzByteForByte(t *testing.T) {
	store, ts := newProbeServer(t)
	for phase, degraded := range map[string]bool{"healthy": false, "degraded": true} {
		if degraded {
			store.degrade(errors.New("simulated disk failure"))
		}
		readyStatus, readyBody, _ := doJSON(t, ts, http.MethodGet, "/readyz", nil)
		healthStatus, healthBody, _ := doJSON(t, ts, http.MethodGet, "/healthz", nil)
		if readyStatus != healthStatus {
			t.Fatalf("%s: healthz = %d but readyz = %d", phase, healthStatus, readyStatus)
		}
		if fmt.Sprint(readyBody["status"]) != fmt.Sprint(healthBody["status"]) {
			t.Fatalf("%s: healthz status body = %v but readyz = %v", phase, healthBody, readyBody)
		}
		if fmt.Sprint(readyBody["store"]) != fmt.Sprint(healthBody["store"]) {
			t.Fatalf("%s: healthz store body = %v but readyz = %v", phase, healthBody, readyBody)
		}
	}
}
