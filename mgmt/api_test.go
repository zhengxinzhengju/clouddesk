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

// newTestAPI wires a registry, power manager and audit log behind a test
// server.
func newTestAPI(t *testing.T, staticDir string) (*InstanceRegistry, *PowerManager, *AuditLog, *httptest.Server) {
	t.Helper()
	registry := NewInstanceRegistry()
	power := NewPowerManager(registry)
	audit, err := NewAuditLog(100, "")
	if err != nil {
		t.Fatalf("NewAuditLog failed: %v", err)
	}
	api, err := NewAPI(registry, power, audit, staticDir)
	if err != nil {
		t.Fatalf("NewAPI failed: %v", err)
	}
	ts := httptest.NewServer(api.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = audit.Close()
	})
	return registry, power, audit, ts
}

// doJSON performs one HTTP call and decodes the JSON response.
func doJSON(t *testing.T, ts *httptest.Server, method, path string, body any) (int, map[string]any, http.Header) {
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
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	payload := map[string]any{}
	data, _ := io.ReadAll(resp.Body)
	if len(data) > 0 && strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(data, &payload); err != nil {
			t.Fatalf("decode %s %s response: %v (%s)", method, path, err, data)
		}
	}
	return resp.StatusCode, payload, resp.Header
}

func TestListAndGetInstance(t *testing.T) {
	registry, _, _, ts := newTestAPI(t, "")
	first, err := registry.RegisterWithID("inst-1", "desk-1")
	if err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}
	if _, err := registry.Register("desk-2"); err != nil {
		t.Fatalf("Register failed: %v", err)
	}

	status, body, _ := doJSON(t, ts, http.MethodGet, "/api/instances", nil)
	if status != http.StatusOK {
		t.Fatalf("list status = %d", status)
	}
	if total, _ := body["total"].(float64); total != 2 {
		t.Errorf("total = %v, want 2", body["total"])
	}
	instances, _ := body["instances"].([]any)
	if len(instances) != 2 {
		t.Fatalf("instances = %d, want 2", len(instances))
	}

	status, detail, _ := doJSON(t, ts, http.MethodGet, "/api/instances/"+first.ID, nil)
	if status != http.StatusOK {
		t.Fatalf("detail status = %d", status)
	}
	if detail["state"] != "OFF" {
		t.Errorf("state = %v, want OFF", detail["state"])
	}
	if detail["name"] != "desk-1" {
		t.Errorf("name = %v", detail["name"])
	}

	status, missing, _ := doJSON(t, ts, http.MethodGet, "/api/instances/ghost", nil)
	if status != http.StatusNotFound || missing["code"] != "not_found" {
		t.Errorf("unknown instance = %d %v", status, missing)
	}
}

func TestPowerFlowAndIdempotency(t *testing.T) {
	registry, _, audit, ts := newTestAPI(t, "")
	instance, err := registry.RegisterWithID("inst-1", "desk-1")
	if err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}

	status, boot, _ := doJSON(t, ts, http.MethodPost, "/api/instances/inst-1/power", map[string]string{"action": "on", "requestId": "req-1"})
	if status != http.StatusOK || boot["accepted"] != true || boot["state"] != "BOOTING" {
		t.Fatalf("power on = %d %v", status, boot)
	}
	status, replay, _ := doJSON(t, ts, http.MethodPost, "/api/instances/inst-1/power", map[string]string{"action": "on", "requestId": "req-1"})
	if status != http.StatusOK || replay["idempotentReplay"] != true || replay["state"] != "BOOTING" {
		t.Fatalf("idempotent replay = %d %v", status, replay)
	}
	if state, _ := instance.State(); state != StateBooting {
		t.Errorf("state = %s, want BOOTING after replay", state)
	}

	status, ready, _ := doJSON(t, ts, http.MethodPost, "/api/instances/inst-1/agent-ready", map[string]string{})
	if status != http.StatusOK || ready["state"] != "READY" {
		t.Fatalf("agent-ready = %d %v", status, ready)
	}

	status, off, _ := doJSON(t, ts, http.MethodPost, "/api/instances/inst-1/power", map[string]string{"action": "off", "requestId": "req-2"})
	if status != http.StatusOK || off["state"] != "SHUTTING_DOWN" {
		t.Fatalf("power off = %d %v", status, off)
	}
	status, done, _ := doJSON(t, ts, http.MethodPost, "/api/instances/inst-1/shutdown-complete", map[string]string{})
	if status != http.StatusOK || done["state"] != "OFF" {
		t.Fatalf("shutdown-complete = %d %v", status, done)
	}

	if got := audit.Query(AuditFilter{Type: AuditPowerOn}).Total; got != 1 {
		t.Errorf("power.on audit events = %d, want 1 (replay must not duplicate)", got)
	}
	if got := audit.Query(AuditFilter{Type: AuditPowerOff}).Total; got != 1 {
		t.Errorf("power.off audit events = %d, want 1", got)
	}
}

func TestPowerValidation(t *testing.T) {
	registry, _, _, ts := newTestAPI(t, "")
	if _, err := registry.RegisterWithID("inst-1", "desk-1"); err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}
	cases := []struct {
		name string
		path string
		body any
		want int
	}{
		{"missing requestId", "/api/instances/inst-1/power", map[string]string{"action": "on"}, http.StatusBadRequest},
		{"bad action", "/api/instances/inst-1/power", map[string]string{"action": "reboot", "requestId": "r"}, http.StatusBadRequest},
		{"unknown instance", "/api/instances/ghost/power", map[string]string{"action": "on", "requestId": "r"}, http.StatusNotFound},
		{"illegal transition", "/api/instances/inst-1/power", map[string]string{"action": "off", "requestId": "r"}, http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, body, _ := doJSON(t, ts, http.MethodPost, tc.path, tc.body)
			if status != tc.want {
				t.Fatalf("status = %d, want %d (%v)", status, tc.want, body)
			}
			if body["message"] == nil && body["code"] == nil {
				t.Errorf("error body lacks code/message: %v", body)
			}
		})
	}

	// Malformed JSON body.
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/instances/inst-1/power", strings.NewReader("{"))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post malformed body: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("malformed body status = %d, want 400", resp.StatusCode)
	}
}

func TestCORSHeadersAndPreflight(t *testing.T) {
	_, _, _, ts := newTestAPI(t, "")
	// R-4: CORS is a loopback whitelist; a whitelisted browser origin gets the
	// exact origin echoed back (never "*"). See mgmt/auth_test.go for the full
	// allow/deny matrix.
	req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/instances", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Origin", "http://localhost:5173")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/instances failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "http://localhost:5173" {
		t.Errorf("allow-origin = %q, want the request origin", got)
	}
	preflight, err := http.NewRequest(http.MethodOptions, ts.URL+"/api/instances", nil)
	if err != nil {
		t.Fatalf("build preflight: %v", err)
	}
	preflight.Header.Set("Origin", "http://localhost:5173")
	resp, err = http.DefaultClient.Do(preflight)
	if err != nil {
		t.Fatalf("preflight failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("preflight status = %d, want 204", resp.StatusCode)
	}
	if got := resp.Header.Get("Access-Control-Allow-Headers"); !strings.Contains(got, "X-Actor") {
		t.Errorf("allow-headers = %q", got)
	}
}

func TestAuditFilterAndPagination(t *testing.T) {
	registry, _, audit, ts := newTestAPI(t, "")
	if _, err := registry.RegisterWithID("inst-1", "desk-1"); err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}
	audit.RecordEvent(AuditPowerOn, "inst-1", "tester", "10.0.0.1", "one")
	audit.RecordEvent(AuditPowerOff, "inst-1", "tester", "10.0.0.1", "two")
	audit.RecordEvent(AuditSessionConnect, "inst-1", "tester", "10.0.0.1", "three")
	audit.RecordEvent(AuditPowerOn, "inst-2", "tester", "10.0.0.2", "four")

	status, page, _ := doJSON(t, ts, http.MethodGet, "/api/audit?limit=2&offset=0", nil)
	if status != http.StatusOK {
		t.Fatalf("audit status = %d", status)
	}
	if total, _ := page["total"].(float64); total != 4 {
		t.Errorf("total = %v, want 4", page["total"])
	}
	events, _ := page["events"].([]any)
	if len(events) != 2 {
		t.Fatalf("page size = %d, want 2", len(events))
	}
	if events[0].(map[string]any)["detail"] != "four" {
		t.Errorf("newest first ordering broken: %v", events[0])
	}

	status, filtered, _ := doJSON(t, ts, http.MethodGet, "/api/audit?type=power.on", nil)
	if status != http.StatusOK {
		t.Fatalf("filtered audit status = %d", status)
	}
	if total, _ := filtered["total"].(float64); total != 2 {
		t.Errorf("power.on total = %v, want 2", total)
	}

	status, byInstance, _ := doJSON(t, ts, http.MethodGet, "/api/audit?instanceID=inst-2", nil)
	if status != http.StatusOK {
		t.Fatalf("instance filter status = %d", status)
	}
	if total, _ := byInstance["total"].(float64); total != 1 {
		t.Errorf("inst-2 total = %v, want 1", total)
	}

	status, _, _ = doJSON(t, ts, http.MethodGet, "/api/audit?limit=abc", nil)
	if status != http.StatusBadRequest {
		t.Errorf("bad limit status = %d, want 400", status)
	}
	status, _, _ = doJSON(t, ts, http.MethodGet, "/api/audit?type=bogus.event", nil)
	if status != http.StatusBadRequest {
		t.Errorf("bad type status = %d, want 400", status)
	}
}

func TestHealthz(t *testing.T) {
	_, _, _, ts := newTestAPI(t, "")
	status, body, _ := doJSON(t, ts, http.MethodGet, "/healthz", nil)
	if status != http.StatusOK || body["status"] != "ok" {
		t.Fatalf("healthz = %d %v", status, body)
	}
}

func TestStaticAssetsServed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>console</html>"), 0o600); err != nil {
		t.Fatalf("write index: %v", err)
	}
	_, _, _, ts := newTestAPI(t, dir)
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), "console") {
		t.Errorf("static index = %d %q", resp.StatusCode, data)
	}
}
