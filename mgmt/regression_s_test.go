package mgmt

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRegression_S1_AdminOnlyTokenStillGuardsAPI pins the S-1 fix: configuring
// only AdminToken must never leave the instance API open, and the admin secret
// must not double as a management token.
func TestRegression_S1_AdminOnlyTokenStillGuardsAPI(t *testing.T) {
	registry, _, audit, ts := newSecServer(t, APIConfig{Auth: AuthConfig{AdminToken: testAdminToken}})
	if _, err := registry.RegisterWithID("inst-1", "desk-1"); err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}
	audit.RecordEvent(AuditPowerOn, "inst-1", "tester", "127.0.0.1", "seed")

	cases := []struct {
		name    string
		method  string
		path    string
		headers map[string]string
		want    int
	}{
		{"anonymous instances", http.MethodGet, "/api/instances", nil, http.StatusUnauthorized},
		{"anonymous audit", http.MethodGet, "/api/audit", nil, http.StatusUnauthorized},
		{"anonymous power", http.MethodPost, "/api/instances/inst-1/power", nil, http.StatusUnauthorized},
		{"admin token on audit", http.MethodGet, "/api/audit", bearer(testAdminToken), http.StatusOK},
		{"admin token on instances", http.MethodGet, "/api/instances", bearer(testAdminToken), http.StatusUnauthorized},
		{"admin token as api key on instances", http.MethodGet, "/api/instances",
			map[string]string{"X-API-Key": testAdminToken}, http.StatusUnauthorized},
		{"anonymous healthz", http.MethodGet, "/healthz", nil, http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body any
			if tc.method == http.MethodPost && tc.want == http.StatusUnauthorized {
				body = map[string]string{"action": "on", "requestId": "s1-1"}
			}
			status, payload, header := secRequest(t, ts, tc.method, tc.path, tc.headers, body)
			if status != tc.want {
				t.Fatalf("%s %s = %d, want %d (%v)", tc.method, tc.path, status, tc.want, payload)
			}
			if status == http.StatusUnauthorized {
				if payload["code"] != "unauthorized" {
					t.Errorf("code = %v, want unauthorized", payload["code"])
				}
				if got := header.Get("WWW-Authenticate"); !strings.HasPrefix(got, "Bearer") {
					t.Errorf("WWW-Authenticate = %q, want a Bearer challenge", got)
				}
			}
		})
	}

	// The posture helpers must describe the same reality.
	cfg := AuthConfig{AdminToken: testAdminToken}
	if !cfg.Enabled() {
		t.Error("AdminToken-only configuration must enable authentication")
	}
	if !cfg.AuditOnly() || cfg.APIGuarded() {
		t.Errorf("AuditOnly = %v, APIGuarded = %v, want true/false", cfg.AuditOnly(), cfg.APIGuarded())
	}
	if (AuthConfig{}).Enabled() {
		t.Error("an empty configuration is dev mode and must stay open")
	}
	if !(AuthConfig{APIToken: "x"}).APIGuarded() || (AuthConfig{APIToken: "x"}).AuditOnly() {
		t.Error("APIToken-only configuration must guard the API and not be audit-only")
	}
}

// TestRegression_S2_CompactionTruncatesCommands pins the S-2 fix: compaction
// trims the command log to the retention limit, the in-memory cache follows,
// and the next trigger is raised so a rewrite cannot fire on every append.
func TestRegression_S2_CompactionTruncatesCommands(t *testing.T) {
	const (
		maxLines = 64
		maxCmds  = 32
	)
	path := filepath.Join(t.TempDir(), "state.jsonl")
	store, err := OpenJSONLStoreWithLimits(path, maxLines, maxCmds)
	if err != nil {
		t.Fatalf("OpenJSONLStoreWithLimits failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	const total = 200
	for i := 0; i < total; i++ {
		rec := CommandRecord{
			RequestID:  fmt.Sprintf("r-%03d", i),
			InstanceID: "inst-a",
			Action:     PowerCommandOn.String(),
			Accepted:   true,
			AtMs:       int64(1000 + i),
		}
		if err := store.AppendCommand(rec); err != nil {
			t.Fatalf("AppendCommand(%d) failed: %v", i, err)
		}
		if store.Lines() > store.CompactAt() {
			t.Fatalf("line count %d exceeds the trigger %d: the log never converges",
				store.Lines(), store.CompactAt())
		}
		if store.CommandCount() > maxCmds {
			t.Fatalf("in-memory command cache grew to %d, want <= %d", store.CommandCount(), maxCmds)
		}
	}

	// Force one rewrite and check the snapshot is trimmed, not just the cache.
	if err := store.Compact(); err != nil {
		t.Fatalf("Compact failed: %v", err)
	}
	if got := store.CommandCount(); got != maxCmds {
		t.Fatalf("command cache = %d after compaction, want %d", got, maxCmds)
	}
	if got := store.Lines(); got != maxCmds {
		t.Fatalf("line count = %d after compaction, want %d", got, maxCmds)
	}
	if trigger := store.CompactAt(); trigger <= store.Lines() {
		t.Fatalf("next trigger %d is not above the compacted size %d", trigger, store.Lines())
	}

	// One more append must NOT immediately rewrite the file (that was the
	// write-amplification bug: every append rewrote everything).
	linesBefore := store.Lines()
	if err := store.AppendCommand(CommandRecord{RequestID: "after-compact", InstanceID: "inst-a",
		Action: PowerCommandOn.String(), Accepted: true}); err != nil {
		t.Fatalf("AppendCommand failed: %v", err)
	}
	if got := store.Lines(); got != linesBefore+1 {
		t.Fatalf("lines = %d after one append (was %d): compaction re-triggered immediately",
			got, linesBefore)
	}

	// The file on disk matches the trimmed snapshot and replays cleanly.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	if got := strings.Count(string(data), "\n"); got != store.Lines() {
		t.Fatalf("file has %d lines, cache says %d", got, store.Lines())
	}
	instances, commands, err := store.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll failed: %v", err)
	}
	if len(instances) != 0 || len(commands) != maxCmds+1 {
		t.Fatalf("replayed %d instance(s) / %d command(s), want 0/%d", len(instances), len(commands), maxCmds+1)
	}
	// The newest outcome survived, the oldest were trimmed.
	if commands[len(commands)-1].RequestID != "after-compact" {
		t.Errorf("newest command = %q, want after-compact", commands[len(commands)-1].RequestID)
	}
	if commands[0].RequestID == "r-000" {
		t.Error("the oldest command was not trimmed by compaction")
	}
}

// TestRegression_S4_DegradedStoreSurfacesInHealth pins the S-4 fix: when the
// store cannot be reopened after a rewrite it must report degraded, /healthz
// must answer 503, and mutating routes must stop claiming success.
func TestRegression_S4_DegradedStoreSurfacesInHealth(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.jsonl")
	store, err := OpenJSONLStore(path, 0)
	if err != nil {
		t.Fatalf("OpenJSONLStore failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	registry := NewInstanceRegistry()
	registry.SetStore(store)
	power := NewPowerManagerWithStore(registry, store, 0)
	instance, err := registry.RegisterWithID("inst-1", "desk-1")
	if err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}
	audit, err := NewAuditLog(50, "")
	if err != nil {
		t.Fatalf("NewAuditLog failed: %v", err)
	}
	defer func() { _ = audit.Close() }()
	api, err := NewAPIWithConfig(APIConfig{}, registry, power, audit)
	if err != nil {
		t.Fatalf("NewAPIWithConfig failed: %v", err)
	}
	ts := httptest.NewServer(api.Handler())
	defer ts.Close()

	// Healthy baseline.
	if status, body, _ := doJSON(t, ts, http.MethodGet, "/healthz", nil); status != http.StatusOK || body["status"] != "ok" {
		t.Fatalf("baseline healthz = %d %v", status, body)
	}
	if status, body, _ := doJSON(t, ts, http.MethodPost, "/api/instances/inst-1/power",
		map[string]string{"action": "on", "requestId": "s4-1"}); status != http.StatusOK {
		t.Fatalf("baseline power = %d %v", status, body)
	}

	// Simulate the post-compaction reopen failure (the exact state transition
	// the reopen branch performs) and assert the whole plane reacts.
	store.degrade(errors.New("simulated reopen failure"))
	if healthy, reason := store.Health(); healthy || !strings.Contains(reason, "simulated") {
		t.Fatalf("Health() = %v %q, want degraded", healthy, reason)
	}
	if degraded, reason := power.Degraded(); !degraded || reason == "" {
		t.Fatalf("PowerManager.Degraded() = %v %q, want degraded", degraded, reason)
	}

	status, body, _ := doJSON(t, ts, http.MethodGet, "/healthz", nil)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("degraded healthz = %d, want 503 (%v)", status, body)
	}
	if body["status"] != "degraded" || !strings.Contains(fmt.Sprint(body["store"]), "simulated") {
		t.Fatalf("degraded healthz body = %v", body)
	}

	status, body, _ = doJSON(t, ts, http.MethodPost, "/api/instances/inst-1/power",
		map[string]string{"action": "off", "requestId": "s4-2"})
	if status != http.StatusServiceUnavailable {
		t.Fatalf("power while degraded = %d, want 503 (%v)", status, body)
	}
	if body["code"] != "persistence_unavailable" {
		t.Errorf("code = %v, want persistence_unavailable", body["code"])
	}
	// The command must not have been applied.
	state, _ := instance.State()
	if state != StateBooting {
		t.Errorf("instance state = %s, want BOOTING (unchanged by the refused command)", state)
	}
	// Reads keep working: an operator must be able to inspect the plane.
	if status, _, _ := doJSON(t, ts, http.MethodGet, "/api/instances", nil); status != http.StatusOK {
		t.Errorf("GET /api/instances while degraded = %d, want 200", status)
	}
}
