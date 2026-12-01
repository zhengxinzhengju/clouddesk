package mgmt

import (
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// TestRestartReplayKeepsDedup is the R-3 regression: after a restart, the same
// requestId must replay its first outcome instead of driving a second
// transition or writing a second audit record.
func TestRestartReplayKeepsDedup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.jsonl")

	// --- first process -------------------------------------------------
	store1, err := OpenJSONLStore(path, 0)
	if err != nil {
		t.Fatalf("open store 1: %v", err)
	}
	registry1 := NewInstanceRegistry()
	registry1.SetStore(store1)
	power1 := NewPowerManagerWithStore(registry1, store1, 0)
	if _, err := registry1.RegisterWithID("inst-a", "desk-a"); err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}
	if _, err := power1.PowerOn("inst-a", "req-boot-1"); err != nil {
		t.Fatalf("PowerOn failed: %v", err)
	}
	if err := power1.ReportAgentReady("inst-a"); err != nil {
		t.Fatalf("ReportAgentReady failed: %v", err)
	}
	audit1, err := NewAuditLog(100, "")
	if err != nil {
		t.Fatalf("NewAuditLog failed: %v", err)
	}
	audit1.RecordEvent(AuditPowerOn, "inst-a", "tester", "127.0.0.1", "requestId=req-boot-1")
	if err := store1.Close(); err != nil {
		t.Fatalf("close store 1: %v", err)
	}
	_ = audit1.Close()

	// --- second process (restart) --------------------------------------
	store2, err := OpenJSONLStore(path, 0)
	if err != nil {
		t.Fatalf("open store 2: %v", err)
	}
	defer func() { _ = store2.Close() }()
	registry2 := NewInstanceRegistry()
	registry2.SetStore(store2)
	power2 := NewPowerManagerWithStore(registry2, store2, 0)
	audit2, err := NewAuditLog(100, "")
	if err != nil {
		t.Fatalf("NewAuditLog failed: %v", err)
	}
	defer func() { _ = audit2.Close() }()

	report, err := Recover(store2, registry2, power2)
	if err != nil {
		t.Fatalf("Recover failed: %v", err)
	}
	if report.Instances != 1 || report.Commands != 1 {
		t.Fatalf("report = %+v, want 1 instance / 1 command", report)
	}
	inst, err := registry2.Get("inst-a")
	if err != nil {
		t.Fatalf("restored instance missing: %v", err)
	}
	if state, _ := inst.State(); state != StateReady {
		t.Fatalf("restored state = %s, want READY", state)
	}

	// The dedup entry survived: replay returns the first outcome.
	replay, err := power2.PowerOn("inst-a", "req-boot-1")
	if err != nil {
		t.Fatalf("replay returned an error: %v", err)
	}
	if !replay.Replayed || !replay.Accepted {
		t.Fatalf("replay = %+v, want accepted replay", replay)
	}
	if state, _ := inst.State(); state != StateReady {
		t.Errorf("replay changed the state to %s", state)
	}

	// API level: the console retries the same requestId after the restart.
	api, err := NewAPIWithConfig(APIConfig{}, registry2, power2, audit2)
	if err != nil {
		t.Fatalf("NewAPIWithConfig failed: %v", err)
	}
	ts := httptest.NewServer(api.Handler())
	defer ts.Close()
	status, body, _ := doJSON(t, ts, "POST", "/api/instances/inst-a/power",
		map[string]string{"action": "on", "requestId": "req-boot-1"})
	if status != 200 {
		t.Fatalf("replay status = %d, want 200 (%v)", status, body)
	}
	if replayed, _ := body["idempotentReplay"].(bool); !replayed {
		t.Errorf("idempotentReplay = %v, want true", body["idempotentReplay"])
	}
	if state, _ := body["state"].(string); state != "READY" {
		t.Errorf("state = %v, want READY (no second boot)", body["state"])
	}
	if count := audit2.Query(AuditFilter{Type: AuditPowerOn}).Total; count != 0 {
		t.Errorf("audit gained %d power.on record(s) on replay, want 0", count)
	}

	// A brand new requestId on the same (already booted) instance is rejected:
	// proof that the transition was not re-applied and the state machine is real.
	if _, err := power2.PowerOn("inst-a", "req-boot-2"); err == nil {
		t.Error("a fresh POWER_ON on a READY instance must be rejected")
	}
}

// TestRecoverReMapsInterruptedStates pins the restart state policy.
func TestRecoverReMapsInterruptedStates(t *testing.T) {
	store, path, closeStore := newTestStore(t, 0)
	records := []InstanceRecord{
		{ID: "boot", Name: "booting", State: "BOOTING", StateChangedAtMs: 1000},
		{ID: "shut", Name: "shutting", State: "SHUTTING_DOWN", StateChangedAtMs: 1000},
		{ID: "used", Name: "in-use", State: "IN_USE", StateChangedAtMs: 1000},
		{ID: "off", Name: "off", State: "OFF", StateChangedAtMs: 1000},
		{ID: "ready", Name: "ready", State: "READY", StateChangedAtMs: 1000},
		{ID: "bad", Name: "bad", State: "BOOT_FAILED", FailureReason: "timeout", StateChangedAtMs: 1000},
		{ID: "bogus", Name: "bogus", State: "NOT_A_STATE", StateChangedAtMs: 1000},
	}
	for _, rec := range records {
		if err := store.AppendInstance(rec); err != nil {
			t.Fatalf("AppendInstance(%s) failed: %v", rec.ID, err)
		}
	}
	closeStore()

	reopened, err := OpenJSONLStore(path, 0)
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	registry := NewInstanceRegistry()
	power := NewPowerManagerWithStore(registry, reopened, 0)
	report, err := Recover(reopened, registry, power)
	if err != nil {
		t.Fatalf("Recover failed: %v", err)
	}
	if report.Instances != len(records) {
		t.Fatalf("instances = %d, want %d", report.Instances, len(records))
	}
	want := map[string]InstanceState{
		"boot":  StateBootFailed,
		"shut":  StateOff,
		"used":  StateReady,
		"off":   StateOff,
		"ready": StateReady,
		"bad":   StateBootFailed,
		"bogus": StateOff,
	}
	for id, wantState := range want {
		inst, err := registry.Get(id)
		if err != nil {
			t.Fatalf("instance %q missing: %v", id, err)
		}
		if state, _ := inst.State(); state != wantState {
			t.Errorf("%s state = %s, want %s", id, state, wantState)
		}
	}
	boot, _ := registry.Get("boot")
	if boot.FailureReason() == "" {
		t.Error("interrupted boot lost its recovery reason")
	}
	bad, _ := registry.Get("bad")
	if bad.FailureReason() != "timeout" {
		t.Errorf("BOOT_FAILED reason = %q, want timeout", bad.FailureReason())
	}
	if len(report.Interrupted) != 3 {
		t.Errorf("interrupted = %v, want 3 entries", report.Interrupted)
	}
}

func TestRecoverRejectsNilDependencies(t *testing.T) {
	if _, err := Recover(nil, NewInstanceRegistry(), NewPowerManager(NewInstanceRegistry())); err == nil {
		t.Error("Recover(nil store) must fail")
	}
	store, _, closeStore := newTestStore(t, 0)
	defer closeStore()
	if _, err := Recover(store, nil, NewPowerManager(NewInstanceRegistry())); err == nil {
		t.Error("Recover(nil registry) must fail")
	}
}
