package mgmt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newTestStore opens a store inside a temp directory and returns it with its
// path and a close function.
func newTestStore(t *testing.T, maxLines int) (*JSONLStore, string, func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.jsonl")
	store, err := OpenJSONLStore(path, maxLines)
	if err != nil {
		t.Fatalf("OpenJSONLStore failed: %v", err)
	}
	closeFn := func() {
		if err := store.Close(); err != nil {
			t.Fatalf("store.Close failed: %v", err)
		}
	}
	return store, path, closeFn
}

// sampleInstances returns three deterministic instance records.
func sampleInstances() []InstanceRecord {
	return []InstanceRecord{
		{ID: "inst-a", Name: "desk-a", State: "READY", CreatedAtMs: 1000, StateChangedAtMs: 2000},
		{ID: "inst-b", Name: "desk-b", State: "OFF", CreatedAtMs: 1001, StateChangedAtMs: 1001},
		{ID: "inst-c", Name: "desk-c", State: "BOOT_FAILED", FailureReason: "boot timeout",
			CreatedAtMs: 1002, StateChangedAtMs: 3000},
	}
}

// sampleCommands returns five deterministic command records.
func sampleCommands() []CommandRecord {
	return []CommandRecord{
		{RequestID: "r-1", InstanceID: "inst-a", Action: PowerCommandOn.String(), Accepted: true, AtMs: 2000},
		{RequestID: "r-2", InstanceID: "inst-a", Action: PowerCommandOff.String(), Accepted: false,
			Reason: "illegal transition", AtMs: 2100},
		{RequestID: "r-3", InstanceID: "inst-b", Action: PowerCommandOn.String(), Accepted: true, AtMs: 2200},
		{RequestID: "r-4", InstanceID: "inst-c", Action: PowerCommandOn.String(), Accepted: true, AtMs: 2300},
		{RequestID: "r-5", InstanceID: "inst-c", Action: PowerCommandOff.String(), Accepted: true, AtMs: 2400},
	}
}

func TestJSONLStoreRoundTrip(t *testing.T) {
	store, path, closeStore := newTestStore(t, 0)
	for _, rec := range sampleInstances() {
		if err := store.AppendInstance(rec); err != nil {
			t.Fatalf("AppendInstance(%s) failed: %v", rec.ID, err)
		}
	}
	for _, rec := range sampleCommands() {
		if err := store.AppendCommand(rec); err != nil {
			t.Fatalf("AppendCommand(%s) failed: %v", rec.RequestID, err)
		}
	}
	closeStore()

	reopened, err := OpenJSONLStore(path, 0)
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	instances, commands, err := reopened.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll failed: %v", err)
	}
	if len(instances) != 3 {
		t.Fatalf("instances = %d, want 3", len(instances))
	}
	if len(commands) != 5 {
		t.Fatalf("commands = %d, want 5", len(commands))
	}
	want := sampleInstances()
	for i, got := range instances {
		if got != want[i] {
			t.Errorf("instance[%d] = %+v, want %+v", i, got, want[i])
		}
	}
	if got := commands[1]; got.Accepted || got.Reason == "" {
		t.Errorf("rejected command not preserved: %+v", got)
	}
	if reopened.Skipped() != 0 {
		t.Errorf("skipped = %d, want 0", reopened.Skipped())
	}
	// The file must be JSONL: one line per record.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	if lines := strings.Count(string(data), "\n"); lines != 8 {
		t.Errorf("line count = %d, want 8", lines)
	}
	if !strings.Contains(string(data), `"kind":"instance"`) || !strings.Contains(string(data), `"kind":"command"`) {
		t.Errorf("unexpected line format: %s", strings.Split(string(data), "\n")[0])
	}
}

func TestStoreToleratesCorruptedLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.jsonl")
	content := strings.Join([]string{
		`{"ts":1,"kind":"instance","data":{"id":"ok-1","state":"OFF"}}`,
		`this is not json`,
		`{"ts":2,"kind":"command","data":{"requestId":"r-1","instanceId":"ok-1","action":"POWER_ON","accepted":true}}`,
		`{"ts":3,"kind":"instance"`, // truncated line
		`{"ts":4,"kind":"unknown-kind","data":{"id":"ignored"}}`,
		`{"ts":5,"kind":"instance","data":{"id":"ok-2","state":"READY"}}`,
	}, "\n") // no trailing newline: mimics a process killed mid-write
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write store fixture: %v", err)
	}

	store, err := OpenJSONLStore(path, 0)
	if err != nil {
		t.Fatalf("OpenJSONLStore failed: %v", err)
	}
	defer func() { _ = store.Close() }()
	instances, commands, err := store.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll must not fail on corrupted lines: %v", err)
	}
	if len(instances) != 2 {
		t.Fatalf("instances = %d, want 2 (%+v)", len(instances), instances)
	}
	if len(commands) != 1 {
		t.Fatalf("commands = %d, want 1", len(commands))
	}
	if store.Skipped() < 3 {
		t.Errorf("skipped = %d, want at least 3", store.Skipped())
	}
	// Appending must work after the tail repair.
	if err := store.AppendInstance(InstanceRecord{ID: "ok-3", State: "OFF"}); err != nil {
		t.Fatalf("append after repair failed: %v", err)
	}
	instances, _, err = store.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll after append failed: %v", err)
	}
	if len(instances) != 3 {
		t.Fatalf("instances after append = %d, want 3", len(instances))
	}
}

func TestStoreCompactionCollapsesHistory(t *testing.T) {
	store, path, closeStore := newTestStore(t, 4)
	// Three instances flipping state several times: the log grows past the
	// threshold and must be rewritten as a compact snapshot.
	for round := 0; round < 5; round++ {
		for _, id := range []string{"inst-a", "inst-b", "inst-c"} {
			state := "OFF"
			if round%2 == 1 {
				state = "READY"
			}
			if err := store.AppendInstance(InstanceRecord{ID: id, Name: id, State: state}); err != nil {
				t.Fatalf("AppendInstance failed: %v", err)
			}
		}
	}
	if err := store.AppendCommand(CommandRecord{RequestID: "r-1", InstanceID: "inst-a",
		Action: PowerCommandOn.String(), Accepted: true}); err != nil {
		t.Fatalf("AppendCommand failed: %v", err)
	}
	if lines := store.Lines(); lines > 6 {
		t.Errorf("lines = %d, want a compacted snapshot", lines)
	}
	closeStore()

	reopened, err := OpenJSONLStore(path, 4)
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	instances, commands, err := reopened.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll failed: %v", err)
	}
	if len(instances) != 3 {
		t.Fatalf("instances = %d, want 3 after compaction", len(instances))
	}
	if len(commands) != 1 {
		t.Fatalf("commands = %d, want 1 after compaction", len(commands))
	}
	for _, rec := range instances {
		if rec.State != "OFF" {
			t.Errorf("%s state = %s, want the newest state OFF", rec.ID, rec.State)
		}
	}
	if reopened.Skipped() != 0 {
		t.Errorf("skipped = %d, want 0", reopened.Skipped())
	}
}

func TestDedupCapacityEviction(t *testing.T) {
	store, _, closeStore := newTestStore(t, 0)
	defer closeStore()
	registry := NewInstanceRegistry()
	power := NewPowerManagerWithStore(registry, store, 2)
	if _, err := registry.RegisterWithID("inst-a", "desk-a"); err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}
	if _, err := power.PowerOn("inst-a", "req-1"); err != nil {
		t.Fatalf("PowerOn failed: %v", err)
	}
	if err := power.ReportAgentReady("inst-a"); err != nil {
		t.Fatalf("ReportAgentReady failed: %v", err)
	}
	if _, err := power.PowerOff("inst-a", "req-2"); err != nil {
		t.Fatalf("PowerOff failed: %v", err)
	}
	if _, err := power.PowerOn("inst-a", "req-3"); err == nil {
		t.Fatal("POWER_ON from SHUTTING_DOWN must be rejected")
	}
	if _, found := power.Result("req-1"); found {
		t.Error("req-1 should have been evicted by the capacity limit")
	}
	if _, found := power.Result("req-3"); !found {
		t.Error("newest requestId must stay in the table")
	}
	if evicted := power.Evicted(); evicted != 1 {
		t.Errorf("evicted = %d, want 1", evicted)
	}
	// An evicted requestId is a new command again: it is re-evaluated against
	// the current state instead of replaying a stale answer.
	replay, err := power.PowerOn("inst-a", "req-1")
	if err == nil || replay.Replayed {
		t.Errorf("evicted requestId = (%+v, %v), want a fresh (rejected) evaluation", replay, err)
	}
}

func TestStoreCloseUnblocksAppends(t *testing.T) {
	store, _, _ := newTestStore(t, 0)
	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := store.AppendInstance(InstanceRecord{ID: "x", State: "OFF"}); err == nil {
		t.Error("append after Close must fail")
	}
	if err := store.Close(); err != nil {
		t.Errorf("second Close must be a no-op, got %v", err)
	}
}

func TestPersistenceTimestampRoundTrip(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	store, path, closeStore := newTestStore(t, 0)
	if err := store.AppendInstance(InstanceRecord{ID: "inst-a", State: "READY", StateChangedAtMs: now.UnixMilli()}); err != nil {
		t.Fatalf("AppendInstance failed: %v", err)
	}
	closeStore()
	reopened, err := OpenJSONLStore(path, 0)
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	instances, _, err := reopened.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll failed: %v", err)
	}
	if got := recordTime(instances[0].StateChangedAtMs); !got.Equal(now) {
		t.Errorf("timestamp = %s, want %s", got, now)
	}
}
