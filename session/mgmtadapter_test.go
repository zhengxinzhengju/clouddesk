package session

import (
	"testing"

	"github.com/clouddesk/clouddesk/mgmt"
)

// fakeStates is a stub InstanceStateGetter.
type fakeStates map[string]string

// InstanceState implements InstanceStateGetter.
func (f fakeStates) InstanceState(instanceID string) (string, bool) {
	state, ok := f[instanceID]
	return state, ok
}

// fakeSessionReporter counts forwarded lifecycle events.
type fakeSessionReporter struct {
	established int
	ended       int
	lastID      string
}

// SessionEstablished implements SessionStateReporter.
func (f *fakeSessionReporter) SessionEstablished(instanceID, sessionID string) error {
	f.established++
	f.lastID = instanceID + "|" + sessionID
	return nil
}

// SessionEnded implements SessionStateReporter.
func (f *fakeSessionReporter) SessionEnded(instanceID, sessionID string) error {
	f.ended++
	f.lastID = instanceID + "|" + sessionID
	return nil
}

func TestMgmtAdapterGating(t *testing.T) {
	states := fakeStates{
		"ready":    "READY",
		"inuse":    "IN_USE",
		"booting":  "BOOTING",
		"off":      "OFF",
		"shutting": "SHUTTING_DOWN",
		"failed":   "BOOT_FAILED",
	}
	adapter, err := NewMgmtAdapter(states, &fakeSessionReporter{})
	if err != nil {
		t.Fatalf("NewMgmtAdapter failed: %v", err)
	}
	allowed := map[string]bool{
		"ready":    true,
		"inuse":    true,
		"booting":  false,
		"off":      false,
		"shutting": false,
		"failed":   false,
		"ghost":    false,
	}
	for id, want := range allowed {
		got, reason := adapter.CanAcceptSession(id)
		if got != want {
			t.Errorf("CanAcceptSession(%s) = %v (%s), want %v", id, got, reason, want)
		}
		if !want && reason == "" {
			t.Errorf("CanAcceptSession(%s) gave no rejection reason", id)
		}
	}
	if _, reason := adapter.CanAcceptSession("ghost"); reason != "instance not found" {
		t.Errorf("unknown instance reason = %q", reason)
	}
	if _, reason := adapter.CanAcceptSession("booting"); reason != "BOOTING" {
		t.Errorf("booting reason = %q, want the state name", reason)
	}
}

func TestMgmtAdapterForwardsEvents(t *testing.T) {
	reporter := &fakeSessionReporter{}
	adapter, err := NewMgmtAdapter(fakeStates{"inst-1": "READY"}, reporter)
	if err != nil {
		t.Fatalf("NewMgmtAdapter failed: %v", err)
	}
	if err := adapter.SessionEstablished("inst-1", "sess-1"); err != nil {
		t.Fatalf("SessionEstablished failed: %v", err)
	}
	if err := adapter.SessionEnded("inst-1", "sess-1"); err != nil {
		t.Fatalf("SessionEnded failed: %v", err)
	}
	if reporter.established != 1 || reporter.ended != 1 {
		t.Errorf("forwarded established=%d ended=%d, want 1/1", reporter.established, reporter.ended)
	}
	if reporter.lastID != "inst-1|sess-1" {
		t.Errorf("last forwarded id = %q", reporter.lastID)
	}
}

func TestNewMgmtAdapterValidation(t *testing.T) {
	if _, err := NewMgmtAdapter(nil, &fakeSessionReporter{}); err == nil {
		t.Error("missing state getter should be rejected")
	}
	if _, err := NewMgmtAdapter(fakeStates{}, nil); err == nil {
		t.Error("missing reporter should be rejected")
	}
}

// TestAdapterWithMgmtBridge wires the real management bridge end to end:
// gating on state, first-session transition to IN_USE, last-session return to
// READY and the corresponding audit records.
func TestAdapterWithMgmtBridge(t *testing.T) {
	registry := mgmt.NewInstanceRegistry()
	instance, err := registry.RegisterWithID("inst-1", "desk-1")
	if err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}
	audit, err := mgmt.NewAuditLog(50, "")
	if err != nil {
		t.Fatalf("NewAuditLog failed: %v", err)
	}
	defer func() { _ = audit.Close() }()
	bridge, err := mgmt.NewSessionBridge(registry, audit)
	if err != nil {
		t.Fatalf("NewSessionBridge failed: %v", err)
	}
	adapter, err := NewMgmtAdapter(bridge, bridge)
	if err != nil {
		t.Fatalf("NewMgmtAdapter failed: %v", err)
	}

	if ok, reason := adapter.CanAcceptSession("inst-1"); ok {
		t.Fatalf("OFF instance accepted a join (%s)", reason)
	}
	if err := instance.ApplyStateEvent(mgmt.EventPowerOn); err != nil {
		t.Fatalf("power on failed: %v", err)
	}
	if err := instance.ApplyStateEvent(mgmt.EventAgentReady); err != nil {
		t.Fatalf("agent ready failed: %v", err)
	}
	if ok, reason := adapter.CanAcceptSession("inst-1"); !ok {
		t.Fatalf("READY instance rejected a join: %s", reason)
	}

	if err := adapter.SessionEstablished("inst-1", "sess-1"); err != nil {
		t.Fatalf("SessionEstablished failed: %v", err)
	}
	if state, _ := instance.State(); state != mgmt.StateInUse {
		t.Errorf("state = %s, want IN_USE", state)
	}
	if got := audit.Query(mgmt.AuditFilter{Type: mgmt.AuditSessionConnect}).Total; got != 1 {
		t.Errorf("session.connect audit = %d, want 1", got)
	}
	// A second session must not toggle the state again (coordinator calls the
	// reporter only for the first session).
	if ok, _ := adapter.CanAcceptSession("inst-1"); !ok {
		t.Error("IN_USE instance must still accept sessions")
	}

	if err := adapter.SessionEnded("inst-1", "sess-1"); err != nil {
		t.Fatalf("SessionEnded failed: %v", err)
	}
	if state, _ := instance.State(); state != mgmt.StateReady {
		t.Errorf("state = %s, want READY", state)
	}
	if got := audit.Query(mgmt.AuditFilter{Type: mgmt.AuditSessionDisconnect}).Total; got != 1 {
		t.Errorf("session.disconnect audit = %d, want 1", got)
	}
}
