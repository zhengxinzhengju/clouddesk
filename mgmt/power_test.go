package mgmt

import (
	"sync"
	"testing"
)

// newTestSetup returns a registry with one registered instance plus its
// power manager.
func newTestSetup(t *testing.T) (*InstanceRegistry, *PowerManager, *Instance) {
	t.Helper()
	reg := NewInstanceRegistry()
	inst, err := reg.Register("desk-1")
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	return reg, NewPowerManager(reg), inst
}

func stateOf(t *testing.T, inst *Instance) InstanceState {
	t.Helper()
	s, _ := inst.State()
	return s
}

func TestPowerOnIdempotentByRequestID(t *testing.T) {
	_, pm, inst := newTestSetup(t)

	res1, err := pm.PowerOn(inst.ID, "req-1")
	if err != nil || !res1.Accepted {
		t.Fatalf("PowerOn#1 = %+v, err %v", res1, err)
	}
	if got := stateOf(t, inst); got != StateBooting {
		t.Fatalf("state = %s, want BOOTING", got)
	}

	// Replay the same requestId twice: both return the first outcome and no
	// second transition is applied (连点 3 次仅 1 次生效).
	for i := 0; i < 2; i++ {
		res, err := pm.PowerOn(inst.ID, "req-1")
		if err != nil {
			t.Fatalf("idempotent replay #%d failed: %v", i, err)
		}
		if !res.Accepted || res.At != res1.At || res.RequestID != res1.RequestID {
			t.Fatalf("replay #%d = %+v, want first result %+v", i, res, res1)
		}
	}
	if got := stateOf(t, inst); got != StateBooting {
		t.Fatalf("state after replays = %s, want BOOTING (no re-transition)", got)
	}

	// A distinct requestId while booting is rejected (illegal transition),
	// and the rejection itself is recorded for audit.
	res2, err := pm.PowerOn(inst.ID, "req-2")
	if err == nil || res2.Accepted {
		t.Fatalf("PowerOn with fresh requestId during BOOTING should be rejected: %+v", res2)
	}
	stored, ok := pm.Result("req-2")
	if !ok || stored.Accepted {
		t.Errorf("rejected outcome not recorded: %+v, ok=%v", stored, ok)
	}
}

func TestFullPowerLifecycle(t *testing.T) {
	_, pm, inst := newTestSetup(t)

	if _, err := pm.PowerOn(inst.ID, "boot-1"); err != nil {
		t.Fatalf("PowerOn failed: %v", err)
	}
	if err := pm.ReportAgentReady(inst.ID); err != nil {
		t.Fatalf("ReportAgentReady failed: %v", err)
	}
	if got := stateOf(t, inst); got != StateReady {
		t.Fatalf("state = %s, want READY", got)
	}

	// Session plane drives IN_USE <-> READY.
	if err := inst.ApplyStateEvent(EventSessionOpen); err != nil {
		t.Fatalf("session open failed: %v", err)
	}

	// PowerOff from IN_USE (session torn down first), then confirm.
	if _, err := pm.PowerOff(inst.ID, "off-1"); err != nil {
		t.Fatalf("PowerOff failed: %v", err)
	}
	if got := stateOf(t, inst); got != StateShuttingDown {
		t.Fatalf("state = %s, want SHUTTING_DOWN", got)
	}
	if err := pm.ConfirmShutdown(inst.ID); err != nil {
		t.Fatalf("ConfirmShutdown failed: %v", err)
	}
	if got := stateOf(t, inst); got != StateOff {
		t.Fatalf("state = %s, want OFF", got)
	}
}

func TestBootTimeoutReasonAndRetry(t *testing.T) {
	_, pm, inst := newTestSetup(t)

	if _, err := pm.PowerOn(inst.ID, "boot-1"); err != nil {
		t.Fatalf("PowerOn failed: %v", err)
	}
	if err := pm.ReportBootTimeout(inst.ID, "agent heartbeat lost after 60s"); err != nil {
		t.Fatalf("ReportBootTimeout failed: %v", err)
	}
	if got := stateOf(t, inst); got != StateBootFailed {
		t.Fatalf("state = %s, want BOOT_FAILED", got)
	}
	if inst.FailureReason() != "agent heartbeat lost after 60s" {
		t.Errorf("FailureReason = %q", inst.FailureReason())
	}

	// Retry with a fresh requestId is accepted from BOOT_FAILED.
	res, err := pm.PowerOn(inst.ID, "boot-2")
	if err != nil || !res.Accepted {
		t.Fatalf("retry PowerOn = %+v, err %v", res, err)
	}
	if got := stateOf(t, inst); got != StateBooting {
		t.Fatalf("state = %s, want BOOTING", got)
	}
	if err := pm.ReportAgentReady(inst.ID); err != nil {
		t.Fatalf("ReportAgentReady failed: %v", err)
	}
	if got := stateOf(t, inst); got != StateReady {
		t.Fatalf("state = %s, want READY", got)
	}
}

func TestPowerCommandValidation(t *testing.T) {
	_, pm, inst := newTestSetup(t)
	if _, err := pm.PowerOn(inst.ID, ""); err == nil {
		t.Error("empty requestId should be rejected")
	}
	if _, err := pm.PowerOn("no-such-instance", "req-x"); err == nil {
		t.Error("unknown instance should be rejected")
	}
	if _, ok := pm.Result("req-x"); !ok {
		t.Error("rejected outcome for unknown instance should still be recorded (audit)")
	}
	if _, err := pm.PowerOff(inst.ID, "off-x"); err == nil {
		t.Error("POWER_OFF from OFF should be rejected as illegal transition")
	}
}

func TestConcurrentDistinctRequests(t *testing.T) {
	reg := NewInstanceRegistry()
	inst, err := reg.Register("desk-1")
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	pm := NewPowerManager(reg)
	_, _ = pm.PowerOn(inst.ID, "boot-1")

	// Concurrent distinct requestIds against a BOOTING instance: exactly one
	// may win the transition; the rest are rejected and recorded. Replays of
	// the winning id never re-transition.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			_, _ = pm.PowerOn(inst.ID, id)
		}(string(rune('A'+i)))
	}
	wg.Wait()
	// State stays BOOTING no matter what: from BOOTING nothing succeeds.
	if got := stateOf(t, inst); got != StateBooting {
		t.Fatalf("state = %s, want BOOTING", got)
	}
}

func TestPowerResultReplayedFlag(t *testing.T) {
	_, pm, inst := newTestSetup(t)

	first, err := pm.PowerOn(inst.ID, "req-a")
	if err != nil {
		t.Fatalf("PowerOn failed: %v", err)
	}
	if first.Replayed {
		t.Error("first execution was marked as a replay")
	}
	second, err := pm.PowerOn(inst.ID, "req-a")
	if err != nil {
		t.Fatalf("replay failed: %v", err)
	}
	if !second.Replayed {
		t.Error("duplicate requestId was not marked as a replay")
	}
	// The stored record always describes the first attempt.
	if stored, ok := pm.Result("req-a"); !ok || stored.Replayed {
		t.Errorf("stored record Replayed = %v (found=%v), want false", stored.Replayed, ok)
	}

	// A rejection is recorded too; a replay of it keeps Accepted=false.
	if _, err := pm.PowerOn(inst.ID, "req-b"); err == nil {
		t.Fatal("expected the second distinct requestId to be rejected while BOOTING")
	}
	rejected, err := pm.PowerOn(inst.ID, "req-b")
	if err != nil {
		t.Fatalf("replay of a rejected command must not error, got %v", err)
	}
	if rejected.Accepted {
		t.Error("replayed rejection reported accepted=true")
	}
	if !rejected.Replayed {
		t.Error("replayed rejection missing the Replayed flag")
	}
	if rejected.Err == "" {
		t.Error("replayed rejection lost the failure reason")
	}
}
