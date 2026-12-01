package mgmt

import (
	"strings"
	"testing"
	"time"
)

func currentState(t *testing.T, m *StateMachine) InstanceState {
	t.Helper()
	s, _ := m.State()
	return s
}

func TestLegalHappyPath(t *testing.T) {
	m := NewStateMachine()
	steps := []struct {
		ev   StateEvent
		want InstanceState
	}{
		{EventPowerOn, StateBooting},
		{EventAgentReady, StateReady},
		{EventSessionOpen, StateInUse},
		{EventSessionClose, StateReady},
		{EventPowerOff, StateShuttingDown},
		{EventShutdownConfirmed, StateOff},
	}
	for _, step := range steps {
		if err := m.ApplyEvent(step.ev); err != nil {
			t.Fatalf("ApplyEvent(%s) failed: %v", step.ev, err)
		}
		if got := currentState(t, m); got != step.want {
			t.Fatalf("after %s state = %s, want %s", step.ev, got, step.want)
		}
	}
}

func TestBootFailedAndRetry(t *testing.T) {
	m := NewStateMachine()
	if err := m.ApplyEvent(EventPowerOn); err != nil {
		t.Fatalf("ApplyEvent(PowerOn) failed: %v", err)
	}
	if err := m.ApplyEvent(EventBootTimeout); err != nil {
		t.Fatalf("ApplyEvent(BootTimeout) failed: %v", err)
	}
	if got := currentState(t, m); got != StateBootFailed {
		t.Fatalf("state = %s, want BOOT_FAILED", got)
	}
	m.SetFailureReason("agent not ready within 60s")
	if m.FailureReason() != "agent not ready within 60s" {
		t.Errorf("FailureReason = %q", m.FailureReason())
	}
	// Retry: POWER_ON is legal from BOOT_FAILED.
	if err := m.ApplyEvent(EventPowerOn); err != nil {
		t.Fatalf("retry ApplyEvent(PowerOn) failed: %v", err)
	}
	if got := currentState(t, m); got != StateBooting {
		t.Fatalf("retry state = %s, want BOOTING", got)
	}
	if err := m.ApplyEvent(EventAgentReady); err != nil {
		t.Fatalf("ApplyEvent(AgentReady) failed: %v", err)
	}
	if got := currentState(t, m); got != StateReady {
		t.Fatalf("state = %s, want READY", got)
	}
	// Recycle path from a fresh failure.
	m2 := NewStateMachine()
	_ = m2.ApplyEvent(EventPowerOn)
	_ = m2.ApplyEvent(EventBootTimeout)
	if err := m2.ApplyEvent(EventRecycle); err != nil {
		t.Fatalf("ApplyEvent(Recycle) failed: %v", err)
	}
	if got := currentState(t, m2); got != StateOff {
		t.Fatalf("recycled state = %s, want OFF", got)
	}
}

func TestIllegalTransitions(t *testing.T) {
	tests := []struct {
		setup []StateEvent
		ev    StateEvent
	}{
		{nil, EventAgentReady},             // OFF -> READY is illegal
		{nil, EventPowerOff},                // OFF -> SHUTTING_DOWN is illegal
		{nil, EventSessionOpen},             // OFF -> IN_USE is illegal
		{[]StateEvent{EventPowerOn}, EventPowerOn},          // BOOTING -> BOOTING illegal
		{[]StateEvent{EventPowerOn}, EventSessionOpen},      // BOOTING -> IN_USE illegal
		{[]StateEvent{EventPowerOn, EventAgentReady}, EventAgentReady}, // READY -> READY illegal
		{[]StateEvent{EventPowerOn, EventAgentReady}, EventPowerOn},   // READY -> BOOTING illegal
		{[]StateEvent{EventPowerOn, EventAgentReady, EventPowerOff}, EventPowerOff}, // SHUTTING_DOWN -> SHUTTING_DOWN illegal
	}
	for i, tc := range tests {
		m := NewStateMachine()
		for _, setup := range tc.setup {
			if err := m.ApplyEvent(setup); err != nil {
				t.Fatalf("case %d setup failed: %v", i, err)
			}
		}
		before, _ := m.State()
		err := m.ApplyEvent(tc.ev)
		if err == nil {
			t.Errorf("case %d: illegal transition %s accepted", i, tc.ev)
			continue
		}
		if !strings.Contains(err.Error(), "illegal transition") {
			t.Errorf("case %d: error %q lacks context", i, err)
		}
		after, _ := m.State()
		if after != before {
			t.Errorf("case %d: state changed on rejected transition: %s -> %s", i, before, after)
		}
	}
}

func TestStateListenerAndTimestamps(t *testing.T) {
	m := NewStateMachine()
	type record struct {
		from, to InstanceState
		at       time.Time
	}
	var log []record
	m.OnStateChange(func(from, to InstanceState, at time.Time) {
		log = append(log, record{from, to, at})
	})
	_ = m.ApplyEvent(EventPowerOn)
	_ = m.ApplyEvent(EventAgentReady)
	if len(log) != 2 {
		t.Fatalf("listener fired %d times, want 2", len(log))
	}
	if log[0].from != StateOff || log[0].to != StateBooting {
		t.Errorf("first transition = %s -> %s", log[0].from, log[0].to)
	}
	if log[1].from != StateBooting || log[1].to != StateReady {
		t.Errorf("second transition = %s -> %s", log[1].from, log[1].to)
	}
	if log[1].at.Before(log[0].at) {
		t.Errorf("change timestamps not monotonic: %v then %v", log[0].at, log[1].at)
	}
	_, at := m.State()
	if at.Before(log[1].at) {
		t.Errorf("reported change time %v older than last event %v", at, log[1].at)
	}
}

func TestPowerOffFromInUse(t *testing.T) {
	m := NewStateMachine()
	_ = m.ApplyEvent(EventPowerOn)
	_ = m.ApplyEvent(EventAgentReady)
	_ = m.ApplyEvent(EventSessionOpen)
	if err := m.ApplyEvent(EventPowerOff); err != nil {
		t.Fatalf("POWER_OFF from IN_USE should be legal (disconnect session first): %v", err)
	}
	if got := currentState(t, m); got != StateShuttingDown {
		t.Fatalf("state = %s, want SHUTTING_DOWN", got)
	}
}

// TestRegression_D5_FailureReasonClearedOnReady is the QA defect D-5
// regression: a BOOT_FAILED reason must not survive a successful retry.
func TestRegression_D5_FailureReasonClearedOnReady(t *testing.T) {
	m := NewStateMachine()
	if err := m.ApplyEvent(EventPowerOn); err != nil {
		t.Fatalf("power on failed: %v", err)
	}
	if err := m.ApplyEvent(EventBootTimeout); err != nil {
		t.Fatalf("boot timeout failed: %v", err)
	}
	m.SetFailureReason("agent heartbeat missing after 60s")
	if got := m.FailureReason(); got == "" {
		t.Fatal("failure reason was not recorded")
	}

	// Retry: the reason belongs to BOOT_FAILED only, so leaving that state
	// clears it immediately; it must certainly be gone once READY.
	if err := m.ApplyEvent(EventPowerOn); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	if got := m.FailureReason(); got != "" {
		t.Errorf("failure reason = %q after retry left BOOT_FAILED, want empty", got)
	}
	if err := m.ApplyEvent(EventAgentReady); err != nil {
		t.Fatalf("agent ready failed: %v", err)
	}
	if state := currentState(t, m); state != StateReady {
		t.Fatalf("state = %s, want READY", state)
	}
	if got := m.FailureReason(); got != "" {
		t.Errorf("failure reason = %q after reaching READY, want empty", got)
	}
}
