package mgmt

// QA (independent verification) tests for the lifecycle state machine and the
// idempotent power manager. These do not overlap the engineer's suite: they
// exhaust the full state x event matrix, validate the "illegal transitions
// must not mutate the machine" contract, and stress requestId dedup from many
// goroutines at once.

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// qaExpectedTransition is the transition matrix transcribed from the design
// document (docs/ARCHITECTURE.md "Instance lifecycle"), not from state.go.
type qaExpectedTransition struct {
	to    InstanceState
	legal bool
}

// qaMatrix[event][state] = expectation.
func qaMatrix() map[StateEvent]map[InstanceState]qaExpectedTransition {
	row := func(to InstanceState, from ...InstanceState) map[InstanceState]qaExpectedTransition {
		m := make(map[InstanceState]qaExpectedTransition, len(allQaStates))
		for _, s := range allQaStates {
			m[s] = qaExpectedTransition{to: s, legal: false}
		}
		for _, s := range from {
			m[s] = qaExpectedTransition{to: to, legal: true}
		}
		return m
	}
	return map[StateEvent]map[InstanceState]qaExpectedTransition{
		EventPowerOn:           row(StateBooting, StateOff, StateBootFailed),
		EventAgentReady:        row(StateReady, StateBooting),
		EventBootTimeout:       row(StateBootFailed, StateBooting),
		EventSessionOpen:       row(StateInUse, StateReady),
		EventSessionClose:      row(StateReady, StateInUse),
		EventPowerOff:          row(StateShuttingDown, StateReady, StateInUse),
		EventShutdownConfirmed: row(StateOff, StateShuttingDown),
		EventRecycle:           row(StateOff, StateBootFailed),
	}
}

// allQaStates is the exhaustive state list.
var allQaStates = []InstanceState{
	StateOff, StateBooting, StateReady, StateInUse, StateShuttingDown, StateBootFailed,
}

// allQaEvents is the exhaustive event list.
var allQaEvents = []StateEvent{
	EventPowerOn, EventAgentReady, EventBootTimeout, EventSessionOpen,
	EventSessionClose, EventPowerOff, EventShutdownConfirmed, EventRecycle,
}

// qaPathTo returns a legal event sequence that brings a fresh machine from OFF
// to target, so the matrix can be exercised from every state.
func qaPathTo(target InstanceState) []StateEvent {
	switch target {
	case StateOff:
		return nil
	case StateBooting:
		return []StateEvent{EventPowerOn}
	case StateReady:
		return []StateEvent{EventPowerOn, EventAgentReady}
	case StateInUse:
		return []StateEvent{EventPowerOn, EventAgentReady, EventSessionOpen}
	case StateShuttingDown:
		return []StateEvent{EventPowerOn, EventAgentReady, EventPowerOff}
	case StateBootFailed:
		return []StateEvent{EventPowerOn, EventBootTimeout}
	default:
		return nil
	}
}

// TestQAExhaustiveTransitionMatrix drives every (state, event) pair and
// asserts: legal pairs land on the designed target; illegal pairs return an
// error, keep the state and keep the state-change timestamp untouched.
func TestQAExhaustiveTransitionMatrix(t *testing.T) {
	matrix := qaMatrix()
	if len(matrix) != len(allQaEvents) {
		t.Fatalf("matrix covers %d events, want %d", len(matrix), len(allQaEvents))
	}
	for _, start := range allQaStates {
		for _, ev := range allQaEvents {
			start, ev := start, ev
			t.Run(fmt.Sprintf("%s_on_%s", ev, start), func(t *testing.T) {
				m := NewStateMachine()
				for _, step := range qaPathTo(start) {
					if err := m.ApplyEvent(step); err != nil {
						t.Fatalf("setup event %s failed: %v", step, err)
					}
				}
				if got := currentState(t, m); got != start {
					t.Fatalf("setup left state %s, want %s", got, start)
				}
				// Burn a moment so a timestamp change is detectable (ms
				// resolution is enough for the API contract).
				time.Sleep(2 * time.Millisecond)
				_, before := m.State()

				var transitions int32
				m.OnStateChange(func(from, to InstanceState, _ time.Time) {
					atomic.AddInt32(&transitions, 1)
				})

				want := matrix[ev][start]
				err := m.ApplyEvent(ev)
				gotState := currentState(t, m)
				_, after := m.State()

				if want.legal {
					if err != nil {
						t.Fatalf("%s from %s: unexpected error %v", ev, start, err)
					}
					if gotState != want.to {
						t.Fatalf("%s from %s: state = %s, want %s", ev, start, gotState, want.to)
					}
					if transitions != 1 {
						t.Fatalf("%s from %s: listener fired %d times, want 1", ev, start, transitions)
					}
					if !after.After(before) {
						t.Fatalf("%s from %s: changedAt not advanced (%s -> %s)", ev, start, before, after)
					}
					return
				}
				// Illegal transition contract.
				if err == nil {
					t.Fatalf("%s from %s: expected an error, got nil", ev, start)
				}
				if gotState != start {
					t.Fatalf("%s from %s: illegal transition mutated state to %s", ev, start, gotState)
				}
				if !after.Equal(before) {
					t.Fatalf("%s from %s: illegal transition moved changedAt (%s -> %s)", ev, start, before, after)
				}
				if transitions != 0 {
					t.Fatalf("%s from %s: illegal transition notified listeners %d times", ev, start, transitions)
				}
			})
		}
	}
}

// TestQAUnknownEventsRejected asserts out-of-range event IDs are rejected
// without touching the state.
func TestQAUnknownEventsRejected(t *testing.T) {
	for _, ev := range []StateEvent{0, 9, 200, 255} {
		m := NewStateMachine()
		for _, step := range qaPathTo(StateReady) {
			if err := m.ApplyEvent(step); err != nil {
				t.Fatalf("setup failed: %v", err)
			}
		}
		before, beforeAt := m.State()
		if err := m.ApplyEvent(ev); err == nil {
			t.Fatalf("ApplyEvent(%d): expected an error for an unknown event", ev)
		}
		after, afterAt := m.State()
		if after != before || !afterAt.Equal(beforeAt) {
			t.Fatalf("ApplyEvent(%d) mutated state %s -> %s", ev, before, after)
		}
	}
}

// TestQAPowerOnConcurrentSameRequestID hammers one requestId from 100
// goroutines: the state machine must transition exactly once, every caller
// must observe the same successful outcome, and only one audit-worthy accept
// may be recorded.
func TestQAPowerOnConcurrentSameRequestID(t *testing.T) {
	reg, power, inst := newTestSetup(t)

	var transitions int32
	inst.OnStateChange(func(from, to InstanceState, _ time.Time) {
		atomic.AddInt32(&transitions, 1)
	})

	const callers = 100
	type outcome struct {
		res *PowerResult
		err error
	}
	results := make([]outcome, callers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			res, err := power.PowerOn(inst.ID, "qa-same-request")
			results[i] = outcome{res: res, err: err}
		}(i)
	}
	close(start)
	wg.Wait()

	if got := atomic.LoadInt32(&transitions); got != 1 {
		t.Fatalf("state transitioned %d times for one requestId, want 1", got)
	}
	if got := stateOf(t, inst); got != StateBooting {
		t.Fatalf("final state = %s, want BOOTING", got)
	}
	for i, out := range results {
		if out.err != nil {
			t.Fatalf("caller %d got error %v, want the shared success", i, out.err)
		}
		if out.res == nil || !out.res.Accepted {
			t.Fatalf("caller %d got %+v, want Accepted", i, out.res)
		}
		if out.res.RequestID != "qa-same-request" {
			t.Fatalf("caller %d got requestId %q", i, out.res.RequestID)
		}
	}
	if stored, ok := power.Result("qa-same-request"); !ok || !stored.Accepted {
		t.Fatalf("stored dedup record = %+v (present=%v), want accepted", stored, ok)
	}
	if got := len(power.Results()); got != 1 {
		t.Fatalf("dedup table holds %d records, want 1", got)
	}
	_ = reg
}

// TestQAPowerOnConcurrentDistinctRequestIDs races 50 different requestIds for
// the same instance: exactly one may win and no intermediate state may leak.
func TestQAPowerOnConcurrentDistinctRequestIDs(t *testing.T) {
	_, power, inst := newTestSetup(t)

	var (
		muT      sync.Mutex
		observed []string
	)
	inst.OnStateChange(func(from, to InstanceState, _ time.Time) {
		muT.Lock()
		observed = append(observed, from.String()+"->"+to.String())
		muT.Unlock()
	})

	const callers = 50
	var (
		accepted int32
		rejected int32
		wg       sync.WaitGroup
	)
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			res, err := power.PowerOn(inst.ID, fmt.Sprintf("qa-distinct-%02d", i))
			if err == nil && res != nil && res.Accepted {
				atomic.AddInt32(&accepted, 1)
				return
			}
			atomic.AddInt32(&rejected, 1)
			if res == nil {
				t.Errorf("caller %d: nil result on rejection", i)
			} else if res.Accepted {
				t.Errorf("caller %d: rejection record claims acceptance", i)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if accepted != 1 {
		t.Fatalf("%d callers were accepted, want exactly 1", accepted)
	}
	if rejected != callers-1 {
		t.Fatalf("%d callers were rejected, want %d", rejected, callers-1)
	}
	if got := stateOf(t, inst); got != StateBooting {
		t.Fatalf("final state = %s, want BOOTING", got)
	}
	muT.Lock()
	defer muT.Unlock()
	if len(observed) != 1 || observed[0] != "OFF->BOOTING" {
		t.Fatalf("observed transitions %v, want exactly [OFF->BOOTING]", observed)
	}
	if got := len(power.Results()); got != callers {
		t.Fatalf("dedup table holds %d records, want %d (one per requestId)", got, callers)
	}
}

// TestQAPowerOffRacingSessionClose documents the behaviour when a power-off
// races the session plane closing: whichever wins must leave a legal state
// and never a state outside the six defined ones.
func TestQAPowerOffRacingSessionClose(t *testing.T) {
	for round := 0; round < 20; round++ {
		_, power, inst := newTestSetup(t)
		for _, ev := range qaPathTo(StateInUse) {
			if inst.ApplyStateEvent(ev) != nil {
				t.Fatalf("setup failed")
			}
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = power.PowerOff(inst.ID, fmt.Sprintf("qa-off-%d", round))
		}()
		go func() {
			defer wg.Done()
			_ = inst.ApplyStateEvent(EventSessionClose)
		}()
		wg.Wait()
		state := stateOf(t, inst)
		switch state {
		case StateReady, StateShuttingDown:
			// READY: session close won, then power off applied (or not).
			// SHUTTING_DOWN: power off won.
		default:
			t.Fatalf("round %d: state %s after the race is not a legal post-condition", round, state)
		}
	}
}

// TestQAFailureReasonIsClearedOnRelaunch pins QA defect D-5 (fixed in round 2):
// the documented contract is "FailureReason returns the recorded cause of a
// BOOT_FAILED state, empty otherwise" (mgmt/state.go). A stale reason leaking
// into READY/IN_USE makes GET /api/instances and the console show an error
// badge on a healthy instance, so the lifecycle is asserted end to end:
// BOOT_FAILED keeps the reason, retry clears it, recovery to READY stays empty.
func TestQAFailureReasonIsClearedOnRelaunch(t *testing.T) {
	_, power, inst := newTestSetup(t)
	if _, err := power.PowerOn(inst.ID, "qa-boot-1"); err != nil {
		t.Fatalf("PowerOn failed: %v", err)
	}
	if err := power.ReportBootTimeout(inst.ID, "agent never checked in"); err != nil {
		t.Fatalf("ReportBootTimeout failed: %v", err)
	}
	// While BOOT_FAILED the reason must be readable (diagnostics + retry UX).
	if got := stateOf(t, inst); got != StateBootFailed {
		t.Fatalf("state = %s, want BOOT_FAILED", got)
	}
	if got := inst.FailureReason(); got != "agent never checked in" {
		t.Fatalf("failureReason = %q in BOOT_FAILED, want the recorded cause", got)
	}

	// Retry with a fresh requestId: BOOT_FAILED -> BOOTING must drop the reason.
	if _, err := power.PowerOn(inst.ID, "qa-boot-2"); err != nil {
		t.Fatalf("retry PowerOn failed: %v", err)
	}
	if got := inst.FailureReason(); got != "" {
		t.Fatalf("failureReason = %q in BOOTING, want empty (stale BOOT_FAILED cause leaked)", got)
	}
	if err := power.ReportAgentReady(inst.ID); err != nil {
		t.Fatalf("ReportAgentReady failed: %v", err)
	}
	if got := stateOf(t, inst); got != StateReady {
		t.Fatalf("state = %s, want READY", got)
	}
	if got := inst.FailureReason(); got != "" {
		t.Fatalf("READY instance still reports failureReason %q, want empty "+
			"(GET /api/instances would show an error badge on a healthy instance)", got)
	}
}

// TestQAFailureReasonClearedOnRecycle is the second exit out of BOOT_FAILED:
// an administrator recycling the instance must also drop the stale cause, and a
// later successful boot must report an empty reason.
func TestQAFailureReasonClearedOnRecycle(t *testing.T) {
	_, power, inst := newTestSetup(t)
	if _, err := power.PowerOn(inst.ID, "qa-recycle-1"); err != nil {
		t.Fatalf("PowerOn failed: %v", err)
	}
	if err := power.ReportBootTimeout(inst.ID, "image mount failed"); err != nil {
		t.Fatalf("ReportBootTimeout failed: %v", err)
	}
	if err := inst.ApplyStateEvent(EventRecycle); err != nil {
		t.Fatalf("Recycle failed: %v", err)
	}
	if got := stateOf(t, inst); got != StateOff {
		t.Fatalf("state = %s after recycle, want OFF", got)
	}
	if got := inst.FailureReason(); got != "" {
		t.Fatalf("failureReason = %q after recycle, want empty", got)
	}

	// A clean boot after the recycle must not resurrect the old cause.
	if _, err := power.PowerOn(inst.ID, "qa-recycle-2"); err != nil {
		t.Fatalf("PowerOn after recycle failed: %v", err)
	}
	if err := power.ReportAgentReady(inst.ID); err != nil {
		t.Fatalf("ReportAgentReady failed: %v", err)
	}
	if got := inst.FailureReason(); got != "" {
		t.Fatalf("failureReason = %q on a clean READY instance, want empty", got)
	}
}
