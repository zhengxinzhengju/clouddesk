// Package mgmt implements the management-plane core: the instance six-state
// lifecycle state machine (including BOOT_FAILED), the idempotent
// (requestId-dedup) power command manager and the thread-safe instance
// registry.
package mgmt

import (
	"fmt"
	"sync"
	"time"
)

// InstanceState is one state of the instance lifecycle state machine.
type InstanceState uint8

// The six instance states. OFF -> BOOTING -> READY -> IN_USE ->
// SHUTTING_DOWN -> OFF is the happy path; BOOT_FAILED covers boot timeout.
const (
	StateOff           InstanceState = iota + 1 // 关机 (initial / powered off)
	StateBooting                                // 启动中
	StateReady                                  // 可连接 (agent ready)
	StateInUse                                  // 使用中 (session established)
	StateShuttingDown                           // 关机中
	StateBootFailed                             // 启动异常
)

// String returns the canonical state name.
func (s InstanceState) String() string {
	switch s {
	case StateOff:
		return "OFF"
	case StateBooting:
		return "BOOTING"
	case StateReady:
		return "READY"
	case StateInUse:
		return "IN_USE"
	case StateShuttingDown:
		return "SHUTTING_DOWN"
	case StateBootFailed:
		return "BOOT_FAILED"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", int(s))
	}
}

// StateEvent is a lifecycle transition trigger.
type StateEvent uint8

// Lifecycle events. EventPowerOn is legal from OFF and BOOT_FAILED (retry);
// EventSessionOpen/Close are driven by the session plane; power flows go
// through PowerManager.
const (
	EventPowerOn           StateEvent = iota + 1 // 开机指令
	EventAgentReady                               // Agent 就绪上报
	EventBootTimeout                              // 超时未就绪
	EventSessionOpen                              // 会话建立
	EventSessionClose                             // 会话断开
	EventPowerOff                                 // 关机指令
	EventShutdownConfirmed                        // 关机前确认/超时兜底
	EventRecycle                                  // 管理员回收异常实例
)

// String returns the canonical event name.
func (e StateEvent) String() string {
	switch e {
	case EventPowerOn:
		return "POWER_ON"
	case EventAgentReady:
		return "AGENT_READY"
	case EventBootTimeout:
		return "BOOT_TIMEOUT"
	case EventSessionOpen:
		return "SESSION_OPEN"
	case EventSessionClose:
		return "SESSION_CLOSE"
	case EventPowerOff:
		return "POWER_OFF"
	case EventShutdownConfirmed:
		return "SHUTDOWN_CONFIRMED"
	case EventRecycle:
		return "RECYCLE"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", int(e))
	}
}

// transitionRule lists the legal source states for an event and its target.
type transitionRule struct {
	from []InstanceState
	to   InstanceState
}

// transitions is the legal-transition table; anything else is an error.
var transitions = map[StateEvent]transitionRule{
	EventPowerOn:           {from: []InstanceState{StateOff, StateBootFailed}, to: StateBooting},
	EventAgentReady:        {from: []InstanceState{StateBooting}, to: StateReady},
	EventBootTimeout:       {from: []InstanceState{StateBooting}, to: StateBootFailed},
	EventSessionOpen:       {from: []InstanceState{StateReady}, to: StateInUse},
	EventSessionClose:      {from: []InstanceState{StateInUse}, to: StateReady},
	EventPowerOff:          {from: []InstanceState{StateReady, StateInUse}, to: StateShuttingDown},
	EventShutdownConfirmed: {from: []InstanceState{StateShuttingDown}, to: StateOff},
	EventRecycle:           {from: []InstanceState{StateBootFailed}, to: StateOff},
}

// StateListener is notified on every successful transition with the state
// change timestamp. Listeners run on the ApplyEvent caller's goroutine and
// must be cheap and non-blocking; they must not call back into the same
// state machine (deadlock).
type StateListener func(from, to InstanceState, at time.Time)

// StateMachine is the per-instance lifecycle state machine. It is safe for
// concurrent use.
type StateMachine struct {
	mu            sync.Mutex
	state         InstanceState
	changedAt     time.Time
	failureReason string
	listeners     []StateListener
}

// NewStateMachine returns a machine starting at StateOff, timestamped now.
func NewStateMachine() *StateMachine {
	return &StateMachine{state: StateOff, changedAt: time.Now().UTC()}
}

// NewStateMachineAt builds a machine restored to a known state (persistence
// replay, R-3). A zero changedAt is replaced with the current time.
func NewStateMachineAt(state InstanceState, changedAt time.Time, failureReason string) *StateMachine {
	if changedAt.IsZero() {
		changedAt = time.Now().UTC()
	}
	return &StateMachine{state: state, changedAt: changedAt.UTC(), failureReason: failureReason}
}

// Restore overwrites the machine state without emitting transitions and
// without notifying listeners; it is only used by recovery, so that replaying
// a log does not append the same records back to it.
func (m *StateMachine) Restore(state InstanceState, changedAt time.Time, failureReason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state = state
	if !changedAt.IsZero() {
		m.changedAt = changedAt.UTC()
	}
	m.failureReason = failureReason
}

// State returns the current state and its last change timestamp.
func (m *StateMachine) State() (InstanceState, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state, m.changedAt
}

// FailureReason returns the recorded cause of a BOOT_FAILED state, empty
// otherwise.
func (m *StateMachine) FailureReason() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.failureReason
}

// OnStateChange registers a transition listener.
func (m *StateMachine) OnStateChange(l StateListener) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listeners = append(m.listeners, l)
}

// SetFailureReason records the boot failure cause for diagnostics and
// retry support.
func (m *StateMachine) SetFailureReason(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failureReason = reason
}

// ApplyEvent attempts a transition. Illegal transitions return a
// descriptive error and leave the state untouched; successful transitions
// update the change timestamp and notify listeners.
func (m *StateMachine) ApplyEvent(ev StateEvent) error {
	rule, ok := transitions[ev]
	if !ok {
		return fmt.Errorf("mgmt: unknown state event %d", int(ev))
	}
	m.mu.Lock()
	legal := false
	for _, src := range rule.from {
		if src == m.state {
			legal = true
			break
		}
	}
	if !legal {
		src, at := m.state, m.changedAt
		m.mu.Unlock()
		return fmt.Errorf("mgmt: illegal transition %s --%s--> %s (in state %s since %s)",
			src, ev, rule.to, src, at.Format(time.RFC3339))
	}
	from := m.state
	m.state = rule.to
	m.changedAt = time.Now().UTC()
	if rule.to != StateBootFailed {
		// The failure cause only describes the BOOT_FAILED state; leaving that
		// state (retry -> BOOTING, or recovery -> READY) must not leak a stale
		// reason into GET /api/instances or the console.
		m.failureReason = ""
	}
	listeners := append([]StateListener(nil), m.listeners...)
	at := m.changedAt
	m.mu.Unlock()
	for _, l := range listeners {
		l(from, rule.to, at)
	}
	return nil
}
