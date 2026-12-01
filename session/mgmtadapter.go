package session

import "fmt"

// InstanceStateGetter resolves the lifecycle state of an instance without the
// session plane importing the management package.
type InstanceStateGetter interface {
	// InstanceState returns the state name ("READY", "IN_USE", "BOOTING", ...)
	// and whether the instance exists.
	InstanceState(instanceID string) (state string, found bool)
}

// SessionStateReporter applies session lifecycle effects to the management
// plane (state machine transitions plus audit records).
type SessionStateReporter interface {
	SessionEstablished(instanceID, sessionID string) error
	SessionEnded(instanceID, sessionID string) error
}

// MgmtAdapter bridges the session plane to the management plane: it gates
// joins on instance state (StateProvider) and forwards session lifecycle
// events (StateReporter). Construction depends only on the two small
// interfaces above, so it is unit-testable with fakes and keeps session free
// of any mgmt import.
type MgmtAdapter struct {
	states   InstanceStateGetter
	reporter SessionStateReporter
}

// NewMgmtAdapter builds the adapter; both dependencies are required.
func NewMgmtAdapter(states InstanceStateGetter, reporter SessionStateReporter) (*MgmtAdapter, error) {
	if states == nil {
		return nil, fmt.Errorf("session: mgmt adapter requires an instance state getter")
	}
	if reporter == nil {
		return nil, fmt.Errorf("session: mgmt adapter requires a session state reporter")
	}
	return &MgmtAdapter{states: states, reporter: reporter}, nil
}

// CanAcceptSession implements StateProvider: only READY and IN_USE instances
// accept sessions (the multi-session capacity of an IN_USE instance is
// governed by the coordinator's per-instance limit).
func (a *MgmtAdapter) CanAcceptSession(instanceID string) (bool, string) {
	state, found := a.states.InstanceState(instanceID)
	if !found {
		return false, "instance not found"
	}
	switch state {
	case "READY", "IN_USE":
		return true, ""
	default:
		return false, state
	}
}

// SessionEstablished implements StateReporter.
func (a *MgmtAdapter) SessionEstablished(instanceID, sessionID string) error {
	return a.reporter.SessionEstablished(instanceID, sessionID)
}

// SessionEnded implements StateReporter.
func (a *MgmtAdapter) SessionEnded(instanceID, sessionID string) error {
	return a.reporter.SessionEnded(instanceID, sessionID)
}
