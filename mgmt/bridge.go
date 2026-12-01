package mgmt

import "fmt"

// SessionBridge applies session-plane lifecycle events to the management
// plane: instance state-machine transitions plus audit records. It is the
// concrete implementation behind the two small interfaces that
// session.MgmtAdapter consumes, which keeps package session free of any mgmt
// import.
type SessionBridge struct {
	registry *InstanceRegistry
	audit    *AuditLog
}

// NewSessionBridge builds the bridge; both dependencies are required.
func NewSessionBridge(registry *InstanceRegistry, audit *AuditLog) (*SessionBridge, error) {
	if registry == nil {
		return nil, fmt.Errorf("mgmt: session bridge requires a registry")
	}
	if audit == nil {
		return nil, fmt.Errorf("mgmt: session bridge requires an audit log")
	}
	return &SessionBridge{registry: registry, audit: audit}, nil
}

// InstanceState returns the lifecycle state name of an instance ("OFF",
// "BOOTING", "READY", "IN_USE", "SHUTTING_DOWN", "BOOT_FAILED") and whether
// the instance exists.
func (b *SessionBridge) InstanceState(instanceID string) (string, bool) {
	instance, err := b.registry.Get(instanceID)
	if err != nil {
		return "", false
	}
	state, _ := instance.State()
	return state.String(), true
}

// SessionEstablished moves the instance to IN_USE on its first session and
// writes a session.connect audit record. A rejected transition is returned
// but must not fail the session (the coordinator treats it as best effort).
func (b *SessionBridge) SessionEstablished(instanceID, sessionID string) error {
	instance, err := b.registry.Get(instanceID)
	if err != nil {
		return err
	}
	transitionErr := instance.ApplyStateEvent(EventSessionOpen)
	b.audit.RecordEvent(AuditSessionConnect, instanceID, "session-plane", "", "session "+sessionID)
	return transitionErr
}

// SessionEnded returns the instance to READY when its last session ends and
// writes a session.disconnect audit record.
func (b *SessionBridge) SessionEnded(instanceID, sessionID string) error {
	instance, err := b.registry.Get(instanceID)
	if err != nil {
		return err
	}
	transitionErr := instance.ApplyStateEvent(EventSessionClose)
	b.audit.RecordEvent(AuditSessionDisconnect, instanceID, "session-plane", "", "session "+sessionID)
	return transitionErr
}
