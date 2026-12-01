package session

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// DefaultMaxSessionsPerInstance bounds concurrent sessions of one instance.
const DefaultMaxSessionsPerInstance = 4

// StateProvider reports whether an instance may accept a new session.
// The management plane supplies the implementation (e.g. "READY or IN_USE
// with capacity left"); the session plane never imports mgmt internals.
type StateProvider interface {
	// CanAcceptSession reports whether the instance may take a new session
	// and, if not, why (e.g. "BOOTING").
	CanAcceptSession(instanceID string) (bool, string)
}

// StateReporter receives session lifecycle events so the management plane can
// drive the instance state machine (first session -> IN_USE, last session ->
// READY) without coupling the two planes.
type StateReporter interface {
	// SessionEstablished fires when the first session of an instance starts.
	SessionEstablished(instanceID, sessionID string) error
	// SessionEnded fires when the last session of an instance ends.
	SessionEnded(instanceID, sessionID string) error
}

// AllowAllProvider accepts every instance (default provider).
type AllowAllProvider struct{}

// CanAcceptSession implements StateProvider.
func (AllowAllProvider) CanAcceptSession(string) (bool, string) { return true, "" }

// NopStateReporter ignores lifecycle events (default reporter).
type NopStateReporter struct{}

// SessionEstablished implements StateReporter.
func (NopStateReporter) SessionEstablished(string, string) error { return nil }

// SessionEnded implements StateReporter.
func (NopStateReporter) SessionEnded(string, string) error { return nil }

// Session is one established control <-> instance signaling session.
type Session struct {
	ID          string
	InstanceID  string
	ControlSeq  uint64
	InstanceSeq uint64
	ControlName string
	CreatedAt   time.Time
}

// Coordinator validates joins, enforces the per-instance session limit and
// relays SDP/ICE between the two ends of a session. It is safe for
// concurrent use.
type Coordinator struct {
	mu          sync.Mutex
	registry    *DeviceRegistry
	maxSessions int
	provider    StateProvider
	reporter    StateReporter
	sessions    map[string]*Session
	byInstance  map[string]map[string]*Session
	now         func() time.Time
}

// NewCoordinator builds a coordinator. maxSessions <= 0 selects
// DefaultMaxSessionsPerInstance; nil provider/reporter select the allow-all
// and no-op defaults.
func NewCoordinator(registry *DeviceRegistry, maxSessions int, provider StateProvider, reporter StateReporter) *Coordinator {
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessionsPerInstance
	}
	if provider == nil {
		provider = AllowAllProvider{}
	}
	if reporter == nil {
		reporter = NopStateReporter{}
	}
	return &Coordinator{
		registry:    registry,
		maxSessions: maxSessions,
		provider:    provider,
		reporter:    reporter,
		sessions:    make(map[string]*Session),
		byInstance:  make(map[string]map[string]*Session),
		now:         time.Now,
	}
}

// Join validates a join request and, on success, creates the session. A
// rejected request is reported through JoinResult (Result == ResultError),
// not as an error.
func (c *Coordinator) Join(control Conn, req JoinRequest) (JoinResult, error) {
	res := JoinResult{RequestID: req.RequestID, Result: ResultError}
	if req.InstanceID == "" {
		res.Message = "instanceId is required"
		return res, nil
	}
	instanceConn, online := c.registry.Instance(req.InstanceID)
	if !online {
		res.Message = "instance is offline"
		return res, nil
	}
	if ok, why := c.provider.CanAcceptSession(req.InstanceID); !ok {
		res.Message = "instance is not ready: " + why
		return res, nil
	}
	sessionID, err := newSessionID()
	if err != nil {
		return res, err
	}
	controlInfo := control.Info()
	sess := &Session{
		ID:          sessionID,
		InstanceID:  req.InstanceID,
		ControlSeq:  control.Seq(),
		InstanceSeq: instanceConn.Seq(),
		ControlName: controlInfo.DeviceName,
		CreatedAt:   c.now().UTC(),
	}

	c.mu.Lock()
	instanceSessions := c.byInstance[req.InstanceID]
	if len(instanceSessions) >= c.maxSessions {
		c.mu.Unlock()
		res.Message = fmt.Sprintf("instance busy: %d/%d sessions in use", len(instanceSessions), c.maxSessions)
		return res, nil
	}
	c.sessions[sessionID] = sess
	if instanceSessions == nil {
		instanceSessions = make(map[string]*Session)
		c.byInstance[req.InstanceID] = instanceSessions
	}
	instanceSessions[sessionID] = sess
	first := len(instanceSessions) == 1
	c.mu.Unlock()

	if first {
		// Best effort: a reporter failure must not break the session.
		_ = c.reporter.SessionEstablished(req.InstanceID, sessionID)
	}
	res.Result = ResultOK
	res.SessionID = sessionID
	return res, nil
}

// RelaySDP forwards an offer or answer (msgType is MsgOffer or MsgAnswer) to
// the other end of the session.
func (c *Coordinator) RelaySDP(from Conn, msgType, sessionID, sdp string) error {
	if sessionID == "" {
		return fmt.Errorf("session: %s without sessionId", msgType)
	}
	target, err := c.otherEnd(from.Seq(), sessionID)
	if err != nil {
		return err
	}
	frame, err := encodeEnvelope(msgType, SDPRelay{SessionID: sessionID, SDP: sdp})
	if err != nil {
		return err
	}
	if err := target.Send(frame); err != nil {
		return fmt.Errorf("session: relay %s: %w", msgType, err)
	}
	return nil
}

// RelayICE forwards one ICE candidate to the other end of the session.
func (c *Coordinator) RelayICE(from Conn, candidate ICECandidate) error {
	if candidate.SessionID == "" {
		return fmt.Errorf("session: ice without sessionId")
	}
	target, err := c.otherEnd(from.Seq(), candidate.SessionID)
	if err != nil {
		return err
	}
	frame, err := encodeEnvelope(MsgICE, candidate)
	if err != nil {
		return err
	}
	if err := target.Send(frame); err != nil {
		return fmt.Errorf("session: relay ice: %w", err)
	}
	return nil
}

// otherEnd resolves the participant opposite to seq inside a session.
func (c *Coordinator) otherEnd(seq uint64, sessionID string) (Conn, error) {
	c.mu.Lock()
	sess, ok := c.sessions[sessionID]
	c.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("session: unknown session %q", sessionID)
	}
	switch seq {
	case sess.ControlSeq:
		conn, online := c.registry.Instance(sess.InstanceID)
		if !online {
			return nil, fmt.Errorf("session: instance %q is offline", sess.InstanceID)
		}
		return conn, nil
	case sess.InstanceSeq:
		conn, online := c.registry.ConnBySeq(sess.ControlSeq)
		if !online {
			return nil, fmt.Errorf("session: control client of session %q is offline", sessionID)
		}
		return conn, nil
	default:
		return nil, fmt.Errorf("session: connection %d is not a participant of session %q", seq, sessionID)
	}
}

// EndSession tears a session down on behalf of from and notifies the other
// end. from must be one of the two participants; a third connection that
// merely learned the session ID is rejected and the session stays alive
// (D-12). A nil from is the server itself (disconnect cleanup, peer handover)
// and is always allowed. Ending an already-gone session is a no-op so a
// duplicated session_end frame stays harmless.
func (c *Coordinator) EndSession(from Conn, sessionID, reason string) error {
	sess, ok := c.sessionByID(sessionID)
	if !ok {
		return nil // idempotent: nothing left to tear down
	}
	if from != nil && from.Seq() != sess.ControlSeq && from.Seq() != sess.InstanceSeq {
		return fmt.Errorf("session: connection %d is not a participant of session %q", from.Seq(), sessionID)
	}
	removed, targets := c.removeSession(sessionID)
	if removed == nil {
		return nil
	}
	frame, err := encodeEnvelope(MsgSessionEnd, SessionEnd{SessionID: sessionID, Reason: reason})
	if err != nil {
		return nil
	}
	for _, target := range targets {
		if from != nil && target.Seq() == from.Seq() {
			continue
		}
		_ = target.Send(frame)
	}
	return nil
}

// sessionByID returns a snapshot of one session.
func (c *Coordinator) sessionByID(sessionID string) (*Session, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sess, ok := c.sessions[sessionID]
	if !ok {
		return nil, false
	}
	cp := *sess
	return &cp, true
}

// HandleDisconnect ends every session that the connection participated in.
func (c *Coordinator) HandleDisconnect(seq uint64) {
	c.endMatching(func(s *Session) bool { return s.ControlSeq == seq || s.InstanceSeq == seq }, "peer disconnected")
}

// InstanceOffline ends every session of an instance that went offline.
func (c *Coordinator) InstanceOffline(instanceID string) {
	c.endMatching(func(s *Session) bool { return s.InstanceID == instanceID }, "instance offline")
}

// endMatching ends all sessions selected by match.
func (c *Coordinator) endMatching(match func(*Session) bool, reason string) {
	c.mu.Lock()
	var ids []string
	for id, sess := range c.sessions {
		if match(sess) {
			ids = append(ids, id)
		}
	}
	c.mu.Unlock()
	for _, id := range ids {
		_ = c.EndSession(nil, id, reason)
	}
}

// removeSession deletes one session and returns it plus the connections that
// still need to be told the session ended (best effort).
func (c *Coordinator) removeSession(sessionID string) (*Session, []Conn) {
	c.mu.Lock()
	sess, ok := c.sessions[sessionID]
	if !ok {
		c.mu.Unlock()
		return nil, nil
	}
	delete(c.sessions, sessionID)
	if instanceSessions := c.byInstance[sess.InstanceID]; instanceSessions != nil {
		delete(instanceSessions, sessionID)
		if len(instanceSessions) == 0 {
			delete(c.byInstance, sess.InstanceID)
		}
	}
	last := len(c.byInstance[sess.InstanceID]) == 0
	c.mu.Unlock()

	var targets []Conn
	if conn, online := c.registry.ConnBySeq(sess.ControlSeq); online {
		targets = append(targets, conn)
	}
	if conn, online := c.registry.Instance(sess.InstanceID); online {
		targets = append(targets, conn)
	}
	if last {
		_ = c.reporter.SessionEnded(sess.InstanceID, sessionID)
	}
	return sess, targets
}

// Sessions returns a snapshot of the active sessions.
func (c *Coordinator) Sessions() []Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Session, 0, len(c.sessions))
	for _, sess := range c.sessions {
		out = append(out, *sess)
	}
	return out
}

// SessionCount returns the number of active sessions of one instance.
func (c *Coordinator) SessionCount(instanceID string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.byInstance[instanceID])
}

// newSessionID generates a 96-bit random session identifier.
func newSessionID() (string, error) {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("session: generate session id: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}
