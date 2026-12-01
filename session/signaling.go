package session

import (
	"encoding/json"
	"fmt"
)

// Role identifies a signaling participant.
type Role string

// Signaling roles.
const (
	RoleInstance Role = "instance" // instance agent (controlled side)
	RoleControl  Role = "control"  // desktop / web control client
)

// Signaling message type names (the JSON envelope "type" field). They are
// distinct from the binary capability-extension messages in package proto:
// the signaling plane carries WSS JSON while the media plane carries binary
// frames over the data channel.
const (
	MsgRegister        = "register"
	MsgRegistered      = "registered"
	MsgHeartbeat       = "heartbeat"
	MsgPong            = "pong"
	MsgJoin            = "join"
	MsgJoinResult      = "join_result"
	MsgOffer           = "offer"
	MsgAnswer          = "answer"
	MsgICE             = "ice"
	MsgTURNCredentials = "turn_credentials"
	MsgSessionEnd      = "session_end"
	MsgError           = "error"
)

// Result values carried by registered / join_result payloads.
const (
	ResultOK    = "ok"
	ResultError = "error"
)

// Error codes carried by ErrorMessage.
const (
	CodeInvalidMessage  = "invalid_message"
	CodeNotRegistered   = "not_registered"
	CodeInstanceOffline = "instance_offline"
	CodeInstanceBusy    = "instance_busy"
	CodeRelayFailed     = "relay_failed"
	CodeUnauthorized    = "unauthorized"
	CodeInternal        = "internal"
)

// Envelope is the JSON frame exchanged over the signaling WebSocket.
type Envelope struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data,omitempty"`
}

// RegisterRequest registers a connection as an instance or a control client.
// Token carries the shared registration secret when the server requires one
// (Config.AuthToken); it is ignored when the server runs without auth.
type RegisterRequest struct {
	Role       Role   `json:"role"`
	InstanceID string `json:"instanceId,omitempty"`
	DeviceName string `json:"deviceName,omitempty"`
	Token      string `json:"token,omitempty"`
}

// RegisterResult acknowledges registration and assigns a connection sequence.
type RegisterResult struct {
	Result  string `json:"result"`
	ConnSeq uint64 `json:"connSeq"`
	Message string `json:"message,omitempty"`
}

// Heartbeat is a keepalive frame; the server answers with MsgPong.
type Heartbeat struct {
	TimestampMs int64 `json:"timestampMs,omitempty"`
}

// JoinRequest asks the server for a signaling session with an instance.
type JoinRequest struct {
	InstanceID string `json:"instanceId"`
	RequestID  string `json:"requestId,omitempty"`
}

// JoinResult answers a JoinRequest. On success SessionID identifies the
// session used by offer/answer/ice/session_end.
type JoinResult struct {
	Result    string `json:"result"`
	RequestID string `json:"requestId,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
	Message   string `json:"message,omitempty"`
}

// InstanceJoinNotice is sent to the instance when a control client joined.
type InstanceJoinNotice struct {
	SessionID   string `json:"sessionId"`
	ControlSeq  uint64 `json:"controlSeq"`
	ControlName string `json:"controlName,omitempty"`
}

// SDPRelay carries an offer or answer payload for a session.
type SDPRelay struct {
	SessionID string `json:"sessionId"`
	SDP       string `json:"sdp"`
}

// ICECandidate relays one ICE candidate for a session.
type ICECandidate struct {
	SessionID string `json:"sessionId"`
	Candidate string `json:"candidate"`
	SDPMid    string `json:"sdpMid,omitempty"`
}

// SessionEnd notifies a participant that a session finished.
type SessionEnd struct {
	SessionID string `json:"sessionId"`
	Reason    string `json:"reason,omitempty"`
}

// ErrorMessage reports a signaling error.
type ErrorMessage struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// encodeEnvelope marshals a typed payload into an Envelope frame.
func encodeEnvelope(msgType string, payload any) ([]byte, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("session: marshal %s payload: %w", msgType, err)
	}
	frame, err := json.Marshal(Envelope{Type: msgType, Data: data})
	if err != nil {
		return nil, fmt.Errorf("session: marshal %s envelope: %w", msgType, err)
	}
	return frame, nil
}

// decodeEnvelope splits a frame into its type and raw payload.
func decodeEnvelope(frame []byte) (string, json.RawMessage, error) {
	var env Envelope
	if err := json.Unmarshal(frame, &env); err != nil {
		return "", nil, fmt.Errorf("session: decode envelope: %w", err)
	}
	if env.Type == "" {
		return "", nil, fmt.Errorf("session: envelope type is empty")
	}
	return env.Type, env.Data, nil
}

// decodePayload unmarshals an envelope payload into v.
func decodePayload(data json.RawMessage, v any) error {
	if len(data) == 0 {
		return fmt.Errorf("session: missing payload")
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("session: decode payload: %w", err)
	}
	return nil
}
