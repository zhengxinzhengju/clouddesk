package session

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// handleWS upgrades an HTTP request and starts the read loop.
func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	// S-3: refuse the upgrade once too many connections sit in the
	// pre-registration state, so a flood of idle clients cannot exhaust the
	// process. The check happens before the hijack so the client gets a real
	// HTTP status instead of a silently dropped socket.
	if s.pendingCount() >= s.cfg.MaxPendingConns {
		http.Error(w, "too many pending connections", http.StatusServiceUnavailable)
		return
	}
	conn, err := upgradeWS(w, r)
	if err != nil {
		return
	}
	p := newPeer(s.seq.Add(1), conn)
	s.mu.Lock()
	s.peers[p.seq] = p
	s.mu.Unlock()
	// D-11: the write goroutine is part of the server wait group, so Shutdown
	// cannot return while frames are still being written to a closed socket.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		p.WriteLoop()
	}()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.readLoop(p)
	}()
}

// readLoop consumes frames until the connection fails.
func (s *Server) readLoop(p *peer) {
	defer func() {
		_ = p.Close("connection closed")
		s.mu.Lock()
		delete(s.peers, p.seq)
		s.mu.Unlock()
		s.registry.Unregister(p.seq, "connection closed")
	}()
	for {
		frame, err := p.conn.ReadMessage()
		if err != nil {
			return
		}
		s.registry.Touch(p.seq)
		s.handleMessage(p, frame)
	}
}

// handleMessage dispatches one signaling frame.
func (s *Server) handleMessage(p *peer, frame []byte) {
	msgType, payload, err := decodeEnvelope(frame)
	if err != nil {
		s.sendError(p, CodeInvalidMessage, err.Error())
		return
	}
	switch msgType {
	case MsgRegister:
		s.handleRegister(p, payload)
	case MsgHeartbeat:
		s.reply(p, MsgPong, Heartbeat{TimestampMs: time.Now().UnixMilli()})
	case MsgJoin:
		s.handleJoin(p, payload)
	case MsgOffer, MsgAnswer:
		s.handleSDP(p, msgType, payload)
	case MsgICE:
		s.handleICE(p, payload)
	case MsgSessionEnd:
		s.handleSessionEnd(p, payload)
	default:
		s.sendError(p, CodeInvalidMessage, "unsupported message type "+msgType)
	}
}

// handleRegister binds the connection identity and issues TURN credentials.
//
// Order (R-4): the token is checked before anything else — a rejected peer
// receives one error frame with code "unauthorized" and the connection is
// closed, so it can never observe the registry or hold a TURN credential.
func (s *Server) handleRegister(p *peer, payload []byte) {
	var req RegisterRequest
	if err := decodePayload(payload, &req); err != nil {
		s.sendError(p, CodeInvalidMessage, err.Error())
		return
	}
	if !s.registerAuthorized(req.Token) {
		_ = p.Reject(CodeUnauthorized, "invalid or missing registration token")
		return
	}
	if p.Info().Role != "" {
		s.sendError(p, CodeInvalidMessage, "connection is already registered")
		return
	}
	switch req.Role {
	case RoleInstance:
		if req.InstanceID == "" {
			s.sendError(p, CodeInvalidMessage, "instanceId is required for role instance")
			return
		}
		p.setIdentity(RoleInstance, req.InstanceID, req.DeviceName)
		if err := s.registry.RegisterInstance(req.InstanceID, req.DeviceName, p); err != nil {
			s.sendError(p, CodeInternal, err.Error())
			return
		}
	case RoleControl:
		p.setIdentity(RoleControl, "", req.DeviceName)
		if err := s.registry.RegisterControl(req.DeviceName, p); err != nil {
			s.sendError(p, CodeInternal, err.Error())
			return
		}
	default:
		s.sendError(p, CodeInvalidMessage, "role must be instance or control")
		return
	}
	s.reply(p, MsgRegistered, RegisterResult{Result: ResultOK, ConnSeq: p.seq})
	s.sendTURNCredentials(p)
}

// registerAuthorized reports whether a register message may proceed. An empty
// server token means the plane runs without registration auth (dev mode).
func (s *Server) registerAuthorized(token string) bool {
	want := s.cfg.AuthToken
	if want == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(token)), []byte(want)) == 1
}

// sendTURNCredentials issues temporary relay credentials to a peer.
func (s *Server) sendTURNCredentials(p *peer) {
	info := p.Info()
	deviceKey := info.InstanceID
	if deviceKey == "" {
		deviceKey = fmt.Sprintf("control-%d", info.Seq)
	}
	creds, err := s.turn.Issue(deviceKey)
	if err != nil {
		s.sendError(p, CodeInternal, err.Error())
		return
	}
	s.reply(p, MsgTURNCredentials, creds)
}

// handleJoin validates and establishes a control <-> instance session.
func (s *Server) handleJoin(p *peer, payload []byte) {
	if p.Info().Role != RoleControl {
		s.sendError(p, CodeNotRegistered, "join requires a control connection")
		return
	}
	var req JoinRequest
	if err := decodePayload(payload, &req); err != nil {
		s.sendError(p, CodeInvalidMessage, err.Error())
		return
	}
	res, err := s.coord.Join(p, req)
	if err != nil {
		s.sendError(p, CodeInternal, err.Error())
		return
	}
	s.reply(p, MsgJoinResult, res)
	if res.Result != ResultOK {
		return
	}
	if instanceConn, online := s.registry.Instance(req.InstanceID); online {
		notice := InstanceJoinNotice{SessionID: res.SessionID, ControlSeq: p.seq, ControlName: p.Info().DeviceName}
		s.send(instanceConn, MsgJoin, notice)
	}
}

// handleSDP relays an offer or answer.
func (s *Server) handleSDP(p *peer, msgType string, payload []byte) {
	var relay SDPRelay
	if err := decodePayload(payload, &relay); err != nil {
		s.sendError(p, CodeInvalidMessage, err.Error())
		return
	}
	if err := s.coord.RelaySDP(p, msgType, relay.SessionID, relay.SDP); err != nil {
		s.sendError(p, CodeRelayFailed, err.Error())
	}
}

// handleICE relays one ICE candidate.
func (s *Server) handleICE(p *peer, payload []byte) {
	var candidate ICECandidate
	if err := decodePayload(payload, &candidate); err != nil {
		s.sendError(p, CodeInvalidMessage, err.Error())
		return
	}
	if err := s.coord.RelayICE(p, candidate); err != nil {
		s.sendError(p, CodeRelayFailed, err.Error())
	}
}

// handleSessionEnd tears a session down.
func (s *Server) handleSessionEnd(p *peer, payload []byte) {
	var end SessionEnd
	if err := decodePayload(payload, &end); err != nil {
		s.sendError(p, CodeInvalidMessage, err.Error())
		return
	}
	// D-12: only a participant may end its own session.
	if err := s.coord.EndSession(p, end.SessionID, end.Reason); err != nil {
		s.sendError(p, CodeRelayFailed, err.Error())
	}
}

// reply encodes and sends one typed message to a peer.
func (s *Server) reply(p *peer, msgType string, payload any) {
	frame, err := encodeEnvelope(msgType, payload)
	if err != nil {
		s.sendError(p, CodeInternal, err.Error())
		return
	}
	_ = p.Send(frame)
}

// send encodes and sends one typed message to an arbitrary connection.
func (s *Server) send(conn Conn, msgType string, payload any) {
	frame, err := encodeEnvelope(msgType, payload)
	if err != nil {
		return
	}
	_ = conn.Send(frame)
}

// sendError reports a signaling error to a peer.
func (s *Server) sendError(p *peer, code, message string) {
	s.reply(p, MsgError, ErrorMessage{Code: code, Message: message})
}
