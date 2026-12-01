package session

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordingReporter records lifecycle events for assertions.
type recordingReporter struct {
	mu          sync.Mutex
	established []string
	ended       []string
}

func (r *recordingReporter) SessionEstablished(instanceID, sessionID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.established = append(r.established, instanceID+"|"+sessionID)
	return nil
}

func (r *recordingReporter) SessionEnded(instanceID, sessionID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ended = append(r.ended, instanceID+"|"+sessionID)
	return nil
}

func (r *recordingReporter) counts() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.established), len(r.ended)
}

// denyProvider refuses every join (instance not ready).
type denyProvider struct{}

func (denyProvider) CanAcceptSession(string) (bool, string) { return false, "BOOTING" }

// startTestServer builds a server and serves it via httptest.
func startTestServer(t *testing.T, mutate func(*Config)) (*Server, *httptest.Server) {
	t.Helper()
	cfg := Config{
		HeartbeatTimeout:       2 * time.Second,
		SweepInterval:          50 * time.Millisecond,
		TURNSSecret:            "test-secret",
		TURNTTL:                300 * time.Second,
		TURNURLs:               []string{"turn:127.0.0.1:3478"},
		MaxSessionsPerInstance: 4,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return srv, ts
}

// dialTo opens a signaling WebSocket against the test server.
func dialTo(t *testing.T, ts *httptest.Server) *wsClientConn {
	t.Helper()
	addr := strings.TrimPrefix(ts.URL, "http://")
	conn, err := dialWS(addr, "/ws")
	if err != nil {
		t.Fatalf("dialWS failed: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// sendMsg encodes and writes one signaling frame.
func sendMsg(t *testing.T, conn *wsClientConn, msgType string, payload any) {
	t.Helper()
	frame, err := encodeEnvelope(msgType, payload)
	if err != nil {
		t.Fatalf("encodeEnvelope(%s) failed: %v", msgType, err)
	}
	if err := conn.WriteMessage(frame); err != nil {
		t.Fatalf("WriteMessage(%s) failed: %v", msgType, err)
	}
}

// readMsg reads one signaling frame.
func readMsg(t *testing.T, conn *wsClientConn) (string, json.RawMessage) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline failed: %v", err)
	}
	frame, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage failed: %v", err)
	}
	msgType, payload, err := decodeEnvelope(frame)
	if err != nil {
		t.Fatalf("decodeEnvelope failed: %v", err)
	}
	return msgType, payload
}

// readUntil skips frames until want arrives, then decodes it into out (if
// non-nil).
func readUntil(t *testing.T, conn *wsClientConn, want string, out any) {
	t.Helper()
	for i := 0; i < 12; i++ {
		msgType, payload := readMsg(t, conn)
		if msgType != want {
			continue
		}
		if out != nil {
			if err := decodePayload(payload, out); err != nil {
				t.Fatalf("decode %s payload: %v", want, err)
			}
		}
		return
	}
	t.Fatalf("did not receive %q", want)
}

// registerInstance registers an instance connection.
func registerInstance(t *testing.T, conn *wsClientConn, instanceID, name string) uint64 {
	t.Helper()
	sendMsg(t, conn, MsgRegister, RegisterRequest{Role: RoleInstance, InstanceID: instanceID, DeviceName: name})
	var result RegisterResult
	readUntil(t, conn, MsgRegistered, &result)
	if result.Result != ResultOK || result.ConnSeq == 0 {
		t.Fatalf("instance registration failed: %+v", result)
	}
	return result.ConnSeq
}

// registerControl registers a control connection.
func registerControl(t *testing.T, conn *wsClientConn, name string) uint64 {
	t.Helper()
	sendMsg(t, conn, MsgRegister, RegisterRequest{Role: RoleControl, DeviceName: name})
	var result RegisterResult
	readUntil(t, conn, MsgRegistered, &result)
	if result.Result != ResultOK || result.ConnSeq == 0 {
		t.Fatalf("control registration failed: %+v", result)
	}
	return result.ConnSeq
}

// waitFor polls a condition until it holds or the deadline expires.
func waitFor(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestRegisterIssuesTURNCredentials(t *testing.T) {
	srv, ts := startTestServer(t, nil)
	conn := dialTo(t, ts)
	seq := registerInstance(t, conn, "inst-1", "agent")
	if seq == 0 {
		t.Fatal("registration did not assign a connection sequence")
	}

	var creds TURNCredentials
	readUntil(t, conn, MsgTURNCredentials, &creds)
	if !strings.HasSuffix(creds.Username, ":inst-1") {
		t.Errorf("turn username = %q, want suffix :inst-1", creds.Username)
	}
	mac := hmac.New(sha1.New, []byte("test-secret"))
	mac.Write([]byte(creds.Username))
	if want := base64.StdEncoding.EncodeToString(mac.Sum(nil)); creds.Credential != want {
		t.Errorf("turn credential = %q, want %q", creds.Credential, want)
	}
	if creds.TTLSeconds != 300 {
		t.Errorf("turn ttl = %d, want 300", creds.TTLSeconds)
	}
	if _, ok := srv.Registry().Instance("inst-1"); !ok {
		t.Error("instance not present in the registry")
	}
}

func TestHeartbeatGetsPong(t *testing.T) {
	_, ts := startTestServer(t, nil)
	conn := dialTo(t, ts)
	registerControl(t, conn, "ctrl")
	sendMsg(t, conn, MsgHeartbeat, Heartbeat{TimestampMs: time.Now().UnixMilli()})
	var pong Heartbeat
	readUntil(t, conn, MsgPong, &pong)
	if pong.TimestampMs == 0 {
		t.Error("pong carries no timestamp")
	}
}

func TestJoinUnknownInstanceRejected(t *testing.T) {
	_, ts := startTestServer(t, nil)
	control := dialTo(t, ts)
	registerControl(t, control, "ctrl")
	sendMsg(t, control, MsgJoin, JoinRequest{InstanceID: "ghost", RequestID: "r1"})
	var result JoinResult
	readUntil(t, control, MsgJoinResult, &result)
	if result.Result != ResultError || !strings.Contains(result.Message, "offline") {
		t.Errorf("join result = %+v, want error mentioning offline", result)
	}
	if result.RequestID != "r1" {
		t.Errorf("requestId echo = %q, want r1", result.RequestID)
	}
}

func TestJoinBeforeRegisterRejected(t *testing.T) {
	_, ts := startTestServer(t, nil)
	conn := dialTo(t, ts)
	sendMsg(t, conn, MsgJoin, JoinRequest{InstanceID: "inst-1"})
	var errMsg ErrorMessage
	readUntil(t, conn, MsgError, &errMsg)
	if errMsg.Code != CodeNotRegistered {
		t.Errorf("error code = %q, want %q", errMsg.Code, CodeNotRegistered)
	}
}

func TestJoinRelayAndSessionEnd(t *testing.T) {
	reporter := &recordingReporter{}
	srv, ts := startTestServer(t, func(c *Config) { c.StateReporter = reporter })

	instance := dialTo(t, ts)
	registerInstance(t, instance, "inst-1", "agent")
	control := dialTo(t, ts)
	controlSeq := registerControl(t, control, "desk-client")

	sendMsg(t, control, MsgJoin, JoinRequest{InstanceID: "inst-1", RequestID: "req-1"})
	var joined JoinResult
	readUntil(t, control, MsgJoinResult, &joined)
	if joined.Result != ResultOK || joined.SessionID == "" {
		t.Fatalf("join failed: %+v", joined)
	}

	var notice InstanceJoinNotice
	readUntil(t, instance, MsgJoin, &notice)
	if notice.SessionID != joined.SessionID || notice.ControlSeq != controlSeq {
		t.Errorf("instance notice = %+v, want session %q from seq %d", notice, joined.SessionID, controlSeq)
	}

	// offer: control -> instance
	sendMsg(t, control, MsgOffer, SDPRelay{SessionID: joined.SessionID, SDP: "v=0 offer"})
	var offer SDPRelay
	readUntil(t, instance, MsgOffer, &offer)
	if offer.SDP != "v=0 offer" {
		t.Errorf("relayed offer = %q", offer.SDP)
	}

	// answer: instance -> control
	sendMsg(t, instance, MsgAnswer, SDPRelay{SessionID: joined.SessionID, SDP: "v=0 answer"})
	var answer SDPRelay
	readUntil(t, control, MsgAnswer, &answer)
	if answer.SDP != "v=0 answer" {
		t.Errorf("relayed answer = %q", answer.SDP)
	}

	// ice: control -> instance
	sendMsg(t, control, MsgICE, ICECandidate{SessionID: joined.SessionID, Candidate: "candidate:1 1 UDP 1 1.2.3.4 5000 typ host", SDPMid: "0"})
	var candidate ICECandidate
	readUntil(t, instance, MsgICE, &candidate)
	if candidate.SDPMid != "0" || candidate.SessionID != joined.SessionID {
		t.Errorf("relayed ice = %+v", candidate)
	}

	if got := srv.Coordinator().SessionCount("inst-1"); got != 1 {
		t.Errorf("session count = %d, want 1", got)
	}

	// session end: control -> both ends notified (instance side gets it)
	sendMsg(t, control, MsgSessionEnd, SessionEnd{SessionID: joined.SessionID, Reason: "user closed"})
	var end SessionEnd
	readUntil(t, instance, MsgSessionEnd, &end)
	if end.Reason != "user closed" {
		t.Errorf("session end reason = %q", end.Reason)
	}
	waitFor(t, 2*time.Second, func() bool { return srv.Coordinator().SessionCount("inst-1") == 0 }, "session cleanup")
	established, ended := reporter.counts()
	if established != 1 || ended != 1 {
		t.Errorf("reporter counts established=%d ended=%d, want 1/1", established, ended)
	}
}
