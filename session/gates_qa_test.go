package session

// Acceptance gates for the D2 hardening batch. Each test pins one defect the
// engineer fixes in D2 and is expected to be RED until that fix lands.
//
// Naming: TestQA_D<n>_... so a gate never collides with the engineer's
// TestRegression_D<n>_... tests.

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// qaRawHandshakeHead writes a hand-written upgrade request and returns the HTTP
// status code plus the raw response head, so a test can prove *what kind* of
// response came back (a real 503 vs a hijacked socket that just dropped).
func qaRawHandshakeHead(t *testing.T, addr, headers string) (int, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("raw dial %q failed: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()
	request := "GET /ws HTTP/1.1\r\nHost: clouddesk.test\r\n" + headers + "\r\n"
	if _, err := conn.Write([]byte(request)); err != nil {
		t.Fatalf("write handshake: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	reader := bufio.NewReader(conn)
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	var code int
	if _, err := fmt.Sscanf(statusLine, "HTTP/1.1 %d", &code); err != nil {
		t.Fatalf("unparsable status line %q: %v", statusLine, err)
	}
	head := statusLine
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		head += line
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	return code, head
}

// TestQA_D8_HandshakeRejectsInvalidSecWebSocketKey pins D-8: the opening
// handshake must validate Sec-WebSocket-Key as RFC 6455 §4.1 requires, i.e. a
// base64 value that decodes to exactly 16 bytes. Anything else is a malformed
// handshake and must be refused with 400 before the connection is hijacked — a
// server that echoes an accept hash for any string accepts a handshake it
// cannot distinguish from garbage, and a framing bug in a client then shows up
// as a mysterious session instead of a clean handshake error.
func TestQA_D8_HandshakeRejectsInvalidSecWebSocketKey(t *testing.T) {
	_, ts := startTestServer(t, nil)

	invalid := []struct{ name, key string }{
		{"plain ascii", "not-a-valid-key"},
		{"empty base64 payload", ""},
		{"too short after decode (10 bytes)", "dGhlIHNhbXBsZQ=="},
		{"one byte short of 16 (15 bytes)", "MTIzNDU2Nzg5MDEyMzQ1"},
		{"one byte over 16 (17 bytes)", "MTIzNDU2Nzg5MDEyMzQ1Njc="},
		{"not base64 at all", "!!!!!!!!!!!!!!!!!!!!!!!!"},
		{"16 raw bytes, not base64", "0123456789abcdef"},
	}
	for _, tc := range invalid {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			conn := qaRawDial(t, ts)
			defer func() { _ = conn.Close() }()
			got := qaRawHandshake(t, conn, fmt.Sprintf(
				"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n",
				tc.key))
			if got == http.StatusSwitchingProtocols {
				t.Fatalf("handshake completed for Sec-WebSocket-Key %q, want 400", tc.key)
			}
			if got != http.StatusBadRequest {
				t.Fatalf("Sec-WebSocket-Key %q -> status %d, want 400", tc.key, got)
			}
		})
	}

	// The RFC 6455 example key decodes to 16 bytes and must keep working, so
	// the new validation cannot be "reject everything".
	conn := qaRawDial(t, ts)
	defer func() { _ = conn.Close() }()
	if got := qaRawHandshake(t, conn,
		"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"+
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"); got != http.StatusSwitchingProtocols {
		t.Fatalf("handshake with the RFC 6455 example key = %d, want 101", got)
	}
}

// TestQA_D12_EndSessionRequiresParticipant pins D-12: session.end must only be
// honoured for a connection that actually participates in the session. Today
// any peer — even one that never registered — can tear down somebody else's
// session by quoting its sessionId, which is a cross-tenant denial of service
// on the signaling plane.
func TestQA_D12_EndSessionRequiresParticipant(t *testing.T) {
	srv, ts := startTestServer(t, nil)

	instance := dialTo(t, ts)
	registerInstance(t, instance, "inst-1", "agent")
	owner := dialTo(t, ts)
	registerControl(t, owner, "ctrl-owner")

	sendMsg(t, owner, MsgJoin, JoinRequest{InstanceID: "inst-1", RequestID: "qa-d12"})
	var joined JoinResult
	readUntil(t, owner, MsgJoinResult, &joined)
	if joined.Result != ResultOK || joined.SessionID == "" {
		t.Fatalf("join failed: %+v", joined)
	}
	readUntil(t, instance, MsgJoin, nil)
	sessionID := joined.SessionID

	// Two attackers: a registered but unrelated control client, and a peer that
	// never registered at all.
	other := dialTo(t, ts)
	registerControl(t, other, "ctrl-other")
	anonymous := dialTo(t, ts)

	for name, conn := range map[string]*wsClientConn{
		"unrelated control client": other,
		"unregistered peer":        anonymous,
	} {
		sendMsg(t, conn, MsgSessionEnd, SessionEnd{SessionID: sessionID, Reason: "hijacked"})
		// Give the server a chance to (wrongly) apply it before asserting.
		time.Sleep(120 * time.Millisecond)
		if got := srv.Coordinator().SessionCount("inst-1"); got != 1 {
			t.Fatalf("session.end from a %s destroyed the session (count %d, want 1)", name, got)
		}
		// The session must still relay traffic, i.e. it is fully alive.
		sendMsg(t, owner, MsgOffer, SDPRelay{SessionID: sessionID, SDP: "v=0 from-owner"})
		var relay SDPRelay
		readUntil(t, instance, MsgOffer, &relay)
		if relay.SDP != "v=0 from-owner" {
			t.Fatalf("relay after the hijack attempt carried %q", relay.SDP)
		}
	}

	// A legitimate participant must still be able to end it (the gate must not
	// simply disable session.end).
	sendMsg(t, owner, MsgSessionEnd, SessionEnd{SessionID: sessionID, Reason: "user closed"})
	waitFor(t, 3*time.Second, func() bool {
		return srv.Coordinator().SessionCount("inst-1") == 0
	}, "the owning control client to end its own session")
}

// TestQA_D13_DialRetriesUntilServerIsUp pins D-13: Dial must retry with a
// bounded backoff instead of failing on the first refused connection. The agent
// and the console both start before the signaling server in the packaged
// topology, so a single-shot dial turns a normal startup race into a hard
// failure.
//
// The retry window is widened through the public DialOption API so the test
// does not depend on the tuned defaults (which are deliberately short); the
// semantic under test is "a refused connection is retried until the budget is
// spent", not a particular backoff schedule.
func TestQA_D13_DialRetriesUntilServerIsUp(t *testing.T) {
	// Reserve an address and release it: every dial attempt before the server
	// binds it fails with "connection refused".
	placeholder, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve address: %v", err)
	}
	addr := placeholder.Addr().String()
	if err := placeholder.Close(); err != nil {
		t.Fatalf("release address: %v", err)
	}

	type dialResult struct {
		client *Client
		err    error
	}
	done := make(chan dialResult, 1)
	go func() {
		client, err := Dial(addr,
			WithDialAttempts(6),
			WithDialBackoff(40*time.Millisecond),
			WithDialBudget(3*time.Second),
		)
		done <- dialResult{client: client, err: err}
	}()

	// Let the first attempts fail: without a retry budget Dial gives up here.
	time.Sleep(200 * time.Millisecond)

	srv, err := NewServer(Config{Addr: addr, TURNSSecret: "test-secret"})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	var startErr error
	for attempt := 0; attempt < 20; attempt++ {
		if startErr = srv.Start(); startErr == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if startErr != nil {
		t.Skipf("harness limitation: cannot rebind %s after reserving it: %v", addr, startErr)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	select {
	case result := <-done:
		if result.err != nil {
			t.Fatalf("Dial gave up while the server was still starting: %v "+
				"(want bounded retries with backoff)", result.err)
		}
		t.Cleanup(func() { _ = result.client.Close() })
		if err := result.client.Register(RoleControl, "", "qa-backoff", ""); err != nil {
			t.Fatalf("the retried connection is not usable: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("Dial never connected although the server came up after 200ms")
	}
}

// TestQA_D13_DialStillFailsFastWhenRejected guards the other half of D-13: the
// retry budget must be bounded, so a Dial against nothing must return an error
// instead of hanging forever.
func TestQA_D13_DialStillFailsFastWhenRejected(t *testing.T) {
	placeholder, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve address: %v", err)
	}
	addr := placeholder.Addr().String()
	_ = placeholder.Close()

	start := time.Now()
	client, err := Dial(addr)
	elapsed := time.Since(start)
	if client != nil {
		_ = client.Close()
	}
	if err == nil {
		t.Fatalf("Dial connected to an address nobody is listening on")
	}
	if !strings.Contains(err.Error(), "refused") && !strings.Contains(err.Error(), "connect") {
		t.Logf("Dial error text: %v", err)
	}
	if elapsed > 30*time.Second {
		t.Fatalf("Dial spent %s before giving up; the retry budget must stay bounded", elapsed)
	}
}

// TestQA_GatePendingHandshakeRejectedBeforeHijack pins the S-3 invariant that the
// pre-authentication connection cap is enforced as a *real HTTP refusal* before
// the upgrade: the third silent connection must receive 503 and must never see
// a 101 switching-protocols response (or a Sec-WebSocket-Accept header). A
// server that hijacks first and then closes would leave the client with a
// dangling socket and no diagnosable status — that is the behaviour being
// forbidden here.
//
// The registration timeout is deliberately far beyond the test duration so the
// reaper cannot mask the cap by freeing slots mid-test.
func TestQA_GatePendingHandshakeRejectedBeforeHijack(t *testing.T) {
	srv, ts := startTestServer(t, func(cfg *Config) {
		cfg.MaxPendingConns = 2
		cfg.RegisterTimeout = 30 * time.Second
		cfg.HeartbeatTimeout = 30 * time.Second
	})
	addr := qaServerAddr(ts)
	_ = srv

	const headers = "Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"

	// Two silent, never-registering connections fill the pending quota.
	for i := 0; i < 2; i++ {
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("pending dial %d failed: %v", i, err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if _, err := conn.Write([]byte("GET /ws HTTP/1.1\r\nHost: clouddesk.test\r\n" + headers + "\r\n")); err != nil {
			t.Fatalf("pending handshake %d failed: %v", i, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatalf("pending handshake %d read failed: %v", i, err)
		}
		if !strings.Contains(line, "101") {
			t.Fatalf("pending handshake %d answered %q, want 101", i, strings.TrimSpace(line))
		}
	}

	// The third one must be refused, and the refusal must be an HTTP response —
	// not an upgraded socket that gets closed.
	code, head := qaRawHandshakeHead(t, addr, headers)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("third pre-registration handshake = %d, want 503 (head %q)", code, strings.TrimSpace(head))
	}
	if strings.Contains(head, "101") {
		t.Fatalf("the refusal also carried a 101 upgrade: %q", strings.TrimSpace(head))
	}
	if strings.Contains(strings.ToLower(head), "sec-websocket-accept") {
		t.Fatalf("the refusal still computed an accept key, so the connection was hijacked first: %q",
			strings.TrimSpace(head))
	}
	// A 503 must not advertise an upgrade either.
	if strings.Contains(strings.ToLower(head), "upgrade: websocket") {
		t.Fatalf("the refusal advertised an upgrade: %q", strings.TrimSpace(head))
	}
	// Positive proof that this is a real HTTP error response written by
	// http.Error (not a silently dropped socket): the plain-text content type
	// and the nosniff guard are what http.Error emits.
	lowered := strings.ToLower(head)
	if !strings.Contains(lowered, "content-type: text/plain") {
		t.Fatalf("the 503 did not come from an HTTP error writer (no text/plain content type): %q",
			strings.TrimSpace(head))
	}
	if !strings.Contains(lowered, "x-content-type-options: nosniff") {
		t.Fatalf("the 503 lacks http.Error's nosniff guard: %q", strings.TrimSpace(head))
	}
}
