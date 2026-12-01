package session

// QA robustness tests for the hand-rolled RFC 6455 layer and the coordinator.
// The engineer's suite exercises the happy path (register/heartbeat/join); this
// file attacks the transport (bad handshakes, oversized frames, unmasked
// client frames, illegal opcodes), the heartbeat sweeper (silent peers) and the
// coordinator's concurrency invariants.

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// qaServerAddr strips the scheme from an httptest URL.
func qaServerAddr(ts *httptest.Server) string {
	return strings.TrimPrefix(ts.URL, "http://")
}

// qaDialWS dials the signaling endpoint with a bounded retry.
//
// Why: the tests bind 127.0.0.1:0, so the server port sits inside the Windows
// dynamic-port range. Windows may hand the *client* socket that same local
// port, and connect() then fails with WSAEADDRINUSE ("Only one usage of each
// socket address ... is normally permitted"). That is a loopback artifact of
// the test harness, not a server failure, so a short retry is the correct
// treatment; it is not applied to product code.
func qaDialWS(t *testing.T, addr, path string) *wsClientConn {
	t.Helper()
	var lastErr error
	for attempt := 0; attempt < 20; attempt++ {
		conn, err := dialWS(addr, path)
		if err == nil {
			t.Cleanup(func() { _ = conn.Close() })
			return conn
		}
		lastErr = err
		time.Sleep(time.Duration(5+attempt*5) * time.Millisecond)
	}
	t.Fatalf("dialWS(%q) failed after retries: %v", addr, lastErr)
	return nil
}

// qaDialTo dials an httptest server with the same retry behaviour.
func qaDialTo(t *testing.T, ts *httptest.Server) *wsClientConn {
	t.Helper()
	return qaDialWS(t, qaServerAddr(ts), "/ws")
}

// qaRawDial opens a plain TCP connection to the test server.
func qaRawDial(t *testing.T, ts *httptest.Server) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", qaServerAddr(ts), 3*time.Second)
	if err != nil {
		t.Fatalf("raw dial failed: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// qaRawHandshake writes a hand-written upgrade request and returns the HTTP
// status code the server answered with.
func qaRawHandshake(t *testing.T, conn net.Conn, headers string) int {
	t.Helper()
	request := "GET /ws HTTP/1.1\r\nHost: clouddesk.test\r\n" + headers + "\r\n"
	if _, err := conn.Write([]byte(request)); err != nil {
		t.Fatalf("write handshake: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	var code int
	if _, err := fmt.Sscanf(line, "HTTP/1.1 %d", &code); err != nil {
		t.Fatalf("unparsable status line %q: %v", line, err)
	}
	return code
}

// TestQAHandshakeRejectsMalformedRequests covers the upgrade preconditions.
func TestQAHandshakeRejectsMalformedRequests(t *testing.T) {
	_, ts := startTestServer(t, nil)

	cases := []struct {
		name    string
		headers string
		want    int
	}{
		{
			name:    "no upgrade header",
			headers: "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n",
			want:    http.StatusBadRequest,
		},
		{
			name:    "upgrade without connection token",
			headers: "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n",
			want:    http.StatusBadRequest,
		},
		{
			name:    "wrong websocket version",
			headers: "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 12\r\n",
			want:    http.StatusUpgradeRequired,
		},
		{
			name:    "missing key",
			headers: "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n",
			want:    http.StatusBadRequest,
		},
		{
			name:    "plain GET on /ws",
			headers: "Accept: text/html\r\n",
			want:    http.StatusBadRequest,
		},
	}
	for _, tc := range cases {
		conn := qaRawDial(t, ts)
		if got := qaRawHandshake(t, conn, tc.headers); got != tc.want {
			t.Fatalf("%s: status = %d, want %d", tc.name, got, tc.want)
		}
		_ = conn.Close()
	}

	// A syntactically invalid Sec-WebSocket-Key is now a hard gate: RFC 6455
	// requires the key to decode to exactly 16 random bytes. See
	// TestQA_D8_HandshakeRejectsInvalidSecWebSocketKey in gates_qa_test.go.
}

// TestQAOversizedFrameIsRejected proves the 8 MiB frame cap is enforced from
// the length header alone (no 8 MiB allocation, no hang).
func TestQAOversizedFrameIsRejected(t *testing.T) {
	srv, ts := startTestServer(t, nil)
	conn := qaDialTo(t, ts)

	header := make([]byte, 10)
	header[0] = 0x81 // FIN + text
	header[1] = 0x80 | 127
	binary.BigEndian.PutUint64(header[2:], uint64(wsMaxFrameSize)+1)
	if _, err := conn.conn.Write(header); err != nil {
		t.Fatalf("write oversized header: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.ReadMessage(); err == nil {
		t.Fatalf("server accepted a frame larger than the %d byte cap", wsMaxFrameSize)
	}
	waitFor(t, 3*time.Second, func() bool {
		instances, controls := srv.Registry().Counts()
		return instances == 0 && controls == 0
	}, "registry cleanup after the oversized frame")
}

// TestQAUnmaskedClientFrameIsRejected covers the client-to-server masking rule.
func TestQAUnmaskedClientFrameIsRejected(t *testing.T) {
	srv, ts := startTestServer(t, nil)
	conn := qaDialTo(t, ts)

	frame := []byte{0x81, 0x02, 'h', 'i'} // FIN+text, length 2, mask bit clear
	if _, err := conn.conn.Write(frame); err != nil {
		t.Fatalf("write unmasked frame: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.ReadMessage(); err == nil {
		t.Fatalf("server accepted an unmasked client frame")
	}
	waitFor(t, 3*time.Second, func() bool {
		instances, controls := srv.Registry().Counts()
		return instances == 0 && controls == 0
	}, "registry cleanup after the unmasked frame")
}

// TestQAIllegalOpcodesAreRejected walks the opcodes the server must refuse:
// continuation frames (fragmentation unsupported) and reserved values.
func TestQAIllegalOpcodesAreRejected(t *testing.T) {
	for _, opcode := range []byte{0x0, 0x3, 0xB, 0xF} {
		opcode := opcode
		t.Run(fmt.Sprintf("opcode_0x%x", opcode), func(t *testing.T) {
			_, ts := startTestServer(t, nil)
			conn := qaDialTo(t, ts)
			if err := writeWSFrame(conn.conn, opcode, []byte("x"), true); err != nil {
				t.Fatalf("write frame: %v", err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := conn.ReadMessage(); err == nil {
				t.Fatalf("server accepted opcode 0x%x", opcode)
			}
		})
	}
}

// TestQAFragmentedFrameIsRejected proves FIN=0 is refused (the documented
// "fragmentation is not supported" limitation).
func TestQAFragmentedFrameIsRejected(t *testing.T) {
	_, ts := startTestServer(t, nil)
	conn := qaDialTo(t, ts)
	// FIN clear + text opcode, masked, 1 byte payload.
	raw := []byte{0x01, 0x81, 0xDE, 0xAD, 0xBE, 0xEF, 0x00}
	if _, err := conn.conn.Write(raw); err != nil {
		t.Fatalf("write fragmented frame: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.ReadMessage(); err == nil {
		t.Fatalf("server accepted a fragmented (FIN=0) frame")
	}
}

// TestQASilentPeersAreSwept closes the loop on "connected then vanished":
// a peer that never sends a heartbeat must be dropped by the sweeper, its
// sessions ended and its registry slot released — without leaking goroutines.
func TestQASilentPeersAreSwept(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()
	// A real Start() is required: the sweeper is started by Start, not by
	// Handler() (see the QA report finding about handler-only embedding).
	srv, err := NewServer(Config{
		Addr:             "127.0.0.1:0",
		HeartbeatTimeout: 250 * time.Millisecond,
		SweepInterval:    50 * time.Millisecond,
		TURNSSecret:      "qa-secret",
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	dial := func() *wsClientConn {
		return qaDialWS(t, srv.Addr(), "/ws")
	}

	instanceConn := dial()
	registerInstance(t, instanceConn, "inst-silent", "agent")

	control := dial()
	registerControl(t, control, "picker")
	sendMsg(t, control, MsgJoin, JoinRequest{InstanceID: "inst-silent", RequestID: "j1"})
	var joined JoinResult
	readUntil(t, control, MsgJoinResult, &joined)
	if joined.Result != ResultOK {
		t.Fatalf("join failed: %+v", joined)
	}
	if got := srv.Coordinator().SessionCount("inst-silent"); got != 1 {
		t.Fatalf("session count = %d after join, want 1", got)
	}

	// The instance now goes silent (TCP stays open, no heartbeat, no frames).
	// The control client keeps heartbeating so only the instance ages out.
	stopHeartbeat := make(chan struct{})
	go func() {
		ticker := time.NewTicker(40 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopHeartbeat:
				return
			case <-ticker.C:
				if err := control.WriteMessage(mustEnvelope(t, MsgHeartbeat, Heartbeat{})); err != nil {
					return
				}
			}
		}
	}()

	waitFor(t, 5*time.Second, func() bool {
		_, online := srv.Registry().Instance("inst-silent")
		return !online
	}, "the silent instance to be swept while the control stays online")

	waitFor(t, 3*time.Second, func() bool {
		return srv.Coordinator().SessionCount("inst-silent") == 0
	}, "the session of the swept instance to be torn down")

	// Tear the remaining control peer down and prove the server goroutines
	// drain (a leaked read/write loop would keep the count above the baseline).
	close(stopHeartbeat)
	_ = control.Close()
	_ = instanceConn.Close()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool {
		return runtime.NumGoroutine() <= baseGoroutines+3
	}, fmt.Sprintf("goroutines to drain (base %d, now %d)", baseGoroutines, runtime.NumGoroutine()))
}

// mustEnvelope encodes a signaling frame or fails the test.
func mustEnvelope(t *testing.T, msgType string, payload any) []byte {
	t.Helper()
	frame, err := encodeEnvelope(msgType, payload)
	if err != nil {
		t.Fatalf("encodeEnvelope(%s) failed: %v", msgType, err)
	}
	return frame
}

// TestQAJoinLimitRejectsFifthAndReleases covers the per-instance cap over the
// real transport: the 5th of 5 concurrent joins is refused and every slot is
// released afterwards.
func TestQAJoinLimitRejectsFifthAndReleases(t *testing.T) {
	srv, ts := startTestServer(t, func(cfg *Config) {
		cfg.MaxSessionsPerInstance = 4
	})

	instanceConn := qaDialTo(t, ts)
	registerInstance(t, instanceConn, "inst-busy", "agent")

	const clients = 5
	controls := make([]*wsClientConn, clients)
	for i := range controls {
		controls[i] = qaDialTo(t, ts)
		registerControl(t, controls[i], fmt.Sprintf("picker-%d", i))
	}

	var (
		mu      sync.Mutex
		okCount int
		busy    int
		granted []qaGrantedSession
	)
	var wg sync.WaitGroup
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func(conn *wsClientConn, idx int) {
			defer wg.Done()
			frame, err := encodeEnvelope(MsgJoin, JoinRequest{InstanceID: "inst-busy", RequestID: fmt.Sprintf("req-%d", idx)})
			if err != nil {
				return
			}
			if err := conn.WriteMessage(frame); err != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			for i := 0; i < 4; i++ {
				raw, err := conn.ReadMessage()
				if err != nil {
					return
				}
				msgType, payload, err := decodeEnvelope(raw)
				if err != nil || msgType != MsgJoinResult {
					continue
				}
				var res JoinResult
				if err := decodePayload(payload, &res); err != nil {
					return
				}
				mu.Lock()
				if res.Result == ResultOK {
					okCount++
					granted = append(granted, qaGrantedSession{conn: conn, sessionID: res.SessionID})
				} else {
					busy++
				}
				mu.Unlock()
				return
			}
		}(controls[i], i)
	}
	wg.Wait()

	if okCount != 4 || busy != 1 {
		t.Fatalf("joins: %d accepted / %d rejected, want 4 / 1", okCount, busy)
	}
	if got := srv.Coordinator().SessionCount("inst-busy"); got != 4 {
		t.Fatalf("session count = %d, want 4", got)
	}

	// Every accepted control tears its own session down: the counter must
	// return to zero so the next user is not locked out.
	for _, granted := range granted {
		if err := granted.conn.WriteMessage(mustEnvelope(t, MsgSessionEnd,
			SessionEnd{SessionID: granted.sessionID, Reason: "qa done"})); err != nil {
			t.Fatalf("session_end for %s failed: %v", granted.sessionID, err)
		}
	}
	waitFor(t, 3*time.Second, func() bool {
		return srv.Coordinator().SessionCount("inst-busy") == 0
	}, "all sessions to be released")

	// The freed capacity must be usable again by a fresh join.
	fresh := qaDialTo(t, ts)
	registerControl(t, fresh, "after-release")
	sendMsg(t, fresh, MsgJoin, JoinRequest{InstanceID: "inst-busy", RequestID: "after-release"})
	var again JoinResult
	readUntil(t, fresh, MsgJoinResult, &again)
	if again.Result != ResultOK {
		t.Fatalf("join after release failed: %+v", again)
	}
}

// qaGrantedSession pairs a control connection with the session it was given.
type qaGrantedSession struct {
	conn      *wsClientConn
	sessionID string
}

// TestQACoordinatorJoinLeaveRace races 50 join/leave pairs at the coordinator
// level and checks the invariants that a real leak would break: the per
// instance count never exceeds the limit, never goes negative, and every
// session that was established is reported as ended.
func TestQACoordinatorJoinLeaveRace(t *testing.T) {
	registry := NewDeviceRegistry(time.Minute)
	reporter := &recordingReporter{}
	const maxSessions = 8
	coord := NewCoordinator(registry, maxSessions, nil, reporter)

	instance := newFakeConn(1, RoleInstance, "inst-race", "agent")
	if err := registry.RegisterInstance("inst-race", "agent", instance); err != nil {
		t.Fatalf("RegisterInstance failed: %v", err)
	}

	const iterations = 50
	var (
		wg        sync.WaitGroup
		stopProbe = make(chan struct{})
		probeErr  error
		probeMu   sync.Mutex
	)
	go func() {
		for {
			select {
			case <-stopProbe:
				return
			default:
			}
			if count := coord.SessionCount("inst-race"); count < 0 || count > maxSessions {
				probeMu.Lock()
				if probeErr == nil {
					probeErr = fmt.Errorf("session count %d escaped [0,%d]", count, maxSessions)
				}
				probeMu.Unlock()
				return
			}
		}
	}()

	for i := 0; i < iterations; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			control := newFakeConn(uint64(100+i), RoleControl, "", fmt.Sprintf("ctl-%d", i))
			res, err := coord.Join(control, JoinRequest{InstanceID: "inst-race", RequestID: fmt.Sprintf("r-%d", i)})
			if err != nil {
				t.Errorf("join %d failed: %v", i, err)
				return
			}
			if res.Result != ResultOK {
				return
			}
			coord.EndSession(control, res.SessionID, "qa done")
		}(i)
	}
	wg.Wait()
	close(stopProbe)
	probeMu.Lock()
	err := probeErr
	probeMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	if got := coord.SessionCount("inst-race"); got != 0 {
		t.Fatalf("session count = %d after the race, want 0", got)
	}
	if got := len(coord.Sessions()); got != 0 {
		t.Fatalf("%d sessions survived the race, want 0", got)
	}
	established, ended := reporter.counts()
	if established != ended {
		t.Fatalf("%d sessions established but %d ended: the lifecycle reporter leaks", established, ended)
	}
	if established == 0 {
		t.Fatalf("no session was ever established; the race test proved nothing")
	}

	// The released slots must be reusable.
	control := newFakeConn(999, RoleControl, "", "after-race")
	res, err := coord.Join(control, JoinRequest{InstanceID: "inst-race", RequestID: "post-race"})
	if err != nil || res.Result != ResultOK {
		t.Fatalf("join after the race failed: %+v / %v", res, err)
	}
	coord.EndSession(control, res.SessionID, "post-race cleanup")
}

// TestQAServerShutdownIsIdempotentAndDrainsPeers checks Shutdown can be called
// twice and leaves no peer or goroutine behind.
func TestQAServerShutdownIsIdempotentAndDrainsPeers(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()
	srv, err := NewServer(Config{
		Addr:             "127.0.0.1:0",
		TURNSSecret:      "qa-secret",
		HeartbeatTimeout: time.Minute,
		SweepInterval:    50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	const peers = 10
	conns := make([]*wsClientConn, peers)
	for i := range conns {
		conns[i] = qaDialWS(t, srv.Addr(), "/ws")
		registerControl(t, conns[i], fmt.Sprintf("peer-%d", i))
	}
	if _, controls := srv.Registry().Counts(); controls != peers {
		t.Fatalf("registered %d control peers, want %d", controls, peers)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("first Shutdown failed: %v", err)
	}
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("second Shutdown failed (must be idempotent): %v", err)
	}
	if instances, controls := srv.Registry().Counts(); instances != 0 || controls != 0 {
		t.Fatalf("registry still holds %d instances / %d controls after shutdown", instances, controls)
	}
	for i, conn := range conns {
		_ = conn.Close()
		_ = i
	}
	waitFor(t, 5*time.Second, func() bool {
		return runtime.NumGoroutine() <= baseGoroutines+4
	}, fmt.Sprintf("goroutines to drain after Shutdown (base %d, now %d)", baseGoroutines, runtime.NumGoroutine()))
}

// TestQADuplicateRegisterRejected asserts a connection cannot change identity
// by registering twice (privilege/state confusion guard).
func TestQADuplicateRegisterRejected(t *testing.T) {
	_, ts := startTestServer(t, nil)
	conn := qaDialTo(t, ts)
	registerInstance(t, conn, "inst-dup", "agent")
	sendMsg(t, conn, MsgRegister, RegisterRequest{Role: RoleControl, DeviceName: "sneaky"})
	var errMsg ErrorMessage
	readUntil(t, conn, MsgError, &errMsg)
	if errMsg.Code != CodeInvalidMessage {
		t.Fatalf("second register error code = %q, want %q", errMsg.Code, CodeInvalidMessage)
	}
}

// TestQAMalformedSignalingPayloads checks every dispatch branch answers with
// an error frame instead of dropping or panicking.
func TestQAMalformedSignalingPayloads(t *testing.T) {
	// D-7: Handler() now starts the heartbeat sweeper even in httptest mode, so
	// the default 2s heartbeat timeout of startTestServer would drop this peer
	// while the test is blocked in a read between frames (the fuzzer is silent
	// from the server's point of view because it only *sends*). Raise the
	// timeout well above the longest read deadline used below.
	_, ts := startTestServer(t, func(cfg *Config) { cfg.HeartbeatTimeout = 30 * time.Second })
	conn := qaDialTo(t, ts)
	registerControl(t, conn, "fuzzer")

	// quiet marks a frame the server legitimately answers nothing to: since
	// D-12, session.end is idempotent for an unknown session (it is a no-op, not
	// an error), so reading would block until the deadline and kill the
	// connection for the frames that follow.
	badFrames := []struct {
		name  string
		frame []byte
		quiet bool
	}{
		{"empty envelope", []byte(`{}`), false},
		{"not json", []byte(`not json at all`), false},
		{"join without payload", []byte(`{"type":"join"}`), false},
		{"join with wrong field type", []byte(`{"type":"join","data":{"instanceId":123}}`), false},
		{"offer with empty session id", []byte(`{"type":"offer","data":{"sessionId":"","sdp":"x"}}`), false},
		{"ice for an unknown session", []byte(`{"type":"ice","data":{"sessionId":"nope","candidate":"c"}}`), false},
		{"session end for an unknown session", []byte(`{"type":"session_end","data":{"sessionId":"nope"}}`), true},
		{"unknown message type", []byte(`{"type":"totally_unknown","data":{}}`), false},
		{"empty frame", []byte(``), false},
		{"binary junk", []byte{0x00, 0x01, 0x02}, false},
	}
	for i, tc := range badFrames {
		if err := conn.WriteMessage(tc.frame); err != nil {
			t.Fatalf("%s (frame %d): write failed: %v", tc.name, i, err)
		}
		if tc.quiet {
			continue // no reply by contract; the liveness check below covers it
		}
		// Read until the server reacts: an error envelope, a pong, or a
		// closed connection. Registration also queues turn_credentials, so a
		// single read is not enough.
		sawError := false
		for attempt := 0; attempt < 4; attempt++ {
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			raw, err := conn.ReadMessage()
			if err != nil {
				break // closed by the server: acceptable for frame-level junk
			}
			msgType, _, err := decodeEnvelope(raw)
			if err != nil {
				continue
			}
			if msgType == MsgError {
				sawError = true
				break
			}
			if msgType == MsgPong || msgType == MsgTURNCredentials {
				continue
			}
			t.Fatalf("%s (frame %d) answered %q, want an error envelope", tc.name, i, msgType)
		}
		if !sawError {
			t.Errorf("%s (frame %d, %q) produced no error envelope "+
				"(connection closed or ignored)", tc.name, i, tc.frame)
		}
	}

	// The connection must still be usable afterwards.
	sendMsg(t, conn, MsgHeartbeat, Heartbeat{TimestampMs: time.Now().UnixMilli()})
	readUntil(t, conn, MsgPong, nil)
}
