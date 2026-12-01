package session

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// countingListener models a signaling server that is still starting up: the
// first failFirst connections are accepted and dropped before the handshake.
type countingListener struct {
	net.Listener
	failFirst int32
	attempts  atomic.Int32
}

// Accept counts every connection attempt and drops the first failFirst ones.
func (l *countingListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.attempts.Add(1) <= l.failFirst {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

// d2RawHandshake performs one opening handshake with a caller-controlled
// Sec-WebSocket-Key value ("" omits the header) and returns the status code.
func d2RawHandshake(t *testing.T, addr, key string) int {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %q: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()
	request := "GET /ws HTTP/1.1\r\nHost: " + addr +
		"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
	if key != "" {
		request += "Sec-WebSocket-Key: " + key + "\r\n"
	}
	request += "Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := conn.Write([]byte(request)); err != nil {
		t.Fatalf("write handshake: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	statusLine, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read handshake status: %v", err)
	}
	var status int
	if _, err := fmt.Sscanf(statusLine, "HTTP/1.1 %d", &status); err != nil {
		t.Fatalf("parse status line %q: %v", statusLine, err)
	}
	return status
}

// TestRegression_D8_HandshakeValidatesClientKey pins the RFC 6455 key check:
// only the base64 encoding of exactly 16 bytes may upgrade the connection.
func TestRegression_D8_HandshakeValidatesClientKey(t *testing.T) {
	_, ts := startTestServer(t, nil)
	addr := strings.TrimPrefix(ts.URL, "http://")

	badKeys := []string{
		"",              // header missing entirely
		"not-base64!!!", // not base64
		base64.StdEncoding.EncodeToString([]byte("short")),  // 5 bytes
		base64.StdEncoding.EncodeToString(make([]byte, 20)), // 20 bytes
		base64.StdEncoding.EncodeToString(make([]byte, 0)),  // 0 bytes
	}
	for _, key := range badKeys {
		if status := d2RawHandshake(t, addr, key); status != http.StatusBadRequest {
			t.Errorf("handshake with key %q = %d, want 400", key, status)
		}
	}
	good := base64.StdEncoding.EncodeToString(make([]byte, 16))
	if status := d2RawHandshake(t, addr, good); status != http.StatusSwitchingProtocols {
		t.Errorf("handshake with a 16-byte key = %d, want 101", status)
	}
}

// TestRegression_D7_HandlerStartsSweeper proves the heartbeat sweeper runs even
// when the embedded user never calls Start: only Handler() is used here (by
// httptest), and an idle peer must still be dropped.
func TestRegression_D7_HandlerStartsSweeper(t *testing.T) {
	srv, ts := startTestServer(t, func(cfg *Config) {
		cfg.HeartbeatTimeout = 150 * time.Millisecond
		cfg.SweepInterval = 20 * time.Millisecond
	})
	conn := dialTo(t, ts)
	registerControl(t, conn, "idle-ghost")
	if count := srv.Registry().ControlCount(); count != 1 {
		t.Fatalf("control count = %d, want 1 right after register", count)
	}
	// No Start() was ever called; the sweeper must still remove the peer.
	waitFor(t, 3*time.Second, func() bool {
		return srv.Registry().ControlCount() == 0
	}, "idle peer to be swept without Server.Start")
}

// TestRegression_D11_ShutdownDrainsWriteLoops pins that every per-connection
// goroutine is tracked by the server wait group and is gone after Shutdown.
func TestRegression_D11_ShutdownDrainsWriteLoops(t *testing.T) {
	baseline := runtime.NumGoroutine()
	srv, ts := startTestServer(t, nil)
	conns := make([]*wsClientConn, 0, 5)
	for i := 0; i < 5; i++ {
		conn := dialTo(t, ts)
		registerControl(t, conn, fmt.Sprintf("drain-%d", i))
		conns = append(conns, conn)
	}
	if count := srv.Registry().ControlCount(); count != 5 {
		t.Fatalf("control count = %d, want 5", count)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
	// The read and write goroutines of all five peers must be gone; a small
	// tolerance covers the testing runtime's own goroutines.
	waitFor(t, 5*time.Second, func() bool {
		return runtime.NumGoroutine() <= baseline+4
	}, "connection goroutines to drain after Shutdown")
}

// TestRegression_D12_ThirdPartyCannotEndSession pins that a connection which is
// not a participant of a session cannot tear it down.
func TestRegression_D12_ThirdPartyCannotEndSession(t *testing.T) {
	srv, ts := startTestServer(t, nil)
	instance := dialTo(t, ts)
	registerInstance(t, instance, "inst-1", "desk-1")
	control := dialTo(t, ts)
	registerControl(t, control, "owner")

	sendMsg(t, control, MsgJoin, JoinRequest{InstanceID: "inst-1", RequestID: "join-1"})
	var join JoinResult
	readUntil(t, control, MsgJoinResult, &join)
	if join.Result != ResultOK || join.SessionID == "" {
		t.Fatalf("join result = %+v, want ok", join)
	}

	intruder := dialTo(t, ts)
	registerControl(t, intruder, "intruder")
	sendMsg(t, intruder, MsgSessionEnd, SessionEnd{SessionID: join.SessionID, Reason: "hijack"})
	var failure ErrorMessage
	readUntil(t, intruder, MsgError, &failure)
	if failure.Code != CodeRelayFailed {
		t.Fatalf("intruder error code = %q, want %q (%s)", failure.Code, CodeRelayFailed, failure.Message)
	}
	if count := srv.Coordinator().SessionCount("inst-1"); count != 1 {
		t.Fatalf("session count = %d after an outsider's session_end, want 1", count)
	}

	// A real participant still ends it.
	sendMsg(t, control, MsgSessionEnd, SessionEnd{SessionID: join.SessionID, Reason: "done"})
	waitFor(t, 2*time.Second, func() bool {
		return srv.Coordinator().SessionCount("inst-1") == 0
	}, "the owning control client to end its session")
}

// TestRegression_D13_DialRetriesTransientFailures proves Dial retries a
// handshake that fails because the server is still starting.
func TestRegression_D13_DialRetriesTransientFailures(t *testing.T) {
	srv, _ := startTestServer(t, nil)
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	listener := &countingListener{Listener: base, failFirst: 2}
	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpSrv.Serve(listener) }()
	t.Cleanup(func() { _ = httpSrv.Close() })

	client, err := Dial(listener.Addr().String(), WithDialAttempts(3), WithDialBackoff(5*time.Millisecond))
	if err != nil {
		t.Fatalf("Dial failed after %d attempt(s): %v", listener.attempts.Load(), err)
	}
	defer func() { _ = client.Close() }()
	if attempts := listener.attempts.Load(); attempts != 3 {
		t.Errorf("accepts = %d, want 3 (two dropped handshakes, then success)", attempts)
	}
}

// TestRegression_D13_DialBudgetAndNoRetryBounds pins the retry budget: the
// default policy gives up quickly, and an explicit zero-attempt policy makes a
// single attempt.
func TestRegression_D13_DialBudgetAndNoRetryBounds(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := closed.Addr().String()
	_ = closed.Close() // nothing listens here now

	start := time.Now()
	if _, err := Dial(addr, WithDialAttempts(3), WithDialBackoff(40*time.Millisecond), WithDialBudget(200*time.Millisecond)); err == nil {
		t.Fatal("Dial to a closed port must fail")
	}
	retried := time.Since(start)
	// Two backoffs (40 ms + 80 ms) fit the 200 ms budget, the third (160 ms)
	// does not, so the call must stop well inside the budget.
	if retried < 100*time.Millisecond {
		t.Errorf("retried dial took %s, want at least the two backoffs", retried)
	}
	if retried > time.Second {
		t.Errorf("retried dial took %s, want a bounded budget", retried)
	}

	start = time.Now()
	if _, err := Dial(addr, WithDialAttempts(0)); err == nil {
		t.Fatal("Dial to a closed port must fail")
	}
	if single := time.Since(start); single > 300*time.Millisecond {
		t.Errorf("single-attempt dial took %s, want no backoff wait", single)
	}
}
