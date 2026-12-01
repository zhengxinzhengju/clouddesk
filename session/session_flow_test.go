package session

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestSessionLimitPerInstance(t *testing.T) {
	srv, ts := startTestServer(t, func(c *Config) { c.MaxSessionsPerInstance = 2 })
	instance := dialTo(t, ts)
	registerInstance(t, instance, "inst-1", "agent")

	sessionIDs := make([]string, 0, 2)
	for i := 0; i < 2; i++ {
		control := dialTo(t, ts)
		registerControl(t, control, "ctrl")
		sendMsg(t, control, MsgJoin, JoinRequest{InstanceID: "inst-1"})
		var result JoinResult
		readUntil(t, control, MsgJoinResult, &result)
		if result.Result != ResultOK {
			t.Fatalf("join %d failed: %+v", i, result)
		}
		sessionIDs = append(sessionIDs, result.SessionID)
	}
	if got := srv.Coordinator().SessionCount("inst-1"); got != 2 {
		t.Fatalf("session count = %d, want 2", got)
	}

	third := dialTo(t, ts)
	registerControl(t, third, "ctrl-3")
	sendMsg(t, third, MsgJoin, JoinRequest{InstanceID: "inst-1"})
	var limited JoinResult
	readUntil(t, third, MsgJoinResult, &limited)
	if limited.Result != ResultError || !strings.Contains(limited.Message, "instance busy") {
		t.Errorf("third join = %+v, want instance busy rejection", limited)
	}
}

func TestJoinBlockedByStateProvider(t *testing.T) {
	_, ts := startTestServer(t, func(c *Config) { c.StateProvider = denyProvider{} })
	instance := dialTo(t, ts)
	registerInstance(t, instance, "inst-1", "agent")
	control := dialTo(t, ts)
	registerControl(t, control, "ctrl")
	sendMsg(t, control, MsgJoin, JoinRequest{InstanceID: "inst-1"})
	var result JoinResult
	readUntil(t, control, MsgJoinResult, &result)
	if result.Result != ResultError || !strings.Contains(result.Message, "BOOTING") {
		t.Errorf("join result = %+v, want not-ready rejection", result)
	}
}

func TestInstanceDisconnectEndsSessions(t *testing.T) {
	_, ts := startTestServer(t, nil)
	instance := dialTo(t, ts)
	registerInstance(t, instance, "inst-1", "agent")
	control := dialTo(t, ts)
	registerControl(t, control, "ctrl")
	sendMsg(t, control, MsgJoin, JoinRequest{InstanceID: "inst-1"})
	var joined JoinResult
	readUntil(t, control, MsgJoinResult, &joined)
	if joined.Result != ResultOK {
		t.Fatalf("join failed: %+v", joined)
	}
	readUntil(t, instance, MsgJoin, nil)

	// Drop the instance connection; the control must be told the session ended.
	if err := instance.Close(); err != nil {
		t.Fatalf("close instance: %v", err)
	}
	var end SessionEnd
	readUntil(t, control, MsgSessionEnd, &end)
	if end.SessionID != joined.SessionID {
		t.Errorf("session end for %q, want %q", end.SessionID, joined.SessionID)
	}
	if !strings.Contains(end.Reason, "offline") && !strings.Contains(end.Reason, "disconnect") {
		t.Errorf("session end reason = %q", end.Reason)
	}
}

func TestHeartbeatTimeoutDropsInstance(t *testing.T) {
	srv, err := NewServer(Config{
		Addr:             "127.0.0.1:0",
		HeartbeatTimeout: 200 * time.Millisecond,
		SweepInterval:    20 * time.Millisecond,
		TURNSSecret:      "test-secret",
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

	conn, err := dialWS(srv.Addr(), "/ws")
	if err != nil {
		t.Fatalf("dialWS failed: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	registerInstance(t, conn, "inst-1", "agent")

	// Stay silent: the sweeper must drop the registration.
	waitFor(t, 3*time.Second, func() bool {
		_, ok := srv.Registry().Instance("inst-1")
		return !ok
	}, "heartbeat timeout to drop the instance")
}

func TestUnknownMessageTypeReportsError(t *testing.T) {
	_, ts := startTestServer(t, nil)
	conn := dialTo(t, ts)
	registerControl(t, conn, "ctrl")
	sendMsg(t, conn, "bogus_type", map[string]string{"x": "y"})
	var errMsg ErrorMessage
	readUntil(t, conn, MsgError, &errMsg)
	if errMsg.Code != CodeInvalidMessage {
		t.Errorf("error code = %q, want %q", errMsg.Code, CodeInvalidMessage)
	}
}

func TestServerShutdownClosesPeers(t *testing.T) {
	srv, ts := startTestServer(t, nil)
	conn := dialTo(t, ts)
	registerInstance(t, conn, "inst-1", "agent")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	if _, ok := srv.Registry().Instance("inst-1"); ok {
		t.Error("registry still holds the instance after shutdown")
	}
}
