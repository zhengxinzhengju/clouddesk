package session

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// wsTestToken is the registration secret used by these tests.
const wsTestToken = "test-ws-token-42"

// expectRejectedRegister sends a register frame and asserts the server replies
// with the unauthorized error and then closes the connection.
func expectRejectedRegister(t *testing.T, conn *wsClientConn, req RegisterRequest) {
	t.Helper()
	sendMsg(t, conn, MsgRegister, req)
	msgType, payload := readMsg(t, conn)
	if msgType != MsgError {
		t.Fatalf("reply type = %q, want %q", msgType, MsgError)
	}
	var failure ErrorMessage
	if err := json.Unmarshal(payload, &failure); err != nil {
		t.Fatalf("decode error payload: %v", err)
	}
	if failure.Code != CodeUnauthorized {
		t.Fatalf("error code = %q, want %q (%s)", failure.Code, CodeUnauthorized, failure.Message)
	}
	// The connection must be closed straight after the rejection.
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline failed: %v", err)
	}
	if _, err := conn.ReadMessage(); err == nil {
		t.Fatal("connection stayed open after an unauthorized register")
	} else if ne, ok := err.(interface{ Timeout() bool }); ok && ne.Timeout() {
		t.Fatal("connection was not closed: read timed out instead")
	}
}

func TestWSRegisterRejectsMissingToken(t *testing.T) {
	_, ts := startTestServer(t, func(cfg *Config) { cfg.AuthToken = wsTestToken })
	conn := dialTo(t, ts)
	expectRejectedRegister(t, conn, RegisterRequest{Role: RoleControl, DeviceName: "anonymous"})
}

func TestWSRegisterRejectsWrongToken(t *testing.T) {
	srv, ts := startTestServer(t, func(cfg *Config) { cfg.AuthToken = wsTestToken })
	conn := dialTo(t, ts)
	expectRejectedRegister(t, conn, RegisterRequest{
		Role:       RoleInstance,
		InstanceID: "inst-forged",
		DeviceName: "forged",
		Token:      "wrong-token",
	})
	// A rejected peer never enters the registry.
	if _, online := srv.Registry().Instance("inst-forged"); online {
		t.Error("unauthorized instance was registered")
	}
	if names := srv.Registry().InstanceIDs(); len(names) != 0 {
		t.Errorf("registry = %v, want empty", names)
	}
}

func TestWSRegisterAcceptsCorrectToken(t *testing.T) {
	srv, ts := startTestServer(t, func(cfg *Config) { cfg.AuthToken = wsTestToken })
	conn := dialTo(t, ts)
	sendMsg(t, conn, MsgRegister, RegisterRequest{
		Role:       RoleInstance,
		InstanceID: "inst-auth",
		DeviceName: "desk-auth",
		Token:      wsTestToken,
	})
	var result RegisterResult
	readUntil(t, conn, MsgRegistered, &result)
	if result.Result != ResultOK {
		t.Fatalf("register result = %+v, want ok", result)
	}
	// TURN credentials only follow a successful registration.
	readUntil(t, conn, MsgTURNCredentials, nil)
	waitFor(t, time.Second, func() bool {
		_, online := srv.Registry().Instance("inst-auth")
		return online
	}, "instance to appear in the registry")
}

func TestWSRegisterWithoutServerTokenIsOpen(t *testing.T) {
	// Dev mode: no AuthToken configured, so a tokenless register succeeds and
	// the existing clients keep working.
	srv, ts := startTestServer(t, nil)
	conn := dialTo(t, ts)
	registerControl(t, conn, "dev-console")
	if count := srv.Registry().ControlCount(); count == 0 {
		t.Error("control connection was not registered in dev mode")
	}
}

func TestWSClientRegisterCarriesToken(t *testing.T) {
	_, ts := startTestServer(t, func(cfg *Config) { cfg.AuthToken = wsTestToken })
	client, err := Dial(strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer func() { _ = client.Close() }()
	if err := client.Register(RoleControl, "", "cli-console", wsTestToken); err != nil {
		t.Fatalf("Register with token failed: %v", err)
	}

	unauthorized, err := Dial(strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer func() { _ = unauthorized.Close() }()
	if err := unauthorized.Register(RoleControl, "", "cli-console", "bad-token"); err == nil {
		t.Fatal("Register with a wrong token must fail")
	} else {
		// The rejection arrives as an error frame followed by a close, so the
		// client surfaces it either as "register rejected" or as a read error.
		t.Logf("register rejection surfaced as: %v", err)
	}
}
