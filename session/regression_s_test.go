package session

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestRegression_S3_UnregisteredConnectionsAreReaped pins the S-3 fix: a client
// that upgrades /ws and never registers occupies a goroutine and an fd but is
// invisible to the device registry, so it must be closed by the registration
// timeout.
func TestRegression_S3_UnregisteredConnectionsAreReaped(t *testing.T) {
	baseline := runtime.NumGoroutine()
	srv, ts := startTestServer(t, func(cfg *Config) {
		cfg.RegisterTimeout = 100 * time.Millisecond
		cfg.SweepInterval = 20 * time.Millisecond
	})
	conn := dialTo(t, ts) // upgraded, never registers
	waitFor(t, time.Second, func() bool { return srv.pendingCount() == 1 }, "the connection to be pending")

	// The server must close the socket: reads fail instead of blocking forever.
	closed := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatalf("set read deadline: %v", err)
		}
		if _, err := conn.ReadMessage(); err != nil {
			if timeoutErr, ok := err.(interface{ Timeout() bool }); ok && timeoutErr.Timeout() {
				continue // still open: keep waiting for the reaper
			}
			closed = true
			break
		}
	}
	if !closed {
		t.Fatal("an unregistered connection was never closed")
	}
	waitFor(t, 2*time.Second, func() bool { return srv.pendingCount() == 0 }, "pending count to drop")
	waitFor(t, 3*time.Second, func() bool { return runtime.NumGoroutine() <= baseline+4 },
		"the connection goroutines to be released")
}

// TestRegression_S3_PendingConnLimit pins the pre-authentication connection cap:
// beyond MaxPendingConns the upgrade is refused with 503, and registering
// releases capacity again.
func TestRegression_S3_PendingConnLimit(t *testing.T) {
	srv, ts := startTestServer(t, func(cfg *Config) {
		cfg.MaxPendingConns = 2
		cfg.RegisterTimeout = 30 * time.Second // do not reap during this test
		cfg.SweepInterval = 50 * time.Millisecond
	})
	addr := strings.TrimPrefix(ts.URL, "http://")
	first := dialTo(t, ts)
	second := dialTo(t, ts)
	waitFor(t, time.Second, func() bool { return srv.pendingCount() == 2 }, "two pending connections")

	if _, err := dialWS(addr, "/ws"); err == nil {
		t.Fatal("a third pending connection was accepted despite MaxPendingConns=2")
	} else if !strings.Contains(err.Error(), "503") {
		t.Fatalf("expected a 503 handshake rejection, got: %v", err)
	}

	// Registering moves a connection out of the pending pool, freeing a slot.
	registerControl(t, first, "registered-one")
	waitFor(t, time.Second, func() bool { return srv.pendingCount() == 1 }, "the slot to be released")
	late, err := dialWS(addr, "/ws")
	if err != nil {
		t.Fatalf("capacity was not released after registering: %v", err)
	}
	_ = late.Close()
	_ = second.Close()
}
