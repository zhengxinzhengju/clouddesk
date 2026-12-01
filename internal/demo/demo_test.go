package demo

import (
	"context"
	"testing"
	"time"

	"github.com/clouddesk/clouddesk/mgmt"
)

// requiredKinds is the timeline contract asserted by the integration test.
var requiredKinds = []string{
	"mgmt.start",
	"session.start",
	"instance.register",
	"control.register",
	"power.on",
	"agent.ready",
	"session.join",
	"media.frame",
	"input.event",
	"clipboard.sync",
	"screenshot",
	"file.transfer",
	"session.end",
	"power.off",
	"power.off.confirmed",
	"boot.failed",
	"audit.summary",
}

func TestRunEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	result, err := Run(ctx, Options{FileSize: 128 * 1024})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	have := make(map[string]bool, len(result.Events))
	for _, event := range result.Events {
		have[event.Kind] = true
		if event.Detail == "" {
			t.Errorf("timeline event %q carries no detail", event.Kind)
		}
	}
	for _, kind := range requiredKinds {
		if !have[kind] {
			t.Errorf("timeline is missing %q", kind)
		}
	}

	// Timeline must be chronological.
	for i := 1; i < len(result.Events); i++ {
		if result.Events[i].At.Before(result.Events[i-1].At) {
			t.Errorf("timeline out of order at index %d", i)
		}
	}

	if result.SessionID == "" {
		t.Error("session ID not captured")
	}
	if result.FileSize != 128*1024 {
		t.Errorf("file size = %d, want %d", result.FileSize, 128*1024)
	}
	if len(result.FileSHA256) != 64 {
		t.Errorf("digest %q is not a SHA-256 hex string", result.FileSHA256)
	}

	// Audit trail: at least five events covering the four required categories.
	if len(result.Audit) < 5 {
		t.Fatalf("audit events = %d, want >= 5", len(result.Audit))
	}
	counts := map[mgmt.AuditEventType]int{}
	for _, event := range result.Audit {
		counts[event.Type]++
		if event.TimestampMs == 0 {
			t.Errorf("audit event %s has no timestamp", event.Type)
		}
	}
	for _, want := range []mgmt.AuditEventType{
		mgmt.AuditPowerOn, mgmt.AuditPowerOff, mgmt.AuditSessionConnect, mgmt.AuditSessionDisconnect,
	} {
		if counts[want] == 0 {
			t.Errorf("audit type %s missing from the trail", want)
		}
	}
}
