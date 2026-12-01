package mgmt

import (
	"net/http"
	"strings"
	"testing"
)

// TestRegression_M3_OverlongRequestIDRejected pins the requestId length cap
// (M-3): the dedup table keeps up to 10000 keys and every one is persisted, so
// an unbounded key lets ordinary 64 KiB bodies inflate both memory and the state
// log by hundreds of megabytes.
//
// Contract: 129 bytes → 400 `invalid_request_id`, nothing enters the table and
// the instance state does not move; 128 bytes is still accepted.
func TestRegression_M3_OverlongRequestIDRejected(t *testing.T) {
	registry, power, _, ts := newTestAPI(t, "")
	inst, err := registry.RegisterWithID("inst-1", "desk-1")
	if err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}
	if got := len(power.Results()); got != 0 {
		t.Fatalf("dedup table starts with %d entries, want 0", got)
	}

	// --- API layer: one byte over the cap -------------------------------
	oversized := strings.Repeat("x", maxRequestIDBytes+1)
	status, body, header := doJSON(t, ts, http.MethodPost, "/api/instances/inst-1/power",
		map[string]string{"action": "on", "requestId": oversized})
	if status != http.StatusBadRequest {
		t.Fatalf("%d-byte requestId = %d, want 400 (%v)", len(oversized), status, body)
	}
	if got := body["code"]; got != "invalid_request_id" {
		t.Errorf("code = %v, want invalid_request_id", got)
	}
	if message, _ := body["message"].(string); !strings.Contains(message, "1..128") {
		t.Errorf("message = %q, want it to state the 1..128 range", message)
	}
	if !strings.HasPrefix(header.Get("Content-Type"), "application/json") {
		t.Errorf("content-type = %q, want JSON", header.Get("Content-Type"))
	}
	if encoded := strings.TrimSpace(body["message"].(string)); strings.Contains(encoded, "xxxx") {
		t.Error("the rejection echoes the supplied requestId")
	}
	// No side effects: no dedup entry, no state transition.
	if got := len(power.Results()); got != 0 {
		t.Errorf("dedup table grew to %d entries after a rejected requestId, want 0", got)
	}
	if state, _ := inst.State(); state != StateOff {
		t.Errorf("state = %s after a rejected requestId, want OFF", state)
	}

	// --- API layer: the boundary value is accepted ----------------------
	atLimit := strings.Repeat("y", maxRequestIDBytes)
	status, body, _ = doJSON(t, ts, http.MethodPost, "/api/instances/inst-1/power",
		map[string]string{"action": "on", "requestId": atLimit})
	if status != http.StatusOK {
		t.Fatalf("%d-byte requestId = %d, want 200 (%v)", len(atLimit), status, body)
	}
	if accepted, _ := body["accepted"].(bool); !accepted {
		t.Errorf("boundary requestId was rejected: %v", body)
	}
	if got := len(power.Results()); got != 1 {
		t.Errorf("dedup table = %d entries, want 1 (only the boundary key)", got)
	}

	// --- Embedded callers cannot bypass the cap ------------------------
	if _, err := power.PowerOff("inst-1", strings.Repeat("z", maxRequestIDBytes+1)); err == nil {
		t.Fatal("PowerManager accepted an overlong requestId from a direct caller")
	} else if !strings.Contains(err.Error(), "1..128") {
		t.Errorf("direct-caller error = %q, want it to state the 1..128 range", err)
	}
	if got := len(power.Results()); got != 1 {
		t.Errorf("dedup table = %d entries after a direct overlong call, want 1", got)
	}
}
