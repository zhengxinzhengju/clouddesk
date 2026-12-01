package mgmt

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
)

// TestRegression_D1_PowerAuditExactlyOnceUnderConcurrency guards QA defect
// D-1: the requestId dedup must cover the audit record as well as the state
// machine. With the previous check-then-act code two racing identical commands
// could each pass the "not replayed yet" check and both write power.on.
func TestRegression_D1_PowerAuditExactlyOnceUnderConcurrency(t *testing.T) {
	registry, _, audit, ts := newTestAPI(t, "")
	if _, err := registry.RegisterWithID("inst-1", "desk-1"); err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}

	const workers = 64
	var wg sync.WaitGroup
	statuses := make([]int, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			body, err := json.Marshal(map[string]string{"action": "on", "requestId": "race-1"})
			if err != nil {
				return
			}
			req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/instances/inst-1/power", bytes.NewReader(body))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return
			}
			defer func() { _ = resp.Body.Close() }()
			statuses[idx] = resp.StatusCode
		}(i)
	}
	wg.Wait()

	for idx, status := range statuses {
		if status != http.StatusOK {
			t.Fatalf("worker %d status = %d, want 200 (a replay of an accepted request must succeed)", idx, status)
		}
	}
	if got := audit.Query(AuditFilter{Type: AuditPowerOn}).Total; got != 1 {
		t.Fatalf("DEFECT: requestId %q produced %d power.on audit records, want 1", "race-1", got)
	}
	instance, err := registry.Get("inst-1")
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if state, _ := instance.State(); state != StateBooting {
		t.Errorf("state = %s, want BOOTING (exactly one transition)", state)
	}
}

// TestRegression_D2_ReplayOfRejectedRequestKeepsConflictStatus guards QA defect
// D-2: after a requestId was rejected, replaying it must not answer 200.
func TestRegression_D2_ReplayOfRejectedRequestKeepsConflictStatus(t *testing.T) {
	registry, _, audit, ts := newTestAPI(t, "")
	if _, err := registry.RegisterWithID("inst-1", "desk-1"); err != nil {
		t.Fatalf("RegisterWithID failed: %v", err)
	}

	firstStatus, first, _ := doJSON(t, ts, http.MethodPost, "/api/instances/inst-1/power",
		map[string]string{"action": "off", "requestId": "rej-1"})
	if firstStatus != http.StatusConflict {
		t.Fatalf("first rejected status = %d, want 409 (%v)", firstStatus, first)
	}
	replayStatus, replay, _ := doJSON(t, ts, http.MethodPost, "/api/instances/inst-1/power",
		map[string]string{"action": "off", "requestId": "rej-1"})
	if replayStatus != http.StatusConflict {
		t.Fatalf("replay of a rejected request status = %d, want 409 (body %v)", replayStatus, replay)
	}
	if accepted, _ := replay["accepted"].(bool); accepted {
		t.Errorf("replay reported accepted=true, want false")
	}
	if idempotent, _ := replay["idempotentReplay"].(bool); !idempotent {
		t.Errorf("replay flag not set on the repeated rejection")
	}
	if message, _ := replay["message"].(string); message == "" {
		t.Errorf("replay lost the rejection reason")
	}
	if got := audit.Query(AuditFilter{Type: AuditPowerOff}).Total; got != 0 {
		t.Errorf("rejected power.off was audited %d times, want 0", got)
	}

	// A still-valid command with a fresh requestId keeps working afterwards.
	status, boot, _ := doJSON(t, ts, http.MethodPost, "/api/instances/inst-1/power",
		map[string]string{"action": "on", "requestId": "boot-after-reject"})
	if status != http.StatusOK || boot["state"] != "BOOTING" {
		t.Fatalf("power on after rejected replay = %d %v", status, boot)
	}
}
