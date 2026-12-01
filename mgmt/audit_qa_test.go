package mgmt

// QA tests for the audit log and the REST edge cases the engineer's suite does
// not cover: concurrent writers, ring-buffer wrap-around, pagination integrity
// and the HTTP error contract (404/400/409 vs 200).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// qaMustAudit builds an audit log of the given capacity.
func qaMustAudit(t *testing.T, capacity int, file string) *AuditLog {
	t.Helper()
	log, err := NewAuditLog(capacity, file)
	if err != nil {
		t.Fatalf("NewAuditLog(%d, %q) failed: %v", capacity, file, err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log
}

// TestQAAuditConcurrentWritersPaginateCleanly writes 500 events from 500
// goroutines and walks the result page by page: no record may be lost and no
// record may be returned twice.
func TestQAAuditConcurrentWritersPaginateCleanly(t *testing.T) {
	log := qaMustAudit(t, DefaultAuditCapacity, "")

	const writers = 500
	var wg sync.WaitGroup
	wg.Add(writers)
	for i := 0; i < writers; i++ {
		go func(i int) {
			defer wg.Done()
			log.RecordEvent(AuditPowerOn, "desk-qa", "tester", "127.0.0.1", fmt.Sprintf("evt-%03d", i))
		}(i)
	}
	wg.Wait()

	if got := log.Len(); got != writers {
		t.Fatalf("Len() = %d after %d concurrent writes", got, writers)
	}

	const pageSize = 37
	seen := make(map[string]int, writers)
	total := -1
	for offset := 0; ; offset += pageSize {
		page := log.Query(AuditFilter{Limit: pageSize, Offset: offset})
		if total < 0 {
			total = page.Total
			if total != writers {
				t.Fatalf("Query.Total = %d, want %d", total, writers)
			}
		}
		if len(page.Events) == 0 {
			break
		}
		if len(page.Events) > pageSize {
			t.Fatalf("page at offset %d carried %d events, want <= %d", offset, len(page.Events), pageSize)
		}
		for _, event := range page.Events {
			seen[event.Detail]++
		}
		if offset > writers+pageSize {
			t.Fatalf("pagination did not terminate at offset %d", offset)
		}
	}
	if len(seen) != writers {
		t.Fatalf("pagination surfaced %d distinct events, want %d", len(seen), writers)
	}
	for detail, count := range seen {
		if count != 1 {
			t.Fatalf("event %q appeared %d times across pages", detail, count)
		}
	}
}

// TestQAAuditRingBufferWrapKeepsNewest asserts the ring buffer drops the
// oldest entries and keeps the newest ones in order.
func TestQAAuditRingBufferWrapKeepsNewest(t *testing.T) {
	const capacity = 64
	log := qaMustAudit(t, capacity, "")
	for i := 0; i < 200; i++ {
		log.RecordEvent(AuditSessionConnect, "desk-ring", "tester", "127.0.0.1", fmt.Sprintf("e%03d", i))
	}
	if got := log.Len(); got != capacity {
		t.Fatalf("Len() = %d after wrap, want capacity %d", got, capacity)
	}
	all := log.Query(AuditFilter{Limit: 1000})
	if all.Total != capacity {
		t.Fatalf("Query.Total = %d after wrap, want %d", all.Total, capacity)
	}
	for i, event := range all.Events {
		want := fmt.Sprintf("e%03d", 199-i)
		if event.Detail != want {
			t.Fatalf("newest-first event %d = %q, want %q", i, event.Detail, want)
		}
	}
	// Offset past the end must be an empty page, not a panic.
	beyond := log.Query(AuditFilter{Limit: 10, Offset: 1000})
	if len(beyond.Events) != 0 || beyond.Total != capacity {
		t.Fatalf("Query beyond the end = %d events / total %d", len(beyond.Events), beyond.Total)
	}
}

// TestQAAuditJSONLMirrorIsComplete asserts every recorded event reaches the
// durable JSONL file exactly once (the console's forensic trail).
func TestQAAuditJSONLMirrorIsComplete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log := qaMustAudit(t, 16, path)
	const writes = 40
	for i := 0; i < writes; i++ {
		log.RecordEvent(AuditPowerOff, "desk-file", "tester", "127.0.0.1", fmt.Sprintf("f%03d", i))
	}
	if err := log.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	data := string(raw)
	lines := 0
	for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
		if line == "" {
			continue
		}
		var event AuditEvent
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("audit line %d is not JSON: %v (%s)", lines, err, line)
		}
		lines++
	}
	if lines != writes {
		t.Fatalf("audit file holds %d lines, want %d (ring capacity must not truncate the file)", lines, writes)
	}
}

// TestQAAuditQueryFilters checks the filter combinations exposed by
// GET /api/audit.
func TestQAAuditQueryFilters(t *testing.T) {
	log := qaMustAudit(t, 0, "")
	log.RecordEvent(AuditPowerOn, "a", "t", "ip", "1")
	log.RecordEvent(AuditPowerOff, "b", "t", "ip", "2")
	log.RecordEvent(AuditSessionConnect, "a", "t", "ip", "3")
	log.RecordEvent(AuditSessionKick, "a", "admin", "ip", "4")

	if got := log.Query(AuditFilter{InstanceID: "a"}).Total; got != 3 {
		t.Fatalf("instance filter total = %d, want 3", got)
	}
	if got := log.Query(AuditFilter{Type: AuditPowerOn}).Total; got != 1 {
		t.Fatalf("type filter total = %d, want 1", got)
	}
	if got := log.Query(AuditFilter{InstanceID: "a", Type: AuditSessionKick}).Total; got != 1 {
		t.Fatalf("combined filter total = %d, want 1", got)
	}
	all := log.Query(AuditFilter{Limit: 10})
	if len(all.Events) != 4 {
		t.Fatalf("unfiltered query returned %d events", len(all.Events))
	}
	newest := all.Events[0].Detail
	if newest != "4" {
		t.Fatalf("newest event detail = %q, want %q", newest, "4")
	}
	// Default limit and hard cap.
	if got := log.Query(AuditFilter{}).Limit; got != 100 {
		t.Fatalf("default limit = %d, want 100", got)
	}
	if got := log.Query(AuditFilter{Limit: 999999}).Limit; got != 1000 {
		t.Fatalf("capped limit = %d, want 1000", got)
	}
	if got := log.Query(AuditFilter{Limit: 5, Offset: -3}).Offset; got != 0 {
		t.Fatalf("negative offset normalised to %d, want 0", got)
	}
}

// TestQAPowerReplayOfRejectedRequest pins the idempotency contract for a
// *failed* command (QA defect D-2, fixed): the first attempt answers 409, so
// the replay of that same requestId must answer 409 too — a retrying client
// must never be able to mistake "already failed" for "succeeded".
func TestQAPowerReplayOfRejectedRequest(t *testing.T) {
	registry, _, audit, ts := newTestAPI(t, "")
	inst, err := registry.Register("desk-replay")
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	// POWER_OFF from OFF is illegal: first call must be a 409.
	status1, body1, _ := doJSON(t, ts, http.MethodPost, "/api/instances/"+inst.ID+"/power",
		map[string]any{"action": "off", "requestId": "qa-replay-1"})
	if status1 != http.StatusConflict {
		t.Fatalf("first call status = %d, want 409 (%v)", status1, body1)
	}
	if accepted, _ := body1["accepted"].(bool); accepted {
		t.Fatalf("first call body claims accepted=true: %v", body1)
	}
	if replay, _ := body1["idempotentReplay"].(bool); replay {
		t.Fatalf("first call body claims idempotentReplay=true: %v", body1)
	}

	status2, body2, _ := doJSON(t, ts, http.MethodPost, "/api/instances/"+inst.ID+"/power",
		map[string]any{"action": "off", "requestId": "qa-replay-1"})
	if status2 != http.StatusConflict {
		t.Fatalf("replay of a rejected requestId answered %d (body %v), want 409 — "+
			"the status must mirror the first attempt's outcome", status2, body2)
	}
	if accepted, _ := body2["accepted"].(bool); accepted {
		t.Fatalf("replay body claims accepted=true: %v", body2)
	}
	if replay, _ := body2["idempotentReplay"].(bool); !replay {
		t.Fatalf("replay body must be flagged idempotentReplay=true: %v", body2)
	}
	if message, _ := body2["message"].(string); message == "" {
		t.Fatalf("replay body lost the original rejection reason: %v", body2)
	}
	if state := stateOf(t, inst); state != StateOff {
		t.Fatalf("state = %s after two rejected power-off commands, want OFF", state)
	}
	// A rejected command must never be audited as an executed one.
	if events := audit.Query(AuditFilter{InstanceID: inst.ID, Type: AuditPowerOff}); events.Total != 0 {
		t.Fatalf("rejected power.off produced %d audit records, want 0", events.Total)
	}
}

// TestQAPowerReplayIsSingleAuditEvent asserts 50 concurrent identical power
// requests produce exactly one audit record per round: idempotency must cover
// the forensic trail, not only the state machine.
func TestQAPowerReplayIsSingleAuditEvent(t *testing.T) {
	const (
		rounds  = 20
		callers = 64
	)
	for round := 0; round < rounds; round++ {
		registry, _, audit, ts := newTestAPI(t, "")
		inst, err := registry.Register("desk-concurrent")
		if err != nil {
			t.Fatalf("Register failed: %v", err)
		}
		var wg sync.WaitGroup
		wg.Add(callers)
		statuses := make([]int, callers)
		for i := 0; i < callers; i++ {
			go func(i int) {
				defer wg.Done()
				status, _, _ := doJSON(t, ts, http.MethodPost, "/api/instances/"+inst.ID+"/power",
					map[string]any{"action": "on", "requestId": "qa-concurrent-on"})
				statuses[i] = status
			}(i)
		}
		wg.Wait()
		for i, status := range statuses {
			if status != http.StatusOK {
				t.Fatalf("round %d caller %d status = %d, want 200", round, i, status)
			}
		}
		events := audit.Query(AuditFilter{InstanceID: inst.ID, Type: AuditPowerOn})
		if events.Total != 1 {
			t.Fatalf("round %d: audit holds %d power.on events for one requestId, want 1 "+
				"(detail %q) — the audit dedup uses a check-then-act window in api.handlePower",
				round, events.Total, func() string {
					if len(events.Events) > 0 {
						return events.Events[0].Detail
					}
					return ""
				}())
		}
		if state := stateOf(t, inst); state != StateBooting {
			t.Fatalf("round %d: final state = %s, want BOOTING", round, state)
		}
	}
}

// TestQAPowerAuditDedupWindowIsRacy pins the fixed contract for QA defect D-1:
// the replay decision must come from the same serialized step that creates the
// dedup record (PowerResult.Replayed), not from a pre-check of the dedup table,
// so a concurrent duplicate can never be audited twice. The old interleaving
// (two Result() reads before either PowerOn) is no longer expressible through
// the public API — which is precisely what this test now locks down.
//
// History: this test originally replayed the broken api.handlePower sequence
// (Result() twice, then PowerOn twice, then audit by the pre-computed flags) and
// failed deterministically on every run; the fix moved that decision into
// PowerManager.applyCommand.
func TestQAPowerAuditDedupWindowIsRacy(t *testing.T) {
	_, power, inst := newTestSetup(t)
	audit := qaMustAudit(t, 0, "")
	const requestID = "qa-window"

	// Fixed contract: the manager itself reports, per call, whether this
	// requestId is the first one (PowerResult.Replayed), so the audit decision
	// shares the same serialized fact as the dedup — no check-then-act window.
	first, errA := power.PowerOn(inst.ID, requestID)
	second, errB := power.PowerOn(inst.ID, requestID)
	if errA != nil || errB != nil {
		t.Fatalf("unexpected errors: %v / %v", errA, errB)
	}
	if first.Replayed {
		t.Fatalf("first execution was flagged as a replay: %+v", first)
	}
	if !second.Replayed {
		t.Fatalf("duplicate requestId was not flagged as a replay: %+v", second)
	}
	if !first.Accepted || !second.Accepted {
		t.Fatalf("both calls must report acceptance (dedup replay): %+v / %+v", first, second)
	}

	// Mirror api.handlePower: only the call that created the dedup record is
	// audited, so exactly one power.on lands even under concurrency.
	for _, result := range []*PowerResult{first, second} {
		if result.Accepted && !result.Replayed {
			audit.RecordEvent(AuditPowerOn, inst.ID, "api", "127.0.0.1", "requestId="+requestID)
		}
	}
	if recorded := audit.Query(AuditFilter{InstanceID: inst.ID, Type: AuditPowerOn}).Total; recorded != 1 {
		t.Fatalf("requestId %q produced %d power.on audit records, want 1 "+
			"(the audit must follow PowerResult.Replayed, the manager's serialized dedup decision)",
			requestID, recorded)
	}
}

// TestQAPowerAPIValidationRejectsGarbage covers the 400/404 contract.
func TestQAPowerAPIValidationRejectsGarbage(t *testing.T) {
	registry, _, _, ts := newTestAPI(t, "")
	inst, err := registry.Register("desk-invalid")
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	cases := []struct {
		name   string
		method string
		path   string
		body   any
		want   int
	}{
		{"unknown instance", http.MethodPost, "/api/instances/does-not-exist/power", map[string]any{"action": "on", "requestId": "r1"}, http.StatusNotFound},
		{"missing requestId", http.MethodPost, "/api/instances/" + inst.ID + "/power", map[string]any{"action": "on"}, http.StatusBadRequest},
		{"unknown action", http.MethodPost, "/api/instances/" + inst.ID + "/power", map[string]any{"action": "reboot", "requestId": "r2"}, http.StatusBadRequest},
		{"empty body", http.MethodPost, "/api/instances/" + inst.ID + "/power", nil, http.StatusBadRequest},
		{"agent-ready on OFF", http.MethodPost, "/api/instances/" + inst.ID + "/agent-ready", nil, http.StatusConflict},
		{"shutdown-complete on OFF", http.MethodPost, "/api/instances/" + inst.ID + "/shutdown-complete", nil, http.StatusConflict},
		{"unknown instance get", http.MethodGet, "/api/instances/nope", nil, http.StatusNotFound},
		// Wrong-method semantics are a contract of their own and are pinned by
		// TestQA_D10_... in mgmt/gates_qa_test.go (R-9/D-10: 405, not 404).
	}
	for _, tc := range cases {
		status, _, _ := doJSON(t, ts, tc.method, tc.path, tc.body)
		if status != tc.want {
			t.Fatalf("%s: status = %d, want %d", tc.name, status, tc.want)
		}
	}
}

// TestQAPowerOversizedBodyIsRejectedNotPanicked sends >64 KiB of JSON: the
// body is truncated by io.LimitReader, so the handler must answer 400 rather
// than 500 or hang.
func TestQAPowerOversizedBodyIsRejectedNotPanicked(t *testing.T) {
	registry, _, _, ts := newTestAPI(t, "")
	inst, err := registry.Register("desk-bigbody")
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	huge := strings.Repeat("x", 80*1024)
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/instances/"+inst.ID+"/power",
		strings.NewReader(`{"action":"on","requestId":"`+huge+`"}`))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized body status = %d, want 400", resp.StatusCode)
	}
}

// TestQAAuditAPIParameterValidation covers the audit query parameter contract.
func TestQAAuditAPIParameterValidation(t *testing.T) {
	_, _, _, ts := newTestAPI(t, "")
	cases := []struct {
		query string
		want  int
	}{
		{"?limit=abc", http.StatusBadRequest},
		{"?offset=xyz", http.StatusBadRequest},
		{"?sinceMs=notanumber", http.StatusBadRequest},
		{"?untilMs=1.5", http.StatusBadRequest},
		{"?type=not.a.type", http.StatusBadRequest},
		{"?limit=10&offset=0", http.StatusOK},
		{"?type=power.on", http.StatusOK},
		{"", http.StatusOK},
	}
	for _, tc := range cases {
		status, _, _ := doJSON(t, ts, http.MethodGet, "/api/audit"+tc.query, nil)
		if status != tc.want {
			t.Fatalf("GET /api/audit%s status = %d, want %d", tc.query, status, tc.want)
		}
	}
}

// TestQACORSAndPreflightOnEveryRoute pins the R-4 CORS contract on every route
// the console calls, not only on /api/instances.
//
// History (QA Round 3): the first version of this test asserted
// `Access-Control-Allow-Origin == "*"` on a bare request without an Origin
// header, i.e. it encoded the pre-R-4 wildcard. The收敛后的 contract is:
//
//   - whitelisted Origin  -> echo that exact origin + Vary: Origin (never "*")
//   - no Origin header    -> no CORS headers at all (a non-browser client)
//   - foreign Origin      -> no CORS headers at all (the browser blocks it),
//     including the suffix-confusion shapes that a naive prefix match would
//     let through ("http://localhost.evil.example")
//   - OPTIONS preflight   -> 204, answered before authentication
func TestQACORSAndPreflightOnEveryRoute(t *testing.T) {
	_, _, _, ts := newTestAPI(t, "")
	routes := []string{"/api/instances", "/api/audit", "/healthz"}

	t.Run("whitelisted origin is echoed exactly", func(t *testing.T) {
		for _, path := range routes {
			for _, origin := range []string{"http://localhost:5173", "http://127.0.0.1:8080"} {
				status, _, header := secRequest(t, ts, http.MethodGet, path,
					map[string]string{"Origin": origin}, nil)
				if status != http.StatusOK {
					t.Fatalf("GET %s status = %d", path, status)
				}
				if got := header.Get("Access-Control-Allow-Origin"); got != origin {
					t.Fatalf("GET %s with Origin %q -> allow-origin %q, want the exact origin",
						path, origin, got)
				}
				if got := header.Get("Access-Control-Allow-Origin"); got == "*" {
					t.Fatalf("GET %s still hands out a wildcard grant", path)
				}
				if vary := strings.Join(header.Values("Vary"), ","); !strings.Contains(vary, "Origin") {
					t.Fatalf("GET %s Vary = %q, want Origin (the grant depends on the request origin)",
						path, vary)
				}
				for name, want := range map[string]string{
					"Access-Control-Allow-Methods": "POST",
					"Access-Control-Allow-Headers": "Authorization",
					"Access-Control-Max-Age":       "",
				} {
					got := header.Get(name)
					if got == "" {
						t.Fatalf("GET %s lacks %s on a whitelisted origin", path, name)
					}
					if want != "" && !strings.Contains(got, want) {
						t.Fatalf("GET %s %s = %q, want it to contain %q", path, name, got, want)
					}
				}
			}
		}
	})

	t.Run("no origin header means no CORS headers", func(t *testing.T) {
		for _, path := range routes {
			status, _, header := secRequest(t, ts, http.MethodGet, path, nil, nil)
			if status != http.StatusOK {
				t.Fatalf("GET %s status = %d", path, status)
			}
			for _, name := range []string{
				"Access-Control-Allow-Origin",
				"Access-Control-Allow-Methods",
				"Access-Control-Allow-Headers",
				"Access-Control-Max-Age",
			} {
				if got := header.Get(name); got != "" {
					t.Fatalf("GET %s without Origin returned %s = %q", path, name, got)
				}
			}
		}
	})

	t.Run("foreign origins get no grant", func(t *testing.T) {
		hostile := []string{
			"http://localhost.evil.example",
			"https://evil.example",
			"http://localhost:5173.evil.example",
			"http://127.0.0.1.evil.example",
			"null", // sandboxed iframe / file:// origin
		}
		for _, path := range routes {
			for _, origin := range hostile {
				status, _, header := secRequest(t, ts, http.MethodGet, path,
					map[string]string{"Origin": origin}, nil)
				if status != http.StatusOK {
					t.Fatalf("GET %s with Origin %q status = %d", path, origin, status)
				}
				for _, name := range []string{
					"Access-Control-Allow-Origin",
					"Access-Control-Allow-Methods",
					"Access-Control-Allow-Headers",
				} {
					if got := header.Get(name); got != "" {
						t.Fatalf("GET %s granted %s = %q to the hostile origin %q",
							path, name, got, origin)
					}
				}
			}
		}
	})

	t.Run("preflight on every route", func(t *testing.T) {
		for _, path := range routes {
			status, _, header := secRequest(t, ts, http.MethodOptions, path, map[string]string{
				"Origin":                        "http://localhost:5173",
				"Access-Control-Request-Method": "POST",
			}, nil)
			if status != http.StatusNoContent {
				t.Fatalf("OPTIONS %s status = %d, want 204", path, status)
			}
			if got := header.Get("Access-Control-Allow-Origin"); got != "http://localhost:5173" {
				t.Fatalf("OPTIONS %s allow-origin = %q", path, got)
			}
			if got := header.Get("Access-Control-Allow-Headers"); !strings.Contains(got, "Authorization") ||
				!strings.Contains(got, "X-API-Key") {
				t.Fatalf("OPTIONS %s allow-headers = %q, want Authorization and X-API-Key", path, got)
			}
			if got := header.Get("Access-Control-Allow-Methods"); !strings.Contains(got, "POST") {
				t.Fatalf("OPTIONS %s allow-methods = %q", path, got)
			}
		}
		// A preflight from a hostile origin is answered (204, no body) but
		// carries no grant: the browser then blocks the real request.
		status, _, header := secRequest(t, ts, http.MethodOptions, "/api/instances",
			map[string]string{"Origin": "http://localhost.evil.example"}, nil)
		if status != http.StatusNoContent {
			t.Fatalf("hostile preflight status = %d, want 204", status)
		}
		if got := header.Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("hostile preflight was granted allow-origin %q", got)
		}
	})
}
