package mgmt

// Acceptance gates for the D2 hardening batch (each test pins one defect the
// engineer is fixing in D2). They are named TestQA_D<n>_... so they never
// collide with the engineer's TestRegression_D<n>_... tests, and they are
// expected to be RED until the corresponding fix lands.
//
// Gate ownership: the semantics below are the acceptance contract, not a
// description of the current implementation.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestQA_D10_APIWrongMethodIs405 pins D-10: a known /api path addressed with an
// unsupported method must answer 405 with an Allow header and the uniform JSON
// error envelope — not 404, and not the static/catch-all handler.
//
// Why it matters: Go's ServeMux can only emit 405 when no other pattern matches
// the path. Registering the console catch-all at "/" makes it match every
// method, so the wrong-method case silently degrades to "404 from the catch-all"
// (verified against go1.26 ServeMux: DELETE /api/instances -> 404 catch-all).
// The distinction matters for clients: 404 says "no such resource" and makes a
// retry pointless, 405 says "the resource exists, you used the wrong verb".
func TestQA_D10_APIWrongMethodIs405(t *testing.T) {
	registry, _, _, ts := newTestAPI(t, "")
	inst, err := registry.Register("desk-405")
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}

	cases := []struct {
		method string
		path   string
		allow  string // verb that must be advertised in the Allow header
	}{
		{http.MethodDelete, "/api/instances", http.MethodGet},
		{http.MethodPut, "/api/instances", http.MethodGet},
		{http.MethodPatch, "/api/instances", http.MethodGet},
		{http.MethodDelete, "/api/audit", http.MethodGet},
		{http.MethodGet, "/api/instances/" + inst.ID + "/power", http.MethodPost},
		{http.MethodPut, "/api/instances/" + inst.ID + "/agent-ready", http.MethodPost},
		{http.MethodPost, "/api/instances/" + inst.ID, http.MethodGet},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			status, body, header := doJSON(t, ts, tc.method, tc.path, nil)
			if status != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s = %d, want 405 (%v)", tc.method, tc.path, status, body)
			}
			allow := header.Get("Allow")
			if allow == "" {
				t.Fatalf("%s %s answered 405 without an Allow header", tc.method, tc.path)
			}
			if !strings.Contains(allow, tc.allow) {
				t.Fatalf("%s %s Allow = %q, want it to contain %q", tc.method, tc.path, allow, tc.allow)
			}
			if body["code"] == nil || body["message"] == nil {
				t.Fatalf("%s %s 405 body is not the uniform envelope: %v", tc.method, tc.path, body)
			}
			if contentType := header.Get("Content-Type"); !strings.HasPrefix(contentType, "application/json") {
				t.Fatalf("%s %s 405 Content-Type = %q, want JSON", tc.method, tc.path, contentType)
			}
		})
	}

	// 404 must stay 404: an unknown path under /api is not a method problem.
	status, body, _ := doJSON(t, ts, http.MethodGet, "/api/does-not-exist", nil)
	if status != http.StatusNotFound {
		t.Fatalf("GET /api/does-not-exist = %d, want 404 (%v)", status, body)
	}
	if body["code"] == nil {
		t.Fatalf("404 body is not the uniform envelope: %v", body)
	}
	// The verb that is registered must keep working (no over-eager 405).
	if status, body, _ := doJSON(t, ts, http.MethodGet, "/api/instances", nil); status != http.StatusOK {
		t.Fatalf("GET /api/instances = %d after the 405 gate was added (%v)", status, body)
	}
}

// TestQA_D10_APIPreflightIsNotA405 guards the interaction between D-10 and the
// CORS layer: browsers send OPTIONS to every non-simple route, so OPTIONS must
// keep answering the preflight (204) instead of falling into the new 405 path.
func TestQA_D10_APIPreflightIsNotA405(t *testing.T) {
	registry, _, _, ts := newTestAPI(t, "")
	inst, err := registry.Register("desk-preflight-405")
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	for _, path := range []string{
		"/api/instances",
		"/api/instances/" + inst.ID + "/power",
		"/api/audit",
	} {
		req, err := http.NewRequest(http.MethodOptions, ts.URL+path, nil)
		if err != nil {
			t.Fatalf("build preflight for %s: %v", path, err)
		}
		req.Header.Set("Origin", "http://localhost:5173")
		req.Header.Set("Access-Control-Request-Method", "POST")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("OPTIONS %s failed: %v", path, err)
		}
		payload, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("OPTIONS %s = %d (%s), want 204", path, resp.StatusCode, payload)
		}
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "http://localhost:5173" {
			t.Fatalf("OPTIONS %s allow-origin = %q", path, got)
		}
	}
}

// TestQA_D10_ErrorEnvelopeStaysJSONForUnknownAPI proves the catch-all rewrite
// does not leak the static file server's HTML 404 into the API surface: an
// unknown /api route must answer with a JSON envelope even when the console
// assets are configured.
func TestQA_D10_ErrorEnvelopeStaysJSONForUnknownAPI(t *testing.T) {
	staticDir := writeStaticAssets(t)
	_, _, _, ts := newSecServer(t, APIConfig{StaticDir: staticDir})

	status, body, header := secRequest(t, ts, http.MethodGet, "/api/nope", nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("GET /api/nope = %d, want 404", status)
	}
	if contentType := header.Get("Content-Type"); !strings.HasPrefix(contentType, "application/json") {
		t.Fatalf("GET /api/nope Content-Type = %q, want JSON (no HTML from the file server)", contentType)
	}
	if _, err := json.Marshal(body); err != nil || body["code"] == nil {
		t.Fatalf("GET /api/nope body = %v, want the uniform envelope", body)
	}
}

// ---------------------------------------------------------------------------
// S-2 write-amplification invariants (Round 3 终验 · team-lead 指定入库)
//
// These two are the hardest available evidence that the O(n)-per-append rewrite
// is gone. They deliberately measure the FILE, not Lines(): a future refactor
// could keep Lines() looking right while rewriting the whole snapshot on every
// append, and only a file-level measurement would catch it.
// ---------------------------------------------------------------------------

// qaCountStoreLines counts the non-empty lines currently on disk.
func qaCountStoreLines(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read store %q: %v", path, err)
	}
	lines := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) != "" {
			lines++
		}
	}
	return lines
}

// qaAppendCommands appends n synthetic command outcomes.
func qaAppendCommands(t *testing.T, store *JSONLStore, prefix string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := store.AppendCommand(CommandRecord{
			RequestID:  fmt.Sprintf("%s-%05d", prefix, i),
			InstanceID: fmt.Sprintf("inst-%d", i%10),
			Action:     PowerCommandOn.String(),
			Accepted:   true,
			AtMs:       int64(1700000000000 + i),
		}); err != nil {
			t.Fatalf("append %s-%d failed: %v", prefix, i, err)
		}
	}
}

// TestQA_GateAppendWritesExactlyOneLine pins the write-amplification invariant:
// one successful append must add exactly one line to the file, even when the
// store sits right at the compaction boundary. Before the S-2 fix every append
// past maxLines rewrote the entire snapshot, so the file either exploded or was
// truncated and rewritten (line count never simply advanced by one).
func TestQA_GateAppendWritesExactlyOneLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.jsonl")
	const maxLines, maxCmds = 100, 50

	store, err := OpenJSONLStoreWithLimits(path, maxLines, maxCmds)
	if err != nil {
		t.Fatalf("OpenJSONLStoreWithLimits failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	// Cross the compaction trigger once, then probe three appends in a row: each
	// one must advance the file by exactly one line.
	qaAppendCommands(t, store, "pre", maxLines+1)

	for i := 0; i < 3; i++ {
		before := qaCountStoreLines(t, path)
		beforeMem := store.Lines()
		if err := store.AppendCommand(CommandRecord{
			RequestID:  fmt.Sprintf("probe-%d", i),
			InstanceID: "inst-0",
			Action:     PowerCommandOn.String(),
			Accepted:   true,
			AtMs:       int64(1700000100000 + i),
		}); err != nil {
			t.Fatalf("probe append %d failed: %v", i, err)
		}
		after := qaCountStoreLines(t, path)
		if after != before+1 {
			t.Fatalf("append %d moved the file from %d to %d lines, want +1 "+
				"(a snapshot rewrite per append is the S-2 regression)", i, before, after)
		}
		if got := store.Lines(); got != after {
			t.Fatalf("append %d: Lines() = %d but the file holds %d lines", i, got, after)
		}
		if store.Lines() != beforeMem+1 {
			t.Fatalf("append %d: Lines() went %d -> %d, want +1", i, beforeMem, store.Lines())
		}
	}

	// The trigger must stay ahead of the snapshot, otherwise the next append
	// rewrites again (this is the arithmetic the S-2 fix had to restore).
	if got, at := store.Lines(), store.CompactAt(); got > at {
		t.Fatalf("Lines() = %d exceeds CompactAt() = %d: the snapshot is already past its trigger", got, at)
	}
	// And the snapshot must stay bounded by the documented envelope.
	if got := store.Lines(); got > maxCmds+maxLines {
		t.Fatalf("Lines() = %d exceeds maxCmds+maxLines = %d", got, maxCmds+maxLines)
	}
}

// TestQA_GateCompactionRewriteIsAmortized pins the amortised cost: over 3*maxLines
// appends the file may shrink (one rewrite) only a handful of times. The
// pre-fix behaviour was one rewrite per append, i.e. a shrink on every single
// append, which this test would catch immediately.
func TestQA_GateCompactionRewriteIsAmortized(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.jsonl")
	const maxLines, maxCmds = 100, 50
	const appends = 3 * maxLines

	store, err := OpenJSONLStoreWithLimits(path, maxLines, maxCmds)
	if err != nil {
		t.Fatalf("OpenJSONLStoreWithLimits failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	rewrites := 0
	previous := qaCountStoreLines(t, path)
	for i := 0; i < appends; i++ {
		if err := store.AppendCommand(CommandRecord{
			RequestID:  fmt.Sprintf("amp-%04d", i),
			InstanceID: "inst-0",
			Action:     PowerCommandOn.String(),
			Accepted:   true,
			AtMs:       int64(1700000000000 + i),
		}); err != nil {
			t.Fatalf("append %d failed: %v", i, err)
		}
		current := qaCountStoreLines(t, path)
		if current < previous {
			rewrites++
		}
		previous = current
	}

	// 3*maxLines appends buy at most a couple of rewrite windows (each window is
	// maxLines appends wide). 4 is a generous ceiling that still fails loudly on
	// any per-append rewrite.
	if rewrites > 4 {
		t.Fatalf("%d snapshot rewrites over %d appends (final %d lines): compaction is not "+
			"amortised, the store is rewriting the snapshot roughly once per append",
			rewrites, appends, previous)
	}
	// Cross-check that the measurement above is meaningful: at least one rewrite
	// must actually have happened, which the store exposes by raising CompactAt().
	// (Deliberately NOT measured with file mtime/inode: Windows timestamp
	// granularity and write buffering make that flaky.)
	if rewrites == 0 {
		t.Fatalf("no rewrite observed in %d appends (final %d lines, CompactAt=%d): the test "+
			"never crossed the trigger, so it proves nothing", appends, previous, store.CompactAt())
	}
	if previous > maxCmds+maxLines {
		t.Fatalf("file grew to %d lines, above the documented bound %d", previous, maxCmds+maxLines)
	}
}

// ---------------------------------------------------------------------------
// M-3: requestId length cap (team-lead 拍板本轮做)
// ---------------------------------------------------------------------------

// TestQA_M3_RequestIDLengthIsCapped pins M-3: a requestId longer than 128 bytes
// must be refused with 400 and must NOT enter the dedup table (otherwise the
// table can be grown to ~600 MB by 10000 oversized keys), while a 128-byte one
// is still accepted.
func TestQA_M3_RequestIDLengthIsCapped(t *testing.T) {
	registry, power, _, ts := newTestAPI(t, "")
	inst, err := registry.Register("desk-m3")
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}

	dedupSize := func() int { return len(power.Results()) }
	if got := dedupSize(); got != 0 {
		t.Fatalf("dedup table starts with %d entries, want 0", got)
	}

	// 129 bytes: refused, and the dedup table must not grow.
	const oversized = 129
	status, body, _ := doJSON(t, ts, http.MethodPost, "/api/instances/"+inst.ID+"/power",
		map[string]any{"action": "on", "requestId": strings.Repeat("x", oversized)})
	if status != http.StatusBadRequest {
		t.Fatalf("%d-byte requestId = %d (%v), want 400", oversized, status, body)
	}
	if body["code"] == nil || body["message"] == nil {
		t.Fatalf("%d-byte requestId 400 body is not the uniform envelope: %v", oversized, body)
	}
	if got := dedupSize(); got != 0 {
		t.Fatalf("a rejected %d-byte requestId entered the dedup table (%d entries)", oversized, got)
	}
	if state, _ := inst.State(); state != StateOff {
		t.Fatalf("state = %s after a rejected requestId, want OFF", state)
	}

	// 128 bytes: the boundary value must still work.
	const atLimit = 128
	status, body, _ = doJSON(t, ts, http.MethodPost, "/api/instances/"+inst.ID+"/power",
		map[string]any{"action": "on", "requestId": strings.Repeat("y", atLimit)})
	if status != http.StatusOK {
		t.Fatalf("%d-byte requestId = %d (%v), want 200 (the cap must not reject the boundary)",
			atLimit, status, body)
	}
	if replay, _ := body["idempotentReplay"].(bool); replay {
		t.Fatalf("%d-byte requestId was reported as a replay: %v", atLimit, body)
	}
	if got := dedupSize(); got != 1 {
		t.Fatalf("accepted requestId left the dedup table at %d entries, want 1", got)
	}

	// The cap must also hold for a replay-shaped retry of the oversized id.
	status, _, _ = doJSON(t, ts, http.MethodPost, "/api/instances/"+inst.ID+"/power",
		map[string]any{"action": "on", "requestId": strings.Repeat("x", oversized)})
	if status != http.StatusBadRequest {
		t.Fatalf("second %d-byte requestId = %d, want 400", oversized, status)
	}
	if got := dedupSize(); got != 1 {
		t.Fatalf("dedup table = %d entries after two rejected oversized ids, want 1", got)
	}

	// The cap must live in the manager too, not only in the HTTP handler: an
	// embedded caller (demo, tooling, a future gRPC front end) calls PowerOn/
	// PowerOff directly and must not be able to grow the dedup table either.
	if _, err := power.PowerOff(inst.ID, strings.Repeat("z", oversized)); err == nil {
		t.Fatalf("PowerManager.PowerOff accepted a %d-byte requestId; the cap exists only in "+
			"the HTTP layer, so embedded callers can still blow up the dedup table", oversized)
	}
	if got := dedupSize(); got != 1 {
		t.Fatalf("a rejected direct PowerOff changed the dedup table to %d entries, want 1", got)
	}
	if _, err := power.PowerOn(inst.ID, strings.Repeat("z", oversized)); err == nil {
		t.Fatalf("PowerManager.PowerOn accepted a %d-byte requestId", oversized)
	}
	if got := dedupSize(); got != 1 {
		t.Fatalf("a rejected direct PowerOn changed the dedup table to %d entries, want 1", got)
	}
}
