// Package e2e holds QA end-to-end tests that build and drive the real
// CloudDesk binaries as separate operating-system processes. Nothing here calls
// into the packages' internals for the process-based assertions: the management
// plane is exercised over HTTP with curl, the session plane over a real
// WebSocket.
package e2e

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clouddesk/clouddesk/session"
)

// qaRepoRoot walks up from the test's working directory until it finds go.mod.
func qaRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd failed: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("go.mod not found above %q", dir)
		}
		dir = parent
	}
}

// qaBinSuffix returns the executable suffix of this platform.
func qaBinSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

// qaBuild compiles one command into dir and returns its path.
func qaBuild(t *testing.T, root, dir, pkg string) string {
	t.Helper()
	out := filepath.Join(dir, filepath.Base(pkg)+qaBinSuffix())
	cmd := exec.Command("go", "build", "-o", out, "./"+pkg)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s failed: %v\n%s", pkg, err, output)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("build artifact %q missing: %v", out, err)
	}
	return out
}

// qaFreePort asks the OS for an unused TCP port.
func qaFreePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().(*net.TCPAddr).Port
}

// qaProcess is a started child process under test.
type qaProcess struct {
	cmd    *exec.Cmd
	mu     sync.Mutex
	output strings.Builder
	stderr *strings.Builder
}

// qaStart launches name with args and captures its output.
func qaStart(t *testing.T, bin string, env []string, args ...string) *qaProcess {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), env...)
	stderr := &strings.Builder{}
	proc := &qaProcess{cmd: cmd, stderr: stderr}
	cmd.Stdout = &writerFunc{mu: &proc.mu, buf: &proc.output}
	cmd.Stderr = &writerFunc{mu: &proc.mu, buf: stderr}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s failed: %v", bin, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	return proc
}

// outputText returns everything the process has written so far.
func (p *qaProcess) outputText() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.output.String() + p.stderr.String()
}

// waitExit waits for the process to exit and returns its exit code.
func (p *qaProcess) waitExit(t *testing.T, timeout time.Duration) int {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	select {
	case <-done:
		return p.cmd.ProcessState.ExitCode()
	case <-time.After(timeout):
		_ = p.cmd.Process.Kill()
		t.Fatalf("process did not exit within %s\n%s", timeout, p.outputText())
		return -1
	}
}

// writerFunc adapts a locked builder to io.Writer (child output is written
// from another goroutine).
type writerFunc struct {
	mu  *sync.Mutex
	buf *strings.Builder
}

func (w *writerFunc) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

// qaWaitHTTP polls url until it answers, proving the process is listening.
func qaWaitHTTP(t *testing.T, url string, timeout time.Duration, proc *qaProcess) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
			lastErr = fmt.Errorf("status %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(25 * time.Millisecond)
	}
	detail := ""
	if proc != nil {
		detail = "\n" + proc.outputText()
	}
	t.Fatalf("%s never became ready: %v%s", url, lastErr, detail)
}

// qaCurl performs one HTTP call through the curl binary and returns the status
// code and body. curl is used deliberately: it proves the API is reachable by
// an ordinary CLI client, not only by Go's http package.
func qaCurl(t *testing.T, method, url, body, actor string) (int, string) {
	t.Helper()
	args := []string{"-sS", "--max-time", "10", "-o", "-", "-w", "\n%{http_code}", "-X", method}
	if body != "" {
		args = append(args, "-H", "Content-Type: application/json", "-d", body)
	}
	if actor != "" {
		args = append(args, "-H", "X-Actor: "+actor)
	}
	args = append(args, url)
	cmd := exec.Command("curl", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("curl %s %s failed: %v\n%s", method, url, err, output)
	}
	text := string(output)
	idx := strings.LastIndex(text, "\n")
	if idx < 0 {
		t.Fatalf("curl output has no status line: %q", text)
	}
	bodyText := text[:idx]
	var status int
	if _, err := fmt.Sscanf(text[idx+1:], "%d", &status); err != nil {
		t.Fatalf("cannot parse curl status from %q: %v", text[idx+1:], err)
	}
	return status, bodyText
}

// TestQAMgmtServerEndToEnd builds and drives the real mgmt-server process:
// seeded instances, idempotent power, 409 on illegal transitions, audit query,
// healthz and the static console.
func TestQAMgmtServerEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not available on PATH")
	}
	root := qaRepoRoot(t)
	binDir := t.TempDir()
	bin := qaBuild(t, root, binDir, "cmd/mgmt-server")

	port := qaFreePort(t)
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	auditFile := filepath.Join(t.TempDir(), "audit.jsonl")
	// R-3: the process persists instance state and the requestId dedup table.
	// Without an isolated -data-dir every run would inherit the previous run's
	// state (the "seeded instances are OFF" assertion then fails on the second
	// run), so each run gets its own directory.
	dataDir := filepath.Join(t.TempDir(), "state")

	proc := qaStart(t, bin, nil,
		"-addr", fmt.Sprintf("127.0.0.1:%d", port),
		"-static-dir", filepath.Join(root, "web"),
		"-audit-file", auditFile,
		"-data-dir", dataDir,
		"-seed", "2",
	)
	qaWaitHTTP(t, base+"/healthz", 20*time.Second, proc)

	// healthz
	status, body := qaCurl(t, http.MethodGet, base+"/healthz", "", "")
	if status != http.StatusOK || !strings.Contains(body, `"ok"`) {
		t.Fatalf("GET /healthz = %d %q", status, body)
	}

	// Seeded instance list.
	status, body = qaCurl(t, http.MethodGet, base+"/api/instances", "", "qa")
	if status != http.StatusOK {
		t.Fatalf("GET /api/instances = %d %q", status, body)
	}
	var list struct {
		Instances []struct {
			ID    string `json:"id"`
			Name  string `json:"name"`
			State string `json:"state"`
		} `json:"instances"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatalf("decode instance list: %v (%q)", err, body)
	}
	if list.Total != 2 || len(list.Instances) != 2 {
		t.Fatalf("seeded instances = %d/%d, want 2/2 (%q)", list.Total, len(list.Instances), body)
	}
	for _, inst := range list.Instances {
		if inst.State != "OFF" {
			t.Fatalf("seeded instance %s state = %s, want OFF", inst.Name, inst.State)
		}
	}
	id := list.Instances[0].ID

	// Power on, then replay the same requestId: the replay must succeed and be
	// flagged as idempotent, with the state unchanged.
	powerBody := fmt.Sprintf(`{"action":"on","requestId":"e2e-on-%d"}`, port)
	status, body = qaCurl(t, http.MethodPost, base+"/api/instances/"+id+"/power", powerBody, "qa-bot")
	if status != http.StatusOK {
		t.Fatalf("first power on = %d %q", status, body)
	}
	var first struct {
		Accepted bool   `json:"accepted"`
		State    string `json:"state"`
	}
	if err := json.Unmarshal([]byte(body), &first); err != nil {
		t.Fatalf("decode power response: %v (%q)", err, body)
	}
	if !first.Accepted || first.State != "BOOTING" {
		t.Fatalf("power on = %+v, want accepted/BOOTING", first)
	}

	status, body = qaCurl(t, http.MethodPost, base+"/api/instances/"+id+"/power", powerBody, "qa-bot")
	if status != http.StatusOK {
		t.Fatalf("replayed power on = %d %q", status, body)
	}
	var replay struct {
		Accepted         bool   `json:"accepted"`
		IdempotentReplay bool   `json:"idempotentReplay"`
		State            string `json:"state"`
	}
	if err := json.Unmarshal([]byte(body), &replay); err != nil {
		t.Fatalf("decode replay response: %v (%q)", err, body)
	}
	if !replay.Accepted || !replay.IdempotentReplay || replay.State != "BOOTING" {
		t.Fatalf("replay = %+v, want accepted+idempotentReplay+BOOTING", replay)
	}

	// A second, distinct requestId while BOOTING must be rejected with 409.
	status, body = qaCurl(t, http.MethodPost, base+"/api/instances/"+id+"/power",
		`{"action":"on","requestId":"e2e-dup-2"}`, "qa-bot")
	if status != http.StatusConflict {
		t.Fatalf("second distinct power on = %d %q, want 409", status, body)
	}
	if !strings.Contains(body, `"state":"BOOTING"`) {
		t.Fatalf("409 body should report the live state: %q", body)
	}

	// Unknown instance is a 404 with the uniform error envelope.
	status, body = qaCurl(t, http.MethodPost, base+"/api/instances/nope/power",
		`{"action":"on","requestId":"e2e-404"}`, "qa-bot")
	if status != http.StatusNotFound || !strings.Contains(body, `"code":"not_found"`) {
		t.Fatalf("unknown instance = %d %q, want 404 not_found", status, body)
	}

	// Agent ready moves BOOTING -> READY.
	status, body = qaCurl(t, http.MethodPost, base+"/api/instances/"+id+"/agent-ready", "", "agent")
	if status != http.StatusOK || !strings.Contains(body, `"state":"READY"`) {
		t.Fatalf("agent-ready = %d %q", status, body)
	}

	// Audit trail: the accepted command must be there, the actor preserved.
	status, body = qaCurl(t, http.MethodGet, base+"/api/audit?limit=50", "", "")
	if status != http.StatusOK {
		t.Fatalf("GET /api/audit = %d %q", status, body)
	}
	var audit struct {
		Events []struct {
			Type       string `json:"type"`
			InstanceID string `json:"instanceId"`
			Actor      string `json:"actor"`
		} `json:"events"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal([]byte(body), &audit); err != nil {
		t.Fatalf("decode audit: %v (%q)", err, body)
	}
	if audit.Total < 1 {
		t.Fatalf("audit is empty after a power command: %q", body)
	}
	foundPowerOn := false
	for _, event := range audit.Events {
		if event.Type == "power.on" && event.InstanceID == id {
			foundPowerOn = true
			if event.Actor != "qa-bot" {
				t.Fatalf("audit actor = %q, want qa-bot (X-Actor must be honoured)", event.Actor)
			}
		}
	}
	if !foundPowerOn {
		t.Fatalf("no power.on audit event for %s: %q", id, body)
	}

	// The durable JSONL trail must have been written too.
	if data, err := os.ReadFile(auditFile); err != nil || len(data) == 0 {
		t.Fatalf("audit file %q is empty or unreadable: %v", auditFile, err)
	} else if !strings.Contains(string(data), "power.on") {
		t.Fatalf("audit file has no power.on line: %q", string(data))
	}

	// Static console.
	status, body = qaCurl(t, http.MethodGet, base+"/", "", "")
	if status != http.StatusOK || !strings.Contains(body, "<html") {
		t.Fatalf("GET / = %d (first 80 bytes %q)", status, truncate(body, 80))
	}
	for _, asset := range []string{"/app.js", "/styles.css"} {
		status, body = qaCurl(t, http.MethodGet, base+asset, "", "")
		if status != http.StatusOK {
			t.Fatalf("GET %s = %d", asset, status)
		}
	}
}

// qaStartMgmtServer launches a mgmt-server process with an isolated data dir.
func qaStartMgmtServer(t *testing.T, root, bin, dataDir string, seed int) (string, *qaProcess) {
	t.Helper()
	port := qaFreePort(t)
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	proc := qaStart(t, bin, nil,
		"-addr", fmt.Sprintf("127.0.0.1:%d", port),
		"-static-dir", filepath.Join(root, "web"),
		"-data-dir", dataDir,
		"-seed", fmt.Sprintf("%d", seed),
	)
	qaWaitHTTP(t, base+"/healthz", 20*time.Second, proc)
	return base, proc
}

// qaInstanceList decodes GET /api/instances.
type qaInstanceList struct {
	Instances []struct {
		ID            string `json:"id"`
		Name          string `json:"name"`
		State         string `json:"state"`
		FailureReason string `json:"failureReason"`
	} `json:"instances"`
	Total int `json:"total"`
}

// qaFetchInstances reads the instance list through curl.
func qaFetchInstances(t *testing.T, base string) qaInstanceList {
	t.Helper()
	status, body := qaCurl(t, http.MethodGet, base+"/api/instances", "", "")
	if status != http.StatusOK {
		t.Fatalf("GET /api/instances = %d %q", status, body)
	}
	var list qaInstanceList
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatalf("decode instance list: %v (%q)", err, body)
	}
	return list
}

// qaAuditTotal returns the number of audit events of one type.
func qaAuditTotal(t *testing.T, base, eventType string) int {
	t.Helper()
	status, body := qaCurl(t, http.MethodGet, base+"/api/audit?limit=1000&type="+eventType, "", "")
	if status != http.StatusOK {
		t.Fatalf("GET /api/audit?type=%s = %d %q", eventType, status, body)
	}
	var audit struct {
		Total int `json:"total"`
	}
	if err := json.Unmarshal([]byte(body), &audit); err != nil {
		t.Fatalf("decode audit: %v (%q)", err, body)
	}
	return audit.Total
}

// TestQAMgmtServerPersistenceSurvivesRestart drives the real process through a
// hard kill (SIGKILL, no graceful flush) and asserts the R-3 durability
// contract end to end:
//
//   - the instance set survives the restart and is NOT re-seeded;
//   - a BOOTING instance is re-mapped to BOOT_FAILED with the recovered-*
//     reason (a state nobody can ever complete must not be kept);
//   - the requestId dedup table survives, so replaying the pre-crash requestId
//     is still flagged idempotentReplay and does NOT boot the desktop again;
//   - the replay writes no second audit record (the forensic trail must not
//     gain a row for a command that never re-executed);
//   - a brand new requestId on the recovered instance is a fresh command.
func TestQAMgmtServerPersistenceSurvivesRestart(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not available on PATH")
	}
	root := qaRepoRoot(t)
	bin := qaBuild(t, root, t.TempDir(), "cmd/mgmt-server")
	dataDir := filepath.Join(t.TempDir(), "state")

	// ---- process 1: seed 2 instances, boot one, then die hard ----
	base1, proc1 := qaStartMgmtServer(t, root, bin, dataDir, 2)
	before := qaFetchInstances(t, base1)
	if before.Total != 2 {
		t.Fatalf("process 1 seeded %d instances, want 2", before.Total)
	}
	for _, inst := range before.Instances {
		if inst.State != "OFF" {
			t.Fatalf("freshly seeded instance %s state = %s, want OFF", inst.Name, inst.State)
		}
	}
	target := before.Instances[0].ID
	const requestID = "e2e-persist-1"

	status, body := qaCurl(t, http.MethodPost, base1+"/api/instances/"+target+"/power",
		`{"action":"on","requestId":"`+requestID+`"}`, "qa-persist")
	if status != http.StatusOK || !strings.Contains(body, `"state":"BOOTING"`) {
		t.Fatalf("power on = %d %q, want 200/BOOTING", status, body)
	}
	status, body = qaCurl(t, http.MethodPost, base1+"/api/instances/"+target+"/power",
		`{"action":"on","requestId":"`+requestID+`"}`, "qa-persist")
	if status != http.StatusOK || !strings.Contains(body, `"idempotentReplay":true`) {
		t.Fatalf("in-process replay = %d %q, want 200/idempotentReplay", status, body)
	}
	if got := qaAuditTotal(t, base1, "power.on"); got != 1 {
		t.Fatalf("process 1 recorded %d power.on audit rows for one requestId, want 1", got)
	}

	// SIGKILL: no deferred store.Close, no graceful flush. Only the per-append
	// write(2) durability may protect the data.
	if err := proc1.cmd.Process.Kill(); err != nil {
		t.Fatalf("kill process 1: %v", err)
	}
	if _, err := proc1.cmd.Process.Wait(); err != nil {
		t.Fatalf("wait for process 1: %v", err)
	}

	// ---- process 2: same data dir, different seed ----
	// seed=3 here: a broken replay would show three fresh desks instead of the
	// two persisted ones, which makes the assertion unambiguous.
	base2, proc2 := qaStartMgmtServer(t, root, bin, dataDir, 3)
	after := qaFetchInstances(t, base2)
	if after.Total != before.Total {
		t.Fatalf("after the restart the server holds %d instances, want the %d persisted ones "+
			"(re-seeding %d means the store was not replayed)\n%s",
			after.Total, before.Total, 3, proc2.outputText())
	}
	ids := make(map[string]bool, len(after.Instances))
	for _, inst := range after.Instances {
		ids[inst.ID] = true
	}
	for _, inst := range before.Instances {
		if !ids[inst.ID] {
			t.Fatalf("persisted instance %s (%s) disappeared across the restart", inst.ID, inst.Name)
		}
	}

	// BOOTING cannot survive the process that witnessed it.
	var detail struct {
		ID            string `json:"id"`
		Name          string `json:"name"`
		State         string `json:"state"`
		FailureReason string `json:"failureReason"`
	}
	status, body = qaCurl(t, http.MethodGet, base2+"/api/instances/"+target, "", "")
	if status != http.StatusOK {
		t.Fatalf("GET the recovered instance = %d %q", status, body)
	}
	if err := json.Unmarshal([]byte(body), &detail); err != nil {
		t.Fatalf("decode instance detail: %v (%q)", err, body)
	}
	if detail.State != "BOOT_FAILED" {
		t.Fatalf("instance %s came back as %s, want BOOT_FAILED (BOOTING must not survive a restart)",
			detail.Name, detail.State)
	}
	reason := strings.ToLower(detail.FailureReason)
	if !strings.Contains(reason, "recover") || !strings.Contains(reason, "restart") {
		t.Fatalf("recovered failure reason = %q, want it to explain the interrupted boot", detail.FailureReason)
	}

	// The audit ring is in-memory and the JSONL trail is not replayed, so the
	// new process starts with zero power.on rows: any row after this point is a
	// duplicate created by the replay itself.
	if got := qaAuditTotal(t, base2, "power.on"); got != 0 {
		t.Fatalf("the restarted process started with %d power.on audit rows, want 0 "+
			"(the in-memory audit ring must not be replayed)", got)
	}

	// ---- the core R-3 assertion: the retried requestId is still a replay ----
	status, body = qaCurl(t, http.MethodPost, base2+"/api/instances/"+target+"/power",
		`{"action":"on","requestId":"`+requestID+`"}`, "qa-persist")
	if status != http.StatusOK {
		t.Fatalf("replay after the restart = %d %q, want 200 (the first outcome was accepted)", status, body)
	}
	if !strings.Contains(body, `"idempotentReplay":true`) {
		t.Fatalf("replay after the restart = %q, want idempotentReplay=true — "+
			"without the restored dedup table this requestId boots the desktop a second time", body)
	}
	if !strings.Contains(body, `"state":"BOOT_FAILED"`) {
		t.Fatalf("replay after the restart reports state %q, want the recovered BOOT_FAILED "+
			"(a replay must not re-apply the transition)", body)
	}
	if got := qaAuditTotal(t, base2, "power.on"); got != 0 {
		t.Fatalf("replaying a pre-crash requestId wrote %d power.on audit row(s), want 0", got)
	}

	// A brand new requestId on the recovered instance is a fresh command: the
	// dedup table recovery must not have made the instance unusable.
	status, body = qaCurl(t, http.MethodPost, base2+"/api/instances/"+target+"/power",
		`{"action":"on","requestId":"e2e-persist-2"}`, "qa-persist")
	if status != http.StatusOK || !strings.Contains(body, `"state":"BOOTING"`) {
		t.Fatalf("fresh power on after the restart = %d %q, want 200/BOOTING", status, body)
	}
	if strings.Contains(body, `"idempotentReplay":true`) {
		t.Fatalf("a fresh requestId was reported as a replay: %q", body)
	}
	if got := qaAuditTotal(t, base2, "power.on"); got != 1 {
		t.Fatalf("the fresh command produced %d power.on audit rows, want 1", got)
	}
}

// TestQASessionServerRequiresTURNSecret proves the security gate: the process
// must refuse to start without CLOUDDESK_TURN_SECRET.
func TestQASessionServerRequiresTURNSecret(t *testing.T) {
	root := qaRepoRoot(t)
	bin := qaBuild(t, root, t.TempDir(), "cmd/session-server")

	port := qaFreePort(t)
	// Explicitly clear the variable so an inherited value cannot mask the gate.
	proc := qaStart(t, bin, []string{"CLOUDDESK_TURN_SECRET="},
		"-addr", fmt.Sprintf("127.0.0.1:%d", port))
	code := proc.waitExit(t, 20*time.Second)
	if code == 0 {
		t.Fatalf("session-server started without CLOUDDESK_TURN_SECRET (exit 0)\n%s", proc.outputText())
	}
	if !strings.Contains(proc.outputText(), "CLOUDDESK_TURN_SECRET") {
		t.Fatalf("refusal message does not mention the secret:\n%s", proc.outputText())
	}

	// With the secret the process must come up and answer /healthz.
	port = qaFreePort(t)
	proc2 := qaStart(t, bin, []string{"CLOUDDESK_TURN_SECRET=qa-e2e-secret"},
		"-addr", fmt.Sprintf("127.0.0.1:%d", port))
	qaWaitHTTP(t, fmt.Sprintf("http://127.0.0.1:%d/healthz", port), 20*time.Second, proc2)

	// Real WebSocket: register a control client and receive the TURN
	// credentials the server derives from the injected secret.
	client, err := session.Dial(fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("session.Dial failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	if err := client.Send("register", map[string]string{"role": "control", "deviceName": "qa-e2e"}); err != nil {
		t.Fatalf("register send failed: %v", err)
	}
	var registered struct {
		Result  string `json:"result"`
		ConnSeq uint64 `json:"connSeq"`
	}
	if err := client.ReceiveType("registered", &registered); err != nil {
		t.Fatalf("registered not received: %v", err)
	}
	if registered.Result != "ok" || registered.ConnSeq == 0 {
		t.Fatalf("registered = %+v", registered)
	}
	var creds struct {
		Username   string   `json:"username"`
		Credential string   `json:"credential"`
		URLs       []string `json:"urls"`
		ExpiresAt  int64    `json:"expiresAt"`
	}
	if err := client.ReceiveType("turn_credentials", &creds); err != nil {
		t.Fatalf("turn_credentials not received: %v", err)
	}
	if creds.Username == "" || creds.Credential == "" {
		t.Fatalf("empty TURN credentials: %+v", creds)
	}

	// Heartbeat must be answered with a pong.
	if err := client.Send("heartbeat", map[string]int64{"timestampMs": time.Now().UnixMilli()}); err != nil {
		t.Fatalf("heartbeat send failed: %v", err)
	}
	if err := client.ReceiveType("pong", nil); err != nil {
		t.Fatalf("pong not received: %v", err)
	}

	// A join for an instance nobody registered must be refused, not hang.
	if err := client.Send("join", map[string]string{"instanceId": "ghost", "requestId": "e2e"}); err != nil {
		t.Fatalf("join send failed: %v", err)
	}
	var joined struct {
		Result  string `json:"result"`
		Message string `json:"message"`
	}
	if err := client.ReceiveType("join_result", &joined); err != nil {
		t.Fatalf("join_result not received: %v", err)
	}
	if joined.Result != "error" || !strings.Contains(joined.Message, "offline") {
		t.Fatalf("join for an unknown instance = %+v", joined)
	}
}

// TestQAProcessesShutDownCleanly sends SIGKILL and asserts the ports are freed
// (a stuck listener would break the next start on the same address).
func TestQAProcessesShutDownCleanly(t *testing.T) {
	root := qaRepoRoot(t)
	bin := qaBuild(t, root, t.TempDir(), "cmd/session-server")
	port := qaFreePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	proc := qaStart(t, bin, []string{"CLOUDDESK_TURN_SECRET=qa-e2e-secret"}, "-addr", addr)
	qaWaitHTTP(t, "http://"+addr+"/healthz", 20*time.Second, proc)

	// A second instance on the same port must be refused by the OS.
	second := qaStart(t, bin, []string{"CLOUDDESK_TURN_SECRET=qa-e2e-secret"}, "-addr", addr)
	if code := second.waitExit(t, 20*time.Second); code == 0 {
		t.Fatalf("a second session-server bound the same address")
	}

	_ = proc.cmd.Process.Kill()
	_, _ = proc.cmd.Process.Wait()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		listener, err := net.Listen("tcp", addr)
		if err == nil {
			_ = listener.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("address %s was not released after the process was killed", addr)
}

// truncate shortens a string for failure messages.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
