package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clouddesk/clouddesk/mgmt"
)

// fakeEnv builds a getenv function for resolveAuthConfig tests.
func fakeEnv(pairs map[string]string) func(string) string {
	return func(key string) string { return pairs[key] }
}

// TestResolveAuthConfig_FlagBeatsEnv pins the assembly precedence (E-4, N-1
// gap b): an explicit flag beats the environment variable.
func TestResolveAuthConfig_FlagBeatsEnv(t *testing.T) {
	env := fakeEnv(map[string]string{
		"CLOUDDESK_API_TOKEN":   "env-api-secret",
		"CLOUDDESK_ADMIN_TOKEN": "env-admin-secret",
	})
	cfg := resolveAuthConfig("flag-api-secret", "flag-admin-secret", false, env)
	if cfg.APIToken != "flag-api-secret" {
		t.Errorf("APIToken = %q, want the flag value", cfg.APIToken)
	}
	if cfg.AdminToken != "flag-admin-secret" {
		t.Errorf("AdminToken = %q, want the flag value", cfg.AdminToken)
	}
	if cfg.Disabled {
		t.Error("Disabled = true, want false")
	}
	if !cfg.Enabled() || !cfg.APIGuarded() || cfg.AuditOnly() {
		t.Errorf("posture helpers: Enabled=%v APIGuarded=%v AuditOnly=%v, want true/true/false",
			cfg.Enabled(), cfg.APIGuarded(), cfg.AuditOnly())
	}
}

// TestResolveAuthConfig_EmptyFlagFallsBackToEnv pins the documented
// precedence: an explicitly empty flag falls back to the env value, and
// copy-pasted whitespace is trimmed so comparisons do not fail.
func TestResolveAuthConfig_EmptyFlagFallsBackToEnv(t *testing.T) {
	env := fakeEnv(map[string]string{
		"CLOUDDESK_API_TOKEN":   "  env-api-secret  ",
		"CLOUDDESK_ADMIN_TOKEN": "env-admin-secret",
	})
	cfg := resolveAuthConfig("", "flag-admin-secret", false, env)
	if cfg.APIToken != "env-api-secret" {
		t.Errorf("APIToken = %q, want the trimmed env value", cfg.APIToken)
	}
	if cfg.AdminToken != "flag-admin-secret" {
		t.Errorf("AdminToken = %q, want the flag value", cfg.AdminToken)
	}
}

// TestResolveAuthConfig_AuthDisabledOverridesEverything pins that
// -auth-disabled wins over any token, flag or env.
func TestResolveAuthConfig_AuthDisabledOverridesEverything(t *testing.T) {
	env := fakeEnv(map[string]string{
		"CLOUDDESK_API_TOKEN":   "env-api-secret",
		"CLOUDDESK_ADMIN_TOKEN": "env-admin-secret",
	})
	cfg := resolveAuthConfig("flag-api-secret", "flag-admin-secret", true, env)
	if !cfg.Disabled {
		t.Fatal("Disabled = false, want true")
	}
	if cfg.Enabled() {
		t.Error("Enabled() = true: -auth-disabled must turn authentication off regardless of configured tokens")
	}
	if cfg.APIToken != "flag-api-secret" || cfg.AdminToken != "flag-admin-secret" {
		t.Error("tokens must still be carried in the config even while disabled (they simply do not gate)")
	}
}

// TestResolveAuthConfig_AdminOnlyIsAuditOnlyPosture pins the audit-only
// posture at the assembly layer: only an admin token configured, no API
// token anywhere.
func TestResolveAuthConfig_AdminOnlyIsAuditOnlyPosture(t *testing.T) {
	cfg := resolveAuthConfig("", "admin-secret", false, fakeEnv(nil))
	if !cfg.Enabled() {
		t.Error("Enabled() = false, want true (either token enables auth)")
	}
	if !cfg.AuditOnly() {
		t.Error("AuditOnly() = false, want true")
	}
	if cfg.APIGuarded() {
		t.Error("APIGuarded() = true, want false (the instance API has no credential of its own)")
	}
}

// TestResolveAuthConfig_DualTokens pins the dual-token posture.
func TestResolveAuthConfig_DualTokens(t *testing.T) {
	cfg := resolveAuthConfig("api-secret", "admin-secret", false, fakeEnv(nil))
	if !cfg.Enabled() || !cfg.APIGuarded() || cfg.AuditOnly() {
		t.Errorf("posture helpers: Enabled=%v APIGuarded=%v AuditOnly=%v, want true/true/false",
			cfg.Enabled(), cfg.APIGuarded(), cfg.AuditOnly())
	}
	if cfg.AdminFallsBackToAPIToken() {
		t.Error("AdminFallsBackToAPIToken() = true, want false (a dedicated admin token is set)")
	}
}

// TestResolveAuthConfig_DevModeWhenNothingConfigured pins dev mode: no flags,
// no env.
func TestResolveAuthConfig_DevModeWhenNothingConfigured(t *testing.T) {
	cfg := resolveAuthConfig("", "", false, fakeEnv(nil))
	if cfg.Enabled() {
		t.Error("Enabled() = true, want false (dev mode)")
	}
}

// TestResolveStoreLimits_FallsBackWithWarn pins E-3 validation: non-positive
// store limits fall back to the library defaults.
func TestResolveStoreLimits_FallsBackWithWarn(t *testing.T) {
	lines, cmds := resolveStoreLimits(-1, 0)
	if lines != mgmt.DefaultMaxStoreLines || cmds != mgmt.DefaultMaxStoreCmds {
		t.Fatalf("resolveStoreLimits(-1, 0) = (%d, %d), want the defaults (%d, %d)",
			lines, cmds, mgmt.DefaultMaxStoreLines, mgmt.DefaultMaxStoreCmds)
	}
	lines, cmds = resolveStoreLimits(64, 32)
	if lines != 64 || cmds != 32 {
		t.Fatalf("resolveStoreLimits(64, 32) = (%d, %d), want (64, 32)", lines, cmds)
	}
}

// TestResolveAuditRotation_FallsBackWithWarn pins E-2 validation:
// non-positive rotation parameters fall back to 10 MiB / 5 files.
func TestResolveAuditRotation_FallsBackWithWarn(t *testing.T) {
	maxBytes, files := resolveAuditRotation(0, -3)
	if maxBytes != mgmt.DefaultAuditMaxSizeBytes || files != mgmt.DefaultAuditMaxFiles {
		t.Fatalf("resolveAuditRotation(0, -3) = (%d, %d), want (%d, %d)",
			maxBytes, files, mgmt.DefaultAuditMaxSizeBytes, mgmt.DefaultAuditMaxFiles)
	}
	maxBytes, files = resolveAuditRotation(2, 7)
	if maxBytes != 2<<20 || files != 7 {
		t.Fatalf("resolveAuditRotation(2, 7) = (%d, %d), want (%d, 7)", maxBytes, files, 2<<20)
	}
}

// syncBuffer is a mutex-guarded bytes.Buffer: the exec package's copy
// goroutine writes the child's stderr while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestMgmtServer_StoreLimitFlagsReachTheStore runs the real binary with tiny
// store limits (E-3): 40 power commands would leave ~43 lines in state.jsonl
// under the 4096-line default; with -max-store-lines 8 the file must stay
// bounded by compaction, which proves the flag actually reached
// OpenJSONLStoreWithLimits in the assembled process.
func TestMgmtServer_StoreLimitFlagsReachTheStore(t *testing.T) {
	if testing.Short() {
		t.Skip("process-level test; skipped in -short mode")
	}
	bin := buildMgmtServer(t)
	dataDir := filepath.Join(t.TempDir(), "data")

	cmd := exec.Command(bin,
		"-addr", "127.0.0.1:0",
		"-data-dir", dataDir,
		"-static-dir=", // no console assets needed
		"-seed", "3",
		"-max-store-lines", "8",
		"-max-store-cmds", "4",
	)
	stderr := &syncBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start mgmt-server: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	baseURL := waitForListener(t, stderr)
	client := &http.Client{Timeout: 5 * time.Second}

	// Discover a seeded instance.
	resp, err := client.Get(baseURL + "/api/instances")
	if err != nil {
		t.Fatalf("GET /api/instances: %v", err)
	}
	var list struct {
		Instances []struct {
			ID string `json:"id"`
		} `json:"instances"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		resp.Body.Close()
		t.Fatalf("decode instance list: %v", err)
	}
	resp.Body.Close()
	if len(list.Instances) == 0 {
		t.Fatal("no seeded instances; the store-limit e2e cannot proceed")
	}
	instanceID := list.Instances[0].ID

	// 40 distinct requestIds: the first is accepted, the rest are rejected
	// (BOOTING + on), and every one of them is persisted as a command record.
	for i := 0; i < 40; i++ {
		body := fmt.Sprintf(`{"action":"on","requestId":"e3-%02d"}`, i)
		resp, err := client.Post(baseURL+"/api/instances/"+instanceID+"/power",
			"application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("power request %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		want := http.StatusConflict
		if i == 0 {
			want = http.StatusOK
		}
		if resp.StatusCode != want {
			t.Fatalf("power request %d = %d, want %d", i, resp.StatusCode, want)
		}
	}

	// Kill hard: every append is a complete single write, so the file on disk
	// is already accurate (Close would only add an fsync).
	if err := cmd.Process.Kill(); err != nil {
		t.Logf("kill mgmt-server: %v", err)
	}
	_, _ = cmd.Process.Wait()

	data, err := os.ReadFile(filepath.Join(dataDir, "state.jsonl"))
	if err != nil {
		t.Fatalf("read state.jsonl: %v", err)
	}
	content := string(data)
	lines := strings.Count(content, "\n")
	if lines > 20 {
		t.Fatalf("state.jsonl has %d lines after 40 commands with -max-store-lines 8; the flag did not reach the store (the 4096-line default would never compact here)", lines)
	}
	if lines < 3 {
		t.Fatalf("state.jsonl has %d lines, want at least the per-instance snapshot (3 seeded instances)", lines)
	}
	if !strings.Contains(content, `"kind":"instance"`) {
		t.Error("state.jsonl lost its instance records; compaction must always keep the newest record per instance")
	}
	if !strings.Contains(content, `"kind":"command"`) {
		t.Error("state.jsonl lost its command records; compaction must keep the newest command outcomes")
	}
}

// buildMgmtServer compiles the mgmt-server binary into a scratch directory.
func buildMgmtServer(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "mgmt-server-e2e")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, ".")
	out, err := build.CombinedOutput()
	if err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// waitForListener blocks until the server logs its listening address (log
// output goes to stderr).
func waitForListener(t *testing.T, stderr *syncBuffer) string {
	t.Helper()
	re := regexp.MustCompile(`listening on http://(\S+)`)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if match := re.FindStringSubmatch(stderr.String()); match != nil {
			return "http://" + match[1]
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("mgmt-server did not report a listening address within 15s; stderr:\n%s", stderr.String())
	return ""
}
