package e2e

// QA hygiene guards: the repository must not contain hard-coded secrets, and
// the shipped console must not embed credentials either. These are cheap
// regression guards for a security gate that a future commit could break.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// qaSecretPattern matches an assignment of a quoted literal to a
// secret-looking identifier (the shape a hard-coded credential takes).
var qaSecretPattern = regexp.MustCompile(
	`(?i)\b(secret|password|passwd|pwd|token|apikey|api_key|accesskey|privatekey)\b\s*(:?=)+\s*"[^"]{6,}"`)

// qaAllowedLiterals lists the deliberately fake values used by tests and
// configuration defaults.
var qaAllowedLiterals = []string{
	"test-secret", "qa-secret", "qa-e2e-secret",
	"CLOUDDESK_TURN_SECRET", "258EAFA5-E914-47DA-95CA-C5AB0DC85B11",
}

// TestQANoHardcodedSecretsInSource scans every non-test Go file and the web
// console for hard-coded credentials.
func TestQANoHardcodedSecretsInSource(t *testing.T) {
	root := qaRepoRoot(t)
	offenders := make([]string, 0, 4)

	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil // unreadable entries are not this test's concern
		}
		if info.IsDir() {
			switch info.Name() {
			case ".git", "node_modules", "dist", "build":
				return filepath.SkipDir
			}
			return nil
		}
		name := info.Name()
		isGo := strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
		isWeb := strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".html")
		if !isGo && !isWeb {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		for _, line := range strings.Split(string(data), "\n") {
			if !qaSecretPattern.MatchString(line) {
				continue
			}
			allowed := false
			for _, literal := range qaAllowedLiterals {
				if strings.Contains(line, literal) {
					allowed = true
					break
				}
			}
			if !allowed {
				offenders = append(offenders, rel+": "+strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk failed: %v", err)
	}
	if len(offenders) > 0 {
		t.Fatalf("hard-coded secret candidates found:\n%s", strings.Join(offenders, "\n"))
	}
}

// TestQATURNSecretOnlyFromEnvironment asserts the TURN secret enters the
// process exclusively through the documented environment variable.
func TestQATURNSecretOnlyFromEnvironment(t *testing.T) {
	root := qaRepoRoot(t)
	data, err := os.ReadFile(filepath.Join(root, "cmd", "session-server", "main.go"))
	if err != nil {
		t.Fatalf("read session-server main: %v", err)
	}
	source := string(data)
	if !strings.Contains(source, `os.Getenv("CLOUDDESK_TURN_SECRET")`) {
		t.Fatalf("session-server no longer reads CLOUDDESK_TURN_SECRET from the environment")
	}
	if !strings.Contains(source, "must be set") {
		t.Fatalf("session-server lost its explicit guard message for a missing secret")
	}
}
