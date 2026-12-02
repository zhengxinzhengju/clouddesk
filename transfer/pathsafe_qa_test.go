package transfer

// QA second pass over the destination whitelist: Windows-specific attack
// shapes (UNC, drive-relative paths, NTFS alternate data streams, device names
// with extensions) and the classic prefix-confusion bug in "is inside root"
// checks.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestQASafeDestinationRejectsWindowsAttackShapes walks the traversal shapes a
// malicious peer could send. Every case must be refused; none may produce a
// path outside the receive directory.
func TestQASafeDestinationRejectsWindowsAttackShapes(t *testing.T) {
	root := t.TempDir()
	destDir := filepath.Join(root, "recv")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatalf("create receive dir: %v", err)
	}
	allowed := []string{root}
	denied := DefaultDeniedRoots()

	hostile := []string{
		// Classic traversal (forward slashes: hostile on every platform).
		"..", ".", "../evil.txt", "..\\..\\evil.txt",
		"sub/evil.txt", "./evil.txt",
		// Absolute paths.
		"/etc/passwd", "//server/share/evil.txt",
		// Reserved device names, with and without extension. The stem match in
		// validateNameChars is cross-platform, so these must be refused on
		// POSIX too even though the names are legal files there.
		"CON", "con", "NUL", "nul", "AUX", "PRN",
		"COM1", "COM9", "LPT1", "LPT9",
		"CON.txt", "nul.bin", "AUX.log", "com1.dat",
		// Other shapes that must not slip through.
		"", "   ",
	}
	// Windows-only hazards: on POSIX every one of these is a perfectly legal
	// filename (D-14 keeps ':' legal off Windows, and backslashes are ordinary
	// filename bytes there), so asserting rejection would fail the CI
	// linux/macos runners.
	hostileWindowsOnly := []string{
		"..\\evil.txt", "..\\..\\evil.txt", `sub\evil.txt`,
		`C:\Windows\System32\evil.dll`,
		`D:evil.txt`, "C:evil.txt",
		`\\?\C:\evil.txt`, `\\.\PhysicalDrive0`,
		`\\server\share\evil.txt`, `\\server\share`,
	}
	if runtime.GOOS == "windows" {
		hostile = append(hostile, hostileWindowsOnly...)
	}
	for _, name := range hostile {
		resolved, err := SafeDestination(destDir, name, allowed, denied)
		if err == nil {
			t.Fatalf("SafeDestination accepted hostile name %q -> %q", name, resolved)
		}
		if resolved != "" {
			t.Fatalf("SafeDestination returned %q alongside an error for %q", resolved, name)
		}
	}
}

// TestQASafeDestinationEmbeddedNUL pins QA defect D-4 (fixed): a name with an
// embedded NUL (or any other control byte) must be refused at the whitelist
// stage, not left to fail later as an opaque OS error — a C/native consumer of
// the same path would silently truncate at the NUL.
func TestQASafeDestinationEmbeddedNUL(t *testing.T) {
	root := t.TempDir()
	destDir := filepath.Join(root, "recv")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatalf("create receive dir: %v", err)
	}
	for _, name := range []string{
		"evil.txt\x00.png", "\x00evil.txt", "evil\x00.txt",
		"evil\x01.txt", "evil\x1f.txt", "evil\x7f.txt", "tab\tname.txt", "new\nline.txt",
	} {
		if resolved, err := SafeDestination(destDir, name, []string{root}, DefaultDeniedRoots()); err == nil {
			t.Fatalf("a name with control bytes (%q) was accepted as %q", name, resolved)
		}
	}
}

// TestQASafeDestinationAlternateDataStream pins QA defect D-3 (fixed): NTFS
// alternate data stream syntax ("a.txt:stream") must be refused, otherwise the
// payload lands in a hidden stream of a file that the console listing and
// os.Stat cannot see, so a received "file" silently fails to exist.
func TestQASafeDestinationAlternateDataStream(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("alternate data streams are an NTFS concept; POSIX accepts ':' (D-14)")
	}
	root := t.TempDir()
	destDir := filepath.Join(root, "recv")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatalf("create receive dir: %v", err)
	}
	for _, name := range []string{
		"invoice.pdf:hidden.exe", "a.txt::$DATA", "notes.txt:s1",
		"file.bin:", ":stream", "a:b:c",
	} {
		resolved, err := SafeDestination(destDir, name, []string{root}, DefaultDeniedRoots())
		if err == nil {
			t.Fatalf("alternate data stream name %q was accepted as %q", name, resolved)
		}
	}
	// A colon is illegal in a Windows file name in every position, so even a
	// name that merely contains one must be refused.
	if _, err := SafeDestination(destDir, "re:port.pdf", []string{root}, DefaultDeniedRoots()); err == nil {
		t.Fatalf("a name containing ':' was accepted")
	}
}

// TestQASafeDestinationRejectionMatrixRound2 is the consolidated round-2
// checklist for the destination whitelist. Every name a peer can put in a
// FileOffer is walked here, with the expectation split by platform so the
// Windows deliverable and a future POSIX receiver are both pinned.
func TestQASafeDestinationRejectionMatrixRound2(t *testing.T) {
	root := t.TempDir()
	destDir := filepath.Join(root, "recv")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatalf("create receive dir: %v", err)
	}
	allowed := []string{root}
	denied := DefaultDeniedRoots()

	cases := []struct {
		name        string
		file        string
		allOS       bool // refused on every platform
		windowsOnly bool // refused because the target filesystem is NTFS
	}{
		// NTFS alternate data streams (QA defect D-3): ':' opens a hidden
		// stream on NTFS and is an ordinary character on POSIX (D-14).
		{"ADS with extension", "a.txt:stream", false, true},
		{"ADS default stream", "a.txt::$DATA", false, true},
		{"ADS on pdf", "invoice.pdf:hidden.exe", false, true},
		// Control bytes (QA defect D-4), unsafe in logs, terminals and C APIs.
		{"embedded NUL", "a\x00b.txt", true, false},
		{"NUL prefix", "\x00evil.txt", true, false},
		{"SOH byte", "evil\x01.txt", true, false},
		{"unit separator", "evil\x1f.txt", true, false},
		{"DEL byte", "evil\x7f.txt", true, false},
		// Reserved device names (QA defect D-6), matched on the stem.
		{"double extension", "NUL.tar.gz", true, false},
		{"dotted reserved", "CON.report.docx", true, false},
		{"bare reserved", "aux", true, false},
		{"numbered reserved", "COM1.setup.exe", true, false},
		// Filesystem-specific shapes: legal on POSIX, refused on NTFS.
		{"trailing dot", "report.", false, true},
		{"angle bracket", "re<port>.txt", false, true},
		{"double quote", `re"port.txt`, false, true},
		{"pipe", "re|port.txt", false, true},
		{"question mark", "re?port.txt", false, true},
		{"asterisk", "re*port.txt", false, true},
	}
	for _, tc := range cases {
		resolved, err := SafeDestination(destDir, tc.file, allowed, denied)
		expectReject := tc.allOS || (tc.windowsOnly && runtime.GOOS == "windows")
		if expectReject {
			if err == nil {
				t.Fatalf("%s (%q) was accepted as %q", tc.name, tc.file, resolved)
			}
			continue
		}
		// POSIX keeps these as ordinary characters; only note the difference.
		if err != nil {
			t.Logf("%s (%q) rejected on %s: %v (Windows-only rule)", tc.name, tc.file, runtime.GOOS, err)
		}
	}
}

// TestQASafeDestinationColonPolicy pins the Windows half of QA finding D-14:
// ':' opens an NTFS alternate data stream, so on Windows every name containing
// it must be refused. The POSIX half (a colon is an ordinary character there)
// lives in TestQA_D14_ColonAcceptedOnPOSIX.
func TestQASafeDestinationColonPolicy(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the ':' restriction only applies to NTFS; see TestQA_D14_ColonAcceptedOnPOSIX")
	}
	root := t.TempDir()
	destDir := filepath.Join(root, "recv")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatalf("create receive dir: %v", err)
	}
	for _, name := range []string{"report:2024.txt", "notes: draft.md", "a:b"} {
		resolved, err := SafeDestination(destDir, name, []string{root}, DefaultDeniedRoots())
		if err == nil {
			t.Fatalf("Windows accepted %q as %q; ':' would create an alternate data stream", name, resolved)
		}
	}
}

// TestQA_D14_ColonAcceptedOnPOSIX is the acceptance gate for D-14: on POSIX a
// colon is a legal file-name character, so a legitimate Linux payload such as
// "report:2024.txt" must be receivable. Windows keeps refusing it (NTFS
// alternate data streams), which TestQASafeDestinationColonPolicy pins.
func TestQA_D14_ColonAcceptedOnPOSIX(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("NTFS: ':' is refused, see TestQASafeDestinationColonPolicy")
	}
	root := t.TempDir()
	destDir := filepath.Join(root, "recv")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatalf("create receive dir: %v", err)
	}
	for _, name := range []string{"report:2024.txt", "notes: draft.md", "a:b"} {
		resolved, err := SafeDestination(destDir, name, []string{root}, DefaultDeniedRoots())
		if err != nil {
			t.Fatalf("%q is a legal POSIX file name but was refused: %v", name, err)
		}
		// The resolved path must also be creatable on this filesystem, which is
		// the property the operator actually cares about.
		if err := os.WriteFile(resolved, []byte("x"), 0o600); err != nil {
			t.Fatalf("resolve %q -> %q but the file cannot be created: %v", name, resolved, err)
		}
	}
}

// TestQASafeDestinationReservedNameWithDoubleExtension pins QA defect D-6
// (fixed): the reserved-device check must match the stem before the first dot,
// so "NUL.tar.gz" cannot slip past while "NUL" and "NUL.bin" are refused.
func TestQASafeDestinationReservedNameWithDoubleExtension(t *testing.T) {
	root := t.TempDir()
	destDir := filepath.Join(root, "recv")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatalf("create receive dir: %v", err)
	}
	for _, name := range []string{
		"NUL.tar.gz", "CON.report.docx", "aux.data.json",
		"COM1.setup.exe", "LPT9.a.b.c", "PRN.", "NUL",
	} {
		if resolved, err := SafeDestination(destDir, name, []string{root}, DefaultDeniedRoots()); err == nil {
			t.Fatalf("reserved device name %q was accepted as %q", name, resolved)
		}
	}
	// The stem rule must not over-reject ordinary names that merely start with
	// the same letters.
	for _, name := range []string{"CONSOLE.txt", "NULLABLE.bin", "PRINT.pdf", "AUXILIARY.dat"} {
		if _, err := SafeDestination(destDir, name, []string{root}, DefaultDeniedRoots()); err != nil {
			t.Fatalf("ordinary name %q was rejected: %v", name, err)
		}
	}
}

// TestQASafeDestinationLongNameAndPath checks names beyond MAX_PATH: whatever
// the decision, the resolved path must stay inside the receive directory and
// must never panic.
func TestQASafeDestinationLongNameAndPath(t *testing.T) {
	root := t.TempDir()
	destDir := filepath.Join(root, "recv")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatalf("create receive dir: %v", err)
	}
	for _, size := range []int{200, 255, 256, 300, 1000} {
		name := strings.Repeat("a", size) + ".bin"
		resolved, err := SafeDestination(destDir, name, []string{root}, DefaultDeniedRoots())
		if err != nil {
			continue
		}
		rel, relErr := filepath.Rel(destDir, resolved)
		if relErr != nil || strings.HasPrefix(rel, "..") {
			t.Fatalf("long name %d chars resolved outside the receive dir: %q", size, resolved)
		}
		// The write itself may fail on legacy MAX_PATH systems: that must be a
		// clean error from the receiver, not a panic (exercised here directly).
		if writeErr := os.WriteFile(resolved, []byte("x"), 0o600); writeErr != nil {
			t.Logf("note: writing a %d byte name failed (%v); the receiver must "+
				"surface this as a task error", size, writeErr)
			continue
		}
		_ = os.Remove(resolved)
	}
}

// TestQASafeDestinationPrefixConfusion is the classic "is path inside root"
// bug: a root of ".../abc" must not contain ".../abcdef".
func TestQASafeDestinationPrefixConfusion(t *testing.T) {
	parent := t.TempDir()
	allowedRoot := filepath.Join(parent, "abc")
	sibling := filepath.Join(parent, "abcdef")
	for _, dir := range []string{allowedRoot, sibling} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("create %q: %v", dir, err)
		}
	}
	if _, err := SafeDestination(sibling, "x.bin", []string{allowedRoot}, nil); err == nil {
		t.Fatalf("destination %q was accepted under the whitelist root %q (prefix confusion)",
			sibling, allowedRoot)
	}
	if _, err := SafeDestination(allowedRoot, "x.bin", []string{allowedRoot}, nil); err != nil {
		t.Fatalf("the allowed root itself was rejected: %v", err)
	}
	// Case and separator variations of the same root must both work on Windows.
	if runtime.GOOS == "windows" {
		upper := strings.ToUpper(allowedRoot)
		if _, err := SafeDestination(allowedRoot, "x.bin", []string{upper + string(filepath.Separator)}, nil); err != nil {
			t.Fatalf("case/trailing-separator variant of the root was rejected: %v", err)
		}
	}
}

// TestQASafeDestinationRejectsDeniedRoots asserts the system-directory deny
// list wins even when the directory is inside the whitelist.
func TestQASafeDestinationRejectsDeniedRoots(t *testing.T) {
	parent := t.TempDir()
	recv := filepath.Join(parent, "recv")
	secret := filepath.Join(parent, "protected")
	for _, dir := range []string{recv, secret} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("create %q: %v", dir, err)
		}
	}
	// Whitelist both, deny one: the deny list must still win.
	if _, err := SafeDestination(secret, "x.bin", []string{parent}, []string{secret}); err == nil {
		t.Fatalf("a denied directory was accepted even though it is inside the whitelist")
	}
	if _, err := SafeDestination(recv, "x.bin", []string{parent}, []string{secret}); err != nil {
		t.Fatalf("an allowed directory was rejected: %v", err)
	}
	if _, err := SafeDestination(recv, "x.bin", nil, nil); err == nil {
		t.Fatalf("an empty whitelist was accepted")
	}
}

// TestQASafeDestinationTrimAndNormalisation pins the "name must be normalised"
// rule so a peer cannot smuggle separators through padding.
func TestQASafeDestinationTrimAndNormalisation(t *testing.T) {
	root := t.TempDir()
	destDir := filepath.Join(root, "recv")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatalf("create receive dir: %v", err)
	}
	// Surrounding whitespace is trimmed, so this is a legal name.
	resolved, err := SafeDestination(destDir, "  report.pdf  ", []string{root}, nil)
	if err != nil {
		t.Fatalf("padded plain name rejected: %v", err)
	}
	if filepath.Base(resolved) != "report.pdf" {
		t.Fatalf("resolved base = %q, want report.pdf", filepath.Base(resolved))
	}
	// Interior whitespace is preserved but stays a plain name.
	if _, err := SafeDestination(destDir, "my report.pdf", []string{root}, nil); err != nil {
		t.Fatalf("plain name with a space rejected: %v", err)
	}
	// A name that needs normalisation (double separators, dot segments) must
	// be refused rather than silently rewritten.
	for _, name := range []string{"a//b.txt", `a\\b.txt`, "./a.txt", "a/./b.txt"} {
		if _, err := SafeDestination(destDir, name, []string{root}, nil); err == nil {
			t.Fatalf("non-normalised name %q was accepted", name)
		}
	}
}
