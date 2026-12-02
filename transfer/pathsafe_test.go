package transfer

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/clouddesk/clouddesk/proto"
)

func TestSafeDestinationAcceptsPlainName(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, "recv")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	full, err := SafeDestination(dest, "report.pdf", []string{root}, nil)
	if err != nil {
		t.Fatalf("SafeDestination failed: %v", err)
	}
	want := filepath.Join(dest, "report.pdf")
	if filepath.Clean(full) != filepath.Clean(want) {
		t.Errorf("path = %q, want %q", full, want)
	}
}

func TestSafeDestinationRejectsUnsafeNames(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, "recv")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	cases := []struct {
		name string
		file string
		win  bool // Windows-only hazard: a legal filename on POSIX
	}{
		{"empty", "", false},
		{"dot", ".", false},
		{"dotdot", "..", false},
		{"traversal", "../evil.txt", false},
		{"nested traversal", "a/../../evil.txt", false},
		{"subdirectory", "sub/evil.txt", false},
		{"absolute unix", "/etc/passwd", false},
		{"absolute windows", `C:\Windows\evil.exe`, true},
		{"reserved device", "CON.txt", false},
		{"reserved device lower", "lpt1.log", false},
		{"reserved device double extension", "NUL.tar.gz", false},
		{"reserved device with dots", "CON.report.docx", false},
		{"ntfs alternate data stream", "invoice.pdf:hidden.exe", true},
		{"ntfs stream attribute", "a.txt::$DATA", true},
		{"embedded NUL", "evil.txt\x00.png", false},
		{"embedded control byte", "tab\there.txt", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.win && runtime.GOOS != "windows" {
				t.Skipf("%q is only hostile on Windows (D-14: ':' and '\\' are legal filename bytes on POSIX)", tc.file)
			}
			if _, err := SafeDestination(dest, tc.file, []string{root}, nil); err == nil {
				t.Errorf("SafeDestination(%q) accepted an unsafe name", tc.file)
			}
		})
	}
}

func TestSafeDestinationEnforcesWhitelist(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if _, err := SafeDestination(outside, "file.txt", []string{root}, nil); err == nil {
		t.Error("destination outside the whitelist was accepted")
	}
	if _, err := SafeDestination(root, "file.txt", nil, nil); err == nil {
		t.Error("missing whitelist was accepted")
	}
}

func TestSafeDestinationRejectsDeniedRoots(t *testing.T) {
	root := t.TempDir()
	denied := filepath.Join(root, "system")
	dest := filepath.Join(denied, "recv")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	if _, err := SafeDestination(dest, "file.txt", []string{root}, []string{denied}); err == nil {
		t.Error("destination inside a denied root was accepted")
	}
}

// TestSafeDestinationRejectsWindowsTrailingDotOrSpace covers the Windows alias
// collision where "report." and "report " resolve to "report".
func TestSafeDestinationRejectsWindowsTrailingDotOrSpace(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("filesystem comment: only Windows strips trailing dots/spaces")
	}
	root := t.TempDir()
	dest := filepath.Join(root, "recv")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	// Surrounding spaces are trimmed by SafeDestination (QA-pinned contract);
	// trailing dots are the remaining Windows alias risk.
	for _, name := range []string{"report.", "report.png."} {
		if _, err := SafeDestination(dest, name, []string{root}, nil); err == nil {
			t.Errorf("SafeDestination(%q) accepted a trailing dot/space name", name)
		}
	}
}

// TestReceiverRejectsAlternateDataStreamOffer checks the guard at the inbound
// offer boundary, not just inside SafeDestination. The expectation is split by
// platform (D-14): NTFS alternate data streams are a Windows hazard, while ':'
// is an ordinary file-name character on POSIX.
func TestReceiverRejectsAlternateDataStreamOffer(t *testing.T) {
	parent := t.TempDir()
	recvDir := filepath.Join(parent, "recv")
	if err := os.MkdirAll(recvDir, 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	cfg := ReceiverConfig{DestDir: recvDir, AllowedRoots: []string{parent}}
	offer := &proto.FileOffer{TransferID: 31, FileName: "report.pdf:hidden.exe", FileSize: 8, ChunkSize: 4}
	receiver, err := NewReceiver(&captureStream{}, cfg, offer)
	if runtime.GOOS == "windows" {
		if err == nil {
			_ = receiver.Close()
			t.Fatal("alternate data stream offer was accepted on Windows")
		}
		return
	}
	// POSIX: the same offer is a legal file name and must be accepted.
	if err != nil {
		t.Fatalf("POSIX rejected the legal name %q: %v", offer.FileName, err)
	}
	if err := receiver.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
}

// TestRegression_D3_NTFSAlternateDataStream is the QA defect D-3 regression:
// Windows must refuse names carrying an NTFS alternate data stream, while
// POSIX keeps ':' as a legal file-name character.
func TestRegression_D3_NTFSAlternateDataStream(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, "recv")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	streamNames := []string{"a.txt:stream", "invoice.pdf:hidden.exe", `a.txt::$DATA`}
	if runtime.GOOS == "windows" {
		for _, name := range streamNames {
			if _, err := SafeDestination(dest, name, []string{root}, nil); err == nil {
				t.Errorf("SafeDestination(%q) accepted an NTFS alternate data stream name", name)
			}
		}
		return
	}
	// POSIX: ':' is a plain character, so the name must stay usable.
	if _, err := SafeDestination(dest, "a.txt:stream", []string{root}, nil); err != nil {
		t.Errorf("POSIX name containing ':' was rejected: %v", err)
	}
}

// TestRegression_D4_EmbeddedNULRejected is the QA defect D-4 regression: a NUL
// byte inside the name must be rejected up front instead of failing later in
// os.OpenFile with a raw OS error.
func TestRegression_D4_EmbeddedNULRejected(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, "recv")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	for _, name := range []string{"evil.txt\x00.png", "\x00start.bin", "trailing.bin\x00"} {
		if _, err := SafeDestination(dest, name, []string{root}, nil); err == nil {
			t.Errorf("SafeDestination(%q) accepted an embedded NUL", name)
		}
	}
}

func TestDefaultDeniedRootsNonEmpty(t *testing.T) {
	if roots := DefaultDeniedRoots(); len(roots) == 0 {
		t.Error("DefaultDeniedRoots returned nothing")
	}
}
