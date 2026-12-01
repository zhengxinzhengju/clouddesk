package transfer

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/clouddesk/clouddesk/proto"
)

// emptySHA256 is the SHA-256 of the empty input (D-9 contract).
const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// zeroByteOffer builds a FileOffer for a zero-byte transfer.
func zeroByteOffer(transferID uint64, name string, digest [sha256.Size]byte, chunkSize uint32) *proto.FileOffer {
	return &proto.FileOffer{
		TransferID: transferID,
		FileName:   name,
		FileSize:   0,
		SHA256:     digest,
		ChunkSize:  chunkSize,
	}
}

// TestRegression_D14_ColonPolicy pins the platform split of ':' in file names.
//
// On POSIX ':' is an ordinary character ("report:2024.txt" is a legal file), so
// the receiver must accept it. On Windows ':' introduces an NTFS alternate data
// stream, which hides the payload from directory listings, so it must be
// refused with an explanation.
func TestRegression_D14_ColonPolicy(t *testing.T) {
	root := t.TempDir()
	destDir := filepath.Join(root, "recv")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatalf("create receive dir: %v", err)
	}
	for _, name := range []string{"report:2024.txt", "notes: draft.md", "a:b"} {
		resolved, err := SafeDestination(destDir, name, []string{root}, DefaultDeniedRoots())
		if runtime.GOOS == "windows" {
			if err == nil {
				t.Fatalf("Windows accepted %q as %q: ':' would create an alternate data stream", name, resolved)
			}
			// "a:b" is caught earlier as a drive-relative volume name; the
			// remaining shapes must name the ADS rule explicitly.
			if !strings.HasPrefix(name, "a:") && !strings.Contains(err.Error(), "alternate data streams") {
				t.Errorf("Windows rejection of %q should explain the ADS rule, got: %v", name, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("POSIX rejected the legal file name %q: %v", name, err)
		}
		if filepath.Base(resolved) != name {
			t.Errorf("resolved %q to %q, want the name preserved", name, filepath.Base(resolved))
		}
	}
	// Control bytes stay refused everywhere: they break logs, shells and C APIs.
	for _, name := range []string{"a\x00b.txt", "a\x01b.txt", "a\x7fb.txt"} {
		if resolved, err := SafeDestination(destDir, name, []string{root}, DefaultDeniedRoots()); err == nil {
			t.Fatalf("control byte in %q was accepted as %q on %s", name, resolved, runtime.GOOS)
		}
	}
}

// TestRegression_D9_EmptyFileTransferSucceeds is the product decision of D-9: a
// zero-byte file is transferable. The sender emits no FileChunk, goes straight
// to FileComplete, and the receiver creates an empty file whose SHA-256 matches
// the digest of the empty input.
func TestRegression_D9_EmptyFileTransferSucceeds(t *testing.T) {
	parent := t.TempDir()
	sendM, recvM, toReceiver, recvDir := newTestPair(t, parent, SenderConfig{}, ManagerConfig{})
	src := writeTestFile(t, parent, "empty.bin", 0)

	view, err := sendM.SendFile(context.Background(), src)
	if err != nil {
		t.Fatalf("SendFile(empty) failed: %v", err)
	}
	final := waitTaskState(t, sendM, view.ID, TaskCompleted)
	if final.Size != 0 || final.BytesDone != 0 {
		t.Errorf("task size = %d, bytes done = %d, want 0/0", final.Size, final.BytesDone)
	}
	if chunks := toReceiver.chunkCount(); chunks != 0 {
		t.Errorf("sender emitted %d file chunk(s) for an empty file, want 0", chunks)
	}

	dest := filepath.Join(recvDir, "empty.bin")
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatalf("received empty file is missing: %v", err)
	}
	if info.Size() != 0 {
		t.Errorf("received file size = %d, want 0", info.Size())
	}
	if got := digestHex(t, dest); got != emptySHA256 {
		t.Errorf("received digest = %s, want %s", got, emptySHA256)
	}
	if _, err := os.Stat(dest + partSuffix); !os.IsNotExist(err) {
		t.Errorf("part file left behind after an empty transfer")
	}
	if _, err := os.Stat(dest + metaSuffix); !os.IsNotExist(err) {
		t.Errorf("resume metadata left behind after an empty transfer")
	}
	// The receiver-side task is finished by the completion marker (there are no
	// chunks), which happens in the receiver's goroutine: poll for it.
	deadline := time.Now().Add(3 * time.Second)
	for {
		stats := recvM.Stats()
		if stats.Completed == 1 && stats.Active == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("receiver stats = %+v, want 1 completed / 0 active", stats)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestRegression_D9_ZeroByteOfferIsAccepted pins the receiver contract without
// going through the managers: the offer is accepted, no chunk is required and
// the completion marker promotes an empty part file.
func TestRegression_D9_ZeroByteOfferIsAccepted(t *testing.T) {
	dir := t.TempDir()
	stream := &captureStream{}
	offer := zeroByteOffer(7, "empty.txt", sha256.Sum256(nil), 1024)
	receiver, err := NewReceiver(stream, ReceiverConfig{DestDir: dir, AllowedRoots: []string{dir}}, offer)
	if err != nil {
		t.Fatalf("NewReceiver rejected a zero-byte offer: %v", err)
	}
	defer func() { _ = receiver.Close() }()
	if err := receiver.Accept(); err != nil {
		t.Fatalf("Accept failed: %v", err)
	}
	if received, total := receiver.Progress(); received != 0 || total != 0 {
		t.Errorf("progress = %d/%d, want 0/0 chunks", received, total)
	}
	if err := receiver.HandleComplete(); err != nil {
		t.Fatalf("HandleComplete failed: %v", err)
	}
	completed, matched, lastErr := receiver.Result()
	if !completed || !matched {
		t.Fatalf("result = completed:%v matched:%v err:%q", completed, matched, lastErr)
	}
	info, err := os.Stat(filepath.Join(dir, "empty.txt"))
	if err != nil {
		t.Fatalf("empty destination missing: %v", err)
	}
	if info.Size() != 0 {
		t.Errorf("destination size = %d, want 0", info.Size())
	}
}

// TestRegression_D9_EmptyDigestMismatchIsRejected proves the empty-file path is
// still verified: an offer that declares a wrong digest must fail.
func TestRegression_D9_EmptyDigestMismatchIsRejected(t *testing.T) {
	dir := t.TempDir()
	stream := &captureStream{}
	offer := zeroByteOffer(9, "empty.txt", sha256.Sum256([]byte("not empty")), 1024)
	receiver, err := NewReceiver(stream, ReceiverConfig{DestDir: dir, AllowedRoots: []string{dir}}, offer)
	if err != nil {
		t.Fatalf("NewReceiver failed: %v", err)
	}
	defer func() { _ = receiver.Close() }()
	if err := receiver.HandleComplete(); err != nil {
		t.Fatalf("HandleComplete failed: %v", err)
	}
	completed, matched, _ := receiver.Result()
	if !completed || matched {
		t.Fatalf("result = completed:%v matched:%v, want completed and NOT matched", completed, matched)
	}
	if _, err := os.Stat(filepath.Join(dir, "empty.txt")); !os.IsNotExist(err) {
		t.Errorf("a mismatching empty transfer must not promote the destination")
	}
}
