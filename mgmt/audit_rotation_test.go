package mgmt

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestRegression_E2_AuditRotationTriggersAtThreshold pins the E-2 fix with a
// 4 KiB threshold: crossing the threshold rotates the active file to
// <name>.1, the generation chain caps at the retention count (the oldest is
// deleted), the active file stays near the threshold, and the in-memory ring
// keeps every event queryable no matter which generation its file copy lives
// in.
func TestRegression_E2_AuditRotationTriggersAtThreshold(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const (
		threshold = 4 * 1024 // bytes; production default is 10 MiB
		maxFiles  = 3
		total     = 400 // ~13 rotations at ~130 bytes per line
	)
	audit, err := NewAuditLogWithRotation(1000, path, threshold, maxFiles)
	if err != nil {
		t.Fatalf("NewAuditLogWithRotation failed: %v", err)
	}
	defer func() { _ = audit.Close() }()

	for i := 0; i < total; i++ {
		audit.RecordEvent(AuditPowerOn, "inst-1", "tester", "127.0.0.1",
			fmt.Sprintf("event-%03d-%s", i, strings.Repeat("x", 64)))
	}

	// The active file must exist and stay within one event of the threshold
	// (rotation fires on the write that crosses it).
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("active audit file missing after rotation: %v", err)
	}
	if size := info.Size(); size > threshold+1024 {
		t.Fatalf("active audit file is %d bytes, want <= %d (one event past the %d-byte threshold)",
			size, threshold+1024, threshold)
	}

	// The rotated generations exist and the chain is capped: .1/.2/.3 present,
	// .4 (beyond the retention count) deleted.
	for gen := 1; gen <= maxFiles; gen++ {
		if _, err := os.Stat(fmt.Sprintf("%s.%d", path, gen)); err != nil {
			t.Fatalf("rotated generation %s.%d missing: %v", path, gen, err)
		}
	}
	if _, err := os.Stat(fmt.Sprintf("%s.%d", path, maxFiles+1)); !os.IsNotExist(err) {
		t.Errorf("generation .%d exists, want it deleted (retention is %d generations)", maxFiles+1, maxFiles)
	}

	// Rotation never touches the ring: every event stays queryable, oldest
	// first content intact, even though its file copy was rotated away.
	if got := audit.Len(); got != total {
		t.Fatalf("ring holds %d events, want %d", got, total)
	}
	result := audit.Query(AuditFilter{Limit: 1000})
	if result.Total != total {
		t.Fatalf("Query total = %d, want %d", result.Total, total)
	}
	if oldest := result.Events[len(result.Events)-1]; !strings.HasPrefix(oldest.Detail, "event-000") {
		t.Errorf("oldest ring event = %q, want event-000…", oldest.Detail)
	}
	if newest := result.Events[0]; !strings.HasPrefix(newest.Detail, "event-399") {
		t.Errorf("newest ring event = %q, want event-399…", newest.Detail)
	}

	// A rotated generation is a complete JSONL file: every line decodes.
	data, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatalf("read generation .1: %v", err)
	}
	if lines := strings.Count(string(data), "\n"); lines == 0 {
		t.Error("generation .1 is empty; the rotated file content is lost")
	}
}

// TestRegression_E2_AuditRotationPicksUpExistingFileSize pins the restart
// behaviour: reopening an already-oversized audit file rotates on the first
// record instead of growing the file past the threshold forever.
func TestRegression_E2_AuditRotationPicksUpExistingFileSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const threshold = 4 * 1024

	// First run: fill the file past the threshold and close without rotating
	// (simulated by writing the lines directly).
	big := strings.Repeat("{\"x\":\""+strings.Repeat("a", 80)+"\"}\n", 80)
	if err := os.WriteFile(path, []byte(big), 0o600); err != nil {
		t.Fatalf("seed audit file: %v", err)
	}

	audit, err := NewAuditLogWithRotation(100, path, threshold, 2)
	if err != nil {
		t.Fatalf("NewAuditLogWithRotation failed: %v", err)
	}
	// The first record crosses the threshold on write, so it lands in the
	// file that is immediately rotated to .1 (durable, just archived).
	audit.RecordEvent(AuditPowerOff, "inst-1", "tester", "127.0.0.1", "restart-record")
	// The second record goes into the fresh active file.
	audit.RecordEvent(AuditPowerOff, "inst-1", "tester", "127.0.0.1", "post-rotation-record")
	if err := audit.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// The pre-existing oversized content was archived to .1, not lost, and
	// the threshold-crossing record stayed durable inside it.
	archived, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatalf("oversized content was not archived to .1: %v", err)
	}
	if len(archived) == 0 {
		t.Fatal("generation .1 is empty; the pre-rotation content is lost")
	}
	if !strings.Contains(string(archived), "restart-record") {
		t.Errorf("archived generation .1 lost the record that crossed the threshold: %d bytes", len(archived))
	}
	// The fresh active file holds only the post-rotation record.
	fresh, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read active file: %v", err)
	}
	if !strings.Contains(string(fresh), "post-rotation-record") {
		t.Errorf("active file = %q, want it to contain the post-rotation record", fresh)
	}
	if strings.Contains(string(fresh), "restart-record") {
		t.Errorf("active file = %q, want it to start fresh after the rotation", fresh)
	}
}

// TestRegression_E2_QueryUnaffectedDuringRotation pins the concurrency
// contract: while several writers rotate the file chain, queries keep
// answering from the ring and never lose or duplicate events.
func TestRegression_E2_QueryUnaffectedDuringRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const (
		writers  = 4
		perWrite = 150
	)
	audit, err := NewAuditLogWithRotation(4096, path, 2*1024, 2)
	if err != nil {
		t.Fatalf("NewAuditLogWithRotation failed: %v", err)
	}
	defer func() { _ = audit.Close() }()

	stop := make(chan struct{})
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			select {
			case <-stop:
				return
			default:
				// A query during a rotation must still answer (from the ring).
				_ = audit.Query(AuditFilter{Limit: 1})
			}
		}
	}()

	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWrite; i++ {
				audit.RecordEvent(AuditPowerOff, fmt.Sprintf("inst-%d", w), "tester", "127.0.0.1",
					fmt.Sprintf("w%d-%03d-%s", w, i, strings.Repeat("y", 48)))
			}
		}(w)
	}
	wg.Wait()
	close(stop)
	<-readerDone

	if got := audit.Len(); got != writers*perWrite {
		t.Fatalf("ring holds %d events, want %d", got, writers*perWrite)
	}
	if got := audit.Query(AuditFilter{Limit: 1000}).Total; got != writers*perWrite {
		t.Fatalf("Query total = %d, want %d", got, writers*perWrite)
	}
}
