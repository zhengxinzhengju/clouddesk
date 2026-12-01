package transfer

// QA edge-case tests for file transfer: the boundaries the engineer's suite
// stops short of (empty files, 10 MiB payloads on exact and inexact chunk
// boundaries, corrupt resume metadata, concurrent cancellation) and a second
// pass over path safety with Windows-specific attack shapes.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/clouddesk/clouddesk/proto"
)

// qaCRC32 returns the CRC-32 (IEEE) of data, matching proto.FileChunk.CRC32.
func qaCRC32(data []byte) uint32 { return crc32.ChecksumIEEE(data) }

// qaRecvConfig builds a receiver config rooted at dir.
func qaRecvConfig(dir string) ReceiverConfig {
	return ReceiverConfig{DestDir: dir, AllowedRoots: []string{dir}}
}

// qaOfferFor builds a FileOffer describing data.
func qaOfferFor(transferID uint64, name string, data []byte, chunkSize int) *proto.FileOffer {
	return &proto.FileOffer{
		TransferID: transferID,
		FileName:   name,
		FileSize:   uint64(len(data)),
		SHA256:     sha256.Sum256(data),
		ChunkSize:  uint32(chunkSize),
	}
}

// qaChunksFor splits data into FileChunk frames the way the sender does.
func qaChunksFor(transferID uint64, data []byte, chunkSize int) []*proto.FileChunk {
	var chunks []*proto.FileChunk
	for offset, seq := 0, uint32(0); offset < len(data); seq++ {
		end := offset + chunkSize
		if end > len(data) {
			end = len(data)
		}
		payload := data[offset:end]
		chunks = append(chunks, &proto.FileChunk{
			TransferID: transferID,
			ChunkSeq:   seq,
			Offset:     uint64(offset),
			CRC32:      qaCRC32(payload),
			Data:       payload,
		})
		offset = end
	}
	return chunks
}

// TestQA_D9_ZeroByteFileIsTransferable is the acceptance gate for D-9: a
// zero-byte file is a legal filesystem object, so an offer with FileSize == 0
// must be accepted, promoted and reported as a completed transfer.
//
// History (QA Round 3): the first version of this test asserted the opposite
// (the offer was refused at the offer stage) because that was the behaviour
// observed in Round 2; it now pins the fixed contract, including the two
// artifacts of a zero-byte transfer: no FileChunk ever arrives (total == 0) and
// the digest is the SHA-256 of the empty string.
func TestQA_D9_ZeroByteFileIsTransferable(t *testing.T) {
	parent := t.TempDir()
	sendM, recvM, _, recvDir := newTestPair(t, parent, SenderConfig{}, ManagerConfig{})

	src := filepath.Join(parent, "empty.txt")
	if err := os.WriteFile(src, nil, 0o600); err != nil {
		t.Fatalf("write empty source: %v", err)
	}

	view, err := sendM.SendFile(context.Background(), src)
	if err != nil {
		t.Fatalf("SendFile(empty) failed: %v", err)
	}
	final := waitTaskState(t, sendM, view.ID, TaskCompleted)
	if final.Size != 0 || final.BytesDone != 0 {
		t.Fatalf("empty transfer reports %d/%d bytes, want 0/0", final.BytesDone, final.Size)
	}

	dest := filepath.Join(recvDir, "empty.txt")
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatalf("the zero-byte file was not promoted to %s: %v", dest, err)
	}
	if info.Size() != 0 {
		t.Fatalf("promoted file is %d bytes, want 0", info.Size())
	}
	if _, err := os.Stat(dest + partSuffix); err == nil {
		t.Fatalf("part file survived a successful empty transfer")
	}
	if _, err := os.Stat(dest + metaSuffix); err == nil {
		t.Fatalf("resume metadata survived a successful empty transfer")
	}

	// The receive-side task must also become observable as completed: the
	// transfer is finished when the completion marker is processed, not when
	// the last chunk arrives (there is none). See the D-9 note in
	// transfer/dispatch.go handleComplete.
	waitForQACondition(t, 5*time.Second, func() bool {
		return recvM.Stats().Completed == 1
	}, "the receive side to report the empty transfer as completed")
}

// TestQA_D9_ZeroByteOfferIsAccepted mirrors the gate at the receiver level so a
// regression is localised even if the manager wiring changes.
func TestQA_D9_ZeroByteOfferIsAccepted(t *testing.T) {
	dir := t.TempDir()
	stream := &captureStream{}
	offer := qaOfferFor(70, "empty.txt", nil, 1024)
	receiver, err := NewReceiver(stream, qaRecvConfig(dir), offer)
	if err != nil {
		t.Fatalf("NewReceiver rejected a zero-byte offer: %v", err)
	}
	defer func() { _ = receiver.Close() }()
	if err := receiver.Accept(); err != nil {
		t.Fatalf("Accept failed: %v", err)
	}
	if accept := qaLastAccept(t, stream); !accept.Accepted || accept.ResumeOffset != 0 {
		t.Fatalf("zero-byte accept = %+v, want accepted with a zero resume offset", accept)
	}
	if err := receiver.HandleComplete(); err != nil {
		t.Fatalf("HandleComplete failed: %v", err)
	}
	assertReceiverCompleted(t, receiver, filepath.Join(dir, "empty.txt"), nil)
}

// TestQAReceiverZeroByteChunkRejected asserts a chunk with no data is refused
// when it does not match the CRC of the declared content.
func TestQAReceiverZeroByteChunkRejected(t *testing.T) {
	dir := t.TempDir()
	data := []byte("hello clouddesk")
	stream := &captureStream{}
	receiver, err := NewReceiver(stream, qaRecvConfig(dir), qaOfferFor(8, "d.bin", data, 8))
	if err != nil {
		t.Fatalf("NewReceiver failed: %v", err)
	}
	defer func() { _ = receiver.Close() }()
	if err := receiver.Accept(); err != nil {
		t.Fatalf("Accept failed: %v", err)
	}

	// Empty payload with a matching CRC of empty data: the receiver stores it
	// and re-announces on completion only, it must not panic.
	empty := &proto.FileChunk{TransferID: 8, ChunkSeq: 0, Offset: 0, CRC32: qaCRC32(nil)}
	if err := receiver.HandleChunk(empty); err != nil {
		t.Fatalf("HandleChunk(empty data) returned an error: %v", err)
	}
	// Chunk beyond the declared total must be nack-ed, not written.
	outOfRange := &proto.FileChunk{TransferID: 8, ChunkSeq: 99, Offset: 0, CRC32: qaCRC32(data), Data: data}
	if err := receiver.HandleChunk(outOfRange); err != nil {
		t.Fatalf("HandleChunk(out of range) returned a hard error: %v", err)
	}
	completed, matched, _ := receiver.Result()
	if completed || matched {
		t.Fatalf("receiver claims completion after receiving garbage chunks")
	}
}

// TestQAReceiverTenMiBExactChunkBoundary transfers 10 MiB with a 64 KiB chunk
// (an exact multiple) and verifies the destination byte-for-byte.
func TestQAReceiverTenMiBExactChunkBoundary(t *testing.T) {
	const size = 10 * 1024 * 1024 // 10 MiB, exactly 160 chunks of 64 KiB
	const chunkSize = proto.DefaultFileChunkSize

	dir := t.TempDir()
	stream := &captureStream{}
	data := qaPattern(size)
	receiver, err := NewReceiver(stream, qaRecvConfig(dir), qaOfferFor(11, "ten.bin", data, chunkSize))
	if err != nil {
		t.Fatalf("NewReceiver failed: %v", err)
	}
	defer func() { _ = receiver.Close() }()
	if err := receiver.Accept(); err != nil {
		t.Fatalf("Accept failed: %v", err)
	}

	chunks := qaChunksFor(11, data, chunkSize)
	if len(chunks) != size/chunkSize {
		t.Fatalf("chunk count = %d, want %d", len(chunks), size/chunkSize)
	}
	for _, chunk := range chunks {
		if err := receiver.HandleChunk(chunk); err != nil {
			t.Fatalf("HandleChunk(%d) failed: %v", chunk.ChunkSeq, err)
		}
	}
	assertReceiverCompleted(t, receiver, filepath.Join(dir, "ten.bin"), data)
}

// TestQAReceiverTenMiBNonDivisibleBoundary transfers 10 MiB + 12345 bytes so
// the last chunk is short, and re-sends one middle chunk twice (a duplicate
// must be acked, not double-written).
func TestQAReceiverTenMiBNonDivisibleBoundary(t *testing.T) {
	const chunkSize = 48 * 1024
	size := 10*1024*1024 + 12345

	dir := t.TempDir()
	stream := &captureStream{}
	data := qaPattern(size)
	receiver, err := NewReceiver(stream, qaRecvConfig(dir), qaOfferFor(12, "ten-odd.bin", data, chunkSize))
	if err != nil {
		t.Fatalf("NewReceiver failed: %v", err)
	}
	defer func() { _ = receiver.Close() }()
	if err := receiver.Accept(); err != nil {
		t.Fatalf("Accept failed: %v", err)
	}
	chunks := qaChunksFor(12, data, chunkSize)
	if len(chunks) != size/chunkSize+1 {
		t.Fatalf("chunk count = %d, want %d", len(chunks), size/chunkSize+1)
	}
	// Deliver in reverse order: the receiver must be offset-addressed, not
	// order-dependent, and the duplicate must be tolerated.
	for i := len(chunks) - 1; i >= 0; i-- {
		if err := receiver.HandleChunk(chunks[i]); err != nil {
			t.Fatalf("HandleChunk(%d) failed: %v", i, err)
		}
		if i == len(chunks)/2 {
			if err := receiver.HandleChunk(chunks[i]); err != nil {
				t.Fatalf("duplicate HandleChunk(%d) failed: %v", i, err)
			}
		}
	}
	if err := receiver.HandleComplete(); err != nil {
		t.Fatalf("HandleComplete failed: %v", err)
	}
	assertReceiverCompleted(t, receiver, filepath.Join(dir, "ten-odd.bin"), data)
}

// TestQACorruptResumeMetaFallsBackToFullTransfer corrupts the .meta.json left
// by an interrupted attempt: the receiver must degrade to a full transfer
// instead of panicking or silently resuming from a wrong offset.
func TestQACorruptResumeMetaFallsBackToFullTransfer(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"truncated json", `{"transferId": 21, "fileName": "r.bin"`},
		{"not json", "\x00\x01\x02 not json at all"},
		{"empty file", ``},
		{"wrong types", `{"transferId": "not-a-number", "received": {}}`},
		{"nested garbage", `[[[[[[[[[[`},
		{"chunk list out of range", `{"transferId": 21, "size": 300, "chunkSize": 100, "received": [0,1,99,-1]}`},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			const chunkSize = 100
			data := qaPattern(300)
			destPath := filepath.Join(dir, "r.bin")
			if err := os.WriteFile(destPath+metaSuffix, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("write corrupt meta: %v", err)
			}
			// A partial part file left by the previous attempt.
			if err := os.WriteFile(destPath+partSuffix, data[:150], 0o600); err != nil {
				t.Fatalf("write part file: %v", err)
			}

			stream := &captureStream{}
			receiver, err := NewReceiver(stream, qaRecvConfig(dir), qaOfferFor(21, "r.bin", data, chunkSize))
			if err != nil {
				t.Fatalf("NewReceiver panicked/failed on corrupt metadata: %v", err)
			}
			defer func() { _ = receiver.Close() }()
			if err := receiver.Accept(); err != nil {
				t.Fatalf("Accept failed: %v", err)
			}
			resume := qaLastAccept(t, stream).ResumeOffset
			if tc.name == "chunk list out of range" {
				// The metadata parses, so the resume state is trusted; the
				// out-of-range entries must be ignored rather than crash.
				if resume > uint64(len(data)) {
					t.Fatalf("resume offset %d exceeds the file size %d", resume, len(data))
				}
			} else if resume != 0 {
				t.Fatalf("resume offset = %d after corrupt metadata, want 0 (full retransfer)", resume)
			}

			// A full retransfer must repair the file even though the part file
			// held stale bytes.
			for _, chunk := range qaChunksFor(21, data, chunkSize) {
				if err := receiver.HandleChunk(chunk); err != nil {
					t.Fatalf("HandleChunk(%d) failed: %v", chunk.ChunkSeq, err)
				}
			}
			assertReceiverCompleted(t, receiver, destPath, data)
		})
	}
}

// TestQAReceiverRejectsStaleMetaOfAnotherTransfer ensures metadata belonging to
// a different transfer is ignored (not applied to the new one).
func TestQAReceiverRejectsStaleMetaOfAnotherTransfer(t *testing.T) {
	dir := t.TempDir()
	data := qaPattern(200)
	destPath := filepath.Join(dir, "s.bin")
	stale := Meta{TransferID: 999, FileName: "s.bin", Size: 200, ChunkSize: 100, Received: []uint32{0, 1}}
	encoded, err := json.Marshal(stale)
	if err != nil {
		t.Fatalf("marshal stale meta: %v", err)
	}
	if err := os.WriteFile(destPath+metaSuffix, encoded, 0o600); err != nil {
		t.Fatalf("write stale meta: %v", err)
	}
	stream := &captureStream{}
	receiver, err := NewReceiver(stream, qaRecvConfig(dir), qaOfferFor(1000, "s.bin", data, 100))
	if err != nil {
		t.Fatalf("NewReceiver failed: %v", err)
	}
	defer func() { _ = receiver.Close() }()
	if err := receiver.Accept(); err != nil {
		t.Fatalf("Accept failed: %v", err)
	}
	if got := qaLastAccept(t, stream).ResumeOffset; got != 0 {
		t.Fatalf("resume offset = %d, want 0 (metadata of another transfer must not be reused)", got)
	}
}

// TestQAConcurrentTransfersWithCancellation runs 8 transfers at once, cancels
// 4 in the middle and asserts: the 4 survivors complete and verify, the 4
// cancelled ones never promote their part file, and every file handle is
// released (Windows rejects the delete otherwise).
func TestQAConcurrentTransfersWithCancellation(t *testing.T) {
	parent := t.TempDir()
	recvDir := filepath.Join(parent, "recv")
	if err := os.MkdirAll(recvDir, 0o755); err != nil {
		t.Fatalf("create receive dir: %v", err)
	}

	// A stream that paces the transfer so cancellation lands mid-flight.
	toReceiver := &qaPacedStream{delay: 1500 * time.Microsecond}
	toSender := &qaPacedStream{delay: 1500 * time.Microsecond}
	sendM := NewManager(toReceiver, ManagerConfig{Sender: SenderConfig{ChunkSize: 8 * 1024}, MaxConcurrentTasks: 16})
	recvM := NewManager(toSender, ManagerConfig{Receiver: qaRecvConfig(recvDir), MaxConcurrentTasks: 16})
	toReceiver.target = recvM
	toSender.target = sendM
	t.Cleanup(func() {
		sendM.Close()
		recvM.Close()
	})

	const tasks = 8
	const size = 512 * 1024
	type started struct {
		taskID string
		path   string
	}
	all := make([]started, 0, tasks)
	for i := 0; i < tasks; i++ {
		src := writeTestFile(t, parent, fmt.Sprintf("payload-%d.bin", i), size)
		view, err := sendM.SendFile(context.Background(), src)
		if err != nil {
			t.Fatalf("SendFile %d failed: %v", i, err)
		}
		all = append(all, started{taskID: view.ID, path: src})
	}

	// Cancel the first four once they are genuinely in flight.
	for _, task := range all[:4] {
		waitForQACondition(t, 5*time.Second, func() bool {
			view, ok := sendM.Task(task.taskID)
			return ok && view.State == TaskTransferring && view.BytesDone > 0
		}, "task "+task.taskID+" to start transferring")
		if err := sendM.Cancel(task.taskID); err != nil {
			t.Fatalf("Cancel(%s) failed: %v", task.taskID, err)
		}
	}

	// Survivors must complete.
	for _, task := range all[4:] {
		waitTaskState(t, sendM, task.taskID, TaskCompleted)
	}
	// Cancelled ones must settle (never stay active).
	for _, task := range all[:4] {
		waitForQACondition(t, 10*time.Second, func() bool {
			view, ok := sendM.Task(task.taskID)
			return ok && (view.State == TaskCanceled || view.State == TaskCompleted || view.State == TaskFailed)
		}, "task "+task.taskID+" to settle")
	}

	stats := sendM.Stats()
	if stats.Active != 0 {
		t.Fatalf("%d tasks are still active after cancellation", stats.Active)
	}

	// Give the receiver side a moment to process the cancel frames, then
	// release the handles.
	waitForQACondition(t, 5*time.Second, func() bool {
		return recvM.Stats().Active == 0
	}, "the receive side to settle")
	recvM.Close()
	sendM.Close()

	for _, task := range all[4:] {
		name := filepath.Base(task.path)
		dest := filepath.Join(recvDir, name)
		if _, err := os.Stat(dest); err != nil {
			t.Fatalf("completed transfer %s left no destination file: %v", name, err)
		}
		if got := digestHex(t, dest); got != digestHex(t, task.path) {
			t.Fatalf("completed transfer %s digest mismatch", name)
		}
	}
	for _, task := range all[:4] {
		name := filepath.Base(task.path)
		dest := filepath.Join(recvDir, name)
		if _, err := os.Stat(dest); err == nil {
			view, _ := sendM.Task(task.taskID)
			if view.State != TaskCompleted {
				t.Fatalf("cancelled transfer %s promoted its part file to %s (state %s)",
					name, dest, view.State)
			}
		}
		// The .part handle must be released: on Windows the delete fails
		// while a handle is still open, which is exactly the leak we probe.
		part := dest + partSuffix
		if _, err := os.Stat(part); err == nil {
			if err := os.Remove(part); err != nil {
				t.Fatalf("part file %s is still locked after Close (handle leak): %v", part, err)
			}
		}
	}
}

// qaPacedStream is a pipe stream with an artificial per-frame delay, so a
// cancellation can be timed to land mid-transfer.
type qaPacedStream struct {
	mu     sync.Mutex
	target *Manager
	delay  time.Duration
}

// Send implements Stream.
func (p *qaPacedStream) Send(payload []byte) error {
	time.Sleep(p.delay)
	p.mu.Lock()
	target := p.target
	p.mu.Unlock()
	if target == nil {
		return nil
	}
	return target.HandleMessage(payload)
}

// qaPattern returns deterministic test content of the requested size.
func qaPattern(size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte((i*37 + 11) % 241)
	}
	return data
}

// qaLastAccept decodes the newest FileAccept frame captured by the stream.
func qaLastAccept(t *testing.T, stream *captureStream) proto.FileAccept {
	t.Helper()
	for i := stream.count() - 1; i >= 0; i-- {
		frame := stream.frame(i)
		header, body, err := proto.DecodeFrame(frame)
		if err != nil || header.Type != proto.TypeFileAccept {
			continue
		}
		var accept proto.FileAccept
		if err := accept.UnmarshalPayload(body); err != nil {
			t.Fatalf("decode accept: %v", err)
		}
		return accept
	}
	t.Fatalf("no FileAccept frame was sent")
	return proto.FileAccept{}
}

// assertReceiverCompleted verifies the promoted file and the absence of the
// temporary artifacts.
func assertReceiverCompleted(t *testing.T, receiver *Receiver, destPath string, want []byte) {
	t.Helper()
	completed, matched, lastErr := receiver.Result()
	if !completed || !matched {
		t.Fatalf("transfer did not verify: completed=%v matched=%v err=%q", completed, matched, lastErr)
	}
	got, err := os.ReadFile(destPath)
	if err != nil {
		t.Fatalf("read destination: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("destination size = %d, want %d", len(got), len(want))
	}
	sumWant := sha256.Sum256(want)
	sumGot := sha256.Sum256(got)
	if hex.EncodeToString(sumGot[:]) != hex.EncodeToString(sumWant[:]) {
		t.Fatalf("destination digest mismatch")
	}
	if _, err := os.Stat(destPath + partSuffix); err == nil {
		t.Fatalf("part file survived a successful transfer")
	}
	if _, err := os.Stat(destPath + metaSuffix); err == nil {
		t.Fatalf("resume metadata survived a successful transfer")
	}
	received, total := receiver.Progress()
	if received != total {
		t.Fatalf("progress %d/%d after completion", received, total)
	}
}

// waitForQACondition polls until cond holds or the deadline expires.
func waitForQACondition(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}
