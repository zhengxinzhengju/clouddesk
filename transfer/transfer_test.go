package transfer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"hash/crc32"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/clouddesk/clouddesk/proto"
)

// pipeStream delivers frames to the peer manager, modelling a reliable data
// stream between two endpoints.
type pipeStream struct {
	mu     sync.Mutex
	target *Manager
	frames int
	chunks int
}

// Send implements Stream.
func (p *pipeStream) Send(payload []byte) error {
	p.mu.Lock()
	p.frames++
	if header, _, err := proto.DecodeFrame(payload); err == nil && header.Type == proto.TypeFileChunk {
		p.chunks++
	}
	target := p.target
	p.mu.Unlock()
	return target.HandleMessage(payload)
}

func (p *pipeStream) chunkCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.chunks
}

// captureStream records frames without delivering them (unit-test transport).
type captureStream struct {
	mu     sync.Mutex
	frames [][]byte
}

// Send implements Stream.
func (s *captureStream) Send(payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.frames = append(s.frames, append([]byte(nil), payload...))
	return nil
}

func (s *captureStream) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.frames)
}

// frame returns the i-th recorded frame.
func (s *captureStream) frame(i int) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i < 0 || i >= len(s.frames) {
		return nil
	}
	return s.frames[i]
}

// newTestPair returns a sender manager and a receiver manager wired together
// by a reliable pipe, plus the sender->receiver direction for statistics.
func newTestPair(t *testing.T, parent string, senderCfg SenderConfig, extraCfg ManagerConfig) (*Manager, *Manager, *pipeStream, string) {
	t.Helper()
	recvDir := filepath.Join(parent, "recv")
	if err := os.MkdirAll(recvDir, 0o755); err != nil {
		t.Fatalf("create receive directory: %v", err)
	}
	toReceiver := &pipeStream{}
	toSender := &pipeStream{}
	sendM := NewManager(toReceiver, ManagerConfig{Sender: senderCfg, MaxConcurrentTasks: extraCfg.MaxConcurrentTasks})
	recvCfg := extraCfg.Receiver
	recvCfg.DestDir = recvDir
	recvCfg.AllowedRoots = []string{parent}
	recvM := NewManager(toSender, ManagerConfig{Receiver: recvCfg, MaxConcurrentTasks: extraCfg.MaxConcurrentTasks})
	toReceiver.target = recvM
	toSender.target = sendM
	t.Cleanup(func() {
		sendM.Close()
		recvM.Close()
	})
	return sendM, recvM, toReceiver, recvDir
}

// writeTestFile writes deterministic bytes and returns the path.
func writeTestFile(t *testing.T, dir, name string, size int) string {
	t.Helper()
	data := make([]byte, size)
	for i := range data {
		data[i] = byte((i*31 + 7) % 251)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write test file: %v", err)
	}
	return path
}

// digestHex returns the SHA-256 hex digest of a file.
func digestHex(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %q: %v", path, err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// waitTaskState polls until the task reaches want.
func waitTaskState(t *testing.T, m *Manager, id string, want TaskState) TaskView {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		view, ok := m.Task(id)
		if ok && view.State == want {
			return view
		}
		time.Sleep(2 * time.Millisecond)
	}
	view, ok := m.Task(id)
	if !ok {
		t.Fatalf("task %s disappeared while waiting for %s", id, want)
	}
	t.Fatalf("task %s state = %s (error %q), want %s", id, view.State, view.Error, want)
	return view
}

func TestFullTransferMatchesDigest(t *testing.T) {
	parent := t.TempDir()
	sendM, recvM, _, recvDir := newTestPair(t, parent, SenderConfig{}, ManagerConfig{})
	src := writeTestFile(t, parent, "payload.bin", 200*1024)

	view, err := sendM.SendFile(context.Background(), src)
	if err != nil {
		t.Fatalf("SendFile failed: %v", err)
	}
	final := waitTaskState(t, sendM, view.ID, TaskCompleted)
	if final.BytesDone != final.Size || final.Size != 200*1024 {
		t.Errorf("progress = %d/%d bytes", final.BytesDone, final.Size)
	}

	// The receiver side must have completed its mirror task too.
	deadline := time.Now().Add(5 * time.Second)
	for {
		stats := recvM.Stats()
		if stats.Completed == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("receiver stats = %+v, want 1 completed", stats)
		}
		time.Sleep(2 * time.Millisecond)
	}

	dest := filepath.Join(recvDir, "payload.bin")
	if got, want := digestHex(t, dest), digestHex(t, src); got != want {
		t.Errorf("received digest %s != source digest %s", got, want)
	}
	if _, err := os.Stat(dest + metaSuffix); !os.IsNotExist(err) {
		t.Errorf("resume metadata left behind after completion")
	}
	stats := sendM.Stats()
	if stats.Completed != 1 || stats.Active != 0 || stats.BytesOut != 200*1024 {
		t.Errorf("sender stats = %+v", stats)
	}
	if got := recvM.Stats().BytesIn; got != 200*1024 {
		t.Errorf("receiver bytes in = %d, want %d", got, 200*1024)
	}
}

func TestResumeAfterInterruption(t *testing.T) {
	parent := t.TempDir()
	var cancel context.CancelFunc
	var guard sync.Mutex
	interrupted := false
	senderCfg := SenderConfig{ChunkSize: 8 * 1024}
	senderCfg.OnProgress = func(_ uint64, chunksSent int) {
		guard.Lock()
		trigger := !interrupted && chunksSent >= 12
		if trigger {
			interrupted = true
		}
		guard.Unlock()
		if trigger {
			cancel()
		}
	}
	sendM, _, toReceiver, recvDir := newTestPair(t, parent, senderCfg, ManagerConfig{})
	src := writeTestFile(t, parent, "big.bin", 200*1024) // 25 chunks of 8 KiB

	ctx, cancelFunc := context.WithCancel(context.Background())
	cancel = cancelFunc
	view, err := sendM.SendFile(ctx, src)
	if err != nil {
		t.Fatalf("SendFile failed: %v", err)
	}
	waitTaskState(t, sendM, view.ID, TaskCanceled)
	firstRunChunks := toReceiver.chunkCount()
	if firstRunChunks >= 25 {
		t.Fatalf("transfer was not interrupted (%d chunks sent)", firstRunChunks)
	}

	if _, err := sendM.Resume(view.ID); err != nil {
		t.Fatalf("Resume failed: %v", err)
	}
	waitTaskState(t, sendM, view.ID, TaskCompleted)
	secondRunChunks := toReceiver.chunkCount() - firstRunChunks
	if secondRunChunks >= 25 {
		t.Errorf("resume re-sent every chunk (%d), expected a partial resend", secondRunChunks)
	}
	dest := filepath.Join(recvDir, "big.bin")
	if got, want := digestHex(t, dest), digestHex(t, src); got != want {
		t.Errorf("resumed digest %s != source digest %s", got, want)
	}
}

func TestCRC32CorruptionRejected(t *testing.T) {
	parent := t.TempDir()
	recvDir := filepath.Join(parent, "recv")
	if err := os.MkdirAll(recvDir, 0o755); err != nil {
		t.Fatalf("create receive directory: %v", err)
	}
	data := []byte("0123456789abcdefghij") // 20 bytes
	sum := sha256.Sum256(data)
	offer := &proto.FileOffer{
		TransferID: 11,
		FileName:   "crc.bin",
		FileSize:   uint64(len(data)),
		SHA256:     sum,
		ChunkSize:  8,
	}
	stream := &captureStream{}
	receiver, err := NewReceiver(stream, ReceiverConfig{DestDir: recvDir, AllowedRoots: []string{parent}}, offer)
	if err != nil {
		t.Fatalf("NewReceiver failed: %v", err)
	}
	defer func() { _ = receiver.Close() }()
	if err := receiver.Accept(); err != nil {
		t.Fatalf("Accept failed: %v", err)
	}

	// Corrupted checksum: rejected, nothing stored.
	bad := &proto.FileChunk{TransferID: 11, ChunkSeq: 0, Offset: 0, CRC32: crc32.ChecksumIEEE(data[:8]) + 1, Data: data[:8]}
	if err := receiver.HandleChunk(bad); err != nil {
		t.Fatalf("HandleChunk(bad) failed: %v", err)
	}
	if received, _ := receiver.Progress(); received != 0 {
		t.Errorf("corrupted chunk was stored: %d received", received)
	}

	// Correct chunks: accepted, verified and promoted.
	for seq := uint32(0); seq < 3; seq++ {
		start := int(seq) * 8
		end := start + 8
		if end > len(data) {
			end = len(data)
		}
		chunk := &proto.FileChunk{
			TransferID: 11,
			ChunkSeq:   seq,
			Offset:     uint64(start),
			CRC32:      crc32.ChecksumIEEE(data[start:end]),
			Data:       data[start:end],
		}
		if err := receiver.HandleChunk(chunk); err != nil {
			t.Fatalf("HandleChunk(%d) failed: %v", seq, err)
		}
	}
	completed, matched, lastErr := receiver.Result()
	if !completed || !matched {
		t.Fatalf("receiver result completed=%v matched=%v err=%q", completed, matched, lastErr)
	}
	dest := filepath.Join(recvDir, "crc.bin")
	if got := digestHex(t, dest); got != hex.EncodeToString(sum[:]) {
		t.Errorf("received digest %s mismatch", got)
	}

	// The final frame must be a completion reporting a matching hash.
	lastFrame := stream.frame(stream.count() - 1)
	header, body, err := proto.DecodeFrame(lastFrame)
	if err != nil {
		t.Fatalf("decode last frame: %v", err)
	}
	if header.Type != proto.TypeFileComplete {
		t.Fatalf("last frame type = 0x%04x, want complete", header.Type)
	}
	var complete proto.FileComplete
	if err := complete.UnmarshalPayload(body); err != nil {
		t.Fatalf("decode complete: %v", err)
	}
	if !complete.HashMatched {
		t.Error("completion did not report a matching hash")
	}
}

