package transfer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/clouddesk/clouddesk/proto"
)

func TestOfferWithTraversalNameRejected(t *testing.T) {
	parent := t.TempDir()
	recvDir := filepath.Join(parent, "recv")
	if err := os.MkdirAll(recvDir, 0o755); err != nil {
		t.Fatalf("create receive directory: %v", err)
	}
	stream := &captureStream{}
	m := NewManager(stream, ManagerConfig{Receiver: ReceiverConfig{DestDir: recvDir, AllowedRoots: []string{parent}}})
	defer m.Close()

	offer := &proto.FileOffer{TransferID: 21, FileName: "../../escape.txt", FileSize: 16, ChunkSize: 4}
	frame, err := proto.EncodeMessage(offer, 1, 0)
	if err != nil {
		t.Fatalf("encode offer: %v", err)
	}
	if err := m.HandleMessage(frame); err != nil {
		t.Fatalf("HandleMessage failed: %v", err)
	}
	if stream.count() == 0 {
		t.Fatal("no rejection was sent")
	}
	header, body, err := proto.DecodeFrame(stream.frame(0))
	if err != nil {
		t.Fatalf("decode rejection: %v", err)
	}
	if header.Type != proto.TypeFileAccept {
		t.Fatalf("rejection type = 0x%04x, want accept", header.Type)
	}
	var accept proto.FileAccept
	if err := accept.UnmarshalPayload(body); err != nil {
		t.Fatalf("decode accept: %v", err)
	}
	if accept.Accepted {
		t.Error("traversal offer was accepted")
	}
	if _, err := os.Stat(filepath.Join(parent, "escape.txt")); !os.IsNotExist(err) {
		t.Error("traversal file leaked outside the receive directory")
	}
}

func TestConcurrentTransfers(t *testing.T) {
	parent := t.TempDir()
	sendM, recvM, _, recvDir := newTestPair(t, parent, SenderConfig{}, ManagerConfig{MaxConcurrentTasks: 3})

	sources := make([]string, 0, 3)
	views := make([]TaskView, 0, 3)
	for i := 0; i < 3; i++ {
		src := writeTestFile(t, parent, fmt.Sprintf("file-%d.bin", i), 64*1024+i)
		sources = append(sources, src)
		view, err := sendM.SendFile(context.Background(), src)
		if err != nil {
			t.Fatalf("SendFile#%d failed: %v", i, err)
		}
		views = append(views, view)
	}
	for i, view := range views {
		waitTaskState(t, sendM, view.ID, TaskCompleted)
		dest := filepath.Join(recvDir, filepath.Base(sources[i]))
		if got, want := digestHex(t, dest), digestHex(t, sources[i]); got != want {
			t.Errorf("file %d digest mismatch", i)
		}
	}
	if stats := sendM.Stats(); stats.Completed != 3 || stats.Failed != 0 {
		t.Errorf("sender stats = %+v, want 3 completed", stats)
	}
	if stats := recvM.Stats(); stats.Completed != 3 {
		t.Errorf("receiver stats = %+v, want 3 completed", stats)
	}
}

func TestManagerConcurrencyLimit(t *testing.T) {
	parent := t.TempDir()
	recvDir := filepath.Join(parent, "recv")
	if err := os.MkdirAll(recvDir, 0o755); err != nil {
		t.Fatalf("create receive directory: %v", err)
	}
	m := NewManager(&captureStream{}, ManagerConfig{
		MaxConcurrentTasks: 1,
		Receiver:           ReceiverConfig{DestDir: recvDir, AllowedRoots: []string{parent}},
	})
	defer m.Close()
	m.mu.Lock()
	m.tasks["blocker"] = &task{view: TaskView{ID: "blocker", State: TaskTransferring}}
	m.mu.Unlock()

	src := writeTestFile(t, parent, "one.bin", 4096)
	if _, err := m.SendFile(context.Background(), src); err == nil {
		t.Error("SendFile beyond the concurrency limit should fail")
	}
}

func TestCancelUnknownTask(t *testing.T) {
	parent := t.TempDir()
	recvDir := filepath.Join(parent, "recv")
	if err := os.MkdirAll(recvDir, 0o755); err != nil {
		t.Fatalf("create receive directory: %v", err)
	}
	m := NewManager(&captureStream{}, ManagerConfig{
		Receiver: ReceiverConfig{DestDir: recvDir, AllowedRoots: []string{parent}},
	})
	defer m.Close()
	if err := m.Cancel("nope"); err == nil {
		t.Error("cancelling an unknown task should fail")
	}
	if _, ok := m.Task("nope"); ok {
		t.Error("unknown task resolved")
	}
}

func TestManagerIgnoresNonTransferFrames(t *testing.T) {
	parent := t.TempDir()
	recvDir := filepath.Join(parent, "recv")
	if err := os.MkdirAll(recvDir, 0o755); err != nil {
		t.Fatalf("create receive directory: %v", err)
	}
	m := NewManager(&captureStream{}, ManagerConfig{
		Receiver: ReceiverConfig{DestDir: recvDir, AllowedRoots: []string{parent}},
	})
	defer m.Close()
	mouseMove := &proto.MouseMove{X: 10, Y: 20}
	frame, err := proto.EncodeMessage(mouseMove, 1, 0)
	if err != nil {
		t.Fatalf("encode mouse move: %v", err)
	}
	if err := m.HandleMessage(frame); err != nil {
		t.Errorf("non-transfer frame caused an error: %v", err)
	}
}
