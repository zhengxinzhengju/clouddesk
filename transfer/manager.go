package transfer

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"time"
)

// Direction of a transfer task.
type Direction string

// Transfer directions.
const (
	DirectionSend    Direction = "send"
	DirectionReceive Direction = "receive"
)

// TaskState is the lifecycle state of one transfer task.
type TaskState string

// Task states.
const (
	TaskOffered      TaskState = "offered"
	TaskTransferring TaskState = "transferring"
	TaskVerifying    TaskState = "verifying"
	TaskCompleted    TaskState = "completed"
	TaskFailed       TaskState = "failed"
	TaskCanceled     TaskState = "canceled"
)

// DefaultMaxConcurrentTasks bounds simultaneous transfers per manager.
const DefaultMaxConcurrentTasks = 4

// ManagerConfig configures a Manager.
type ManagerConfig struct {
	MaxConcurrentTasks int
	Sender             SenderConfig
	Receiver           ReceiverConfig
}

// TaskView is an immutable snapshot of one transfer task.
type TaskView struct {
	ID         string
	TransferID uint64
	Direction  Direction
	FileName   string
	Size       uint64
	BytesDone  uint64
	State      TaskState
	Error      string
	StartedAt  time.Time
	UpdatedAt  time.Time
}

// Stats summarises the transfer manager.
type Stats struct {
	Total     int
	Active    int
	Completed int
	Failed    int
	Canceled  int
	BytesIn   uint64
	BytesOut  uint64
}

// task is the mutable record behind a TaskView.
type task struct {
	view     TaskView
	path     string
	cancel   context.CancelFunc
	sender   *Sender
	receiver *Receiver
}

// Manager owns every transfer task on one reliable stream: it generates
// transfer IDs, dispatches inbound frames, enforces the concurrency limit and
// exposes task/statistics snapshots. It is safe for concurrent use.
type Manager struct {
	mu         sync.Mutex
	stream     Stream
	cfg        ManagerConfig
	tasks      map[string]*task
	byTransfer map[uint64]*task
	closed     bool
	wg         sync.WaitGroup
}

// NewManager builds a manager; MaxConcurrentTasks <= 0 selects
// DefaultMaxConcurrentTasks.
func NewManager(stream Stream, cfg ManagerConfig) *Manager {
	if cfg.MaxConcurrentTasks <= 0 {
		cfg.MaxConcurrentTasks = DefaultMaxConcurrentTasks
	}
	cfg.Sender = cfg.Sender.withDefaults()
	return &Manager{
		stream:     stream,
		cfg:        cfg,
		tasks:      make(map[string]*task),
		byTransfer: make(map[uint64]*task),
	}
}

// SendFile starts an outgoing transfer and returns its initial snapshot. The
// transfer runs in the background; observe progress through Task.
func (m *Manager) SendFile(ctx context.Context, path string) (TaskView, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return TaskView{}, fmt.Errorf("transfer: manager is closed")
	}
	if m.activeLocked() >= m.cfg.MaxConcurrentTasks {
		m.mu.Unlock()
		return TaskView{}, fmt.Errorf("transfer: too many concurrent tasks (limit %d)", m.cfg.MaxConcurrentTasks)
	}
	transferID, err := newTransferID()
	if err != nil {
		m.mu.Unlock()
		return TaskView{}, err
	}
	taskID, err := newTaskID()
	if err != nil {
		m.mu.Unlock()
		return TaskView{}, err
	}
	sendCtx, cancel := context.WithCancel(ctx)
	now := time.Now().UTC()
	entry := &task{
		path:   path,
		cancel: cancel,
		view: TaskView{
			ID:         taskID,
			TransferID: transferID,
			Direction:  DirectionSend,
			FileName:   filepath.Base(path),
			State:      TaskOffered,
			StartedAt:  now,
			UpdatedAt:  now,
		},
	}
	m.tasks[taskID] = entry
	m.byTransfer[transferID] = entry
	m.mu.Unlock()

	cfg := m.cfg.Sender
	userProgress := cfg.OnProgress
	cfg.OnProgress = func(bytesAcked uint64, chunksSent int) {
		m.mu.Lock()
		entry.view.BytesDone = bytesAcked
		entry.view.State = TaskTransferring
		entry.view.UpdatedAt = time.Now().UTC()
		m.mu.Unlock()
		if userProgress != nil {
			userProgress(bytesAcked, chunksSent)
		}
	}
	sender, err := NewSender(m.stream, transferID, path, cfg)
	if err != nil {
		m.removeTask(taskID)
		cancel()
		return TaskView{}, err
	}
	m.mu.Lock()
	entry.sender = sender
	entry.view.FileName = sender.FileName()
	entry.view.Size = sender.Size()
	entry.view.UpdatedAt = time.Now().UTC()
	view := entry.view
	m.mu.Unlock()

	m.wg.Add(1)
	go m.runSender(sendCtx, entry, sender)
	return view, nil
}

// runSender drives one sender to completion and records the outcome.
func (m *Manager) runSender(ctx context.Context, entry *task, sender *Sender) {
	defer m.wg.Done()
	err := sender.Run(ctx)
	m.mu.Lock()
	switch {
	case err == nil:
		entry.view.State = TaskCompleted
		entry.view.BytesDone = entry.view.Size
	case ctx.Err() != nil:
		entry.view.State = TaskCanceled
		entry.view.Error = "canceled"
	default:
		entry.view.State = TaskFailed
		entry.view.Error = err.Error()
	}
	entry.view.UpdatedAt = time.Now().UTC()
	m.mu.Unlock()
	_ = sender.Close()
}

// Resume restarts a failed or canceled send task with its original transfer
// ID, so the receiver resumes from its persisted chunk state (断点续传).
func (m *Manager) Resume(taskID string) (TaskView, error) {
	m.mu.Lock()
	entry, ok := m.tasks[taskID]
	if !ok {
		m.mu.Unlock()
		return TaskView{}, fmt.Errorf("transfer: task %q not found", taskID)
	}
	if entry.view.Direction != DirectionSend {
		m.mu.Unlock()
		return TaskView{}, fmt.Errorf("transfer: task %q is not an outgoing transfer", taskID)
	}
	if entry.view.State != TaskFailed && entry.view.State != TaskCanceled {
		m.mu.Unlock()
		return TaskView{}, fmt.Errorf("transfer: task %q is %s, only failed/canceled tasks can resume", taskID, entry.view.State)
	}
	if m.activeLocked() >= m.cfg.MaxConcurrentTasks {
		m.mu.Unlock()
		return TaskView{}, fmt.Errorf("transfer: too many concurrent tasks (limit %d)", m.cfg.MaxConcurrentTasks)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cfg := m.cfg.Sender
	userProgress := cfg.OnProgress
	cfg.OnProgress = func(bytesAcked uint64, chunksSent int) {
		m.mu.Lock()
		entry.view.BytesDone = bytesAcked
		entry.view.State = TaskTransferring
		entry.view.UpdatedAt = time.Now().UTC()
		m.mu.Unlock()
		if userProgress != nil {
			userProgress(bytesAcked, chunksSent)
		}
	}
	path := entry.path
	transferID := entry.view.TransferID
	entry.cancel = cancel
	entry.view.State = TaskOffered
	entry.view.Error = ""
	entry.view.BytesDone = 0
	entry.view.UpdatedAt = time.Now().UTC()
	m.mu.Unlock()

	sender, err := NewSender(m.stream, transferID, path, cfg)
	if err != nil {
		m.mu.Lock()
		entry.view.State = TaskFailed
		entry.view.Error = err.Error()
		entry.view.UpdatedAt = time.Now().UTC()
		m.mu.Unlock()
		cancel()
		return TaskView{}, err
	}
	m.mu.Lock()
	entry.sender = sender
	view := entry.view
	m.mu.Unlock()

	m.wg.Add(1)
	go m.runSender(ctx, entry, sender)
	return view, nil
}
