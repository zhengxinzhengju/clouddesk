package transfer

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"time"

	"github.com/clouddesk/clouddesk/proto"
)

// Cancel aborts a task by ID; the partial state stays on disk for a resume.
func (m *Manager) Cancel(taskID string) error {
	m.mu.Lock()
	entry, ok := m.tasks[taskID]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("transfer: task %q not found", taskID)
	}
	if entry.cancel != nil {
		entry.cancel()
	}
	wasActive := isActive(entry.view.State)
	if wasActive {
		entry.view.State = TaskCanceled
		entry.view.Error = "canceled by user"
		entry.view.UpdatedAt = time.Now().UTC()
	}
	transferID := entry.view.TransferID
	m.mu.Unlock()
	if wasActive {
		return m.sendMessage(&proto.FileCancel{TransferID: transferID, Reason: "canceled by user"})
	}
	return nil
}

// cancelByTransfer aborts the task owning a transfer ID.
func (m *Manager) cancelByTransfer(transferID uint64, reason string) {
	m.mu.Lock()
	entry := m.byTransfer[transferID]
	if entry == nil {
		m.mu.Unlock()
		return
	}
	if entry.cancel != nil {
		entry.cancel()
	}
	if isActive(entry.view.State) {
		entry.view.State = TaskCanceled
		entry.view.Error = reason
		entry.view.UpdatedAt = time.Now().UTC()
	}
	receiver := entry.receiver
	m.mu.Unlock()
	if receiver != nil {
		_ = receiver.Close()
	}
}

// Task returns a snapshot of one task.
func (m *Manager) Task(taskID string) (TaskView, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.tasks[taskID]
	if !ok {
		return TaskView{}, false
	}
	return entry.view, true
}

// Tasks returns snapshots of all tasks ordered by start time.
func (m *Manager) Tasks() []TaskView {
	m.mu.Lock()
	views := make([]TaskView, 0, len(m.tasks))
	for _, entry := range m.tasks {
		views = append(views, entry.view)
	}
	m.mu.Unlock()
	sort.Slice(views, func(i, j int) bool {
		if views[i].StartedAt.Equal(views[j].StartedAt) {
			return views[i].ID < views[j].ID
		}
		return views[i].StartedAt.Before(views[j].StartedAt)
	})
	return views
}

// Stats returns aggregate counters.
func (m *Manager) Stats() Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	var stats Stats
	for _, entry := range m.tasks {
		stats.Total++
		switch entry.view.State {
		case TaskOffered, TaskTransferring, TaskVerifying:
			stats.Active++
		case TaskCompleted:
			stats.Completed++
			if entry.view.Direction == DirectionSend {
				stats.BytesOut += entry.view.Size
			} else {
				stats.BytesIn += entry.view.Size
			}
		case TaskFailed:
			stats.Failed++
		case TaskCanceled:
			stats.Canceled++
		}
	}
	return stats
}

// Close cancels every task, waits for the sender goroutines and releases the
// receiver part files so the process (and OS) can delete them.
func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		receivers := m.receiversLocked()
		m.mu.Unlock()
		m.wg.Wait()
		for _, receiver := range receivers {
			_ = receiver.Close()
		}
		return
	}
	m.closed = true
	for _, entry := range m.tasks {
		if entry.cancel != nil {
			entry.cancel()
		}
	}
	receivers := m.receiversLocked()
	m.mu.Unlock()
	m.wg.Wait()
	for _, receiver := range receivers {
		_ = receiver.Close()
	}
}

// receiversLocked collects the receivers of all tasks; called with m.mu held.
func (m *Manager) receiversLocked() []*Receiver {
	receivers := make([]*Receiver, 0, len(m.tasks))
	for _, entry := range m.tasks {
		if entry.receiver != nil {
			receivers = append(receivers, entry.receiver)
		}
	}
	return receivers
}

// activeLocked counts the tasks occupying a concurrency slot.
func (m *Manager) activeLocked() int {
	active := 0
	for _, entry := range m.tasks {
		if isActive(entry.view.State) {
			active++
		}
	}
	return active
}

// removeTask deletes a task from both indexes.
func (m *Manager) removeTask(taskID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.tasks[taskID]
	if !ok {
		return
	}
	delete(m.tasks, taskID)
	if m.byTransfer[entry.view.TransferID] == entry {
		delete(m.byTransfer, entry.view.TransferID)
	}
}

// sendMessage encodes and sends one protocol message.
func (m *Manager) sendMessage(message proto.PayloadMessage) error {
	frame, err := proto.EncodeMessage(message, 0, 0)
	if err != nil {
		return fmt.Errorf("transfer: encode message: %w", err)
	}
	if err := m.stream.Send(frame); err != nil {
		return fmt.Errorf("transfer: send message: %w", err)
	}
	return nil
}

// isActive reports whether a state occupies a concurrency slot.
func isActive(state TaskState) bool {
	switch state {
	case TaskOffered, TaskTransferring, TaskVerifying:
		return true
	default:
		return false
	}
}

// newTransferID returns a random non-zero transfer identifier.
func newTransferID() (uint64, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, fmt.Errorf("transfer: generate transfer id: %w", err)
	}
	id := binary.BigEndian.Uint64(buf[:])
	if id == 0 {
		id = 1
	}
	return id, nil
}

// newTaskID returns a random 96-bit task identifier.
func newTaskID() (string, error) {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("transfer: generate task id: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}
