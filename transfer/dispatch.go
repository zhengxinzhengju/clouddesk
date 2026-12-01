package transfer

import (
	"context"
	"fmt"
	"time"

	"github.com/clouddesk/clouddesk/proto"
)

// HandleMessage dispatches one inbound reliable-stream frame. Frames of other
// protocol categories are ignored.
func (m *Manager) HandleMessage(frame []byte) error {
	header, body, err := proto.DecodeFrame(frame)
	if err != nil {
		return fmt.Errorf("transfer: decode frame: %w", err)
	}
	if header.Category != proto.CategoryFile {
		return nil // not a transfer frame
	}
	if err := proto.CheckVersion(header.Category, header.Version); err != nil {
		return err
	}
	switch header.Type {
	case proto.TypeFileOffer:
		var offer proto.FileOffer
		if err := offer.UnmarshalPayload(body); err != nil {
			return fmt.Errorf("transfer: decode offer: %w", err)
		}
		return m.handleOffer(&offer)
	case proto.TypeFileAccept:
		var accept proto.FileAccept
		if err := accept.UnmarshalPayload(body); err != nil {
			return fmt.Errorf("transfer: decode accept: %w", err)
		}
		return m.handleAccept(&accept)
	case proto.TypeFileChunk:
		var chunk proto.FileChunk
		if err := chunk.UnmarshalPayload(body); err != nil {
			return fmt.Errorf("transfer: decode chunk: %w", err)
		}
		return m.handleChunk(&chunk)
	case proto.TypeFileAck:
		var ack proto.FileAck
		if err := ack.UnmarshalPayload(body); err != nil {
			return fmt.Errorf("transfer: decode ack: %w", err)
		}
		m.handleAck(&ack)
		return nil
	case proto.TypeFileComplete:
		var complete proto.FileComplete
		if err := complete.UnmarshalPayload(body); err != nil {
			return fmt.Errorf("transfer: decode complete: %w", err)
		}
		return m.handleComplete(&complete)
	case proto.TypeFileCancel:
		var cancel proto.FileCancel
		if err := cancel.UnmarshalPayload(body); err != nil {
			return fmt.Errorf("transfer: decode cancel: %w", err)
		}
		m.cancelByTransfer(cancel.TransferID, "canceled by peer")
		return nil
	case proto.TypeFileResumeQuery:
		var query proto.FileResumeQuery
		if err := query.UnmarshalPayload(body); err != nil {
			return fmt.Errorf("transfer: decode resume query: %w", err)
		}
		return m.handleResumeQuery(query.TransferID)
	default:
		return nil
	}
}

// handleOffer accepts (or rejects) an inbound transfer.
func (m *Manager) handleOffer(offer *proto.FileOffer) error {
	m.mu.Lock()
	if m.closed || m.activeLocked() >= m.cfg.MaxConcurrentTasks {
		m.mu.Unlock()
		return m.sendMessage(&proto.FileAccept{TransferID: offer.TransferID, Accepted: false, Reason: "busy: too many concurrent transfers"})
	}
	if previous := m.byTransfer[offer.TransferID]; previous != nil && previous.receiver != nil {
		// A retried offer of the same transfer supersedes the previous
		// receive task; send tasks (same ID space) are never displaced.
		delete(m.tasks, previous.view.ID)
		delete(m.byTransfer, offer.TransferID)
		if previous.receiver != nil {
			_ = previous.receiver.Close()
		}
	}
	taskID, err := newTaskID()
	if err != nil {
		m.mu.Unlock()
		return err
	}
	now := time.Now().UTC()
	_, cancel := context.WithCancel(context.Background())
	entry := &task{
		cancel: cancel,
		view: TaskView{
			ID:         taskID,
			TransferID: offer.TransferID,
			Direction:  DirectionReceive,
			FileName:   offer.FileName,
			Size:       offer.FileSize,
			State:      TaskOffered,
			StartedAt:  now,
			UpdatedAt:  now,
		},
	}
	m.tasks[taskID] = entry
	m.byTransfer[offer.TransferID] = entry
	m.mu.Unlock()

	receiver, err := NewReceiver(m.stream, m.cfg.Receiver, offer)
	if err != nil {
		m.mu.Lock()
		entry.view.State = TaskFailed
		entry.view.Error = err.Error()
		entry.view.UpdatedAt = time.Now().UTC()
		m.mu.Unlock()
		cancel()
		// Reject explicitly so the peer stops instead of waiting.
		return m.sendMessage(&proto.FileAccept{TransferID: offer.TransferID, Accepted: false, Reason: err.Error()})
	}
	m.mu.Lock()
	entry.receiver = receiver
	entry.view.State = TaskTransferring
	entry.view.UpdatedAt = time.Now().UTC()
	m.mu.Unlock()
	return receiver.Accept()
}

// handleAccept applies an accept reply to the matching sender.
func (m *Manager) handleAccept(accept *proto.FileAccept) error {
	m.mu.Lock()
	entry := m.byTransfer[accept.TransferID]
	var sender *Sender
	if entry != nil {
		sender = entry.sender
		if accept.Accepted {
			entry.view.State = TaskTransferring
		} else {
			entry.view.State = TaskFailed
			entry.view.Error = "offer rejected: " + accept.Reason
		}
		entry.view.UpdatedAt = time.Now().UTC()
	}
	m.mu.Unlock()
	if sender == nil {
		return fmt.Errorf("transfer: accept for unknown transfer %d", accept.TransferID)
	}
	sender.OnAccept(*accept)
	return nil
}

// handleChunk stores one inbound chunk and updates the task progress.
func (m *Manager) handleChunk(chunk *proto.FileChunk) error {
	m.mu.Lock()
	entry := m.byTransfer[chunk.TransferID]
	var receiver *Receiver
	if entry != nil {
		receiver = entry.receiver
	}
	m.mu.Unlock()
	if receiver == nil {
		return fmt.Errorf("transfer: chunk for unknown transfer %d", chunk.TransferID)
	}
	if err := receiver.HandleChunk(chunk); err != nil {
		return err
	}
	received, _ := receiver.Progress()
	chunkSize := uint64(receiver.ChunkSize())

	m.mu.Lock()
	entry.view.BytesDone = uint64(received) * chunkSize
	if entry.view.BytesDone > entry.view.Size {
		entry.view.BytesDone = entry.view.Size
	}
	m.applyReceiverResultLocked(entry)
	m.mu.Unlock()
	return nil
}

// handleAck forwards one ack to the matching sender.
func (m *Manager) handleAck(ack *proto.FileAck) {
	m.mu.Lock()
	entry := m.byTransfer[ack.TransferID]
	var sender *Sender
	if entry != nil {
		sender = entry.sender
	}
	m.mu.Unlock()
	if sender != nil {
		sender.OnAck(*ack)
	}
}

// handleComplete routes a completion message to whichever side is waiting.
func (m *Manager) handleComplete(complete *proto.FileComplete) error {
	m.mu.Lock()
	entry := m.byTransfer[complete.TransferID]
	var sender *Sender
	var receiver *Receiver
	if entry != nil {
		sender = entry.sender
		receiver = entry.receiver
	}
	m.mu.Unlock()
	if sender != nil {
		sender.OnComplete(complete.HashMatched)
		return nil
	}
	if receiver != nil {
		if err := receiver.HandleComplete(); err != nil {
			return err
		}
		// D-9: a zero-byte transfer has no chunks, so the completion marker is
		// the only event that can finish the receive task. Mirror the outcome
		// into the task view here as well.
		m.mu.Lock()
		m.applyReceiverResultLocked(entry)
		m.mu.Unlock()
		return nil
	}
	return fmt.Errorf("transfer: complete for unknown transfer %d", complete.TransferID)
}

// applyReceiverResultLocked copies the receiver outcome into the task view.
// Caller holds m.mu.
func (m *Manager) applyReceiverResultLocked(entry *task) {
	if entry == nil || entry.receiver == nil {
		return
	}
	completed, matched, lastErr := entry.receiver.Result()
	switch {
	case completed && matched:
		entry.view.State = TaskCompleted
		entry.view.BytesDone = entry.view.Size
	case completed && !matched:
		entry.view.State = TaskFailed
		entry.view.Error = "hash verification failed"
		if lastErr != "" {
			entry.view.Error = lastErr
		}
	}
	entry.view.UpdatedAt = time.Now().UTC()
}

// handleResumeQuery re-sends the accept frame with the current resume state.
func (m *Manager) handleResumeQuery(transferID uint64) error {
	m.mu.Lock()
	entry := m.byTransfer[transferID]
	var receiver *Receiver
	if entry != nil {
		receiver = entry.receiver
	}
	m.mu.Unlock()
	if receiver == nil {
		return fmt.Errorf("transfer: resume query for unknown transfer %d", transferID)
	}
	return receiver.Accept()
}
