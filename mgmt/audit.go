package mgmt

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// AuditEventType classifies audit records (FR-27 four categories plus kick).
type AuditEventType string

// Audit event types.
const (
	AuditSessionConnect    AuditEventType = "session.connect"
	AuditSessionDisconnect AuditEventType = "session.disconnect"
	AuditPowerOn           AuditEventType = "power.on"
	AuditPowerOff          AuditEventType = "power.off"
	AuditSessionKick       AuditEventType = "session.kick"
)

// DefaultAuditCapacity is the default in-memory ring buffer size.
const DefaultAuditCapacity = 2000

// AuditEvent is one audit record.
type AuditEvent struct {
	TimestampMs int64          `json:"timestampMs"`
	Type        AuditEventType `json:"type"`
	InstanceID  string         `json:"instanceId,omitempty"`
	Actor       string         `json:"actor,omitempty"`
	IP          string         `json:"ip,omitempty"`
	Detail      string         `json:"detail,omitempty"`
}

// AuditFilter selects audit events; zero values mean "no constraint".
type AuditFilter struct {
	InstanceID string
	Type       AuditEventType
	SinceMs    int64
	UntilMs    int64
	Limit      int
	Offset     int
}

// AuditQuery is the paged result of Query (events are newest first).
type AuditQuery struct {
	Events []AuditEvent `json:"events"`
	Total  int          `json:"total"`
	Limit  int          `json:"limit"`
	Offset int          `json:"offset"`
}

// AuditLog is a thread-safe audit sink: an in-memory ring buffer (default
// 2000 entries) plus an optional JSONL file for durable records.
type AuditLog struct {
	mu       sync.Mutex
	capacity int
	events   []AuditEvent
	head     int // next write position
	size     int
	file     *os.File
	now      func() time.Time
}

// NewAuditLog builds an audit log. capacity <= 0 selects DefaultAuditCapacity;
// filePath may be empty for a memory-only log.
func NewAuditLog(capacity int, filePath string) (*AuditLog, error) {
	if capacity <= 0 {
		capacity = DefaultAuditCapacity
	}
	log := &AuditLog{
		capacity: capacity,
		events:   make([]AuditEvent, capacity),
		now:      time.Now,
	}
	if filePath != "" {
		file, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("mgmt: open audit file %q: %w", filePath, err)
		}
		log.file = file
	}
	return log, nil
}

// Record appends one event (timestamp filled when zero) and mirrors it to the
// JSONL file when configured.
func (l *AuditLog) Record(event AuditEvent) {
	if event.TimestampMs == 0 {
		event.TimestampMs = l.now().UnixMilli()
	}
	l.mu.Lock()
	l.events[l.head] = event
	l.head = (l.head + 1) % l.capacity
	if l.size < l.capacity {
		l.size++
	}
	file := l.file
	l.mu.Unlock()
	if file != nil {
		if data, err := json.Marshal(event); err == nil {
			_, _ = file.Write(append(data, '\n'))
		}
	}
}

// RecordEvent is the convenience form of Record.
func (l *AuditLog) RecordEvent(eventType AuditEventType, instanceID, actor, ip, detail string) AuditEvent {
	event := AuditEvent{
		TimestampMs: l.now().UnixMilli(),
		Type:        eventType,
		InstanceID:  instanceID,
		Actor:       actor,
		IP:          ip,
		Detail:      detail,
	}
	l.Record(event)
	return event
}

// Len returns the number of buffered events.
func (l *AuditLog) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.size
}

// Query returns the matching events newest first plus the total match count
// before pagination. Limit defaults to 100 and is capped at 1000.
func (l *AuditLog) Query(filter AuditFilter) AuditQuery {
	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	l.mu.Lock()
	ordered := l.snapshotLocked()
	l.mu.Unlock()

	matched := make([]AuditEvent, 0, len(ordered))
	for i := len(ordered) - 1; i >= 0; i-- { // newest first
		event := ordered[i]
		if filter.InstanceID != "" && event.InstanceID != filter.InstanceID {
			continue
		}
		if filter.Type != "" && event.Type != filter.Type {
			continue
		}
		if filter.SinceMs > 0 && event.TimestampMs < filter.SinceMs {
			continue
		}
		if filter.UntilMs > 0 && event.TimestampMs > filter.UntilMs {
			continue
		}
		matched = append(matched, event)
	}
	total := len(matched)
	if offset >= total {
		return AuditQuery{Events: []AuditEvent{}, Total: total, Limit: limit, Offset: offset}
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return AuditQuery{Events: matched[offset:end], Total: total, Limit: limit, Offset: offset}
}

// snapshotLocked returns the buffered events oldest first; caller holds mu.
func (l *AuditLog) snapshotLocked() []AuditEvent {
	out := make([]AuditEvent, 0, l.size)
	start := l.head - l.size
	if start < 0 {
		start += l.capacity
	}
	for i := 0; i < l.size; i++ {
		out = append(out, l.events[(start+i)%l.capacity])
	}
	return out
}

// Close closes the JSONL file when one is open.
func (l *AuditLog) Close() error {
	l.mu.Lock()
	file := l.file
	l.file = nil
	l.mu.Unlock()
	if file != nil {
		return file.Close()
	}
	return nil
}
