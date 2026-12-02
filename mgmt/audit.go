package mgmt

import (
	"encoding/json"
	"fmt"
	"log"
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

// JSONL mirror rotation defaults (E-2, formerly known limitation #4).
const (
	// DefaultAuditMaxSizeBytes is the per-file rotation threshold (10 MiB).
	DefaultAuditMaxSizeBytes int64 = 10 << 20
	// DefaultAuditMaxFiles is how many rotated generations (<name>.1 …
	// <name>.N) are kept before the oldest is deleted.
	DefaultAuditMaxFiles = 5
)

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
// 2000 entries) plus an optional JSONL file for durable records. The file is
// size-rotated (E-2): once the active file reaches maxBytes, the chain
// <name>.1 … <name>.maxFiles is shifted (the oldest generation is deleted),
// the closed file becomes <name>.1, and a fresh active file is installed
// through <name>.tmp + rename so readers only ever observe a complete file.
//
// Locking: the ring (mu) and the file state (fileMu) are independent, so
// Query is never blocked by disk work — including a rotation in flight. The
// ring behaviour is unchanged from before rotation existed.
type AuditLog struct {
	mu       sync.Mutex
	capacity int
	events   []AuditEvent
	head     int // next write position
	size     int

	fileMu   sync.Mutex // serializes file writes and rotation
	file     *os.File
	path     string
	maxBytes int64
	maxFiles int
	written  int64 // bytes in the active file (seeded from an existing file)
	now      func() time.Time
}

// NewAuditLog builds an audit log with the default rotation policy (10 MiB
// per file, 5 generations). capacity <= 0 selects DefaultAuditCapacity;
// filePath may be empty for a memory-only log.
func NewAuditLog(capacity int, filePath string) (*AuditLog, error) {
	return NewAuditLogWithRotation(capacity, filePath, 0, 0)
}

// NewAuditLogWithRotation additionally configures the JSONL mirror rotation:
// the active file is rotated once it reaches maxBytes (<= 0 selects
// DefaultAuditMaxSizeBytes), keeping maxFiles generations (<= 0 selects
// DefaultAuditMaxFiles) before the oldest is deleted. An existing file's size
// is picked up on open, so a restart never rewrites a file past the threshold.
func NewAuditLogWithRotation(capacity int, filePath string, maxBytes int64, maxFiles int) (*AuditLog, error) {
	if capacity <= 0 {
		capacity = DefaultAuditCapacity
	}
	if maxBytes <= 0 {
		maxBytes = DefaultAuditMaxSizeBytes
	}
	if maxFiles <= 0 {
		maxFiles = DefaultAuditMaxFiles
	}
	audit := &AuditLog{
		capacity: capacity,
		events:   make([]AuditEvent, capacity),
		path:     filePath,
		maxBytes: maxBytes,
		maxFiles: maxFiles,
		now:      time.Now,
	}
	if filePath != "" {
		file, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("mgmt: open audit file %q: %w", filePath, err)
		}
		audit.file = file
		if info, statErr := os.Stat(filePath); statErr == nil {
			audit.written = info.Size()
		}
	}
	return audit, nil
}

// Record appends one event (timestamp filled when zero) and mirrors it to the
// JSONL file when configured, rotating the file chain once the active file
// reaches the size threshold.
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
	l.mu.Unlock()

	// File mirroring and rotation run under fileMu: the ring (mu) is never
	// blocked by disk work and Query stays available while a rotation is in
	// flight (E-2).
	l.fileMu.Lock()
	defer l.fileMu.Unlock()
	if l.file == nil {
		return
	}
	data, err := json.Marshal(event)
	if err != nil {
		return
	}
	n, writeErr := l.file.Write(append(data, '\n'))
	l.written += int64(n)
	if writeErr != nil {
		log.Printf("mgmt: audit write %q: %v (file mirroring continues)", l.path, writeErr)
		return
	}
	if l.written >= l.maxBytes {
		l.rotateLocked()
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
// before pagination. Limit defaults to 100 and is capped at 1000. The query
// reads the in-memory ring only, so it is unaffected by file rotation.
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

// rotateLocked shifts the file chain and installs a fresh active file: the
// active file is closed, the oldest generation <path>.<maxFiles> is deleted,
// <path>.<maxFiles-1> … <path>.1 are shifted up, the closed file becomes
// <path>.1, and the new empty active file is created through <path>.tmp +
// rename (atomic replacement) so <path> never appears half-populated. A
// failure is logged as WARN and appending continues; the ring is untouched.
// Caller holds fileMu, so the sequence is atomic with respect to writers.
func (l *AuditLog) rotateLocked() {
	if l.file == nil || l.path == "" {
		return
	}
	if err := l.file.Close(); err != nil {
		log.Printf("mgmt: audit rotate %q: close: %v", l.path, err)
	}
	l.file = nil
	// Drop the oldest generation, then shift the chain up by one.
	_ = os.Remove(fmt.Sprintf("%s.%d", l.path, l.maxFiles))
	for i := l.maxFiles - 1; i >= 1; i-- {
		if err := os.Rename(fmt.Sprintf("%s.%d", l.path, i), fmt.Sprintf("%s.%d", l.path, i+1)); err != nil && !os.IsNotExist(err) {
			log.Printf("mgmt: audit rotate %q: shift generation %d: %v", l.path, i, err)
		}
	}
	if err := os.Rename(l.path, l.path+".1"); err != nil {
		log.Printf("WARN: 审计轮转失败（%q 归档为 .1：%v），继续追加写当前文件", l.path, err)
		l.reopenLocked()
		return
	}
	// Install the fresh active file atomically: an empty <path>.tmp renamed
	// over <path>, so a reader between rotations always sees a complete file.
	tmp := l.path + ".tmp"
	if tmpFile, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); err == nil {
		_ = tmpFile.Close()
		if err := os.Rename(tmp, l.path); err != nil {
			log.Printf("mgmt: audit rotate %q: replace: %v", l.path, err)
		}
	} else {
		log.Printf("mgmt: audit rotate %q: create tmp: %v", l.path, err)
	}
	l.reopenLocked()
}

// reopenLocked reopens the active file for appending and restarts the size
// accounting (a fresh file starts at zero; a failed rotation restarts the
// threshold window so the next attempt is one full file away, not one record
// away). Caller holds fileMu.
func (l *AuditLog) reopenLocked() {
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		log.Printf("WARN: 审计文件 %q 重新打开失败（%v），文件镜像暂停直到下次轮转", l.path, err)
		return
	}
	l.file = file
	l.written = 0
}

// Close closes the JSONL file when one is open.
func (l *AuditLog) Close() error {
	l.fileMu.Lock()
	defer l.fileMu.Unlock()
	file := l.file
	l.file = nil
	if file != nil {
		return file.Close()
	}
	return nil
}
