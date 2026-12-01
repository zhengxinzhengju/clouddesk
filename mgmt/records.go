package mgmt

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Persistence record kinds written to the JSONL log.
const (
	KindInstance = "instance"
	KindCommand  = "command"
)

// DefaultMaxStoreLines is the compaction threshold: once the log grows past
// this many lines above the last compacted size, it is rewritten as a compact
// snapshot.
const DefaultMaxStoreLines = 4096

// maxRequestIDBytes caps the idempotency key (M-3). The dedup table holds up to
// DefaultDedupCapacity keys and every one is persisted, so an unbounded key
// would let 64 KiB bodies inflate both the table and the log by hundreds of
// megabytes. 128 bytes is far beyond any UUID/ULID a client generates.
const maxRequestIDBytes = 128

// DefaultMaxStoreCmds caps how many power-command outcomes survive compaction.
// It matches DefaultDedupCapacity so the replayed dedup table cannot be larger
// than the live one (R-3, S-2).
const DefaultMaxStoreCmds = DefaultDedupCapacity

// HealthReporter is implemented by stores that can report degradation (S-4).
// A degraded store cannot be trusted to replay state after a restart, so
// callers must stop reporting success for writes it did not persist.
type HealthReporter interface {
	// Health reports whether the store is usable and, when it is not, why.
	Health() (healthy bool, reason string)
}

// errStoreClosed is returned by appends after Close.
var errStoreClosed = errors.New("mgmt: store is closed")

// InstanceRecord is one persisted instance state observation (R-3). Records
// are append-only history; replay keeps the newest record per instance ID.
type InstanceRecord struct {
	ID               string `json:"id"`
	Name             string `json:"name,omitempty"`
	State            string `json:"state"`
	FailureReason    string `json:"failureReason,omitempty"`
	CreatedAtMs      int64  `json:"createdAtMs,omitempty"`
	StateChangedAtMs int64  `json:"stateChangedAtMs,omitempty"`
}

// CommandRecord is one persisted power-command outcome, i.e. one entry of the
// requestId dedup table. Replaying it after a restart is what stops a retried
// requestId from booting the same desktop twice.
type CommandRecord struct {
	RequestID  string `json:"requestId"`
	InstanceID string `json:"instanceId"`
	Action     string `json:"action"`
	Accepted   bool   `json:"accepted"`
	Reason     string `json:"reason,omitempty"`
	AtMs       int64  `json:"atMs"`
}

// Store persists instance states and power-command outcomes across restarts.
// Implementations must be safe for concurrent use.
type Store interface {
	// AppendInstance records the current state of one instance.
	AppendInstance(rec InstanceRecord) error
	// AppendCommand records one power-command outcome (dedup entry).
	AppendCommand(rec CommandRecord) error
	// LoadAll returns the full history for replay (chronological order).
	LoadAll() (instances []InstanceRecord, commands []CommandRecord, err error)
	// Close flushes and releases resources.
	Close() error
}

// storeEntry is one JSONL line: {"ts":...,"kind":"instance"|"command","data":{...}}.
type storeEntry struct {
	TS   int64           `json:"ts"`
	Kind string          `json:"kind"`
	Data json.RawMessage `json:"data"`
}

// instanceRecordOf snapshots an instance for persistence.
func instanceRecordOf(inst *Instance) InstanceRecord {
	state, at := inst.State()
	return InstanceRecord{
		ID:               inst.ID,
		Name:             inst.Name,
		State:            state.String(),
		FailureReason:    inst.FailureReason(),
		CreatedAtMs:      inst.CreatedAt.UnixMilli(),
		StateChangedAtMs: at.UnixMilli(),
	}
}

// commandRecordOf snapshots a power-command outcome for persistence.
func commandRecordOf(res *PowerResult) CommandRecord {
	return CommandRecord{
		RequestID:  res.RequestID,
		InstanceID: res.InstanceID,
		Action:     res.Command.String(),
		Accepted:   res.Accepted,
		Reason:     res.Err,
		AtMs:       res.At.UnixMilli(),
	}
}

// recordTime converts a persisted millisecond timestamp.
func recordTime(ms int64) time.Time {
	if ms <= 0 {
		return time.Now().UTC()
	}
	return time.UnixMilli(ms).UTC()
}

// decodeStoreLine parses one JSONL line into its kind and payload.
func decodeStoreLine(line []byte) (kind string, payload json.RawMessage, err error) {
	var entry storeEntry
	if err := json.Unmarshal(line, &entry); err != nil {
		return "", nil, fmt.Errorf("mgmt: decode store entry: %w", err)
	}
	if entry.Kind == "" || len(entry.Data) == 0 {
		return "", nil, fmt.Errorf("mgmt: store entry lacks kind or data")
	}
	return entry.Kind, entry.Data, nil
}

// latestPerInstance collapses history to the newest record per instance,
// ordered by instance ID so compaction output is deterministic.
func latestPerInstance(records []InstanceRecord) []InstanceRecord {
	latest := make(map[string]InstanceRecord, len(records))
	for _, rec := range records {
		if rec.ID == "" {
			continue
		}
		latest[rec.ID] = rec
	}
	ids := make([]string, 0, len(latest))
	for id := range latest {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]InstanceRecord, 0, len(ids))
	for _, id := range ids {
		out = append(out, latest[id])
	}
	return out
}
