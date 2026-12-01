package mgmt

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// JSONLStore is an append-only JSONL log with in-process replay caching,
// corrupted-line tolerance and snapshot compaction (R-3).
//
// Durability model: every append is a single write(2) of one complete line, so
// a killed process can only leave a truncated *last* line; replay skips it and
// the store repairs the tail on open (sealLastLine) so the damage never spreads
// to later records. Compaction rewrites the log to "<path>.tmp" and renames it
// over the original, which is atomic on POSIX and Windows (the append handle is
// closed first because Windows refuses to replace an open file).
//
// Compaction bounds (S-2): the snapshot keeps the newest record per instance
// plus at most maxCmds command outcomes, so the file and the in-memory replay
// cache both stay bounded. After a rewrite the next trigger is raised to
// "compacted size + maxLines", which guarantees the rewrite always makes room
// and therefore cannot re-trigger on the very next append (write amplification
// stays amortised O(1/maxLines) per append).
//
// Degradation (S-4): if a rewrite or an append fails, the store marks itself
// degraded and keeps reporting the reason through Health(). Callers must stop
// reporting success for writes that were not persisted.
type JSONLStore struct {
	mu        sync.Mutex
	path      string
	file      *os.File
	maxLines  int
	maxCmds   int
	lines     int
	compactAt int
	skipped   int
	degraded  string
	insts     []InstanceRecord
	cmds      []CommandRecord
}

// degrade marks the store unusable. It is the same transition the write and
// compaction failure paths perform, exposed for callers/tests that detect an
// unrecoverable condition elsewhere.
func (s *JSONLStore) degrade(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.degradeLocked(err)
}

// Health implements HealthReporter: a degraded store cannot be trusted with
// replay after a restart.
func (s *JSONLStore) Health() (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.degraded == "", s.degraded
}

// degrade marks the store unusable and keeps the first reason. Caller holds mu.
func (s *JSONLStore) degradeLocked(reason error) {
	if s.degraded == "" && reason != nil {
		s.degraded = reason.Error()
		log.Printf("mgmt: store %q is degraded: %v", s.path, reason)
	}
}

// OpenJSONLStore opens (creating if needed) a JSONL store at path and replays
// it into memory. maxLines <= 0 selects DefaultMaxStoreLines; the command
// retention defaults to DefaultMaxStoreCmds.
func OpenJSONLStore(path string, maxLines int) (*JSONLStore, error) {
	return OpenJSONLStoreWithLimits(path, maxLines, 0)
}

// OpenJSONLStoreWithLimits additionally caps how many command outcomes survive
// compaction (maxCmds <= 0 selects DefaultMaxStoreCmds).
func OpenJSONLStoreWithLimits(path string, maxLines, maxCmds int) (*JSONLStore, error) {
	if path == "" {
		return nil, fmt.Errorf("mgmt: store path must not be empty")
	}
	if maxLines <= 0 {
		maxLines = DefaultMaxStoreLines
	}
	if maxCmds <= 0 {
		maxCmds = DefaultMaxStoreCmds
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("mgmt: create store directory %q: %w", dir, err)
		}
	}
	store := &JSONLStore{path: path, maxLines: maxLines, maxCmds: maxCmds, compactAt: maxLines}
	insts, cmds, err := store.LoadAll()
	if err != nil {
		return nil, err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.insts = insts
	store.cmds = trimCommands(cmds, store.maxCmds)
	if next := len(insts) + len(cmds); next > store.compactAt {
		store.compactAt = next + maxLines // replayed log is already big
	}
	if err := store.sealLastLine(); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("mgmt: open store %q: %w", path, err)
	}
	store.file = file
	return store, nil
}

// sealLastLine appends a newline when the log does not end with one, so a line
// truncated by a kill cannot corrupt the next record. Caller holds mu.
func (s *JSONLStore) sealLastLine() error {
	info, err := os.Stat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("mgmt: stat store %q: %w", s.path, err)
	}
	if info.Size() == 0 {
		return nil
	}
	file, err := os.Open(s.path)
	if err != nil {
		return fmt.Errorf("mgmt: reopen store %q: %w", s.path, err)
	}
	defer func() { _ = file.Close() }()
	if _, err := file.Seek(-1, io.SeekEnd); err != nil {
		return fmt.Errorf("mgmt: seek store %q: %w", s.path, err)
	}
	var last [1]byte
	if _, err := io.ReadFull(file, last[:]); err != nil {
		return fmt.Errorf("mgmt: read store %q: %w", s.path, err)
	}
	if last[0] == '\n' {
		return nil
	}
	appendFile, err := os.OpenFile(s.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("mgmt: repair store %q: %w", s.path, err)
	}
	defer func() { _ = appendFile.Close() }()
	if _, err := appendFile.Write([]byte("\n")); err != nil {
		return fmt.Errorf("mgmt: repair store %q: %w", s.path, err)
	}
	return nil
}

// AppendInstance implements Store.
func (s *JSONLStore) AppendInstance(rec InstanceRecord) error {
	return s.append(KindInstance, rec)
}

// AppendCommand implements Store.
func (s *JSONLStore) AppendCommand(rec CommandRecord) error {
	return s.append(KindCommand, rec)
}

// append writes one line and updates the replay cache + compaction threshold.
func (s *JSONLStore) append(kind string, data any) error {
	payload, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("mgmt: marshal %s record: %w", kind, err)
	}
	line, err := json.Marshal(storeEntry{TS: time.Now().UTC().UnixMilli(), Kind: kind, Data: payload})
	if err != nil {
		return fmt.Errorf("mgmt: marshal %s entry: %w", kind, err)
	}
	line = append(line, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return errStoreClosed
	}
	if _, err := s.file.Write(line); err != nil {
		wrapped := fmt.Errorf("mgmt: append to %q: %w", s.path, err)
		s.degradeLocked(wrapped)
		return wrapped
	}
	s.lines++
	switch kind {
	case KindInstance:
		var rec InstanceRecord
		if err := json.Unmarshal(payload, &rec); err == nil {
			s.insts = append(s.insts, rec)
		}
	case KindCommand:
		var rec CommandRecord
		if err := json.Unmarshal(payload, &rec); err == nil {
			// Keep the in-memory replay cache bounded between compactions too
			// (S-2): the file is trimmed on rewrite, memory is trimmed now.
			s.cmds = trimCommands(append(s.cmds, rec), s.maxCmds)
		}
	}
	if s.lines > s.compactAt {
		if err := s.compactLocked(); err != nil {
			// The append itself succeeded, so this is not reported as an append
			// failure; the store is marked degraded instead and every caller is
			// expected to consult Health() (S-4) before claiming success.
			s.degradeLocked(err)
			return nil
		}
	}
	return nil
}

// LoadAll implements Store: it replays the log, skipping (and counting)
// corrupted or truncated lines instead of failing the whole recovery.
func (s *JSONLStore) LoadAll() ([]InstanceRecord, []CommandRecord, error) {
	file, err := os.Open(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.mu.Lock()
			s.lines = 0
			s.mu.Unlock()
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("mgmt: open store %q: %w", s.path, err)
	}
	defer func() { _ = file.Close() }()

	var insts []InstanceRecord
	var cmds []CommandRecord
	reader := bufio.NewReaderSize(file, 64*1024)
	lines, skipped := 0, 0
	for {
		line, readErr := reader.ReadBytes('\n')
		if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 {
			lines++
			kind, payload, decodeErr := decodeStoreLine(trimmed)
			if decodeErr != nil {
				skipped++
				if skipped <= 5 {
					log.Printf("mgmt: store %q: skipping corrupted line %d: %v", s.path, lines, decodeErr)
				}
			} else {
				switch kind {
				case KindInstance:
					var rec InstanceRecord
					if err := json.Unmarshal(payload, &rec); err != nil || rec.ID == "" {
						skipped++
					} else {
						insts = append(insts, rec)
					}
				case KindCommand:
					var rec CommandRecord
					if err := json.Unmarshal(payload, &rec); err != nil || rec.RequestID == "" {
						skipped++
					} else {
						cmds = append(cmds, rec)
					}
				default:
					skipped++
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return nil, nil, fmt.Errorf("mgmt: read store %q: %w", s.path, readErr)
		}
	}
	s.mu.Lock()
	s.lines = lines
	s.skipped = skipped
	s.mu.Unlock()
	if skipped > 0 {
		log.Printf("mgmt: store %q: skipped %d corrupted/unknown line(s) of %d", s.path, skipped, lines)
	}
	return insts, cmds, nil
}

// Lines returns the current line count (snapshot size).
func (s *JSONLStore) Lines() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lines
}

// CompactAt returns the line count that triggers the next compaction. It is
// always greater than the current size, so a rewrite cannot re-trigger itself.
func (s *JSONLStore) CompactAt() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.compactAt
}

// CommandCount returns how many command outcomes the replay cache holds.
func (s *JSONLStore) CommandCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cmds)
}

// Skipped returns how many lines the last LoadAll could not decode.
func (s *JSONLStore) Skipped() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.skipped
}

// Compact forces a snapshot rewrite (operator tooling and tests).
func (s *JSONLStore) Compact() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return errStoreClosed
	}
	if err := s.compactLocked(); err != nil {
		s.degradeLocked(err)
		return err
	}
	return nil
}

// Close implements Store: it flushes the append handle.
func (s *JSONLStore) Close() error {
	s.mu.Lock()
	file := s.file
	s.file = nil
	s.mu.Unlock()
	if file == nil {
		return nil
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("mgmt: sync store %q: %w", s.path, err)
	}
	return file.Close()
}
