package mgmt

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

// compactLocked rewrites the log as the minimum equivalent history: the newest
// record per instance plus the newest maxCmds command outcomes. Caller holds mu.
func (s *JSONLStore) compactLocked() error {
	insts := latestPerInstance(s.insts)
	cmds := trimCommands(s.cmds, s.maxCmds)
	tmpPath := s.path + ".tmp"
	tmp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("mgmt: create snapshot %q: %w", tmpPath, err)
	}
	writer := bufio.NewWriter(tmp)
	writeErr := func() error {
		now := time.Now().UTC().UnixMilli()
		for _, rec := range insts {
			if err := writeEntry(writer, now, KindInstance, rec); err != nil {
				return err
			}
		}
		for _, rec := range cmds {
			if err := writeEntry(writer, now, KindCommand, rec); err != nil {
				return err
			}
		}
		if err := writer.Flush(); err != nil {
			return fmt.Errorf("mgmt: flush snapshot %q: %w", tmpPath, err)
		}
		if err := tmp.Sync(); err != nil {
			return fmt.Errorf("mgmt: sync snapshot %q: %w", tmpPath, err)
		}
		return nil
	}()
	if closeErr := tmp.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		_ = os.Remove(tmpPath)
		return writeErr
	}
	// Close the append handle before replacing the file: Windows refuses to
	// rename over a path that still has an open handle (POSIX does not care).
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		_ = os.Remove(tmpPath)
		// Best effort: reopen the old file so the store keeps working.
		if file, reopenErr := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); reopenErr == nil {
			s.file = file
		}
		return fmt.Errorf("mgmt: replace store %q: %w", s.path, err)
	}
	file, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		// The append handle is gone for good: every later write would be lost.
		return fmt.Errorf("mgmt: reopen store %q after compaction: %w", s.path, err)
	}
	s.file = file
	s.insts = insts
	s.cmds = cmds
	s.lines = len(insts) + len(cmds)
	// Raise the next trigger above the compacted size, otherwise a snapshot
	// that is larger than maxLines (many retained commands) would be rewritten
	// on every single append (S-2).
	s.compactAt = s.lines + s.maxLines
	if s.lines >= s.compactAt {
		s.compactAt = s.lines + 1 // defence in depth: never thrash
	}
	return nil
}

// trimCommands keeps the newest limit command outcomes (the log is
// chronological, so the tail is the newest).
//
// Two bounds are in play and they are deliberately different (S-2):
// the *in-memory* replay cache is capped at maxCmds (trimmed on every append),
// while the *on-disk* snapshot is capped at maxCmds + maxLines, because the
// compaction trigger sits maxLines lines above the compacted size. Making them
// identical would require maxCmds < maxLines, which would silently drop replay
// entries the live dedup table still honours (10000 by default).
func trimCommands(cmds []CommandRecord, limit int) []CommandRecord {
	if limit <= 0 || len(cmds) <= limit {
		return cmds
	}
	out := make([]CommandRecord, limit)
	copy(out, cmds[len(cmds)-limit:])
	return out
}

// writeEntry encodes one snapshot line.
func writeEntry(writer io.Writer, ts int64, kind string, data any) error {
	payload, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("mgmt: marshal %s record: %w", kind, err)
	}
	line, err := json.Marshal(storeEntry{TS: ts, Kind: kind, Data: payload})
	if err != nil {
		return fmt.Errorf("mgmt: marshal %s entry: %w", kind, err)
	}
	if _, err := writer.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("mgmt: write snapshot: %w", err)
	}
	return nil
}
