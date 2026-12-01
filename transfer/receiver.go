package transfer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/clouddesk/clouddesk/proto"
)

// Suffixes of the in-progress files. Both live next to the final destination
// so a resume finds them again.
const (
	partSuffix = ".part"
	metaSuffix = ".meta.json"
)

// ReceiverConfig configures the receiving side.
type ReceiverConfig struct {
	// DestDir is the receive directory; it must sit inside AllowedRoots.
	DestDir string
	// AllowedRoots is the receive whitelist (required).
	AllowedRoots []string
	// DeniedRoots overrides the system-directory deny list; nil selects
	// DefaultDeniedRoots.
	DeniedRoots []string
}

// Meta is the on-disk resume state of one inbound transfer.
type Meta struct {
	TransferID uint64    `json:"transferId"`
	FileName   string    `json:"fileName"`
	StoredName string    `json:"storedName"`
	Size       uint64    `json:"size"`
	SHA256     string    `json:"sha256"`
	ChunkSize  int       `json:"chunkSize"`
	Received   []uint32  `json:"received"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

// Receiver handles one inbound transfer: it validates the destination path,
// writes chunks by offset (order independent), persists the resume state and
// verifies CRC-32 per chunk plus SHA-256 for the whole file.
type Receiver struct {
	cfg      ReceiverConfig
	stream   Stream
	meta     Meta
	destPath string
	partPath string
	metaPath string
	file     *os.File
	received map[uint32]struct{}
	total    uint32

	mu          sync.Mutex
	completed   bool
	hashMatched bool
	lastErr     string
	closed      bool
}

// NewReceiver validates the offer, restores any resume state and opens the
// part file.
func NewReceiver(stream Stream, cfg ReceiverConfig, offer *proto.FileOffer) (*Receiver, error) {
	if stream == nil {
		return nil, fmt.Errorf("transfer: stream must not be nil")
	}
	if offer == nil {
		return nil, fmt.Errorf("transfer: offer must not be nil")
	}
	if offer.ChunkSize == 0 {
		return nil, fmt.Errorf("transfer: offer %d carries a zero chunk size", offer.TransferID)
	}
	// D-9: a zero-byte file is a legal filesystem object, so an offer with
	// FileSize == 0 is accepted. No FileChunk follows it (total == 0); the
	// sender goes straight to FileComplete and the digest check below compares
	// the empty part file against the SHA-256 of the empty string.
	denied := cfg.DeniedRoots
	if denied == nil {
		denied = DefaultDeniedRoots()
	}
	destPath, err := SafeDestination(cfg.DestDir, offer.FileName, cfg.AllowedRoots, denied)
	if err != nil {
		return nil, err
	}
	receiver := &Receiver{
		cfg:      cfg,
		stream:   stream,
		destPath: destPath,
		partPath: destPath + partSuffix,
		metaPath: destPath + metaSuffix,
		received: make(map[uint32]struct{}),
	}
	chunkSize := uint64(offer.ChunkSize)
	receiver.total = uint32((offer.FileSize + chunkSize - 1) / chunkSize)
	receiver.meta = Meta{
		TransferID: offer.TransferID,
		FileName:   offer.FileName,
		StoredName: filepath.Base(destPath),
		Size:       offer.FileSize,
		SHA256:     hex.EncodeToString(offer.SHA256[:]),
		ChunkSize:  int(offer.ChunkSize),
	}
	if err := receiver.restore(); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(receiver.partPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("transfer: open part file %q: %w", receiver.partPath, err)
	}
	receiver.file = file
	return receiver, nil
}

// restore loads resume metadata committed by a previous attempt of the same
// transfer.
func (r *Receiver) restore() error {
	data, err := os.ReadFile(r.metaPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("transfer: read resume metadata: %w", err)
	}
	var meta Meta
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil // corrupt metadata: restart from scratch
	}
	if meta.TransferID != r.meta.TransferID || meta.Size != r.meta.Size {
		return nil // stale metadata of another transfer: overwrite it
	}
	if meta.ChunkSize > 0 {
		r.meta.ChunkSize = meta.ChunkSize
	}
	for _, seq := range meta.Received {
		if seq < r.total {
			r.received[seq] = struct{}{}
		}
	}
	return nil
}

// Accept sends the FileAccept frame carrying the resume state.
func (r *Receiver) Accept() error {
	r.mu.Lock()
	received := sortedSeqs(r.received)
	resume := r.resumeOffset()
	r.mu.Unlock()
	accept := &proto.FileAccept{
		TransferID:     r.meta.TransferID,
		Accepted:       true,
		ResumeOffset:   resume,
		ReceivedChunks: received,
	}
	frame, err := proto.EncodeMessage(accept, 0, 0)
	if err != nil {
		return fmt.Errorf("transfer: encode accept: %w", err)
	}
	if err := r.stream.Send(frame); err != nil {
		return fmt.Errorf("transfer: send accept: %w", err)
	}
	return nil
}

// resumeOffset returns the byte offset of the first missing chunk (the length
// of the contiguous received prefix).
func (r *Receiver) resumeOffset() uint64 {
	offset := uint64(0)
	for seq := uint32(0); seq < r.total; seq++ {
		if _, ok := r.received[seq]; !ok {
			break
		}
		offset += uint64(r.meta.ChunkSize)
	}
	if offset > r.meta.Size {
		offset = r.meta.Size
	}
	return offset
}

// HandleChunk verifies, stores and acknowledges one chunk, then finishes the
// transfer once every chunk is present.
func (r *Receiver) HandleChunk(chunk *proto.FileChunk) error {
	if chunk == nil {
		return fmt.Errorf("transfer: chunk must not be nil")
	}
	r.mu.Lock()
	if r.completed {
		r.mu.Unlock()
		return r.sendAck(chunk.ChunkSeq, true) // idempotent duplicate
	}
	if chunk.ChunkSeq >= r.total {
		r.mu.Unlock()
		return r.sendAck(chunk.ChunkSeq, false)
	}
	if crc32.ChecksumIEEE(chunk.Data) != chunk.CRC32 {
		r.mu.Unlock()
		return r.sendAck(chunk.ChunkSeq, false)
	}
	if _, already := r.received[chunk.ChunkSeq]; !already {
		if chunk.Offset > r.meta.Size {
			r.mu.Unlock()
			return r.sendAck(chunk.ChunkSeq, false)
		}
		if _, err := r.file.WriteAt(chunk.Data, int64(chunk.Offset)); err != nil {
			r.lastErr = err.Error()
			r.mu.Unlock()
			return fmt.Errorf("transfer: write chunk %d: %w", chunk.ChunkSeq, err)
		}
		r.received[chunk.ChunkSeq] = struct{}{}
		if err := r.persistMeta(); err != nil {
			r.mu.Unlock()
			return err
		}
	}
	allPresent := len(r.received) == int(r.total)
	r.mu.Unlock()

	if err := r.sendAck(chunk.ChunkSeq, true); err != nil {
		return err
	}
	if allPresent {
		return r.finish()
	}
	return nil
}

// HandleComplete reacts to the sender's completion marker by verifying the
// digest, or re-announcing an already verified result.
func (r *Receiver) HandleComplete() error {
	r.mu.Lock()
	alreadyDone := r.completed
	matched := r.hashMatched
	present := len(r.received)
	r.mu.Unlock()
	if alreadyDone {
		return r.sendComplete(matched)
	}
	if present < int(r.total) {
		r.mu.Lock()
		r.lastErr = fmt.Sprintf("incomplete transfer: %d/%d chunks received", present, r.total)
		r.mu.Unlock()
		return r.sendComplete(false)
	}
	return r.finish()
}

// finish verifies the whole-file digest, promotes the part file and reports
// the result to the sender. The part file is closed first: Windows refuses to
// rename a file that still has an open handle.
func (r *Receiver) finish() error {
	r.mu.Lock()
	if r.completed {
		matched := r.hashMatched
		r.mu.Unlock()
		return r.sendComplete(matched)
	}
	r.completed = true // stop further writes
	if !r.closed {
		r.closed = true
		_ = r.file.Close()
	}
	r.mu.Unlock()

	matched, err := r.verifyDigest()
	if err == nil && matched {
		if renameErr := os.Rename(r.partPath, r.destPath); renameErr != nil {
			err = fmt.Errorf("transfer: promote part file: %w", renameErr)
			matched = false
		} else {
			_ = os.Remove(r.metaPath)
		}
	}
	r.mu.Lock()
	r.hashMatched = matched
	if err != nil {
		r.lastErr = err.Error()
	}
	r.mu.Unlock()
	if err != nil {
		return r.sendComplete(false)
	}
	return r.sendComplete(matched)
}

// verifyDigest recomputes the SHA-256 of the part file.
func (r *Receiver) verifyDigest() (bool, error) {
	file, err := os.Open(r.partPath)
	if err != nil {
		return false, fmt.Errorf("transfer: open part file for verification: %w", err)
	}
	defer func() { _ = file.Close() }()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return false, fmt.Errorf("transfer: hash part file: %w", err)
	}
	return hex.EncodeToString(hasher.Sum(nil)) == r.meta.SHA256, nil
}

// persistMeta commits the resume state; called with r.mu held.
func (r *Receiver) persistMeta() error {
	r.meta.Received = sortedSeqs(r.received)
	r.meta.UpdatedAt = time.Now().UTC()
	data, err := json.MarshalIndent(&r.meta, "", "  ")
	if err != nil {
		return fmt.Errorf("transfer: marshal resume metadata: %w", err)
	}
	if err := os.WriteFile(r.metaPath, data, 0o600); err != nil {
		return fmt.Errorf("transfer: write resume metadata: %w", err)
	}
	return nil
}

// sendAck reports the per-chunk result.
func (r *Receiver) sendAck(seq uint32, ok bool) error {
	ack := &proto.FileAck{TransferID: r.meta.TransferID, ChunkSeq: seq, OK: ok}
	frame, err := proto.EncodeMessage(ack, seq, 0)
	if err != nil {
		return fmt.Errorf("transfer: encode ack: %w", err)
	}
	if err := r.stream.Send(frame); err != nil {
		return fmt.Errorf("transfer: send ack %d: %w", seq, err)
	}
	return nil
}

// sendComplete reports the whole-file verification result.
func (r *Receiver) sendComplete(matched bool) error {
	complete := &proto.FileComplete{TransferID: r.meta.TransferID, HashMatched: matched}
	frame, err := proto.EncodeMessage(complete, 0, 0)
	if err != nil {
		return fmt.Errorf("transfer: encode complete: %w", err)
	}
	if err := r.stream.Send(frame); err != nil {
		return fmt.Errorf("transfer: send complete: %w", err)
	}
	return nil
}

// Result returns the completion flags and the last error message.
func (r *Receiver) Result() (completed, hashMatched bool, lastErr string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.completed, r.hashMatched, r.lastErr
}

// Progress returns the received and total chunk counts.
func (r *Receiver) Progress() (received, total int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.received), int(r.total)
}

// DestPath returns the final destination path.
func (r *Receiver) DestPath() string { return r.destPath }

// TransferID returns the transfer session identifier.
func (r *Receiver) TransferID() uint64 { return r.meta.TransferID }

// ChunkSize returns the chunk payload size of this transfer.
func (r *Receiver) ChunkSize() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.meta.ChunkSize
}

// Close releases the part file, keeping the resume state for a later attempt.
func (r *Receiver) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	return r.file.Close()
}

// sortedSeqs returns the sorted chunk sequence numbers of a set.
func sortedSeqs(set map[uint32]struct{}) []uint32 {
	out := make([]uint32, 0, len(set))
	for seq := range set {
		out = append(out, seq)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
