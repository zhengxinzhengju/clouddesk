package transfer

import (
	"context"
	"crypto/sha256"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/clouddesk/clouddesk/proto"
)

// Sender tuning defaults.
const (
	DefaultChunkSize  = proto.DefaultFileChunkSize
	DefaultAckTimeout = 10 * time.Second
	DefaultMaxRetries = 3
)

// Stream is the reliable transport the transfer layer writes protocol frames
// to (engine.ReliableStream satisfies it).
type Stream interface {
	Send(payload []byte) error
}

// SenderConfig tunes one outgoing transfer.
type SenderConfig struct {
	// ChunkSize is the payload size of one FileChunk (default 64 KiB).
	ChunkSize int
	// AckTimeout bounds the wait for the accept reply and for each chunk ack.
	AckTimeout time.Duration
	// MaxRetries is how often one chunk is retransmitted after a negative
	// ack or an ack timeout.
	MaxRetries int
	// OnProgress is called after every acknowledged chunk.
	OnProgress func(bytesAcked uint64, chunksSent int)
}

// withDefaults fills unset fields.
func (c SenderConfig) withDefaults() SenderConfig {
	if c.ChunkSize <= 0 {
		c.ChunkSize = DefaultChunkSize
	}
	if c.AckTimeout <= 0 {
		c.AckTimeout = DefaultAckTimeout
	}
	if c.MaxRetries <= 0 {
		c.MaxRetries = DefaultMaxRetries
	}
	return c
}

// Sender drives one outgoing file transfer:
//
//	Offer -> wait Accept -> (FileChunk/Ack)* -> Complete -> hash confirmed
//
// A resumed transfer starts at Accept.ResumeOffset, so an interrupted
// transfer continues from the first missing chunk instead of restarting.
type Sender struct {
	cfg        SenderConfig
	stream     Stream
	file       *os.File
	fileName   string
	size       uint64
	digest     [sha256.Size]byte
	transferID uint64

	acceptCh   chan proto.FileAccept
	ackCh      chan proto.FileAck
	completeCh chan bool

	mu     sync.Mutex
	closed bool
}

// NewSender opens path, computes its SHA-256 and prepares the transfer.
func NewSender(stream Stream, transferID uint64, path string, cfg SenderConfig) (*Sender, error) {
	if stream == nil {
		return nil, fmt.Errorf("transfer: stream must not be nil")
	}
	cfg = cfg.withDefaults()
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("transfer: open %q: %w", path, err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("transfer: stat %q: %w", path, err)
	}
	digest, err := hashFile(file)
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return &Sender{
		cfg:        cfg,
		stream:     stream,
		file:       file,
		fileName:   filepath.Base(path),
		size:       uint64(info.Size()),
		digest:     digest,
		transferID: transferID,
		acceptCh:   make(chan proto.FileAccept, 4),
		ackCh:      make(chan proto.FileAck, 256),
		completeCh: make(chan bool, 4),
	}, nil
}

// hashFile returns the SHA-256 of the file content.
func hashFile(file *os.File) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	hasher := sha256.New()
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return digest, fmt.Errorf("transfer: seek file: %w", err)
	}
	if _, err := io.Copy(hasher, file); err != nil {
		return digest, fmt.Errorf("transfer: hash file: %w", err)
	}
	copy(digest[:], hasher.Sum(nil))
	return digest, nil
}

// TransferID returns the transfer session identifier.
func (s *Sender) TransferID() uint64 { return s.transferID }

// FileName returns the base name of the file being sent.
func (s *Sender) FileName() string { return s.fileName }

// Size returns the total file size in bytes.
func (s *Sender) Size() uint64 { return s.size }

// Digest returns the SHA-256 of the file content.
func (s *Sender) Digest() [sha256.Size]byte { return s.digest }

// Offer sends the FileOffer frame.
func (s *Sender) Offer() error {
	offer := &proto.FileOffer{
		TransferID: s.transferID,
		FileName:   s.fileName,
		FileSize:   s.size,
		SHA256:     s.digest,
		ChunkSize:  uint32(s.cfg.ChunkSize),
	}
	frame, err := proto.EncodeMessage(offer, 0, 0)
	if err != nil {
		return fmt.Errorf("transfer: encode offer: %w", err)
	}
	if err := s.stream.Send(frame); err != nil {
		return fmt.Errorf("transfer: send offer: %w", err)
	}
	return nil
}

// OnAccept delivers the peer's accept reply to the run loop.
func (s *Sender) OnAccept(accept proto.FileAccept) {
	select {
	case s.acceptCh <- accept:
	default:
	}
}

// OnAck delivers one chunk ack to the run loop.
func (s *Sender) OnAck(ack proto.FileAck) {
	select {
	case s.ackCh <- ack:
	default:
	}
}

// OnComplete delivers the receiver's hash verification result.
func (s *Sender) OnComplete(matched bool) {
	select {
	case s.completeCh <- matched:
	default:
	}
}

// Run performs the transfer. When ctx is cancelled it returns ctx.Err() and
// leaves the receiver's resume state intact.
func (s *Sender) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	defer func() { _ = s.Close() }()
	if err := s.Offer(); err != nil {
		return err
	}
	accept, err := s.waitAccept(ctx)
	if err != nil {
		return err
	}
	if !accept.Accepted {
		reason := accept.Reason
		if reason == "" {
			reason = "no reason given"
		}
		return fmt.Errorf("transfer: offer for %q rejected: %s", s.fileName, reason)
	}
	offset := accept.ResumeOffset
	if offset > s.size {
		offset = s.size
	}
	seq := uint32(offset / uint64(s.cfg.ChunkSize))
	chunksSent := 0
	for offset < s.size {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("transfer: interrupted at %d/%d bytes: %w", offset, s.size, err)
		}
		n, err := s.sendChunk(ctx, seq, offset)
		if err != nil {
			return err
		}
		offset += uint64(n)
		seq++
		chunksSent++
		if s.cfg.OnProgress != nil {
			s.cfg.OnProgress(offset, chunksSent)
		}
	}
	if err := s.sendComplete(); err != nil {
		return err
	}
	matched, err := s.waitComplete(ctx)
	if err != nil {
		return err
	}
	if !matched {
		return fmt.Errorf("transfer: receiver hash verification failed for %q", s.fileName)
	}
	return nil
}

// sendChunk sends one chunk and waits for its ack, retransmitting on a
// negative ack or timeout.
func (s *Sender) sendChunk(ctx context.Context, seq uint32, offset uint64) (int, error) {
	buf := make([]byte, s.cfg.ChunkSize)
	n, err := s.file.ReadAt(buf, int64(offset))
	if err != nil && err != io.EOF {
		return 0, fmt.Errorf("transfer: read at offset %d: %w", offset, err)
	}
	if n == 0 {
		return 0, fmt.Errorf("transfer: unexpected end of file at offset %d", offset)
	}
	buf = buf[:n]
	chunk := &proto.FileChunk{
		TransferID: s.transferID,
		ChunkSeq:   seq,
		Offset:     offset,
		CRC32:      crc32.ChecksumIEEE(buf),
		Data:       buf,
	}
	frame, err := proto.EncodeMessage(chunk, seq, 0)
	if err != nil {
		return 0, fmt.Errorf("transfer: encode chunk %d: %w", seq, err)
	}
	for attempt := 0; attempt <= s.cfg.MaxRetries; attempt++ {
		if err := s.stream.Send(frame); err != nil {
			return 0, fmt.Errorf("transfer: send chunk %d: %w", seq, err)
		}
		ok, err := s.waitAck(ctx, seq)
		if err != nil {
			return 0, err
		}
		if ok {
			return n, nil
		}
	}
	return 0, fmt.Errorf("transfer: chunk %d was not acknowledged after %d retries", seq, s.cfg.MaxRetries)
}

// sendComplete asks the receiver to verify the whole-file digest.
func (s *Sender) sendComplete() error {
	marker := &proto.FileComplete{TransferID: s.transferID, HashMatched: false}
	frame, err := proto.EncodeMessage(marker, 0, 0)
	if err != nil {
		return fmt.Errorf("transfer: encode complete marker: %w", err)
	}
	if err := s.stream.Send(frame); err != nil {
		return fmt.Errorf("transfer: send complete marker: %w", err)
	}
	return nil
}

// waitAccept waits for the accept reply.
func (s *Sender) waitAccept(ctx context.Context) (proto.FileAccept, error) {
	timer := time.NewTimer(s.cfg.AckTimeout)
	defer timer.Stop()
	select {
	case accept := <-s.acceptCh:
		return accept, nil
	case <-timer.C:
		return proto.FileAccept{}, fmt.Errorf("transfer: timed out waiting for accept")
	case <-ctx.Done():
		return proto.FileAccept{}, fmt.Errorf("transfer: waiting for accept: %w", ctx.Err())
	}
}

// waitAck waits for the ack of seq. A timeout returns (false, nil) so the
// caller retransmits; skipping stale acks keeps pipelined acks safe.
func (s *Sender) waitAck(ctx context.Context, seq uint32) (bool, error) {
	timer := time.NewTimer(s.cfg.AckTimeout)
	defer timer.Stop()
	for {
		select {
		case ack := <-s.ackCh:
			if ack.ChunkSeq != seq {
				continue
			}
			return ack.OK, nil
		case <-timer.C:
			return false, nil
		case <-ctx.Done():
			return false, fmt.Errorf("transfer: waiting for ack of chunk %d: %w", seq, ctx.Err())
		}
	}
}

// waitComplete waits for the receiver's verification result.
func (s *Sender) waitComplete(ctx context.Context) (bool, error) {
	timer := time.NewTimer(3 * s.cfg.AckTimeout)
	defer timer.Stop()
	select {
	case matched := <-s.completeCh:
		return matched, nil
	case <-timer.C:
		return false, fmt.Errorf("transfer: timed out waiting for completion")
	case <-ctx.Done():
		return false, fmt.Errorf("transfer: waiting for completion: %w", ctx.Err())
	}
}

// Close releases the file handle; idempotent.
func (s *Sender) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.file.Close()
}
