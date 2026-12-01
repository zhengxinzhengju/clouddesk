package proto

import "fmt"

// File transfer message sub-types (CategoryFile, 0x03xx), carried on the
// reliable stream with engine-level retransmission. The peer state machine
// is: OFFER -> (ACCEPT | reject) -> CHUNK/ACK loop -> COMPLETE, with
// RESUME_QUERY/CANCEL for interruption recovery.
const (
	TypeFileOffer       uint16 = 0x0001
	TypeFileAccept      uint16 = 0x0002
	TypeFileChunk       uint16 = 0x0003
	TypeFileAck         uint16 = 0x0004
	TypeFileResumeQuery uint16 = 0x0005
	TypeFileCancel      uint16 = 0x0006
	TypeFileComplete    uint16 = 0x0007
)

// DefaultFileChunkSize is the default payload size of one FileChunk.
const DefaultFileChunkSize = 64 * 1024

// SHA256Size is the byte length of a SHA-256 digest.
const SHA256Size = 32

// FileOffer opens a transfer session: file metadata plus the expected
// chunking, so the receiver can validate every chunk independently.
type FileOffer struct {
	TransferID uint64   // Transfer session identifier
	FileName   string   // File name presented to the receiver
	FileSize   uint64   // Total file size in bytes
	SHA256     [32]byte // Digest of the complete file (final verification)
	ChunkSize  uint32   // Bytes per chunk (DefaultFileChunkSize)
}

// MsgCategory implements PayloadMessage.
func (m *FileOffer) MsgCategory() uint16 { return CategoryFile }

// MsgType implements PayloadMessage.
func (m *FileOffer) MsgType() uint16 { return TypeFileOffer }

// MarshalPayload implements PayloadMessage: u64 + str + u64 + 32 raw + u32.
func (m *FileOffer) MarshalPayload() ([]byte, error) {
	b := make([]byte, 0, 48+len(m.FileName))
	b = appendU64(b, m.TransferID)
	b = appendStr(b, m.FileName)
	b = appendU64(b, m.FileSize)
	b = append(b, m.SHA256[:]...)
	b = appendU32(b, m.ChunkSize)
	return b, nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *FileOffer) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.TransferID = r.u64()
	m.FileName = r.str()
	m.FileSize = r.u64()
	digest := r.raw(SHA256Size)
	if r.err != nil {
		return r.finish()
	}
	copy(m.SHA256[:], digest)
	m.ChunkSize = r.u32()
	return r.finish()
}

// FileAccept answers a FileOffer: acceptance or rejection, and when
// resuming, the resume point as the next needed chunk sequence plus the list
// of already-received chunk sequence numbers (the receiver may also express
// this as a bitmap; the sender treats it as a set).
type FileAccept struct {
	TransferID     uint64
	Accepted       bool
	ResumeOffset   uint64   // Byte offset where the sender must resume
	ReceivedChunks []uint32 // Sorted chunk sequence numbers already received
	Reason         string   // Rejection reason when Accepted is false
}

// MsgCategory implements PayloadMessage.
func (m *FileAccept) MsgCategory() uint16 { return CategoryFile }

// MsgType implements PayloadMessage.
func (m *FileAccept) MsgType() uint16 { return TypeFileAccept }

// MarshalPayload implements PayloadMessage: u64 + u8 + u64 + u32 count +
// chunks + str reason.
func (m *FileAccept) MarshalPayload() ([]byte, error) {
	b := make([]byte, 0, 19+4*len(m.ReceivedChunks)+4+len(m.Reason))
	b = appendU64(b, m.TransferID)
	b = appendBool(b, m.Accepted)
	b = appendU64(b, m.ResumeOffset)
	b = appendU32(b, uint32(len(m.ReceivedChunks)))
	for _, seq := range m.ReceivedChunks {
		b = appendU32(b, seq)
	}
	b = appendStr(b, m.Reason)
	return b, nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *FileAccept) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.TransferID = r.u64()
	m.Accepted = r.boolean()
	m.ResumeOffset = r.u64()
	count := r.u32()
	if r.err != nil {
		return r.finish()
	}
	if uint64(count)*4 > uint64(len(p)-r.pos) {
		return fmt.Errorf("%w: chunk count %d exceeds remaining payload", ErrTruncated, count)
	}
	m.ReceivedChunks = make([]uint32, 0, count)
	for i := uint32(0); i < count; i++ {
		m.ReceivedChunks = append(m.ReceivedChunks, r.u32())
	}
	m.Reason = r.str()
	return r.finish()
}

// FileChunk carries one chunk of the transfer. CRC32 covers Data only;
// SHA256 of the whole file is verified at completion.
type FileChunk struct {
	TransferID uint64
	ChunkSeq   uint32 // Zero-based chunk sequence number
	Offset     uint64 // Byte offset of this chunk in the file
	CRC32      uint32 // CRC-32 (IEEE) of Data
	Data       []byte // Chunk payload
}

// MsgCategory implements PayloadMessage.
func (m *FileChunk) MsgCategory() uint16 { return CategoryFile }

// MsgType implements PayloadMessage.
func (m *FileChunk) MsgType() uint16 { return TypeFileChunk }

// MarshalPayload implements PayloadMessage: u64 + u32 + u64 + u32 + blob.
func (m *FileChunk) MarshalPayload() ([]byte, error) {
	b := make([]byte, 0, 24+len(m.Data))
	b = appendU64(b, m.TransferID)
	b = appendU32(b, m.ChunkSeq)
	b = appendU64(b, m.Offset)
	b = appendU32(b, m.CRC32)
	b = appendBlob(b, m.Data)
	return b, nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *FileChunk) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.TransferID = r.u64()
	m.ChunkSeq = r.u32()
	m.Offset = r.u64()
	m.CRC32 = r.u32()
	m.Data = r.blob()
	return r.finish()
}

// FileAck acknowledges one received chunk (positive or negative).
type FileAck struct {
	TransferID uint64
	ChunkSeq   uint32
	OK         bool // false = checksum mismatch, resend requested
}

// MsgCategory implements PayloadMessage.
func (m *FileAck) MsgCategory() uint16 { return CategoryFile }

// MsgType implements PayloadMessage.
func (m *FileAck) MsgType() uint16 { return TypeFileAck }

// MarshalPayload implements PayloadMessage: u64 + u32 + u8.
func (m *FileAck) MarshalPayload() ([]byte, error) {
	b := make([]byte, 0, 13)
	b = appendU64(b, m.TransferID)
	b = appendU32(b, m.ChunkSeq)
	b = appendBool(b, m.OK)
	return b, nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *FileAck) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.TransferID = r.u64()
	m.ChunkSeq = r.u32()
	m.OK = r.boolean()
	return r.finish()
}

// FileResumeQuery asks the receiver for the resume state of a transfer
// after a reconnection (answer comes back as FileAccept).
type FileResumeQuery struct {
	TransferID uint64
}

// MsgCategory implements PayloadMessage.
func (m *FileResumeQuery) MsgCategory() uint16 { return CategoryFile }

// MsgType implements PayloadMessage.
func (m *FileResumeQuery) MsgType() uint16 { return TypeFileResumeQuery }

// MarshalPayload implements PayloadMessage: u64.
func (m *FileResumeQuery) MarshalPayload() ([]byte, error) {
	return appendU64(make([]byte, 0, 8), m.TransferID), nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *FileResumeQuery) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.TransferID = r.u64()
	return r.finish()
}

// FileCancel aborts a transfer from either side.
type FileCancel struct {
	TransferID uint64
	Reason     string
}

// MsgCategory implements PayloadMessage.
func (m *FileCancel) MsgCategory() uint16 { return CategoryFile }

// MsgType implements PayloadMessage.
func (m *FileCancel) MsgType() uint16 { return TypeFileCancel }

// MarshalPayload implements PayloadMessage: u64 + str.
func (m *FileCancel) MarshalPayload() ([]byte, error) {
	b := make([]byte, 0, 12+len(m.Reason))
	b = appendU64(b, m.TransferID)
	b = appendStr(b, m.Reason)
	return b, nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *FileCancel) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.TransferID = r.u64()
	m.Reason = r.str()
	return r.finish()
}

// FileComplete confirms a finished transfer; HashMatched reports the final
// whole-file SHA-256 verification result.
type FileComplete struct {
	TransferID uint64
	HashMatched bool
}

// MsgCategory implements PayloadMessage.
func (m *FileComplete) MsgCategory() uint16 { return CategoryFile }

// MsgType implements PayloadMessage.
func (m *FileComplete) MsgType() uint16 { return TypeFileComplete }

// MarshalPayload implements PayloadMessage: u64 + u8.
func (m *FileComplete) MarshalPayload() ([]byte, error) {
	b := make([]byte, 0, 9)
	b = appendU64(b, m.TransferID)
	b = appendBool(b, m.HashMatched)
	return b, nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *FileComplete) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.TransferID = r.u64()
	m.HashMatched = r.boolean()
	return r.finish()
}
