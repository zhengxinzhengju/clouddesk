// Package proto implements the CloudDesk capability-extension message
// protocol: a compact binary wire format (little-endian), the message
// category registry (0x01xx keyboard/mouse ... 0x08xx reserved audio) and
// the per-category version negotiation rules.
//
// Wire layout of every frame:
//
//	+--------------------- MessageHeader (16 bytes) ----------------------+
//	| version u16 | category u16 | type u16 | flags u16 | seq u32 | len u32 |
//	+------------------------------ payload -------------------------------+
package proto

import (
	"errors"
	"fmt"
)

// ProtocolVersion is the wire protocol version implemented by this build.
// Effective per-category versions are negotiated by exchanging SESSION_HELLO
// capability sets (see NegotiateVersions).
const ProtocolVersion uint16 = 1

// Message categories. The high byte identifies the category segment; the low
// byte is reserved for future sub-classification.
const (
	CategoryInput      uint16 = 0x0100 // Keyboard/mouse input (unreliable stream)
	CategoryClipboard  uint16 = 0x0200 // Clipboard sync (reliable stream)
	CategoryFile       uint16 = 0x0300 // File transfer (reliable stream)
	CategoryScreenshot uint16 = 0x0400 // Screenshot (reliable stream)
	CategorySession    uint16 = 0x0500 // Session control (reliable stream)
	CategoryPower      uint16 = 0x0600 // Power state notifications (display only)
	CategoryPeripheral uint16 = 0x0700 // Reserved: peripheral redirection (FR-17)
	CategoryAudio      uint16 = 0x0800 // Reserved: audio channel (FR-15)
)

// Message header flag bits.
const (
	FlagCompressed   uint16 = 1 << 0 // Payload is compressed
	FlagAckRequested uint16 = 1 << 1 // Sender requests an ack
	FlagTailMarker   uint16 = 1 << 2 // Final fragment of a fragmented message
)

// HeaderSize is the fixed byte size of MessageHeader.
const HeaderSize = 16

// Sentinel errors returned by the codec and negotiation helpers.
var (
	// ErrVersionMismatch reports an unsupported message version.
	ErrVersionMismatch = errors.New("proto: message version mismatch")
	// ErrNoCommonCategories reports an empty negotiation intersection.
	ErrNoCommonCategories = errors.New("proto: no common categories")
	// ErrTruncated reports a buffer shorter than the expected fields.
	ErrTruncated = errors.New("proto: truncated message")
	// ErrBadHeader reports a malformed frame header.
	ErrBadHeader = errors.New("proto: bad message header")
)

// MessageHeader is the fixed header prefixed to every protocol frame.
type MessageHeader struct {
	Version    uint16 // Wire protocol version of this frame
	Category   uint16 // Message category (Category* constants)
	Type       uint16 // Sub-type within the category (Type* constants)
	Flags      uint16 // Flag bits (Flag* constants)
	Seq        uint32 // Monotonic per-category sequence number
	PayloadLen uint32 // Payload byte length following this header
}

// PayloadMessage is implemented by every concrete protocol message.
type PayloadMessage interface {
	// MsgCategory returns the message category segment.
	MsgCategory() uint16
	// MsgType returns the sub-type inside the category.
	MsgType() uint16
	// MarshalPayload serializes the message body (without header).
	MarshalPayload() ([]byte, error)
	// UnmarshalPayload parses the message body.
	UnmarshalPayload(data []byte) error
}

// VersionMap maps a message category to the highest version a side supports.
type VersionMap map[uint16]uint16

// SupportedVersions returns the category versions this build implements.
// Categories absent from the map are not supported by this build.
func SupportedVersions() VersionMap {
	return VersionMap{
		CategoryInput:      ProtocolVersion,
		CategoryClipboard:  ProtocolVersion,
		CategoryFile:       ProtocolVersion,
		CategoryScreenshot: ProtocolVersion,
		CategorySession:    ProtocolVersion,
		CategoryPower:      ProtocolVersion,
	}
}

// CheckVersion validates the version of an incoming frame for a category.
// Unknown categories pass (their messages must be dropped silently and
// counted, not treated as errors); a known category carrying a newer version
// than we support is rejected with ErrVersionMismatch.
func CheckVersion(category, version uint16) error {
	if supported, known := SupportedVersions()[category]; known && version > supported {
		return fmt.Errorf("%w: category 0x%04x supports up to v%d, got v%d",
			ErrVersionMismatch, category, supported, version)
	}
	return nil
}

// NegotiateVersions computes the effective per-category versions from the
// local and peer capability sets: for every category declared by both sides
// the minimum version wins; categories not declared by the peer are treated
// as unsupported and omitted from the result. It returns
// ErrNoCommonCategories when the intersection is empty.
func NegotiateVersions(local, peer VersionMap) (VersionMap, error) {
	negotiated := make(VersionMap, len(local))
	for category, localVersion := range local {
		peerVersion, declared := peer[category]
		if !declared || peerVersion == 0 {
			continue // peer did not declare the category: unsupported
		}
		if peerVersion < localVersion {
			negotiated[category] = peerVersion
		} else {
			negotiated[category] = localVersion
		}
	}
	if len(negotiated) == 0 {
		return nil, ErrNoCommonCategories
	}
	return negotiated, nil
}

// EncodeMessage serializes m into a complete wire frame (header + payload).
// seq is the per-category monotonic sequence number; flags carries Flag*
// bits.
func EncodeMessage(m PayloadMessage, seq uint32, flags uint16) ([]byte, error) {
	payload, err := m.MarshalPayload()
	if err != nil {
		return nil, fmt.Errorf("proto: marshal %s: %w", describe(m), err)
	}
	header := MessageHeader{
		Version:    versionFor(m.MsgCategory()),
		Category:   m.MsgCategory(),
		Type:       m.MsgType(),
		Flags:      flags,
		Seq:        seq,
		PayloadLen: uint32(len(payload)),
	}
	frame := make([]byte, 0, HeaderSize+len(payload))
	frame = header.appendTo(frame)
	return append(frame, payload...), nil
}

// DecodeFrame splits a wire frame into its header and its payload slice.
func DecodeFrame(data []byte) (MessageHeader, []byte, error) {
	var header MessageHeader
	if len(data) < HeaderSize {
		return header, nil, fmt.Errorf("%w: %d bytes, need %d", ErrTruncated, len(data), HeaderSize)
	}
	r := newReader(data)
	header.Version = r.u16()
	header.Category = r.u16()
	header.Type = r.u16()
	header.Flags = r.u16()
	header.Seq = r.u32()
	header.PayloadLen = r.u32()
	payload := data[HeaderSize:]
	if header.PayloadLen != uint32(len(payload)) {
		return header, nil, fmt.Errorf("%w: header claims %d payload bytes, frame carries %d",
			ErrBadHeader, header.PayloadLen, len(payload))
	}
	return header, payload, nil
}

// DecodeMessage decodes a full wire frame into m, validating that the
// frame's category and type match m and that the version is supported.
func DecodeMessage(data []byte, m PayloadMessage) error {
	header, payload, err := DecodeFrame(data)
	if err != nil {
		return err
	}
	if header.Category != m.MsgCategory() || header.Type != m.MsgType() {
		return fmt.Errorf("proto: frame 0x%04x/0x%04x does not match expected %s",
			header.Category, header.Type, describe(m))
	}
	if err := CheckVersion(header.Category, header.Version); err != nil {
		return err
	}
	if err := m.UnmarshalPayload(payload); err != nil {
		return fmt.Errorf("proto: decode %s: %w", describe(m), err)
	}
	return nil
}

// versionFor returns the version this build stamps for a category.
func versionFor(category uint16) uint16 {
	if v, ok := SupportedVersions()[category]; ok {
		return v
	}
	return ProtocolVersion
}

// describe renders a message's identity for error strings.
func describe(m PayloadMessage) string {
	return fmt.Sprintf("message 0x%04x/0x%04x", m.MsgCategory(), m.MsgType())
}

// appendTo writes the header fields in little-endian order.
func (h MessageHeader) appendTo(b []byte) []byte {
	b = appendU16(b, h.Version)
	b = appendU16(b, h.Category)
	b = appendU16(b, h.Type)
	b = appendU16(b, h.Flags)
	b = appendU32(b, h.Seq)
	b = appendU32(b, h.PayloadLen)
	return b
}

// Little-endian encoding helpers shared by all message bodies.

func appendU8(b []byte, v uint8) []byte { return append(b, v) }

func appendU16(b []byte, v uint16) []byte {
	return append(b, byte(v), byte(v>>8))
}

func appendU32(b []byte, v uint32) []byte {
	return append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

func appendU64(b []byte, v uint64) []byte {
	return append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24),
		byte(v>>32), byte(v>>40), byte(v>>48), byte(v>>56))
}

func appendI32(b []byte, v int32) []byte { return appendU32(b, uint32(v)) }

func appendI64(b []byte, v int64) []byte { return appendU64(b, uint64(v)) }

// appendBool writes a boolean as one byte (0 or 1).
func appendBool(b []byte, v bool) []byte {
	if v {
		return append(b, 1)
	}
	return append(b, 0)
}

// appendStr writes a length-prefixed UTF-8 string.
func appendStr(b []byte, s string) []byte {
	b = appendU32(b, uint32(len(s)))
	return append(b, s...)
}

// appendBlob writes a length-prefixed byte blob.
func appendBlob(b []byte, p []byte) []byte {
	b = appendU32(b, uint32(len(p)))
	return append(b, p...)
}

// reader is a bounds-checked little-endian payload reader. A failed read
// records ErrTruncated once; subsequent reads become no-ops so message
// unmarshaling can proceed linearly and report the error at the end via
// finish.
type reader struct {
	buf []byte
	pos int
	err error
}

// newReader returns a reader over p.
func newReader(p []byte) *reader { return &reader{buf: p} }

// raw consumes n bytes; it returns nil when a previous read failed.
func (r *reader) raw(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || r.pos+n > len(r.buf) {
		r.err = ErrTruncated
		return nil
	}
	p := r.buf[r.pos : r.pos+n]
	r.pos += n
	return p
}

// u8 reads one byte.
func (r *reader) u8() uint8 {
	if p := r.raw(1); p != nil {
		return p[0]
	}
	return 0
}

// u16 reads a little-endian uint16.
func (r *reader) u16() uint16 {
	p := r.raw(2)
	if len(p) != 2 {
		return 0
	}
	return uint16(p[0]) | uint16(p[1])<<8
}

// u32 reads a little-endian uint32.
func (r *reader) u32() uint32 {
	p := r.raw(4)
	if len(p) != 4 {
		return 0
	}
	return uint32(p[0]) | uint32(p[1])<<8 | uint32(p[2])<<16 | uint32(p[3])<<24
}

// u64 reads a little-endian uint64.
func (r *reader) u64() uint64 {
	p := r.raw(8)
	if len(p) != 8 {
		return 0
	}
	var v uint64
	for i := 7; i >= 0; i-- {
		v = v<<8 | uint64(p[i])
	}
	return v
}

// i32 reads a little-endian int32.
func (r *reader) i32() int32 { return int32(r.u32()) }

// i64 reads a little-endian int64.
func (r *reader) i64() int64 { return int64(r.u64()) }

// boolean reads a bool byte.
func (r *reader) boolean() bool {
	p := r.raw(1)
	return len(p) == 1 && p[0] != 0
}

// str reads a length-prefixed string.
func (r *reader) str() string {
	n := r.u32()
	if r.err != nil {
		return ""
	}
	p := r.raw(int(n))
	if r.err != nil {
		return ""
	}
	return string(p)
}

// blob reads a length-prefixed byte blob (returns a defensive copy).
func (r *reader) blob() []byte {
	n := r.u32()
	if r.err != nil {
		return nil
	}
	p := r.raw(int(n))
	if r.err != nil || p == nil {
		return nil
	}
	out := make([]byte, len(p))
	copy(out, p)
	return out
}

// finish reports the final reader status: the recorded error, or a trailing
// byte mismatch when the body was not fully consumed.
func (r *reader) finish() error {
	if r.err != nil {
		return r.err
	}
	if r.pos != len(r.buf) {
		return fmt.Errorf("proto: %d trailing bytes in message body", len(r.buf)-r.pos)
	}
	return nil
}
