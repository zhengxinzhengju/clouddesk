package proto

// Clipboard message sub-types (CategoryClipboard, 0x02xx), carried on the
// reliable stream. Content flows in both directions.
const (
	TypeClipboardTextSet     uint16 = 0x0001
	TypeClipboardSyncEnable  uint16 = 0x0002
	TypeClipboardSyncDisable uint16 = 0x0003
	TypeClipboardTruncated   uint16 = 0x0004
)

// Clipboard content directions.
const (
	DirectionLocalToRemote uint8 = 1 // Control side -> instance
	DirectionRemoteToLocal uint8 = 2 // Instance -> control side
)

// DefaultClipboardMaxBytes is the default per-transfer text limit (128 KiB).
const DefaultClipboardMaxBytes = 128 * 1024

// MaxClipboardBytes bounds a single clipboard payload; runtime-configurable
// (management console setting). Values below zero disable the cap.
var MaxClipboardBytes = DefaultClipboardMaxBytes

// ClipboardTextSet carries clipboard text in one direction.
// MarshalPayload enforces MaxClipboardBytes and raises Truncated when the
// text was cut (FR-14). Truncation happens on byte boundaries, so a
// multi-byte UTF-8 sequence may be split; consumers must render defensively.
type ClipboardTextSet struct {
	Direction uint8  // Direction* constant
	Text      string // Payload text (truncated at encode time when oversized)
	Truncated bool   // Set when Text exceeded MaxClipboardBytes
}

// MsgCategory implements PayloadMessage.
func (m *ClipboardTextSet) MsgCategory() uint16 { return CategoryClipboard }

// MsgType implements PayloadMessage.
func (m *ClipboardTextSet) MsgType() uint16 { return TypeClipboardTextSet }

// MarshalPayload implements PayloadMessage: u8 direction + u8 truncated +
// str text, with the size cap applied.
func (m *ClipboardTextSet) MarshalPayload() ([]byte, error) {
	text := m.Text
	truncated := m.Truncated
	if MaxClipboardBytes >= 0 && len(text) > MaxClipboardBytes {
		text = text[:MaxClipboardBytes]
		truncated = true
		m.Truncated = true // reflect the truncation on the sender side too
	}
	b := make([]byte, 0, 6+len(text))
	b = appendU8(b, m.Direction)
	b = appendBool(b, truncated)
	b = appendStr(b, text)
	return b, nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *ClipboardTextSet) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.Direction = r.u8()
	m.Truncated = r.boolean()
	m.Text = r.str()
	return r.finish()
}

// ClipboardSync enables or disables clipboard synchronization; Enabled
// selects TypeClipboardSyncEnable or TypeClipboardSyncDisable.
type ClipboardSync struct {
	Enabled bool
}

// MsgCategory implements PayloadMessage.
func (m *ClipboardSync) MsgCategory() uint16 { return CategoryClipboard }

// MsgType implements PayloadMessage.
func (m *ClipboardSync) MsgType() uint16 {
	if m.Enabled {
		return TypeClipboardSyncEnable
	}
	return TypeClipboardSyncDisable
}

// MarshalPayload implements PayloadMessage: u8 enabled.
func (m *ClipboardSync) MarshalPayload() ([]byte, error) {
	return appendBool(make([]byte, 0, 1), m.Enabled), nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *ClipboardSync) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.Enabled = r.boolean()
	return r.finish()
}

// ClipboardTruncated notifies the peer that a clipboard transfer was cut by
// the size limit, so the client can surface a "content truncated" notice.
type ClipboardTruncated struct {
	Direction    uint8  // Direction* constant of the original transfer
	OriginalSize uint32 // Byte size of the original content
	Limit        uint32 // Effective limit applied
}

// MsgCategory implements PayloadMessage.
func (m *ClipboardTruncated) MsgCategory() uint16 { return CategoryClipboard }

// MsgType implements PayloadMessage.
func (m *ClipboardTruncated) MsgType() uint16 { return TypeClipboardTruncated }

// MarshalPayload implements PayloadMessage: u8 + u32 + u32.
func (m *ClipboardTruncated) MarshalPayload() ([]byte, error) {
	b := make([]byte, 0, 9)
	b = appendU8(b, m.Direction)
	b = appendU32(b, m.OriginalSize)
	b = appendU32(b, m.Limit)
	return b, nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *ClipboardTruncated) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.Direction = r.u8()
	m.OriginalSize = r.u32()
	m.Limit = r.u32()
	return r.finish()
}
