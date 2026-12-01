package proto

// Screenshot message sub-types (CategoryScreenshot, 0x04xx), carried on the
// reliable stream.
const (
	TypeScreenshotRequest    uint16 = 0x0001
	TypeScreenshotFrameReady  uint16 = 0x0002
	TypeScreenshotData       uint16 = 0x0003
)

// Pixel formats for ScreenshotData.
const (
	PixelFormatNV12 uint8 = 1
	PixelFormatI420 uint8 = 2
	PixelFormatPNG  uint8 = 3
	PixelFormatRGBA uint8 = 4
)

// ScreenshotRequest asks the instance for a screenshot. WantKeyFrame asks
// the engine for a fresh keyframe first so the captured frame is complete
// (no artifacts, FR-07).
type ScreenshotRequest struct {
	WantKeyFrame bool
}

// MsgCategory implements PayloadMessage.
func (m *ScreenshotRequest) MsgCategory() uint16 { return CategoryScreenshot }

// MsgType implements PayloadMessage.
func (m *ScreenshotRequest) MsgType() uint16 { return TypeScreenshotRequest }

// MarshalPayload implements PayloadMessage: u8 wantKeyFrame.
func (m *ScreenshotRequest) MarshalPayload() ([]byte, error) {
	return appendBool(make([]byte, 0, 1), m.WantKeyFrame), nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *ScreenshotRequest) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.WantKeyFrame = r.boolean()
	return r.finish()
}

// ScreenshotFrameReady announces that a complete frame is available and
// identifies it; the requester then pulls it as ScreenshotData.
type ScreenshotFrameReady struct {
	FrameID uint64
}

// MsgCategory implements PayloadMessage.
func (m *ScreenshotFrameReady) MsgCategory() uint16 { return CategoryScreenshot }

// MsgType implements PayloadMessage.
func (m *ScreenshotFrameReady) MsgType() uint16 { return TypeScreenshotFrameReady }

// MarshalPayload implements PayloadMessage: u64 frameID.
func (m *ScreenshotFrameReady) MarshalPayload() ([]byte, error) {
	return appendU64(make([]byte, 0, 8), m.FrameID), nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *ScreenshotFrameReady) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.FrameID = r.u64()
	return r.finish()
}

// ScreenshotData carries one captured frame's pixels and geometry.
type ScreenshotData struct {
	FrameID     uint64
	Width       uint32
	Height      uint32
	PixelFormat uint8  // PixelFormat* constant
	Data        []byte // Frame pixels
}

// MsgCategory implements PayloadMessage.
func (m *ScreenshotData) MsgCategory() uint16 { return CategoryScreenshot }

// MsgType implements PayloadMessage.
func (m *ScreenshotData) MsgType() uint16 { return TypeScreenshotData }

// MarshalPayload implements PayloadMessage: u64 + u32 + u32 + u8 + blob.
func (m *ScreenshotData) MarshalPayload() ([]byte, error) {
	b := make([]byte, 0, 21+len(m.Data))
	b = appendU64(b, m.FrameID)
	b = appendU32(b, m.Width)
	b = appendU32(b, m.Height)
	b = appendU8(b, m.PixelFormat)
	b = appendBlob(b, m.Data)
	return b, nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *ScreenshotData) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.FrameID = r.u64()
	m.Width = r.u32()
	m.Height = r.u32()
	m.PixelFormat = r.u8()
	m.Data = r.blob()
	return r.finish()
}
