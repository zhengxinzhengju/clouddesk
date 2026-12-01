package proto

import "fmt"

// Modifier key bitmask shared by keyboard and mouse events.
const (
	ModCtrl  uint16 = 1 << iota // Ctrl
	ModShift                    // Shift
	ModAlt                      // Alt / Option
	ModMeta                     // Meta / Windows key
)

// Input message sub-types (CategoryInput, 0x01xx). Input events are carried
// on the unreliable stream to prioritize latency over guaranteed delivery.
const (
	TypeKeyDown        uint16 = 0x0001
	TypeKeyUp          uint16 = 0x0002
	TypeMouseMove      uint16 = 0x0003
	TypeMouseButton    uint16 = 0x0004
	TypeMouseWheel     uint16 = 0x0005
	TypeMappingApply   uint16 = 0x0006
	TypeReadonlyToggle uint16 = 0x0007
)

// Mouse button codes used by MouseAction.
const (
	ButtonLeft   uint8 = 1
	ButtonRight  uint8 = 2
	ButtonMiddle uint8 = 3
)

// KeyAction is a key press or release event. IsDown selects the sub-type:
// TypeKeyDown when true, TypeKeyUp when false.
type KeyAction struct {
	KeyCode   uint32 // Platform-neutral key code
	Modifiers uint16 // Mod* bitmask active at event time
	IsDown    bool   // true = press, false = release
}

// MsgCategory implements PayloadMessage.
func (m *KeyAction) MsgCategory() uint16 { return CategoryInput }

// MsgType implements PayloadMessage.
func (m *KeyAction) MsgType() uint16 {
	if m.IsDown {
		return TypeKeyDown
	}
	return TypeKeyUp
}

// MarshalPayload implements PayloadMessage: u16 modifiers + u32 key code.
func (m *KeyAction) MarshalPayload() ([]byte, error) {
	b := make([]byte, 0, 6)
	b = appendU16(b, m.Modifiers)
	b = appendU32(b, m.KeyCode)
	return b, nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *KeyAction) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.Modifiers = r.u16()
	m.KeyCode = r.u32()
	return r.finish()
}

// MouseMove is an absolute pointer position event.
type MouseMove struct {
	X int32
	Y int32
}

// MsgCategory implements PayloadMessage.
func (m *MouseMove) MsgCategory() uint16 { return CategoryInput }

// MsgType implements PayloadMessage.
func (m *MouseMove) MsgType() uint16 { return TypeMouseMove }

// MarshalPayload implements PayloadMessage: i32 x + i32 y.
func (m *MouseMove) MarshalPayload() ([]byte, error) {
	b := make([]byte, 0, 8)
	b = appendI32(b, m.X)
	b = appendI32(b, m.Y)
	return b, nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *MouseMove) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.X = r.i32()
	m.Y = r.i32()
	return r.finish()
}

// MouseAction is a mouse button press or release at a position.
type MouseAction struct {
	Button uint8 // Button* constant
	Down   bool  // true = press, false = release
	X      int32
	Y      int32
}

// MsgCategory implements PayloadMessage.
func (m *MouseAction) MsgCategory() uint16 { return CategoryInput }

// MsgType implements PayloadMessage.
func (m *MouseAction) MsgType() uint16 { return TypeMouseButton }

// MarshalPayload implements PayloadMessage: u8 button + u8 down + i32 x + i32 y.
func (m *MouseAction) MarshalPayload() ([]byte, error) {
	b := make([]byte, 0, 10)
	b = appendU8(b, m.Button)
	b = appendBool(b, m.Down)
	b = appendI32(b, m.X)
	b = appendI32(b, m.Y)
	return b, nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *MouseAction) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.Button = r.u8()
	m.Down = r.boolean()
	m.X = r.i32()
	m.Y = r.i32()
	return r.finish()
}

// MouseWheel is a scroll event in both axes at the current pointer position.
type MouseWheel struct {
	DeltaX int32 // Horizontal wheel steps
	DeltaY int32 // Vertical wheel steps
	X      int32
	Y      int32
}

// MsgCategory implements PayloadMessage.
func (m *MouseWheel) MsgCategory() uint16 { return CategoryInput }

// MsgType implements PayloadMessage.
func (m *MouseWheel) MsgType() uint16 { return TypeMouseWheel }

// MarshalPayload implements PayloadMessage: i32 deltaX + i32 deltaY + i32 x + i32 y.
func (m *MouseWheel) MarshalPayload() ([]byte, error) {
	b := make([]byte, 0, 16)
	b = appendI32(b, m.DeltaX)
	b = appendI32(b, m.DeltaY)
	b = appendI32(b, m.X)
	b = appendI32(b, m.Y)
	return b, nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *MouseWheel) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.DeltaX = r.i32()
	m.DeltaY = r.i32()
	m.X = r.i32()
	m.Y = r.i32()
	return r.finish()
}

// MappingRule is one cross-platform key mapping entry: a source key with
// required modifiers translates to a target key with replacement modifiers.
type MappingRule struct {
	SourceKey  uint32
	SourceMods uint16
	TargetKey  uint32
	TargetMods uint16
}

// MappingApply installs a key mapping table bound to one instance. The rule
// set is applied atomically and replaces any previous table for the
// instance.
type MappingApply struct {
	InstanceID string
	Rules       []MappingRule
}

// MsgCategory implements PayloadMessage.
func (m *MappingApply) MsgCategory() uint16 { return CategoryInput }

// MsgType implements PayloadMessage.
func (m *MappingApply) MsgType() uint16 { return TypeMappingApply }

// MarshalPayload implements PayloadMessage: str instanceID + u32 rule count
// + rules (u32, u16, u32, u16 each).
func (m *MappingApply) MarshalPayload() ([]byte, error) {
	b := make([]byte, 0, 4+len(m.InstanceID)+4+len(m.Rules)*12)
	b = appendStr(b, m.InstanceID)
	b = appendU32(b, uint32(len(m.Rules)))
	for _, rule := range m.Rules {
		b = appendU32(b, rule.SourceKey)
		b = appendU16(b, rule.SourceMods)
		b = appendU32(b, rule.TargetKey)
		b = appendU16(b, rule.TargetMods)
	}
	return b, nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *MappingApply) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.InstanceID = r.str()
	count := r.u32()
	if r.err != nil {
		return r.finish()
	}
	if uint64(count)*12 > uint64(len(p)-r.pos) {
		return fmt.Errorf("%w: rule count %d exceeds remaining payload", ErrTruncated, count)
	}
	m.Rules = make([]MappingRule, 0, count)
	for i := uint32(0); i < count; i++ {
		var rule MappingRule
		rule.SourceKey = r.u32()
		rule.SourceMods = r.u16()
		rule.TargetKey = r.u32()
		rule.TargetMods = r.u16()
		m.Rules = append(m.Rules, rule)
	}
	return r.finish()
}

// ReadonlyToggle switches input injection on the instance on or off.
type ReadonlyToggle struct {
	Enabled bool // true = injection enabled (normal), false = read-only
}

// MsgCategory implements PayloadMessage.
func (m *ReadonlyToggle) MsgCategory() uint16 { return CategoryInput }

// MsgType implements PayloadMessage.
func (m *ReadonlyToggle) MsgType() uint16 { return TypeReadonlyToggle }

// MarshalPayload implements PayloadMessage: u8 enabled.
func (m *ReadonlyToggle) MarshalPayload() ([]byte, error) {
	return appendBool(make([]byte, 0, 1), m.Enabled), nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *ReadonlyToggle) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.Enabled = r.boolean()
	return r.finish()
}
