package proto

// Power notification sub-types (CategoryPower, 0x06xx). In-band power
// messages are display-only state notifications; power CONTROL travels
// exclusively over the management plane out-of-band channel (architecture
// principle: lifecycle out-of-band).
const (
	TypePowerStateNotify uint16 = 0x0001
)

// Power action codes carried by PowerStateNotify.
const (
	PowerActionBoot     uint8 = 1
	PowerActionShutdown uint8 = 2
)

// PowerStateNotify is sent by the instance to inform the control side of a
// power state change (display only). RequestID echoes the
// management-plane command identifier so the two planes can correlate
// events; empty for spontaneous state changes.
type PowerStateNotify struct {
	RequestID   string // Correlated out-of-band command ID, may be empty
	Action      uint8  // PowerAction* constant
	InstanceID  string
	TimestampMs int64  // Unix epoch milliseconds
	Detail      string // Optional human-readable detail
}

// MsgCategory implements PayloadMessage.
func (m *PowerStateNotify) MsgCategory() uint16 { return CategoryPower }

// MsgType implements PayloadMessage.
func (m *PowerStateNotify) MsgType() uint16 { return TypePowerStateNotify }

// MarshalPayload implements PayloadMessage: str + u8 + str + i64 + str.
func (m *PowerStateNotify) MarshalPayload() ([]byte, error) {
	b := make([]byte, 0, 15+len(m.RequestID)+len(m.InstanceID)+len(m.Detail))
	b = appendStr(b, m.RequestID)
	b = appendU8(b, m.Action)
	b = appendStr(b, m.InstanceID)
	b = appendI64(b, m.TimestampMs)
	b = appendStr(b, m.Detail)
	return b, nil
}

// UnmarshalPayload implements PayloadMessage.
func (m *PowerStateNotify) UnmarshalPayload(p []byte) error {
	r := newReader(p)
	m.RequestID = r.str()
	m.Action = r.u8()
	m.InstanceID = r.str()
	m.TimestampMs = r.i64()
	m.Detail = r.str()
	return r.finish()
}
