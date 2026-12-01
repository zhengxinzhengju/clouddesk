// Package engine is the anti-corruption layer over the RTC protocol engine.
// Business code must depend only on the interfaces defined in this package;
// reaching into engine internals is forbidden (architecture rule RK-08). The
// current implementation ships an in-memory stub (StubEngine); the minirtc
// binding will replace it behind the same interfaces.
package engine

// CodecType enumerates the video codecs the engine can negotiate.
type CodecType uint8

// Video codec identifiers, in preference order (H.265 preferred, H.264
// fallback, AV1 optional).
const (
	CodecH265 CodecType = 1
	CodecH264 CodecType = 2
	CodecAV1  CodecType = 3
)

// String returns the codec name.
func (c CodecType) String() string {
	switch c {
	case CodecH265:
		return "H.265"
	case CodecH264:
		return "H.264"
	case CodecAV1:
		return "AV1"
	default:
		return "unknown"
	}
}

// Fixed media contract constants (shared-knowledge section of the
// architecture document).
const (
	AudioSampleRateHz = 48000 // Fixed audio sample rate
	AudioFrameMs      = 10    // Fixed audio frame duration
	AudioFrameSamples = 480   // Samples per 10 ms frame per channel
	AudioFrameBytes   = 960   // 16-bit mono bytes per 10 ms frame
)

// Nv12Frame is one NV12 video frame. Sender planes are borrowed: the engine
// copies what it needs before SendVideoFrame returns, so callers may reuse
// their buffers; receiver callbacks likewise receive engine-owned copies.
type Nv12Frame struct {
	Width        uint32 // Even, positive
	Height       uint32 // Even, positive
	TimestampUs  int64  // Monotonic microsecond timestamp
	YPlane       []byte // Width*Height luma bytes
	UVPlane      []byte // Width*Height/2 interleaved chroma bytes
}

// PcmFrame is one 48 kHz / 16-bit / 10 ms audio frame.
type PcmFrame struct {
	SampleRate        uint32 // Normally AudioSampleRateHz
	SamplesPerChannel uint16 // Normally AudioFrameSamples
	Data              []byte // Interleaved 16-bit PCM samples
}

// DefaultMaxBitrateKbps is the default video bitrate ceiling (NFR-03).
const DefaultMaxBitrateKbps uint32 = 15000

// EngineConfig configures one engine instance. TURN credentials are
// short-lived and issued by the session plane.
type EngineConfig struct {
	SignalingURL   string    // Session plane WSS signaling URL
	TURNTURI       string    // TURN relay URI, empty to disable relay
	TURNUser       string    // Temporary TURN username
	TURNCredential string    // Temporary TURN credential
	VideoCodec     CodecType // Preferred video codec
	MaxBitrateKbps uint32    // Video bitrate ceiling
}

// DefaultEngineConfig returns the recommended defaults; the caller fills in
// the signaling and TURN fields from session-plane issued values.
func DefaultEngineConfig() EngineConfig {
	return EngineConfig{
		VideoCodec:     CodecH265,
		MaxBitrateKbps: DefaultMaxBitrateKbps,
	}
}

// Engine is the sole entry point into the RTC engine. Implementations hold
// the engine context internally; business code never sees it.
type Engine interface {
	// Init prepares the engine with the given configuration; must be
	// called before any other method.
	Init(cfg EngineConfig) error
	// ConnectPeer establishes the signaling-level association with a peer
	// (instance agent or control client) before opening sessions.
	ConnectPeer(peerID string) error
	// OpenMediaSession opens a media session with a connected peer.
	OpenMediaSession(peerID string) (MediaSession, error)
	// OpenReliableStream opens an ordered, retransmitting data stream
	// (file, clipboard, session control).
	OpenReliableStream(peerID string) (ReliableStream, error)
	// OpenUnreliableStream opens a best-effort, low-latency data stream
	// (input events).
	OpenUnreliableStream(peerID string) (UnreliableStream, error)
	// Shutdown closes everything; idempotent.
	Shutdown() error
}

// MediaSession carries the audio/video streams of one peer connection.
type MediaSession interface {
	// SendVideoFrame submits one NV12 frame (agent-side capture).
	SendVideoFrame(frame Nv12Frame) error
	// SendAudioFrame submits one 48 kHz / 10 ms PCM frame.
	SendAudioFrame(frame PcmFrame) error
	// OnVideoFrame registers the decoded video callback (control side).
	OnVideoFrame(cb func(frame Nv12Frame))
	// OnAudioFrame registers the decoded audio callback.
	OnAudioFrame(cb func(frame PcmFrame))
	// RequestKeyframe asks the encoder for a fresh keyframe (screenshot).
	RequestKeyframe() error
	// NegotiatedCodec reports the codec agreed for this session.
	NegotiatedCodec() CodecType
	// Close tears the session down with a reason.
	Close(reason string) error
}

// ReliableStream is the ordered, retransmitting data channel.
type ReliableStream interface {
	// Send enqueues a payload; delivery is engine-guaranteed.
	Send(payload []byte) error
	// OnMessage registers the receive callback.
	OnMessage(cb func(payload []byte))
}

// UnreliableStream is the low-latency best-effort data channel for input.
type UnreliableStream interface {
	// Send enqueues a payload, best effort, low latency.
	Send(payload []byte) error
	// OnMessage registers the receive callback.
	OnMessage(cb func(payload []byte))
}
