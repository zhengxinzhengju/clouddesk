package engine

import (
	"fmt"
	"math/rand"
	"sync"
	"time"
)

// WeakNetConfig injects simulated network impairment into StubEngine:
// SendDelay applies to every stream delivery; DropRate (probability in
// [0,1)) applies only to the unreliable stream, mirroring best-effort loss.
type WeakNetConfig struct {
	SendDelay time.Duration
	DropRate  float64
}

// StubEngine is an in-memory Engine for tests and demos: it records sent
// frames and messages and loops deliveries back to the callbacks registered
// on the opened sessions and streams. It is safe for concurrent use.
type StubEngine struct {
	mu       sync.Mutex
	cfg      EngineConfig
	inited   bool
	shutdown bool
	peers    map[string]struct{}
	weak     WeakNetConfig
	rnd      *rand.Rand

	sessions []*stubMediaSession
	streams  []*stubStream

	videoFrames    []Nv12Frame
	audioFrames    []PcmFrame
	reliableMsgs   [][]byte
	unreliableMsgs [][]byte
	dropped        int
	keyframes      int
}

// NewStubEngine returns a stub engine with the given impairment profile.
func NewStubEngine(weak WeakNetConfig) *StubEngine {
	return &StubEngine{
		peers: make(map[string]struct{}),
		weak:  weak,
		rnd:   rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

// Init implements Engine: fills defaults and marks the engine ready.
func (e *StubEngine) Init(cfg EngineConfig) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.shutdown {
		return fmt.Errorf("engine: init after shutdown")
	}
	if cfg.VideoCodec == 0 {
		cfg.VideoCodec = CodecH265
	}
	if cfg.MaxBitrateKbps == 0 {
		cfg.MaxBitrateKbps = DefaultMaxBitrateKbps
	}
	e.cfg = cfg
	e.inited = true
	return nil
}

// Config returns the effective configuration (defaults filled by Init).
func (e *StubEngine) Config() EngineConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg
}

// ConnectPeer implements Engine.
func (e *StubEngine) ConnectPeer(peerID string) error {
	if peerID == "" {
		return fmt.Errorf("engine: empty peer id")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.shutdown {
		return fmt.Errorf("engine: shut down")
	}
	if !e.inited {
		return fmt.Errorf("engine: not initialized")
	}
	e.peers[peerID] = struct{}{}
	return nil
}

// peerConnected validates engine readiness and peer association.
func (e *StubEngine) peerConnected(peerID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.shutdown {
		return fmt.Errorf("engine: shut down")
	}
	if !e.inited {
		return fmt.Errorf("engine: not initialized")
	}
	if _, ok := e.peers[peerID]; !ok {
		return fmt.Errorf("engine: peer %q not connected", peerID)
	}
	return nil
}

// OpenMediaSession implements Engine.
func (e *StubEngine) OpenMediaSession(peerID string) (MediaSession, error) {
	if err := e.peerConnected(peerID); err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	s := &stubMediaSession{engine: e, peerID: peerID, codec: e.cfg.VideoCodec}
	e.sessions = append(e.sessions, s)
	return s, nil
}

// OpenReliableStream implements Engine.
func (e *StubEngine) OpenReliableStream(peerID string) (ReliableStream, error) {
	s, err := e.openStream(peerID, true)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// OpenUnreliableStream implements Engine.
func (e *StubEngine) OpenUnreliableStream(peerID string) (UnreliableStream, error) {
	s, err := e.openStream(peerID, false)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (e *StubEngine) openStream(peerID string, reliable bool) (*stubStream, error) {
	if err := e.peerConnected(peerID); err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	s := &stubStream{engine: e, peerID: peerID, reliable: reliable}
	e.streams = append(e.streams, s)
	return s, nil
}

// Shutdown implements Engine: marks the engine down and closes all open
// sessions and streams. Recorded traffic stays available for inspection.
// Shutdown is idempotent.
func (e *StubEngine) Shutdown() error {
	e.mu.Lock()
	sessions := append([]*stubMediaSession(nil), e.sessions...)
	streams := append([]*stubStream(nil), e.streams...)
	e.shutdown = true
	e.inited = false
	e.mu.Unlock()
	for _, s := range sessions {
		s.forceClose()
	}
	for _, s := range streams {
		s.forceClose()
	}
	return nil
}

// SentVideoFrames returns defensive copies of all video frames sent so far.
func (e *StubEngine) SentVideoFrames() []Nv12Frame {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Nv12Frame, len(e.videoFrames))
	for i, f := range e.videoFrames {
		out[i] = copyNv12(f)
	}
	return out
}

// SentAudioFrames returns defensive copies of all audio frames sent so far.
func (e *StubEngine) SentAudioFrames() []PcmFrame {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]PcmFrame, len(e.audioFrames))
	for i, f := range e.audioFrames {
		out[i] = copyPcm(f)
	}
	return out
}

// ReliableMessages returns copies of the payloads recorded on reliable
// streams (delivered or queued for delayed delivery).
func (e *StubEngine) ReliableMessages() [][]byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return copyPayloads(e.reliableMsgs)
}

// UnreliableMessages returns copies of the payloads delivered on unreliable
// streams (dropped ones are not included; see DroppedCount).
func (e *StubEngine) UnreliableMessages() [][]byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return copyPayloads(e.unreliableMsgs)
}

// DroppedCount reports how many unreliable sends were dropped by the
// simulated loss.
func (e *StubEngine) DroppedCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dropped
}

// KeyframeRequests reports how many keyframe requests were served.
func (e *StubEngine) KeyframeRequests() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.keyframes
}

func copyPayloads(src [][]byte) [][]byte {
	out := make([][]byte, len(src))
	for i, p := range src {
		out[i] = append([]byte(nil), p...)
	}
	return out
}
