package engine

import (
	"fmt"
	"sync"
	"time"
)

// stubMediaSession is the stub MediaSession: it records sent frames and
// echoes them to the registered callbacks.
type stubMediaSession struct {
	mu      sync.Mutex
	engine  *StubEngine
	peerID  string
	closed  bool
	codec   CodecType
	videoCb func(Nv12Frame)
	audioCb func(PcmFrame)
}

// checkOpen reports whether the session is still usable.
func (s *stubMediaSession) checkOpen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("engine: media session with %q closed", s.peerID)
	}
	return nil
}

// SendVideoFrame implements MediaSession.
func (s *stubMediaSession) SendVideoFrame(frame Nv12Frame) error {
	if err := s.checkOpen(); err != nil {
		return err
	}
	cp := copyNv12(frame)
	s.engine.mu.Lock()
	if s.engine.shutdown {
		s.engine.mu.Unlock()
		return fmt.Errorf("engine: shut down")
	}
	s.engine.videoFrames = append(s.engine.videoFrames, cp)
	s.engine.mu.Unlock()
	s.mu.Lock()
	cb := s.videoCb
	s.mu.Unlock()
	if cb != nil {
		cb(cp)
	}
	return nil
}

// SendAudioFrame implements MediaSession. The frame is normalized to the
// 48 kHz / 10 ms contract; other sample rates are rejected.
func (s *stubMediaSession) SendAudioFrame(frame PcmFrame) error {
	if err := s.checkOpen(); err != nil {
		return err
	}
	if frame.SampleRate != 0 && frame.SampleRate != AudioSampleRateHz {
		return fmt.Errorf("engine: audio frame sample rate %d, want %d", frame.SampleRate, AudioSampleRateHz)
	}
	if len(frame.Data) == 0 {
		return fmt.Errorf("engine: empty audio frame")
	}
	if frame.SampleRate == 0 {
		frame.SampleRate = AudioSampleRateHz
	}
	if frame.SamplesPerChannel == 0 {
		frame.SamplesPerChannel = AudioFrameSamples
	}
	cp := copyPcm(frame)
	s.engine.mu.Lock()
	if s.engine.shutdown {
		s.engine.mu.Unlock()
		return fmt.Errorf("engine: shut down")
	}
	s.engine.audioFrames = append(s.engine.audioFrames, cp)
	s.engine.mu.Unlock()
	s.mu.Lock()
	cb := s.audioCb
	s.mu.Unlock()
	if cb != nil {
		cb(cp)
	}
	return nil
}

// OnVideoFrame implements MediaSession.
func (s *stubMediaSession) OnVideoFrame(cb func(Nv12Frame)) {
	s.mu.Lock()
	s.videoCb = cb
	s.mu.Unlock()
}

// OnAudioFrame implements MediaSession.
func (s *stubMediaSession) OnAudioFrame(cb func(PcmFrame)) {
	s.mu.Lock()
	s.audioCb = cb
	s.mu.Unlock()
}

// RequestKeyframe implements MediaSession.
func (s *stubMediaSession) RequestKeyframe() error {
	if err := s.checkOpen(); err != nil {
		return err
	}
	s.engine.mu.Lock()
	defer s.engine.mu.Unlock()
	if s.engine.shutdown {
		return fmt.Errorf("engine: shut down")
	}
	s.engine.keyframes++
	return nil
}

// NegotiatedCodec implements MediaSession.
func (s *stubMediaSession) NegotiatedCodec() CodecType {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.codec
}

// Close implements MediaSession; idempotent.
func (s *stubMediaSession) Close(string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func (s *stubMediaSession) forceClose() {
	_ = s.Close("engine shutdown")
}

// stubStream is the stub reliable/unreliable stream: sends are recorded and
// looped back to the registered callback, optionally delayed and (for the
// unreliable stream) dropped probabilistically.
type stubStream struct {
	mu       sync.Mutex
	engine   *StubEngine
	peerID   string
	reliable bool
	closed   bool
	cb       func([]byte)
}

// checkOpen reports whether the stream is still usable.
func (s *stubStream) checkOpen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("engine: %s stream with %q closed", streamKind(s.reliable), s.peerID)
	}
	return nil
}

func streamKind(reliable bool) string {
	if reliable {
		return "reliable"
	}
	return "unreliable"
}

// Send implements ReliableStream and UnreliableStream.
func (s *stubStream) Send(payload []byte) error {
	if err := s.checkOpen(); err != nil {
		return err
	}
	e := s.engine
	e.mu.Lock()
	if e.shutdown {
		e.mu.Unlock()
		return fmt.Errorf("engine: shut down")
	}
	drop := !s.reliable && e.weak.DropRate > 0 && e.rnd.Float64() < e.weak.DropRate
	delay := e.weak.SendDelay
	if drop {
		e.dropped++
		e.mu.Unlock()
		return nil
	}
	record := append([]byte(nil), payload...)
	if s.reliable {
		e.reliableMsgs = append(e.reliableMsgs, record)
	} else {
		e.unreliableMsgs = append(e.unreliableMsgs, record)
	}
	e.mu.Unlock()

	deliver := func() {
		s.mu.Lock()
		cb := s.cb
		closed := s.closed
		s.mu.Unlock()
		if !closed && cb != nil {
			cb(append([]byte(nil), record...))
		}
	}
	if delay > 0 {
		time.AfterFunc(delay, deliver)
	} else {
		deliver()
	}
	return nil
}

// OnMessage implements ReliableStream and UnreliableStream.
func (s *stubStream) OnMessage(cb func([]byte)) {
	s.mu.Lock()
	s.cb = cb
	s.mu.Unlock()
}

// Close tears the stream down; idempotent.
func (s *stubStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func (s *stubStream) forceClose() {
	_ = s.Close()
}

func copyNv12(f Nv12Frame) Nv12Frame {
	return Nv12Frame{
		Width:       f.Width,
		Height:      f.Height,
		TimestampUs: f.TimestampUs,
		YPlane:      append([]byte(nil), f.YPlane...),
		UVPlane:     append([]byte(nil), f.UVPlane...),
	}
}

func copyPcm(f PcmFrame) PcmFrame {
	return PcmFrame{
		SampleRate:        f.SampleRate,
		SamplesPerChannel: f.SamplesPerChannel,
		Data:              append([]byte(nil), f.Data...),
	}
}
