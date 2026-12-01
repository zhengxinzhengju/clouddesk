package engine

import (
	"testing"
	"time"
)

func newConnectedEngine(t *testing.T) (*StubEngine, MediaSession) {
	t.Helper()
	e := NewStubEngine(WeakNetConfig{})
	if err := e.Init(DefaultEngineConfig()); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if err := e.ConnectPeer("agent-1"); err != nil {
		t.Fatalf("ConnectPeer failed: %v", err)
	}
	ms, err := e.OpenMediaSession("agent-1")
	if err != nil {
		t.Fatalf("OpenMediaSession failed: %v", err)
	}
	return e, ms
}

func TestStubEngineRequiresInit(t *testing.T) {
	e := NewStubEngine(WeakNetConfig{})
	if err := e.ConnectPeer("agent-1"); err == nil {
		t.Error("ConnectPeer before Init should fail")
	}
	if _, err := e.OpenMediaSession("agent-1"); err == nil {
		t.Error("OpenMediaSession before Init should fail")
	}
	if err := e.Init(DefaultEngineConfig()); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if err := e.ConnectPeer("agent-1"); err != nil {
		t.Fatalf("ConnectPeer failed: %v", err)
	}
	if _, err := e.OpenMediaSession("agent-42"); err == nil {
		t.Error("OpenMediaSession for unconnected peer should fail")
	}
}

func TestStubVideoLoopback(t *testing.T) {
	e, ms := newConnectedEngine(t)
	got := make(chan Nv12Frame, 1)
	ms.OnVideoFrame(func(f Nv12Frame) { got <- f })

	frame := Nv12Frame{
		Width:       64,
		Height:      32,
		TimestampUs: 1000,
		YPlane:      make([]byte, 64*32),
		UVPlane:     make([]byte, 64*16),
	}
	for i := range frame.YPlane {
		frame.YPlane[i] = byte(i % 251)
	}
	if err := ms.SendVideoFrame(frame); err != nil {
		t.Fatalf("SendVideoFrame failed: %v", err)
	}
	select {
	case f := <-got:
		if f.Width != 64 || f.Height != 32 || f.TimestampUs != 1000 {
			t.Errorf("callback frame geometry mismatch: %+v", f)
		}
		if len(f.YPlane) != len(frame.YPlane) || f.YPlane[0] != frame.YPlane[0] {
			t.Errorf("callback Y plane mismatch")
		}
	case <-time.After(time.Second):
		t.Fatal("video frame callback not delivered")
	}
	sent := e.SentVideoFrames()
	if len(sent) != 1 || sent[0].TimestampUs != 1000 {
		t.Errorf("SentVideoFrames = %+v, want one frame ts=1000", sent)
	}
	if ms.NegotiatedCodec() != DefaultEngineConfig().VideoCodec {
		t.Errorf("NegotiatedCodec = %v, want %v", ms.NegotiatedCodec(), DefaultEngineConfig().VideoCodec)
	}
}

func TestStubAudioContract(t *testing.T) {
	e, ms := newConnectedEngine(t)
	got := make(chan PcmFrame, 1)
	ms.OnAudioFrame(func(f PcmFrame) { got <- f })

	frame := PcmFrame{Data: make([]byte, AudioFrameBytes)}
	if err := ms.SendAudioFrame(frame); err != nil {
		t.Fatalf("SendAudioFrame failed: %v", err)
	}
	select {
	case f := <-got:
		if f.SampleRate != AudioSampleRateHz || f.SamplesPerChannel != AudioFrameSamples {
			t.Errorf("audio contract mismatch: %+v", f)
		}
	case <-time.After(time.Second):
		t.Fatal("audio frame callback not delivered")
	}

	badRate := PcmFrame{SampleRate: 44100, Data: make([]byte, AudioFrameBytes)}
	if err := ms.SendAudioFrame(badRate); err == nil {
		t.Error("44.1 kHz frame should be rejected by the 48 kHz contract")
	}
	if err := ms.SendAudioFrame(PcmFrame{}); err == nil {
		t.Error("empty audio frame should be rejected")
	}
	_ = e
}

func TestStubKeyframeRequest(t *testing.T) {
	e, ms := newConnectedEngine(t)
	if err := ms.RequestKeyframe(); err != nil {
		t.Fatalf("RequestKeyframe failed: %v", err)
	}
	if e.KeyframeRequests() != 1 {
		t.Errorf("KeyframeRequests = %d, want 1", e.KeyframeRequests())
	}
}

func TestStubUnreliableDropAll(t *testing.T) {
	e := NewStubEngine(WeakNetConfig{DropRate: 1}) // every unreliable send dropped
	if err := e.Init(DefaultEngineConfig()); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if err := e.ConnectPeer("agent-1"); err != nil {
		t.Fatalf("ConnectPeer failed: %v", err)
	}
	us, err := e.OpenUnreliableStream("agent-1")
	if err != nil {
		t.Fatalf("OpenUnreliableStream failed: %v", err)
	}
	us.OnMessage(func([]byte) { t.Error("dropped message must not be delivered") })
	if err := us.Send([]byte("hello")); err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	if e.DroppedCount() != 1 {
		t.Errorf("DroppedCount = %d, want 1", e.DroppedCount())
	}
	if got := e.UnreliableMessages(); len(got) != 0 {
		t.Errorf("UnreliableMessages = %d, want 0", len(got))
	}
}

func TestStubReliableDelayedDelivery(t *testing.T) {
	e := NewStubEngine(WeakNetConfig{SendDelay: 20 * time.Millisecond})
	if err := e.Init(DefaultEngineConfig()); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if err := e.ConnectPeer("agent-1"); err != nil {
		t.Fatalf("ConnectPeer failed: %v", err)
	}
	rs, err := e.OpenReliableStream("agent-1")
	if err != nil {
		t.Fatalf("OpenReliableStream failed: %v", err)
	}
	got := make(chan []byte, 1)
	rs.OnMessage(func(p []byte) { got <- p })

	start := time.Now()
	if err := rs.Send([]byte("file-chunk")); err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Millisecond {
		t.Errorf("Send blocked %v despite async delivery", elapsed)
	}
	select {
	case p := <-got:
		if string(p) != "file-chunk" {
			t.Errorf("delivered payload = %q, want %q", p, "file-chunk")
		}
	case <-time.After(time.Second):
		t.Fatal("delayed delivery never arrived")
	}
	if msgs := e.ReliableMessages(); len(msgs) != 1 || string(msgs[0]) != "file-chunk" {
		t.Errorf("ReliableMessages = %v, want one copy", msgs)
	}
}

func TestStubEngineShutdown(t *testing.T) {
	e, ms := newConnectedEngine(t)
	if err := e.Shutdown(); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	if err := e.Shutdown(); err != nil {
		t.Errorf("Shutdown should be idempotent, got %v", err)
	}
	if err := ms.SendVideoFrame(Nv12Frame{Width: 2, Height: 2, YPlane: []byte{1, 2, 3, 4}, UVPlane: []byte{5, 6}}); err == nil {
		t.Error("SendVideoFrame after engine shutdown should fail")
	}
	if _, err := e.OpenMediaSession("agent-1"); err == nil {
		t.Error("OpenMediaSession after shutdown should fail")
	}
	if err := e.Init(DefaultEngineConfig()); err == nil {
		t.Error("Init after shutdown should fail")
	}
}

func TestStubSessionClose(t *testing.T) {
	_, ms := newConnectedEngine(t)
	if err := ms.Close("done"); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := ms.SendVideoFrame(Nv12Frame{Width: 2, Height: 2, YPlane: []byte{1}, UVPlane: []byte{2}}); err == nil {
		t.Error("SendVideoFrame after Close should fail")
	}
	if err := ms.RequestKeyframe(); err == nil {
		t.Error("RequestKeyframe after Close should fail")
	}
}
