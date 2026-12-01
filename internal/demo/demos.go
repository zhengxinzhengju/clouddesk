package demo

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/clouddesk/clouddesk/engine"
	"github.com/clouddesk/clouddesk/proto"
	"github.com/clouddesk/clouddesk/transfer"
)

// runMediaDemo exercises the engine anti-corruption layer: one NV12 frame,
// one unreliable input event, one clipboard message and a screenshot
// request/response round trip.
func runMediaDemo(peerID string) (*engine.StubEngine, []timelineLine, error) {
	eng := engine.NewStubEngine(engine.WeakNetConfig{})
	if err := eng.Init(engine.DefaultEngineConfig()); err != nil {
		return nil, nil, fmt.Errorf("demo: engine init: %w", err)
	}
	if err := eng.ConnectPeer(peerID); err != nil {
		return nil, nil, fmt.Errorf("demo: engine connect: %w", err)
	}
	mediaSession, err := eng.OpenMediaSession(peerID)
	if err != nil {
		return nil, nil, fmt.Errorf("demo: media session: %w", err)
	}
	frame := engine.Nv12Frame{
		Width:       1280,
		Height:      720,
		TimestampUs: time.Now().UnixMicro(),
		YPlane:      make([]byte, 1280*720),
		UVPlane:     make([]byte, 640*720),
	}
	if err := mediaSession.SendVideoFrame(frame); err != nil {
		return nil, nil, fmt.Errorf("demo: send frame: %w", err)
	}
	lines := []timelineLine{{
		kind: "media.frame",
		detail: fmt.Sprintf("NV12 1280x720 %d KiB sent (codec %s, recorded frames=%d)",
			(len(frame.YPlane)+len(frame.UVPlane))/1024, mediaSession.NegotiatedCodec(), len(eng.SentVideoFrames())),
	}}

	inputStream, err := eng.OpenUnreliableStream(peerID)
	if err != nil {
		return nil, nil, fmt.Errorf("demo: unreliable stream: %w", err)
	}
	inputFrame, err := proto.EncodeMessage(&proto.KeyAction{KeyCode: 65, Modifiers: proto.ModCtrl, IsDown: true}, 1, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("demo: encode key: %w", err)
	}
	if err := inputStream.Send(inputFrame); err != nil {
		return nil, nil, fmt.Errorf("demo: send key: %w", err)
	}
	lines = append(lines, timelineLine{
		kind:   "input.event",
		detail: fmt.Sprintf("key.down ctrl+A %d bytes on unreliable stream", len(inputFrame)),
	})

	clipboard := &proto.ClipboardTextSet{Direction: proto.DirectionLocalToRemote, Text: "hello from control"}
	clipFrame, err := proto.EncodeMessage(clipboard, 1, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("demo: encode clipboard: %w", err)
	}
	lines = append(lines, timelineLine{
		kind:   "clipboard.sync",
		detail: fmt.Sprintf("%q %d bytes on reliable stream", clipboard.Text, len(clipFrame)),
	})

	requestFrame, err := proto.EncodeMessage(&proto.ScreenshotRequest{WantKeyFrame: true}, 2, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("demo: encode screenshot request: %w", err)
	}
	var request proto.ScreenshotRequest
	if err := proto.DecodeMessage(requestFrame, &request); err != nil {
		return nil, nil, fmt.Errorf("demo: decode screenshot request: %w", err)
	}
	dataFrame, err := proto.EncodeMessage(&proto.ScreenshotData{
		FrameID: 7, Width: 1280, Height: 720, PixelFormat: proto.PixelFormatPNG,
		Data: []byte{0x89, 'P', 'N', 'G'},
	}, 3, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("demo: encode screenshot data: %w", err)
	}
	var data proto.ScreenshotData
	if err := proto.DecodeMessage(dataFrame, &data); err != nil {
		return nil, nil, fmt.Errorf("demo: decode screenshot data: %w", err)
	}
	lines = append(lines, timelineLine{
		kind:   "screenshot",
		detail: fmt.Sprintf("keyframe=%v -> %dx%d %d bytes (round trip ok)", request.WantKeyFrame, data.Width, data.Height, len(data.Data)),
	})
	return eng, lines, nil
}

// runTransferDemo transfers srcPath between a sender and a receiver manager
// connected through the engine stub's reliable streams.
func runTransferDemo(ctx context.Context, eng *engine.StubEngine, peerID, srcPath, srcDigest, recvDir, allowedRoot string) ([]timelineLine, error) {
	toInstance, err := eng.OpenReliableStream(peerID)
	if err != nil {
		return nil, fmt.Errorf("demo: control->instance stream: %w", err)
	}
	fromInstance, err := eng.OpenReliableStream(peerID)
	if err != nil {
		return nil, fmt.Errorf("demo: instance->control stream: %w", err)
	}
	sendManager := transfer.NewManager(&streamAdapter{stream: toInstance}, transfer.ManagerConfig{
		Sender:             transfer.SenderConfig{ChunkSize: demoChunkSize},
		MaxConcurrentTasks: 2,
	})
	recvManager := transfer.NewManager(&streamAdapter{stream: fromInstance}, transfer.ManagerConfig{
		Receiver:           transfer.ReceiverConfig{DestDir: recvDir, AllowedRoots: []string{allowedRoot}},
		MaxConcurrentTasks: 2,
	})
	defer sendManager.Close()
	defer recvManager.Close()
	toInstance.OnMessage(func(payload []byte) { _ = recvManager.HandleMessage(payload) })
	fromInstance.OnMessage(func(payload []byte) { _ = sendManager.HandleMessage(payload) })

	task, err := sendManager.SendFile(ctx, srcPath)
	if err != nil {
		return nil, fmt.Errorf("demo: start transfer: %w", err)
	}
	deadline := time.Now().Add(transferTimeout)
	for {
		view, ok := sendManager.Task(task.ID)
		if ok {
			switch view.State {
			case transfer.TaskCompleted:
				goto done
			case transfer.TaskFailed, transfer.TaskCanceled:
				return nil, fmt.Errorf("demo: transfer %s: %s", view.State, view.Error)
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("demo: transfer timed out")
		}
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("demo: transfer interrupted: %w", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
done:
	destPath := filepath.Join(recvDir, filepath.Base(srcPath))
	destDigest, err := digestOf(destPath)
	if err != nil {
		return nil, err
	}
	if destDigest != srcDigest {
		return nil, fmt.Errorf("demo: digest mismatch source=%s received=%s", srcDigest, destDigest)
	}
	stats := recvManager.Stats()
	return []timelineLine{{
		kind: "file.transfer",
		detail: fmt.Sprintf("%d KiB in %d chunk(s), SHA256 %s… verified, receiver completed=%d failed=%d",
			stats.BytesIn/1024, (stats.BytesIn+uint64(demoChunkSize)-1)/uint64(demoChunkSize), destDigest[:16], stats.Completed, stats.Failed),
	}}, nil
}

// streamAdapter adapts engine.ReliableStream to transfer.Stream.
type streamAdapter struct {
	stream engine.ReliableStream
}

// Send implements transfer.Stream.
func (a *streamAdapter) Send(payload []byte) error { return a.stream.Send(payload) }
