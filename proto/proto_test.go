package proto

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

// encodeDecode encodes m, decodes it into out and returns the wire frame.
func encodeDecode(t *testing.T, m PayloadMessage, out PayloadMessage) []byte {
	t.Helper()
	data, err := EncodeMessage(m, 42, 0)
	if err != nil {
		t.Fatalf("EncodeMessage(%T) failed: %v", m, err)
	}
	if len(data) <= HeaderSize {
		t.Fatalf("%T frame too short: %d bytes", m, len(data))
	}
	if err := DecodeMessage(data, out); err != nil {
		t.Fatalf("DecodeMessage(%T) failed: %v", m, err)
	}
	return data
}

func TestHeaderRoundTrip(t *testing.T) {
	m := &KeyAction{KeyCode: 41, Modifiers: ModCtrl, IsDown: true}
	data, err := EncodeMessage(m, 7, FlagAckRequested)
	if err != nil {
		t.Fatalf("EncodeMessage failed: %v", err)
	}
	h, payload, err := DecodeFrame(data)
	if err != nil {
		t.Fatalf("DecodeFrame failed: %v", err)
	}
	if h.Version != ProtocolVersion {
		t.Errorf("Version = %d, want %d", h.Version, ProtocolVersion)
	}
	if h.Category != CategoryInput {
		t.Errorf("Category = 0x%04x, want 0x%04x", h.Category, CategoryInput)
	}
	if h.Type != TypeKeyDown {
		t.Errorf("Type = 0x%04x, want 0x%04x", h.Type, TypeKeyDown)
	}
	if h.Flags != FlagAckRequested {
		t.Errorf("Flags = 0x%04x, want 0x%04x", h.Flags, FlagAckRequested)
	}
	if h.Seq != 7 {
		t.Errorf("Seq = %d, want 7", h.Seq)
	}
	if int(h.PayloadLen) != len(payload) {
		t.Errorf("PayloadLen = %d, want %d", h.PayloadLen, len(payload))
	}
}

func TestKeyActionRoundTrip(t *testing.T) {
	in := &KeyAction{KeyCode: 65, Modifiers: ModCtrl | ModShift, IsDown: true}
	out := KeyAction{IsDown: true}
	data := encodeDecode(t, in, &out)
	if out != *in {
		t.Errorf("round trip mismatch: got %+v, want %+v", out, *in)
	}
	reEncoded, err := EncodeMessage(&out, 42, 0)
	if err != nil {
		t.Fatalf("re-encode failed: %v", err)
	}
	if !bytes.Equal(data, reEncoded) {
		t.Errorf("re-encoded frame differs from original")
	}
}

func TestInputMessagesRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		in   PayloadMessage
		out  func() PayloadMessage
		want func() interface{}
		got  func(interface{}) interface{}
	}{
		{
			name: "MouseMove",
			in:   &MouseMove{X: 1920, Y: -5},
			out:  func() PayloadMessage { return &MouseMove{} },
			want: func() interface{} { return MouseMove{X: 1920, Y: -5} },
			got:  func(v interface{}) interface{} { return *v.(*MouseMove) },
		},
		{
			name: "MouseAction",
			in:   &MouseAction{Button: ButtonRight, Down: true, X: -10, Y: 20},
			out:  func() PayloadMessage { return &MouseAction{} },
			want: func() interface{} { return MouseAction{Button: ButtonRight, Down: true, X: -10, Y: 20} },
			got:  func(v interface{}) interface{} { return *v.(*MouseAction) },
		},
		{
			name: "MouseWheel",
			in:   &MouseWheel{DeltaX: -2, DeltaY: 3, X: 100, Y: 200},
			out:  func() PayloadMessage { return &MouseWheel{} },
			want: func() interface{} { return MouseWheel{DeltaX: -2, DeltaY: 3, X: 100, Y: 200} },
			got:  func(v interface{}) interface{} { return *v.(*MouseWheel) },
		},
		{
			name: "ReadonlyToggle",
			in:   &ReadonlyToggle{Enabled: false},
			out:  func() PayloadMessage { return &ReadonlyToggle{} },
			want: func() interface{} { return ReadonlyToggle{Enabled: false} },
			got:  func(v interface{}) interface{} { return *v.(*ReadonlyToggle) },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := tc.out()
			encodeDecode(t, tc.in, out)
			if got, want := tc.got(out), tc.want(); !reflect.DeepEqual(got, want) {
				t.Errorf("round trip mismatch: got %+v, want %+v", got, want)
			}
		})
	}
}

func TestMappingApplyRoundTrip(t *testing.T) {
	in := &MappingApply{
		InstanceID: "inst-1234",
		Rules: []MappingRule{
			{SourceKey: 0x37, SourceMods: ModMeta, TargetKey: 0x1D, TargetMods: ModCtrl}, // Cmd+C -> Ctrl+C
			{SourceKey: 0x38, SourceMods: ModMeta, TargetKey: 0x1E, TargetMods: ModCtrl},
		},
	}
	out := &MappingApply{}
	encodeDecode(t, in, out)
	if !reflect.DeepEqual(in, out) {
		t.Errorf("round trip mismatch: got %+v, want %+v", out, in)
	}
	if len(out.Rules) != 2 || out.Rules[0].TargetMods != ModCtrl {
		t.Errorf("rule decode mismatch: %+v", out.Rules)
	}
}

func TestClipboardTextSetRoundTrip(t *testing.T) {
	in := &ClipboardTextSet{Direction: DirectionRemoteToLocal, Text: "hello clouddesk"}
	out := &ClipboardTextSet{}
	encodeDecode(t, in, out)
	if !reflect.DeepEqual(in, out) {
		t.Errorf("round trip mismatch: got %+v, want %+v", out, in)
	}
}

func TestClipboardTruncation(t *testing.T) {
	origLimit := MaxClipboardBytes
	MaxClipboardBytes = 8
	defer func() { MaxClipboardBytes = origLimit }()

	in := &ClipboardTextSet{Direction: DirectionLocalToRemote, Text: "abcdefghijklmnop"}
	out := &ClipboardTextSet{}
	encodeDecode(t, in, out)
	if out.Text != "abcdefgh" {
		t.Errorf("truncated text = %q, want %q", out.Text, "abcdefgh")
	}
	if !out.Truncated {
		t.Errorf("out.Truncated = false, want true")
	}
	if !in.Truncated {
		t.Errorf("sender side Truncated flag not raised on encode")
	}
}

func TestClipboardOtherMessagesRoundTrip(t *testing.T) {
	syncIn := &ClipboardSync{Enabled: true}
	syncOut := &ClipboardSync{Enabled: true} // sub-type is derived from the field
	encodeDecode(t, syncIn, syncOut)
	if !syncOut.Enabled {
		t.Errorf("ClipboardSync.Enabled = false, want true")
	}

	truncIn := &ClipboardTruncated{Direction: DirectionRemoteToLocal, OriginalSize: 300000, Limit: 131072}
	truncOut := &ClipboardTruncated{}
	encodeDecode(t, truncIn, truncOut)
	if !reflect.DeepEqual(truncIn, truncOut) {
		t.Errorf("round trip mismatch: got %+v, want %+v", truncOut, truncIn)
	}
}

func TestFileMessagesRoundTrip(t *testing.T) {
	var digest [SHA256Size]byte
	for i := range digest {
		digest[i] = byte(i)
	}
	offer := &FileOffer{
		TransferID: 7,
		FileName:   "report.pdf",
		FileSize:   512 * 1024 * 1024,
		SHA256:     digest,
		ChunkSize:  DefaultFileChunkSize,
	}
	offerOut := &FileOffer{}
	encodeDecode(t, offer, offerOut)
	if !reflect.DeepEqual(offer, offerOut) {
		t.Errorf("FileOffer round trip mismatch: got %+v, want %+v", offerOut, offer)
	}

	accept := &FileAccept{
		TransferID:     7,
		Accepted:       true,
		ResumeOffset:   262144000,
		ReceivedChunks: []uint32{0, 1, 2, 3, 5, 8, 13},
	}
	acceptOut := &FileAccept{}
	encodeDecode(t, accept, acceptOut)
	if !reflect.DeepEqual(accept, acceptOut) {
		t.Errorf("FileAccept round trip mismatch: got %+v, want %+v", acceptOut, accept)
	}

	chunk := &FileChunk{
		TransferID: 7,
		ChunkSeq:   4000,
		Offset:     262144000,
		CRC32:      0xDEADBEEF,
		Data:       []byte{0x01, 0x02, 0xFF, 0x00},
	}
	chunkOut := &FileChunk{}
	encodeDecode(t, chunk, chunkOut)
	if !reflect.DeepEqual(chunk, chunkOut) {
		t.Errorf("FileChunk round trip mismatch: got %+v, want %+v", chunkOut, chunk)
	}

	ack := &FileAck{TransferID: 7, ChunkSeq: 4000, OK: true}
	ackOut := &FileAck{}
	encodeDecode(t, ack, ackOut)
	if !reflect.DeepEqual(ack, ackOut) {
		t.Errorf("FileAck round trip mismatch: got %+v, want %+v", ackOut, ack)
	}

	query := &FileResumeQuery{TransferID: 7}
	queryOut := &FileResumeQuery{}
	encodeDecode(t, query, queryOut)
	if !reflect.DeepEqual(query, queryOut) {
		t.Errorf("FileResumeQuery round trip mismatch: got %+v, want %+v", queryOut, query)
	}

	cancel := &FileCancel{TransferID: 7, Reason: "user aborted"}
	cancelOut := &FileCancel{}
	encodeDecode(t, cancel, cancelOut)
	if !reflect.DeepEqual(cancel, cancelOut) {
		t.Errorf("FileCancel round trip mismatch: got %+v, want %+v", cancelOut, cancel)
	}

	complete := &FileComplete{TransferID: 7, HashMatched: true}
	completeOut := &FileComplete{}
	encodeDecode(t, complete, completeOut)
	if !reflect.DeepEqual(complete, completeOut) {
		t.Errorf("FileComplete round trip mismatch: got %+v, want %+v", completeOut, complete)
	}
}

func TestScreenshotMessagesRoundTrip(t *testing.T) {
	request := &ScreenshotRequest{WantKeyFrame: true}
	requestOut := &ScreenshotRequest{}
	encodeDecode(t, request, requestOut)
	if !requestOut.WantKeyFrame {
		t.Errorf("ScreenshotRequest.WantKeyFrame = false, want true")
	}

	ready := &ScreenshotFrameReady{FrameID: 99}
	readyOut := &ScreenshotFrameReady{}
	encodeDecode(t, ready, readyOut)
	if readyOut.FrameID != 99 {
		t.Errorf("FrameID = %d, want 99", readyOut.FrameID)
	}

	data := &ScreenshotData{
		FrameID:     99,
		Width:       1920,
		Height:      1080,
		PixelFormat: PixelFormatNV12,
		Data:        []byte{1, 2, 3, 4, 5},
	}
	dataOut := &ScreenshotData{}
	encodeDecode(t, data, dataOut)
	if !reflect.DeepEqual(data, dataOut) {
		t.Errorf("ScreenshotData round trip mismatch: got %+v, want %+v", dataOut, data)
	}
}

func TestPowerStateNotifyRoundTrip(t *testing.T) {
	in := &PowerStateNotify{
		RequestID:   "req-abc-123",
		Action:      PowerActionBoot,
		InstanceID:  "inst-5678",
		TimestampMs: 1700000000123,
		Detail:      "booted by user",
	}
	out := &PowerStateNotify{}
	encodeDecode(t, in, out)
	if !reflect.DeepEqual(in, out) {
		t.Errorf("round trip mismatch: got %+v, want %+v", out, in)
	}
}

func TestVersionMismatch(t *testing.T) {
	m := &MouseMove{X: 1, Y: 2}
	data, err := EncodeMessage(m, 1, 0)
	if err != nil {
		t.Fatalf("EncodeMessage failed: %v", err)
	}
	data[0] = byte(ProtocolVersion + 1) // bump the little-endian u16 version
	data[1] = 0
	var out MouseMove
	err = DecodeMessage(data, &out)
	if !errors.Is(err, ErrVersionMismatch) {
		t.Errorf("DecodeMessage error = %v, want ErrVersionMismatch", err)
	}
}

func TestTruncatedAndBadHeader(t *testing.T) {
	var out MouseMove
	if err := DecodeMessage([]byte{1, 2, 3}, &out); !errors.Is(err, ErrTruncated) {
		t.Errorf("short frame error = %v, want ErrTruncated", err)
	}

	m := &MouseMove{X: 1, Y: 2}
	data, err := EncodeMessage(m, 1, 0)
	if err != nil {
		t.Fatalf("EncodeMessage failed: %v", err)
	}
	if err := DecodeMessage(data[:HeaderSize+2], &out); !errors.Is(err, ErrBadHeader) {
		t.Errorf("payload length mismatch error = %v, want ErrBadHeader", err)
	}

	// Truncated payload body inside a header-consistent frame.
	bad := append([]byte(nil), data...)
	bad = bad[:HeaderSize+4] // payload claims 8 bytes, only 4 present
	if err := DecodeMessage(bad, &out); !errors.Is(err, ErrBadHeader) {
		t.Errorf("short payload error = %v, want ErrBadHeader", err)
	}
}

func TestMessageTypeMismatch(t *testing.T) {
	down := &KeyAction{KeyCode: 1, IsDown: true}
	data, err := EncodeMessage(down, 1, 0)
	if err != nil {
		t.Fatalf("EncodeMessage failed: %v", err)
	}
	up := KeyAction{IsDown: false} // expects TypeKeyUp
	if err := DecodeMessage(data, &up); err == nil {
		t.Errorf("decoding a KeyDown frame as KeyUp should fail")
	}
}

func TestNegotiateVersions(t *testing.T) {
	local := SupportedVersions()
	peer := VersionMap{
		CategoryInput:     1,
		CategoryClipboard: 2, // peer ahead: min wins
		CategoryPower:     1,
		CategoryAudio:     1, // local does not implement audio: excluded
	}
	got, err := NegotiateVersions(local, peer)
	if err != nil {
		t.Fatalf("NegotiateVersions failed: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("negotiated %d categories, want 3: %v", len(got), got)
	}
	if v := got[CategoryClipboard]; v != 1 {
		t.Errorf("CategoryClipboard = v%d, want v1 (min)", v)
	}
	if v := got[CategoryInput]; v != 1 {
		t.Errorf("CategoryInput = v%d, want v1", v)
	}

	// Peer declares a category with version 0: treated as unsupported.
	if _, err := NegotiateVersions(local, VersionMap{CategoryFile: 0}); !errors.Is(err, ErrNoCommonCategories) {
		t.Errorf("version-0 peer error = %v, want ErrNoCommonCategories", err)
	}

	// No shared category at all.
	if _, err := NegotiateVersions(local, VersionMap{CategoryAudio: 1}); !errors.Is(err, ErrNoCommonCategories) {
		t.Errorf("disjoint peer error = %v, want ErrNoCommonCategories", err)
	}
}

func TestCheckVersion(t *testing.T) {
	if err := CheckVersion(CategoryInput, ProtocolVersion); err != nil {
		t.Errorf("current version rejected: %v", err)
	}
	if err := CheckVersion(CategoryAudio, 99); err != nil {
		t.Errorf("unknown category should pass (silent drop policy), got %v", err)
	}
	if err := CheckVersion(CategoryFile, ProtocolVersion+1); !errors.Is(err, ErrVersionMismatch) {
		t.Errorf("future version error = %v, want ErrVersionMismatch", err)
	}
}
