package proto

// QA robustness tests for the binary codec. The engineer's suite covers the
// happy-path round trips; this file proves the decoder survives adversarial
// input: random bytes, hostile length fields, unknown categories, seq wrap and
// the clipboard size boundary.

import (
	"math/rand"
	"strings"
	"testing"
)

// qaAllMessages returns one fresh value of every concrete message type.
func qaAllMessages() []PayloadMessage {
	return []PayloadMessage{
		&KeyAction{},
		&MouseMove{},
		&MouseAction{},
		&MouseWheel{},
		&MappingApply{},
		&ReadonlyToggle{},
		&ClipboardTextSet{},
		&ClipboardSync{},
		&ClipboardTruncated{},
		&FileOffer{},
		&FileAccept{},
		&FileChunk{},
		&FileAck{},
		&FileResumeQuery{},
		&FileCancel{},
		&FileComplete{},
		&ScreenshotRequest{},
		&ScreenshotFrameReady{},
		&ScreenshotData{},
		&PowerStateNotify{},
	}
}

// qaRandomBytes fills a buffer with pseudo-random bytes (fixed seed so a
// failure is reproducible).
func qaRandomBytes(rnd *rand.Rand, maxLen int) []byte {
	n := rnd.Intn(maxLen + 1)
	buf := make([]byte, n)
	for i := range buf {
		buf[i] = byte(rnd.Intn(256))
	}
	return buf
}

// TestQADecodeRandomFramesNeverPanics throws 5000 random byte strings at
// DecodeFrame and DecodeMessage. The only acceptable outcomes are "decoded" or
// "error"; a panic, an index-out-of-range or a huge allocation is a defect.
func TestQADecodeRandomFramesNeverPanics(t *testing.T) {
	rnd := rand.New(rand.NewSource(0xC10DD35C))
	const iterations = 5000
	for i := 0; i < iterations; i++ {
		frame := qaRandomBytes(rnd, 96)
		header, payload, err := DecodeFrame(frame)
		if err == nil {
			if uint64(len(payload)) != uint64(header.PayloadLen) {
				t.Fatalf("iteration %d: decoded payload %d bytes but header claims %d",
					i, len(payload), header.PayloadLen)
			}
			if len(payload)+HeaderSize != len(frame) {
				t.Fatalf("iteration %d: payload offset mismatch", i)
			}
		}
		for _, msg := range qaAllMessages() {
			if err := DecodeMessage(frame, msg); err != nil {
				continue // any error is fine, panics are not
			}
			// A successful decode must be self-consistent: re-encoding may
			// change unknown fields, but must never fail.
			if _, err := msg.MarshalPayload(); err != nil {
				t.Fatalf("iteration %d: decoded %T cannot re-marshal: %v", i, msg, err)
			}
			break
		}
	}
}

// TestQAUnmarshalRandomPayloadsNeverPanics feeds random bodies straight into
// every UnmarshalPayload (this is where length-prefixed slices are cut).
func TestQAUnmarshalRandomPayloadsNeverPanics(t *testing.T) {
	rnd := rand.New(rand.NewSource(0xBADC0DE))
	const iterations = 5000
	messages := qaAllMessages()
	for i := 0; i < iterations; i++ {
		body := qaRandomBytes(rnd, 128)
		for _, msg := range messages {
			// Must return (err or nil) and must not panic.
			_ = msg.UnmarshalPayload(body)
			// Whatever the decoder accepted must be re-encodable: a body that
			// unmarshals but cannot be marshalled back would desync the peer.
			if _, err := msg.MarshalPayload(); err != nil {
				t.Fatalf("iteration %d: %T unmarshalled a %d byte body but cannot re-marshal: %v",
					i, msg, len(body), err)
			}
		}
	}
}

// TestQATruncatedAndOverlongFrames pins the framing contract:
//   - header shorter than 16 bytes            -> ErrTruncated
//   - PayloadLen larger than the carried data -> ErrBadHeader
//   - PayloadLen smaller than the carried data (trailing junk) -> ErrBadHeader
func TestQATruncatedAndOverlongFrames(t *testing.T) {
	full, err := EncodeMessage(&FileAck{TransferID: 9, ChunkSeq: 3, OK: true}, 1, 0)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	for n := 0; n < HeaderSize; n++ {
		if _, _, err := DecodeFrame(full[:n]); err == nil {
			t.Fatalf("DecodeFrame(%d bytes) succeeded, want ErrTruncated", n)
		} else if !errorIs(err, ErrTruncated) {
			t.Fatalf("DecodeFrame(%d bytes) error = %v, want ErrTruncated", n, err)
		}
	}

	// Payload length declared larger than the data actually present.
	overclaim := make([]byte, len(full))
	copy(overclaim, full)
	overclaim[12] = 0xFF // PayloadLen low byte (little-endian u32 at offset 12)
	overclaim[13] = 0xFF
	if _, _, err := DecodeFrame(overclaim); err == nil {
		t.Fatalf("DecodeFrame accepted a header claiming more payload than carried")
	}

	// Padding after the payload (sender added junk).
	padded := append(append([]byte(nil), full...), 0x00, 0x00)
	if _, _, err := DecodeFrame(padded); err == nil {
		t.Fatalf("DecodeFrame accepted trailing junk beyond PayloadLen")
	}

	// A header that claims 4 GiB must not allocate 4 GiB.
	huge := make([]byte, HeaderSize)
	huge[12], huge[13], huge[14], huge[15] = 0xFF, 0xFF, 0xFF, 0xFF
	if _, payload, err := DecodeFrame(huge); err == nil || payload != nil {
		t.Fatalf("DecodeFrame(4GiB claim) = payload %d bytes, err %v", len(payload), err)
	}

	// Zero-payload frame is legal.
	empty := make([]byte, HeaderSize)
	if header, payload, err := DecodeFrame(empty); err != nil || len(payload) != 0 || header.PayloadLen != 0 {
		t.Fatalf("DecodeFrame(empty payload) = %+v / %d bytes / %v", header, len(payload), err)
	}
}

// TestQAUnknownCategoryAndTypeIsSafe asserts the documented "unknown
// categories are dropped silently" rule: decoding must fail cleanly, and
// CheckVersion must not reject unknown categories.
func TestQAUnknownCategoryAndTypeIsSafe(t *testing.T) {
	header := MessageHeader{
		Version:    ProtocolVersion,
		Category:   0x7F00, // not in the registry
		Type:       0xDEAD,
		PayloadLen: 2,
	}
	frame := header.appendTo(make([]byte, 0, HeaderSize+2))
	frame = append(frame, 0xAA, 0xBB)

	if _, _, err := DecodeFrame(frame); err != nil {
		t.Fatalf("DecodeFrame(unknown category) failed: %v", err)
	}
	if err := CheckVersion(0x7F00, 9999); err != nil {
		t.Fatalf("CheckVersion(unknown category) = %v, want nil (must be dropped, not rejected)", err)
	}
	if err := DecodeMessage(frame, &FileAck{}); err == nil {
		t.Fatalf("DecodeMessage accepted a frame of an unknown category")
	}

	// Reserved-but-declared categories must behave like the rest.
	for _, cat := range []uint16{CategoryPeripheral, CategoryAudio} {
		if _, known := SupportedVersions()[cat]; known {
			t.Logf("category 0x%04x is now declared in SupportedVersions(); "+
				"the reserved-category contract must be revisited", cat)
		}
	}
}

// TestQASeqWrapAround asserts the 32-bit sequence counter transmits
// 0xFFFFFFFF -> 0 without loss (monotonicity is the caller's job; the codec
// must not clamp).
func TestQASeqWrapAround(t *testing.T) {
	seqs := []uint32{0, 1, 0x7FFFFFFF, 0xFFFFFFFE, 0xFFFFFFFF, 0}
	for _, seq := range seqs {
		frame, err := EncodeMessage(&KeyAction{KeyCode: 4, IsDown: true}, seq, FlagTailMarker)
		if err != nil {
			t.Fatalf("encode seq %d: %v", seq, err)
		}
		header, _, err := DecodeFrame(frame)
		if err != nil {
			t.Fatalf("decode seq %d: %v", seq, err)
		}
		if header.Seq != seq {
			t.Fatalf("seq round trip = %d, want %d", header.Seq, seq)
		}
	}
}

// TestQAFlagBitsSurviveAllCombinations walks the flag word bit by bit.
func TestQAFlagBitsSurviveAllCombinations(t *testing.T) {
	flags := []uint16{0, FlagCompressed, FlagAckRequested, FlagTailMarker,
		FlagCompressed | FlagAckRequested, FlagCompressed | FlagTailMarker,
		FlagAckRequested | FlagTailMarker,
		FlagCompressed | FlagAckRequested | FlagTailMarker,
		0xFFFF, // reserved bits must also be preserved verbatim
	}
	for _, flag := range flags {
		frame, err := EncodeMessage(&ClipboardSync{Enabled: true}, 7, flag)
		if err != nil {
			t.Fatalf("encode flags %#x: %v", flag, err)
		}
		header, _, err := DecodeFrame(frame)
		if err != nil {
			t.Fatalf("decode flags %#x: %v", flag, err)
		}
		if header.Flags != flag {
			t.Fatalf("flags round trip = %#x, want %#x", header.Flags, flag)
		}
	}
}

// TestQAClipboardBoundaries pins the 128 KiB clipboard contract at 0 bytes,
// exactly at the limit and one byte over it.
func TestQAClipboardBoundaries(t *testing.T) {
	original := MaxClipboardBytes
	t.Cleanup(func() { MaxClipboardBytes = original })
	MaxClipboardBytes = DefaultClipboardMaxBytes // 128 KiB

	cases := []struct {
		name          string
		size          int
		wantTruncated bool
		wantLen       int
	}{
		{"empty", 0, false, 0},
		{"one byte", 1, false, 1},
		{"limit-1", DefaultClipboardMaxBytes - 1, false, DefaultClipboardMaxBytes - 1},
		{"exactly at limit", DefaultClipboardMaxBytes, false, DefaultClipboardMaxBytes},
		{"one byte over", DefaultClipboardMaxBytes + 1, true, DefaultClipboardMaxBytes},
		{"far over", DefaultClipboardMaxBytes * 4, true, DefaultClipboardMaxBytes},
	}
	for _, tc := range cases {
		msg := &ClipboardTextSet{Direction: DirectionLocalToRemote, Text: strings.Repeat("A", tc.size)}
		payload, err := msg.MarshalPayload()
		if err != nil {
			t.Fatalf("%s: MarshalPayload failed: %v", tc.name, err)
		}
		if got := len(payload) - 6; got != tc.wantLen { // u8 + u8 + u32 length prefix
			t.Fatalf("%s: marshalled text length = %d, want %d", tc.name, got, tc.wantLen)
		}
		if msg.Truncated != tc.wantTruncated {
			t.Fatalf("%s: sender-side Truncated = %v, want %v (FR-14 requires the flag to be raised)",
				tc.name, msg.Truncated, tc.wantTruncated)
		}
		frame, err := EncodeMessage(msg, 1, 0)
		if err != nil {
			t.Fatalf("%s: EncodeMessage failed: %v", tc.name, err)
		}
		var decoded ClipboardTextSet
		if err := DecodeMessage(frame, &decoded); err != nil {
			t.Fatalf("%s: DecodeMessage failed: %v", tc.name, err)
		}
		if decoded.Truncated != tc.wantTruncated {
			t.Fatalf("%s: wire Truncated = %v, want %v", tc.name, decoded.Truncated, tc.wantTruncated)
		}
		if len(decoded.Text) != tc.wantLen {
			t.Fatalf("%s: decoded text length = %d, want %d", tc.name, len(decoded.Text), tc.wantLen)
		}
	}
}

// TestQAClipboardMultiByteSplitDoesNotPanic documents that truncation happens
// on byte boundaries and may split a UTF-8 sequence: consumers must render
// defensively, so the codec itself must stay panic-free.
func TestQAClipboardMultiByteSplitDoesNotPanic(t *testing.T) {
	original := MaxClipboardBytes
	t.Cleanup(func() { MaxClipboardBytes = original })
	MaxClipboardBytes = 5 // "中文" is 6 bytes

	msg := &ClipboardTextSet{Direction: DirectionRemoteToLocal, Text: "中文"}
	payload, err := msg.MarshalPayload()
	if err != nil {
		t.Fatalf("MarshalPayload failed: %v", err)
	}
	if !msg.Truncated {
		t.Fatalf("Truncated flag not raised when cutting a multi-byte rune")
	}
	var decoded ClipboardTextSet
	if err := decoded.UnmarshalPayload(payload); err != nil {
		t.Fatalf("UnmarshalPayload failed: %v", err)
	}
	if len(decoded.Text) != 5 {
		t.Fatalf("decoded text length = %d, want 5 (byte-boundary cut)", len(decoded.Text))
	}
	// The decoded string must be usable (rendering a broken tail is a client
	// concern) and must not contain more bytes than declared.
	for _, r := range decoded.Text {
		if r == 0 {
			t.Fatalf("decoded text contains a NUL rune")
		}
	}
}

// TestQAVersionNegotiationEdgeCases covers the asymmetric capability maps.
func TestQAVersionNegotiationEdgeCases(t *testing.T) {
	if _, err := NegotiateVersions(nil, nil); err == nil {
		t.Fatalf("NegotiateVersions(nil, nil) succeeded, want ErrNoCommonCategories")
	}
	local := VersionMap{CategoryInput: 2, CategoryClipboard: 3}
	peer := VersionMap{CategoryInput: 1, CategoryAudio: 9}
	got, err := NegotiateVersions(local, peer)
	if err != nil {
		t.Fatalf("NegotiateVersions failed: %v", err)
	}
	if len(got) != 1 || got[CategoryInput] != 1 {
		t.Fatalf("negotiated = %v, want only input:1 (min of the intersection)", got)
	}
	// A peer declaring version 0 must be treated as "unsupported".
	if _, err := NegotiateVersions(local, VersionMap{CategoryInput: 0}); err == nil {
		t.Fatalf("NegotiateVersions accepted a zero peer version")
	}
	// Unsupported versions of a declared category are rejected.
	if err := CheckVersion(CategoryInput, ProtocolVersion+1); err == nil {
		t.Fatalf("CheckVersion accepted a newer version than supported")
	}
	if err := CheckVersion(CategoryInput, 0); err != nil {
		t.Fatalf("CheckVersion rejected version 0: %v", err)
	}
}

// errorIs is a tiny local wrapper so the assertions read clearly.
func errorIs(err, target error) bool {
	for err != nil {
		if err == target {
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
