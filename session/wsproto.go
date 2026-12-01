package session

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// WebSocket protocol constants (RFC 6455).
const (
	wsOpContinuation byte = 0x0
	wsOpText         byte = 0x1
	wsOpBinary       byte = 0x2
	wsOpClose        byte = 0x8
	wsOpPing         byte = 0x9
	wsOpPong         byte = 0xA

	// wsMagicGUID is the RFC 6455 handshake constant.
	wsMagicGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	// wsMaxFrameSize bounds a single incoming frame (DoS guard).
	wsMaxFrameSize = 8 << 20 // 8 MiB
)

// errWSProtocol reports a WebSocket protocol violation.
var errWSProtocol = errors.New("session: websocket protocol error")

// wsAcceptKey computes the Sec-WebSocket-Accept value for a client key.
func wsAcceptKey(key string) string {
	sum := sha1.Sum([]byte(key + wsMagicGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// wsNewKey generates a random 16-byte base64 client key.
func wsNewKey() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("session: generate websocket key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(buf[:]), nil
}

// wsFrame is one decoded RFC 6455 frame. Fragmentation is not supported:
// fin must be set.
type wsFrame struct {
	opcode  byte
	payload []byte
}

// readWSFrame reads one frame from r. When maskRequired is true the frame
// must be masked (client-to-server direction).
func readWSFrame(r *bufio.Reader, maskRequired bool) (wsFrame, error) {
	var f wsFrame
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return f, err // io.EOF and friends are pass-through
	}
	if hdr[0]&0x80 == 0 {
		return f, fmt.Errorf("%w: fragmented frames are not supported", errWSProtocol)
	}
	f.opcode = hdr[0] & 0x0F
	masked := hdr[1]&0x80 != 0
	length := uint64(hdr[1] & 0x7F)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return f, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return f, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if length > wsMaxFrameSize {
		return f, fmt.Errorf("%w: frame of %d bytes exceeds the %d byte limit", errWSProtocol, length, wsMaxFrameSize)
	}
	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return f, err
		}
	} else if maskRequired {
		return f, fmt.Errorf("%w: client frame is not masked", errWSProtocol)
	}
	f.payload = make([]byte, int(length))
	if _, err := io.ReadFull(r, f.payload); err != nil {
		return f, err
	}
	if masked {
		for i := range f.payload {
			f.payload[i] ^= maskKey[i%4]
		}
	}
	return f, nil
}

// writeWSFrame writes one frame. mask must be true for client-to-server
// frames and false otherwise.
func writeWSFrame(w io.Writer, opcode byte, payload []byte, mask bool) error {
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|opcode)
	maskBit := byte(0)
	if mask {
		maskBit = 0x80
	}
	switch n := len(payload); {
	case n < 126:
		hdr = append(hdr, maskBit|byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, maskBit|126, byte(n>>8), byte(n))
	default:
		size := uint64(n)
		hdr = append(hdr, maskBit|127,
			byte(size>>56), byte(size>>48), byte(size>>40), byte(size>>32),
			byte(size>>24), byte(size>>16), byte(size>>8), byte(size))
	}
	if mask {
		var key [4]byte
		if _, err := rand.Read(key[:]); err != nil {
			return fmt.Errorf("session: generate websocket mask: %w", err)
		}
		hdr = append(hdr, key[:]...)
		masked := make([]byte, len(payload))
		for i := range payload {
			masked[i] = payload[i] ^ key[i%4]
		}
		payload = masked
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}
