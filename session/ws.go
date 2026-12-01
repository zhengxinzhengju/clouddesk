package session

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// wsHandshakeTimeout bounds the opening handshake write.
const wsHandshakeTimeout = 5 * time.Second

// upgradeWS performs the RFC 6455 opening handshake on an HTTP request and
// returns the upgraded connection.
func upgradeWS(w http.ResponseWriter, r *http.Request) (*wsServerConn, error) {
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		http.Error(w, "websocket upgrade required", http.StatusBadRequest)
		return nil, fmt.Errorf("session: missing Upgrade: websocket header")
	}
	if !headerHasToken(r.Header.Get("Connection"), "upgrade") {
		http.Error(w, "websocket upgrade required", http.StatusBadRequest)
		return nil, fmt.Errorf("session: missing Connection: Upgrade header")
	}
	if version := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")); version != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(w, "unsupported websocket version", http.StatusUpgradeRequired)
		return nil, fmt.Errorf("session: unsupported websocket version %q", version)
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if err := wsValidateKey(key); err != nil {
		// The reason is deliberately generic: the client key must never be
		// echoed into the response (or the logs) verbatim.
		http.Error(w, "invalid Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, err
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket not supported by this server", http.StatusInternalServerError)
		return nil, fmt.Errorf("session: response writer does not support hijacking")
	}
	conn, rw, err := hijacker.Hijack()
	if err != nil {
		return nil, fmt.Errorf("session: hijack connection: %w", err)
	}
	response := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsAcceptKey(key) + "\r\n\r\n"
	if err := conn.SetWriteDeadline(time.Now().Add(wsHandshakeTimeout)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("session: set handshake deadline: %w", err)
	}
	if _, err := conn.Write([]byte(response)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("session: write handshake response: %w", err)
	}
	if err := conn.SetWriteDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("session: clear handshake deadline: %w", err)
	}
	return &wsServerConn{conn: conn, reader: rw.Reader}, nil
}

// wsValidateKey enforces RFC 6455 §4.1: the client key must be the base64
// encoding of exactly 16 random bytes (D-8). A malformed key used to be
// accepted, which produced an unpredictable Sec-WebSocket-Accept value and let
// a broken client "upgrade" successfully. Messages never contain the key.
func wsValidateKey(key string) error {
	if key == "" {
		return fmt.Errorf("session: missing Sec-WebSocket-Key")
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return fmt.Errorf("session: Sec-WebSocket-Key is not valid base64")
	}
	if len(raw) != 16 {
		return fmt.Errorf("session: Sec-WebSocket-Key must decode to 16 bytes, got %d", len(raw))
	}
	return nil
}

// headerHasToken reports whether a comma-separated header contains token.
func headerHasToken(header, token string) bool {
	for _, part := range strings.Split(header, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// wsServerConn is a minimal RFC 6455 server connection: reads must come from
// a single goroutine, writes are serialized internally.
type wsServerConn struct {
	conn   net.Conn
	reader *bufio.Reader
	writeM sync.Mutex
	once   sync.Once
}

// ReadMessage returns the next text/binary payload. Control frames are
// handled internally (ping -> pong, close -> io.EOF).
func (c *wsServerConn) ReadMessage() ([]byte, error) {
	for {
		frame, err := readWSFrame(c.reader, true)
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		switch frame.opcode {
		case wsOpText, wsOpBinary:
			return frame.payload, nil
		case wsOpPing:
			if err := c.writeFrame(wsOpPong, frame.payload); err != nil {
				_ = c.Close()
				return nil, err
			}
		case wsOpPong:
			continue
		case wsOpClose:
			_ = c.writeFrame(wsOpClose, nil)
			_ = c.Close()
			return nil, io.EOF
		default:
			_ = c.Close()
			return nil, fmt.Errorf("%w: unexpected opcode 0x%x", errWSProtocol, frame.opcode)
		}
	}
}

// WriteMessage sends one text frame.
func (c *wsServerConn) WriteMessage(payload []byte) error {
	return c.writeFrame(wsOpText, payload)
}

func (c *wsServerConn) writeFrame(opcode byte, payload []byte) error {
	c.writeM.Lock()
	defer c.writeM.Unlock()
	if err := writeWSFrame(c.conn, opcode, payload, false); err != nil {
		return fmt.Errorf("session: write websocket frame: %w", err)
	}
	return nil
}

// Close closes the underlying connection; idempotent.
func (c *wsServerConn) Close() error {
	var err error
	c.once.Do(func() {
		_ = c.writeFrame(wsOpClose, nil)
		err = c.conn.Close()
	})
	return err
}

// RemoteAddr returns the peer network address.
func (c *wsServerConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }
