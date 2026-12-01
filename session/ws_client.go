package session

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"time"
)

// wsDialTimeout bounds the TCP connect + handshake of the test client.
const wsDialTimeout = 5 * time.Second

// wsClientConn is a minimal RFC 6455 client connection used by tests and the
// demo CLI (the real clients are the native/web apps in later batches).
type wsClientConn struct {
	conn   net.Conn
	reader *bufio.Reader
	writeM sync.Mutex
	once   sync.Once
}

// dialWS connects to host:port and performs the RFC 6455 opening handshake on
// path (e.g. "/ws").
func dialWS(addr, path string) (*wsClientConn, error) {
	conn, err := net.DialTimeout("tcp", addr, wsDialTimeout)
	if err != nil {
		return nil, fmt.Errorf("session: dial %q: %w", addr, err)
	}
	key, err := wsNewKey()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	request := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\n"+
		"Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, addr, key)
	if err := conn.SetDeadline(time.Now().Add(wsDialTimeout)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("session: set handshake deadline: %w", err)
	}
	if _, err := conn.Write([]byte(request)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("session: send handshake: %w", err)
	}
	reader := bufio.NewReader(conn)
	textReader := textproto.NewReader(reader)
	statusLine, err := textReader.ReadLine()
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("session: read handshake status: %w", err)
	}
	if !strings.Contains(statusLine, "101") {
		_ = conn.Close()
		return nil, fmt.Errorf("session: handshake rejected: %q", statusLine)
	}
	headers, err := textReader.ReadMIMEHeader()
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("session: read handshake headers: %w", err)
	}
	if got := headers.Get("Sec-WebSocket-Accept"); got != wsAcceptKey(key) {
		_ = conn.Close()
		return nil, fmt.Errorf("session: bad Sec-WebSocket-Accept %q", got)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("session: clear handshake deadline: %w", err)
	}
	return &wsClientConn{conn: conn, reader: reader}, nil
}

// ReadMessage returns the next text/binary payload.
func (c *wsClientConn) ReadMessage() ([]byte, error) {
	for {
		frame, err := readWSFrame(c.reader, false)
		if err != nil {
			return nil, err
		}
		switch frame.opcode {
		case wsOpText, wsOpBinary:
			return frame.payload, nil
		case wsOpPing:
			c.writeM.Lock()
			err := writeWSFrame(c.conn, wsOpPong, frame.payload, true)
			c.writeM.Unlock()
			if err != nil {
				return nil, err
			}
		case wsOpPong:
			continue
		case wsOpClose:
			_ = c.Close()
			return nil, io.EOF
		default:
			return nil, fmt.Errorf("%w: unexpected opcode 0x%x", errWSProtocol, frame.opcode)
		}
	}
}

// WriteMessage sends one masked text frame.
func (c *wsClientConn) WriteMessage(payload []byte) error {
	c.writeM.Lock()
	defer c.writeM.Unlock()
	if err := writeWSFrame(c.conn, wsOpText, payload, true); err != nil {
		return fmt.Errorf("session: write websocket frame: %w", err)
	}
	return nil
}

// SetReadDeadline bounds the next read (used by tests).
func (c *wsClientConn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }

// Close closes the connection; idempotent.
func (c *wsClientConn) Close() error {
	var err error
	c.once.Do(func() {
		c.writeM.Lock()
		_ = writeWSFrame(c.conn, wsOpClose, nil, true)
		c.writeM.Unlock()
		err = c.conn.Close()
	})
	return err
}
