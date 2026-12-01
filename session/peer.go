package session

import (
	"fmt"
	"sync"
	"time"
)

// peerSendQueueSize bounds the outbound queue of one connection.
const peerSendQueueSize = 64

// PeerInfo is the externally visible identity of one signaling connection.
type PeerInfo struct {
	Seq         uint64
	Role        Role
	InstanceID  string
	DeviceName  string
	ConnectedAt time.Time
}

// Conn is the signaling view of one connection: everything the registry and
// the coordinator need, independent of the transport.
type Conn interface {
	// Seq returns the per-server connection sequence number.
	Seq() uint64
	// Info returns an immutable identity snapshot.
	Info() PeerInfo
	// Send enqueues one frame; it never blocks indefinitely.
	Send(payload []byte) error
	// Close tears the connection down with a reason.
	Close(reason string) error
}

// peer is the server-side Conn implementation over a WebSocket.
type peer struct {
	seq          uint64
	connectedAt  time.Time
	conn         *wsServerConn
	sendQueue    chan []byte
	closedSignal chan struct{}

	mu          sync.Mutex
	role        Role
	instanceID  string
	deviceName  string
	closed      bool
	closeReason string
}

// newPeer wraps an upgraded WebSocket as a signaling peer.
func newPeer(seq uint64, conn *wsServerConn) *peer {
	return &peer{
		seq:          seq,
		connectedAt:  time.Now().UTC(),
		conn:         conn,
		sendQueue:    make(chan []byte, peerSendQueueSize),
		closedSignal: make(chan struct{}),
	}
}

// Seq implements Conn.
func (p *peer) Seq() uint64 { return p.seq }

// Info implements Conn.
func (p *peer) Info() PeerInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	return PeerInfo{
		Seq:         p.seq,
		Role:        p.role,
		InstanceID:  p.instanceID,
		DeviceName:  p.deviceName,
		ConnectedAt: p.connectedAt,
	}
}

// setIdentity records the registration identity (role and instance binding).
func (p *peer) setIdentity(role Role, instanceID, deviceName string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.role = role
	p.instanceID = instanceID
	p.deviceName = deviceName
}

// Send implements Conn: it enqueues without blocking on the network.
func (p *peer) Send(payload []byte) error {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return fmt.Errorf("session: connection %d is closed", p.seq)
	}
	select {
	case <-p.closedSignal:
		return fmt.Errorf("session: connection %d is closed", p.seq)
	case p.sendQueue <- payload:
		return nil
	default:
		return fmt.Errorf("session: connection %d send queue is full", p.seq)
	}
}

// Close implements Conn; it is idempotent.
func (p *peer) Close(reason string) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.closeReason = reason
	close(p.closedSignal)
	p.mu.Unlock()
	return p.conn.Close()
}

// Reject writes one error frame and closes the connection.
//
// It writes through the connection (whose write mutex serializes whole frames)
// instead of the send queue, so the client is guaranteed to read the reason
// before the close frame; a queue-then-close would race the write goroutine and
// usually deliver the close first.
func (p *peer) Reject(code, message string) error {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if !closed {
		if frame, err := encodeEnvelope(MsgError, ErrorMessage{Code: code, Message: message}); err == nil {
			_ = p.conn.WriteMessage(frame)
		}
	}
	return p.Close(message)
}

// WriteLoop drains the send queue onto the WebSocket and returns when the
// connection closes.
func (p *peer) WriteLoop() {
	for {
		select {
		case payload := <-p.sendQueue:
			if err := p.conn.WriteMessage(payload); err != nil {
				_ = p.Close("write failed")
				return
			}
		case <-p.closedSignal:
			return
		}
	}
}
