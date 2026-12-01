package session

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

// DefaultHeartbeatTimeout is how long a connection may stay silent before it
// is considered offline.
const DefaultHeartbeatTimeout = 90 * time.Second

// OfflineHandler is notified when a connection drops (explicit unregister,
// heartbeat timeout, replacement or write failure).
type OfflineHandler func(info PeerInfo, reason string)

// deviceEntry is one registration record with its liveness timestamp.
type deviceEntry struct {
	conn     Conn
	lastSeen time.Time
}

// DeviceRegistry tracks online instances (instance ID -> connection) and
// control clients (connection sequence -> connection). It is safe for
// concurrent use. Liveness is tracked here rather than in the transport so a
// silent peer is detected by the heartbeat timeout and broadcast to the
// offline handlers.
type DeviceRegistry struct {
	mu        sync.RWMutex
	timeout   time.Duration
	now       func() time.Time
	instances map[string]*deviceEntry
	controls  map[uint64]*deviceEntry
	handlers  []OfflineHandler
}

// NewDeviceRegistry returns an empty registry with the given heartbeat
// timeout (<= 0 selects DefaultHeartbeatTimeout).
func NewDeviceRegistry(timeout time.Duration) *DeviceRegistry {
	if timeout <= 0 {
		timeout = DefaultHeartbeatTimeout
	}
	return &DeviceRegistry{
		timeout:   timeout,
		now:       time.Now,
		instances: make(map[string]*deviceEntry),
		controls:  make(map[uint64]*deviceEntry),
		handlers:  make([]OfflineHandler, 0, 2),
	}
}

// SetClock replaces the registry clock (tests).
func (r *DeviceRegistry) SetClock(now func() time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now != nil {
		r.now = now
	}
}

// OnOffline registers an offline notification handler.
func (r *DeviceRegistry) OnOffline(h OfflineHandler) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.handlers = append(r.handlers, h)
}

// RegisterInstance registers (or replaces) the connection of one instance. A
// replaced connection is closed and reported offline.
func (r *DeviceRegistry) RegisterInstance(instanceID, deviceName string, conn Conn) error {
	if instanceID == "" {
		return fmt.Errorf("session: instance id must not be empty")
	}
	if conn == nil {
		return fmt.Errorf("session: connection must not be nil")
	}
	r.mu.Lock()
	old := r.instances[instanceID]
	r.instances[instanceID] = &deviceEntry{conn: conn, lastSeen: r.now()}
	handlers := append([]OfflineHandler(nil), r.handlers...)
	r.mu.Unlock()
	_ = deviceName // reserved for audit records in later batches
	if old != nil && old.conn.Seq() != conn.Seq() {
		_ = old.conn.Close("replaced by a newer connection")
		notifyOffline(handlers, old.conn.Info(), "replaced")
	}
	return nil
}

// RegisterControl registers a control client connection.
func (r *DeviceRegistry) RegisterControl(deviceName string, conn Conn) error {
	if conn == nil {
		return fmt.Errorf("session: connection must not be nil")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_ = deviceName
	r.controls[conn.Seq()] = &deviceEntry{conn: conn, lastSeen: r.now()}
	return nil
}

// Unregister removes a connection by sequence (either role) and notifies the
// offline handlers once.
func (r *DeviceRegistry) Unregister(seq uint64, reason string) {
	r.mu.Lock()
	var removed *deviceEntry
	for id, entry := range r.instances {
		if entry.conn.Seq() == seq {
			removed = entry
			delete(r.instances, id)
			break
		}
	}
	if removed == nil {
		if entry, ok := r.controls[seq]; ok {
			removed = entry
			delete(r.controls, seq)
		}
	}
	handlers := append([]OfflineHandler(nil), r.handlers...)
	r.mu.Unlock()
	if removed != nil {
		notifyOffline(handlers, removed.conn.Info(), reason)
	}
}

// Touch refreshes the last-seen timestamp of a connection (heartbeat).
func (r *DeviceRegistry) Touch(seq uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	for _, entry := range r.instances {
		if entry.conn.Seq() == seq {
			entry.lastSeen = now
			return
		}
	}
	if entry, ok := r.controls[seq]; ok {
		entry.lastSeen = now
	}
}

// Instance returns the connection of an online instance.
func (r *DeviceRegistry) Instance(instanceID string) (Conn, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.instances[instanceID]
	if !ok {
		return nil, false
	}
	return entry.conn, true
}

// ConnBySeq returns any registered connection by sequence number.
func (r *DeviceRegistry) ConnBySeq(seq uint64) (Conn, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, entry := range r.instances {
		if entry.conn.Seq() == seq {
			return entry.conn, true
		}
	}
	if entry, ok := r.controls[seq]; ok {
		return entry.conn, true
	}
	return nil, false
}

// InstanceIDs returns the sorted IDs of online instances.
func (r *DeviceRegistry) InstanceIDs() []string {
	r.mu.RLock()
	ids := make([]string, 0, len(r.instances))
	for id := range r.instances {
		ids = append(ids, id)
	}
	r.mu.RUnlock()
	sort.Strings(ids)
	return ids
}

// ControlCount returns the number of online control clients.
func (r *DeviceRegistry) ControlCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.controls)
}

// Counts returns the number of online instances and control clients.
func (r *DeviceRegistry) Counts() (instances, controls int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.instances), len(r.controls)
}

// Sweep closes connections silent for longer than the heartbeat timeout and
// broadcasts them as offline. It returns the dropped peers.
func (r *DeviceRegistry) Sweep() []PeerInfo {
	r.mu.Lock()
	now := r.now()
	deadline := now.Add(-r.timeout)
	var dead []*deviceEntry
	for id, entry := range r.instances {
		if entry.lastSeen.Before(deadline) {
			dead = append(dead, entry)
			delete(r.instances, id)
		}
	}
	for seq, entry := range r.controls {
		if entry.lastSeen.Before(deadline) {
			dead = append(dead, entry)
			delete(r.controls, seq)
		}
	}
	handlers := append([]OfflineHandler(nil), r.handlers...)
	r.mu.Unlock()

	infos := make([]PeerInfo, 0, len(dead))
	for _, entry := range dead {
		_ = entry.conn.Close("heartbeat timeout")
		info := entry.conn.Info()
		infos = append(infos, info)
		notifyOffline(handlers, info, "heartbeat timeout")
	}
	return infos
}

// notifyOffline dispatches an offline notification outside of registry locks.
func notifyOffline(handlers []OfflineHandler, info PeerInfo, reason string) {
	for _, h := range handlers {
		if h != nil {
			h(info, reason)
		}
	}
}
