package session

import (
	"sync"
	"testing"
	"time"
)

// fakeConn is an in-memory Conn used by registry and coordinator tests.
type fakeConn struct {
	mu       sync.Mutex
	seq      uint64
	info     PeerInfo
	sent     [][]byte
	closed   bool
	closeWhy string
}

// newFakeConn builds a fake connection with an identity.
func newFakeConn(seq uint64, role Role, instanceID, name string) *fakeConn {
	return &fakeConn{
		seq: seq,
		info: PeerInfo{
			Seq:         seq,
			Role:        role,
			InstanceID:  instanceID,
			DeviceName:  name,
			ConnectedAt: time.Now().UTC(),
		},
	}
}

// Seq implements Conn.
func (f *fakeConn) Seq() uint64 { return f.seq }

// Info implements Conn.
func (f *fakeConn) Info() PeerInfo { return f.info }

// Send implements Conn.
func (f *fakeConn) Send(payload []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return errConnClosed
	}
	f.sent = append(f.sent, append([]byte(nil), payload...))
	return nil
}

// Close implements Conn.
func (f *fakeConn) Close(reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	f.closeWhy = reason
	return nil
}

// frames returns the frames sent so far.
func (f *fakeConn) frames() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.sent...)
}

// lastType decodes the type of the most recent frame.
func (f *fakeConn) lastType(t *testing.T) string {
	t.Helper()
	frames := f.frames()
	if len(frames) == 0 {
		return ""
	}
	msgType, _, err := decodeEnvelope(frames[len(frames)-1])
	if err != nil {
		t.Fatalf("decode frame: %v", err)
	}
	return msgType
}

// fakeClock is a manually advanced clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1_700_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// errConnClosed reports a send on a closed fake connection.
var errConnClosed = errClosedConn{}

type errClosedConn struct{}

func (errClosedConn) Error() string { return "session: fake connection closed" }

func TestRegistryRegisterAndLookup(t *testing.T) {
	reg := NewDeviceRegistry(time.Minute)
	inst := newFakeConn(1, RoleInstance, "inst-1", "agent")
	ctrl := newFakeConn(2, RoleControl, "", "desk-client")
	if err := reg.RegisterInstance("inst-1", "agent", inst); err != nil {
		t.Fatalf("RegisterInstance failed: %v", err)
	}
	if err := reg.RegisterControl("desk-client", ctrl); err != nil {
		t.Fatalf("RegisterControl failed: %v", err)
	}
	if got, ok := reg.Instance("inst-1"); !ok || got.Seq() != 1 {
		t.Errorf("Instance lookup = %v, %v", got, ok)
	}
	if _, ok := reg.Instance("ghost"); ok {
		t.Error("unknown instance reported online")
	}
	if n := reg.ControlCount(); n != 1 {
		t.Errorf("ControlCount = %d, want 1", n)
	}
	instances, controls := reg.Counts()
	if instances != 1 || controls != 1 {
		t.Errorf("Counts = %d/%d, want 1/1", instances, controls)
	}
}

func TestRegistryReplaceInstance(t *testing.T) {
	reg := NewDeviceRegistry(time.Minute)
	var offline []PeerInfo
	reg.OnOffline(func(info PeerInfo, _ string) { offline = append(offline, info) })

	first := newFakeConn(1, RoleInstance, "inst-1", "agent")
	second := newFakeConn(2, RoleInstance, "inst-1", "agent")
	if err := reg.RegisterInstance("inst-1", "agent", first); err != nil {
		t.Fatalf("RegisterInstance failed: %v", err)
	}
	if err := reg.RegisterInstance("inst-1", "agent", second); err != nil {
		t.Fatalf("RegisterInstance failed: %v", err)
	}
	if !first.closed {
		t.Error("replaced connection was not closed")
	}
	if len(offline) != 1 || offline[0].Seq != 1 {
		t.Errorf("offline notifications = %+v, want the replaced conn", offline)
	}
	if got, _ := reg.Instance("inst-1"); got.Seq() != 2 {
		t.Errorf("registry kept seq %d, want 2", got.Seq())
	}
}

func TestRegistryUnregisterNotifiesOnce(t *testing.T) {
	reg := NewDeviceRegistry(time.Minute)
	var offline int
	reg.OnOffline(func(PeerInfo, string) { offline++ })
	conn := newFakeConn(7, RoleControl, "", "ctrl")
	if err := reg.RegisterControl("ctrl", conn); err != nil {
		t.Fatalf("RegisterControl failed: %v", err)
	}
	reg.Unregister(7, "closed")
	reg.Unregister(7, "closed again")
	if offline != 1 {
		t.Errorf("offline handler fired %d times, want 1", offline)
	}
	if reg.ControlCount() != 0 {
		t.Errorf("control still registered after Unregister")
	}
}

func TestRegistrySweepDropsSilentPeers(t *testing.T) {
	clock := newFakeClock()
	reg := NewDeviceRegistry(90 * time.Second)
	reg.SetClock(clock.Now)
	var offline []string
	reg.OnOffline(func(info PeerInfo, reason string) { offline = append(offline, reason) })

	inst := newFakeConn(1, RoleInstance, "inst-1", "agent")
	active := newFakeConn(2, RoleInstance, "inst-2", "agent")
	if err := reg.RegisterInstance("inst-1", "agent", inst); err != nil {
		t.Fatalf("RegisterInstance failed: %v", err)
	}
	if err := reg.RegisterInstance("inst-2", "agent", active); err != nil {
		t.Fatalf("RegisterInstance failed: %v", err)
	}
	clock.Advance(60 * time.Second)
	reg.Touch(2) // inst-2 keeps its heartbeat
	clock.Advance(40 * time.Second)

	dropped := reg.Sweep()
	if len(dropped) != 1 || dropped[0].InstanceID != "inst-1" {
		t.Fatalf("Sweep dropped %+v, want inst-1", dropped)
	}
	if !inst.closed {
		t.Error("timed-out connection was not closed")
	}
	if _, ok := reg.Instance("inst-1"); ok {
		t.Error("timed-out instance still registered")
	}
	if _, ok := reg.Instance("inst-2"); !ok {
		t.Error("heartbeating instance was dropped")
	}
	if len(offline) != 1 || offline[0] != "heartbeat timeout" {
		t.Errorf("offline reasons = %v, want [heartbeat timeout]", offline)
	}
}

func TestRegistryInstanceIDsSorted(t *testing.T) {
	reg := NewDeviceRegistry(time.Minute)
	for _, id := range []string{"c", "a", "b"} {
		if err := reg.RegisterInstance(id, "agent", newFakeConn(uint64(len(id)+1), RoleInstance, id, "agent")); err != nil {
			t.Fatalf("RegisterInstance failed: %v", err)
		}
	}
	ids := reg.InstanceIDs()
	if len(ids) != 3 || ids[0] != "a" || ids[1] != "b" || ids[2] != "c" {
		t.Errorf("InstanceIDs = %v, want [a b c]", ids)
	}
}

func TestRegistryRequiresInstanceID(t *testing.T) {
	reg := NewDeviceRegistry(time.Minute)
	if err := reg.RegisterInstance("", "agent", newFakeConn(1, RoleInstance, "", "agent")); err == nil {
		t.Error("empty instance id should be rejected")
	}
}
