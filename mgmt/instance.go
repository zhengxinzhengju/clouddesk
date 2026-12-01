package mgmt

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"sync"
	"time"
)

// Instance is one registered cloud desktop instance. The lifecycle state is
// owned by the embedded state machine; access is serialized there.
type Instance struct {
	ID        string
	Name      string
	CreatedAt time.Time
	machine   *StateMachine
}

// State returns the current lifecycle state and its change timestamp.
func (i *Instance) State() (InstanceState, time.Time) {
	return i.machine.State()
}

// FailureReason returns the recorded cause of a BOOT_FAILED state.
func (i *Instance) FailureReason() string {
	return i.machine.FailureReason()
}

// OnStateChange registers a lifecycle transition listener on the instance.
func (i *Instance) OnStateChange(l StateListener) {
	i.machine.OnStateChange(l)
}

// ApplyStateEvent applies a lifecycle event. The session plane uses it for
// EventSessionOpen/EventSessionClose; power flows go through PowerManager.
func (i *Instance) ApplyStateEvent(ev StateEvent) error {
	return i.machine.ApplyEvent(ev)
}

// InstanceView is a point-in-time snapshot for listing.
type InstanceView struct {
	ID             string
	Name           string
	State          InstanceState
	StateChangedAt time.Time
	CreatedAt      time.Time
}

// InstanceRegistry holds the registered instances. It is safe for
// concurrent use.
type InstanceRegistry struct {
	mu        sync.RWMutex
	instances map[string]*Instance
	store     Store // optional: records every state change and supports replay
}

// NewInstanceRegistry returns an empty registry.
func NewInstanceRegistry() *InstanceRegistry {
	return &InstanceRegistry{instances: make(map[string]*Instance)}
}

// SetStore attaches (or detaches) the persistence sink. Every subsequent state
// change of every instance is appended as an InstanceRecord, and instances
// created before the call are hooked up too. Passing nil disables persistence.
func (r *InstanceRegistry) SetStore(store Store) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.store = store
	if store == nil {
		return
	}
	for _, inst := range r.instances {
		attachStore(inst, store)
	}
}

// attachStore hooks an instance to the store: it records the current state once
// (so instances that never transition still survive a restart) and then
// persists every later transition.
func attachStore(inst *Instance, store Store) {
	if inst == nil || store == nil {
		return
	}
	listenStore(inst, store)
	if err := store.AppendInstance(instanceRecordOf(inst)); err != nil {
		log.Printf("mgmt: persist initial state of instance %q: %v", inst.ID, err)
	}
}

// listenStore registers the state-change listener that persists the instance.
//
// The listener runs after the machine released its lock, so it may read the
// instance state without deadlocking; it holds no registry lock either.
func listenStore(inst *Instance, store Store) {
	if inst == nil || store == nil {
		return
	}
	inst.OnStateChange(func(_, to InstanceState, at time.Time) {
		if err := store.AppendInstance(instanceRecordOf(inst)); err != nil {
			log.Printf("mgmt: persist instance %q (%s at %s): %v", inst.ID, to, at.Format(time.RFC3339), err)
		}
	})
}

// Persist appends the current state of inst, for changes that are not driven
// by a state transition (e.g. a boot-failure reason attached afterwards).
func (r *InstanceRegistry) Persist(inst *Instance) {
	if inst == nil {
		return
	}
	r.mu.RLock()
	store := r.store
	r.mu.RUnlock()
	if store == nil {
		return
	}
	if err := store.AppendInstance(instanceRecordOf(inst)); err != nil {
		log.Printf("mgmt: persist instance %q: %v", inst.ID, err)
	}
}

// RestoreInstance re-creates an instance from a persisted record, or re-applies
// the record to an existing one (idempotent replay). In-flight states are
// re-mapped by adoptRecoveredState; the restored instance reports no
// transition (replay must not append records back to the log).
func (r *InstanceRegistry) RestoreInstance(rec InstanceRecord) (*Instance, error) {
	if rec.ID == "" {
		return nil, fmt.Errorf("mgmt: instance record must carry an id")
	}
	persisted, known := parseInstanceState(rec.State)
	if !known {
		log.Printf("mgmt: recover instance %q: unknown persisted state %q, adopting OFF", rec.ID, rec.State)
	}
	state, reason := adoptRecoveredState(persisted, rec.FailureReason)
	createdAt := recordTime(rec.CreatedAtMs)
	changedAt := recordTime(rec.StateChangedAtMs)
	name := rec.Name
	if name == "" {
		name = rec.ID
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.instances[rec.ID]; ok {
		existing.machine.Restore(state, changedAt, reason)
		return existing, nil
	}
	inst := &Instance{
		ID:        rec.ID,
		Name:      name,
		CreatedAt: createdAt,
		machine:   NewStateMachineAt(state, changedAt, reason),
	}
	r.instances[inst.ID] = inst
	// Replay must not append the record it just read back to the log.
	listenStore(inst, r.store)
	return inst, nil
}


// Register creates a new instance with a globally unique random ID and
// returns it in the StateOff state.
func (r *InstanceRegistry) Register(name string) (*Instance, error) {
	if name == "" {
		return nil, fmt.Errorf("mgmt: instance name must not be empty")
	}
	id, err := newInstanceID()
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// 128-bit random IDs make collisions negligible; the check guards the
	// theoretical case without a retry loop.
	if _, dup := r.instances[id]; dup {
		return nil, fmt.Errorf("mgmt: instance id %q already registered", id)
	}
	inst := &Instance{
		ID:        id,
		Name:      name,
		CreatedAt: time.Now().UTC(),
		machine:   NewStateMachine(),
	}
	r.instances[id] = inst
	attachStore(inst, r.store)
	return inst, nil
}

// RegisterWithID registers an instance with a caller-provided identifier
// (tooling, seeds and tests); the ID must be unique and non-empty.
func (r *InstanceRegistry) RegisterWithID(id, name string) (*Instance, error) {
	if id == "" {
		return nil, fmt.Errorf("mgmt: instance id must not be empty")
	}
	if name == "" {
		return nil, fmt.Errorf("mgmt: instance name must not be empty")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.instances[id]; dup {
		return nil, fmt.Errorf("mgmt: instance id %q already registered", id)
	}
	inst := &Instance{
		ID:        id,
		Name:      name,
		CreatedAt: time.Now().UTC(),
		machine:   NewStateMachine(),
	}
	r.instances[id] = inst
	attachStore(inst, r.store)
	return inst, nil
}

// newInstanceID generates a 128-bit random hex instance ID.
func newInstanceID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("mgmt: generate instance id: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

// Get returns the instance with the given ID.
func (r *InstanceRegistry) Get(id string) (*Instance, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	inst, ok := r.instances[id]
	if !ok {
		return nil, fmt.Errorf("mgmt: instance %q not found", id)
	}
	return inst, nil
}

// List returns snapshots of all instances ordered by creation time
// (oldest first).
func (r *InstanceRegistry) List() []InstanceView {
	r.mu.RLock()
	views := make([]InstanceView, 0, len(r.instances))
	for _, inst := range r.instances {
		state, at := inst.State()
		views = append(views, InstanceView{
			ID:             inst.ID,
			Name:           inst.Name,
			State:          state,
			StateChangedAt: at,
			CreatedAt:      inst.CreatedAt,
		})
	}
	r.mu.RUnlock()
	// Insertion sort by creation time (then ID) keeps the order stable.
	for i := 1; i < len(views); i++ {
		v := views[i]
		j := i - 1
		for j >= 0 && (views[j].CreatedAt.After(v.CreatedAt) ||
			(views[j].CreatedAt.Equal(v.CreatedAt) && views[j].ID > v.ID)) {
			views[j+1] = views[j]
			j--
		}
		views[j+1] = v
	}
	return views
}

// Remove deletes an instance from the registry.
func (r *InstanceRegistry) Remove(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.instances[id]; !ok {
		return fmt.Errorf("mgmt: instance %q not found", id)
	}
	delete(r.instances, id)
	return nil
}
