package mgmt

import (
	"fmt"
	"log"
	"sync"
	"time"
)

// PowerCommand identifies an out-of-band power action.
type PowerCommand uint8

// Supported power commands.
const (
	PowerCommandOn  PowerCommand = iota + 1 // 开机
	PowerCommandOff                          // 关机
)

// String returns the command name.
func (c PowerCommand) String() string {
	switch c {
	case PowerCommandOn:
		return "POWER_ON"
	case PowerCommandOff:
		return "POWER_OFF"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", int(c))
	}
}

// PowerResult records the outcome of a power command; it is the dedup record
// keyed by requestId (replays of the same requestId return the first
// outcome, unchanged).
type PowerResult struct {
	RequestID  string
	Command    PowerCommand
	InstanceID string
	Accepted   bool
	Err        string // Failure reason when Accepted is false
	At         time.Time
	// Replayed reports that this reply is a replay of an earlier requestId
	// rather than the request that actually applied the transition. It is set
	// on the value returned by PowerOn/PowerOff only (the stored record keeps
	// Replayed == false), so callers can decide "audit exactly once" from the
	// same serialized decision that performed the dedup.
	Replayed bool
}

// clone returns a defensive copy.
func (r *PowerResult) clone() *PowerResult {
	cp := *r
	return &cp
}

// DefaultDedupCapacity bounds the in-memory requestId dedup table. Entries
// beyond the cap are evicted oldest first, so a requestId replayed after
// eviction is treated as a brand new request (documented in
// docs/ARCHITECTURE.md).
const DefaultDedupCapacity = 10000

// PowerManager accepts out-of-band power commands and drives the instance
// state machine with requestId-idempotent semantics:
//
//   - POWER_ON:  OFF | BOOT_FAILED -> BOOTING
//   - POWER_OFF: READY | IN_USE -> SHUTTING_DOWN
//
// The remaining lifecycle hooks (agent ready report, shutdown confirmation,
// boot timeout) advance the machine as reported by the agents / session
// plane. Boot failure reasons are recorded on the instance for retry
// support: a retry is a fresh POWER_ON command with a new requestId.
//
// Durability (R-3): every recorded outcome is appended to the optional Store,
// and RestoreCommands replays that log at startup. Without it the dedup table
// died with the process and a retried requestId booted the desktop twice.
//
// Locking: applyCommand holds the manager lock across the whole decision to
// make requestId dedup atomic. State listeners registered on instances must
// not call back into PowerManager while handling a transition (deadlock).
type PowerManager struct {
	mu       sync.Mutex
	registry *InstanceRegistry
	results  map[string]*PowerResult
	order    []string // requestIds in insertion order (FIFO eviction)
	capacity int
	store    Store
	evicted  int
}

// NewPowerManager returns a manager operating on the given registry with the
// default dedup capacity and no persistence.
func NewPowerManager(registry *InstanceRegistry) *PowerManager {
	return NewPowerManagerWithStore(registry, nil, 0)
}

// NewPowerManagerWithStore returns a manager that persists and replays its
// dedup table through store. capacity <= 0 selects DefaultDedupCapacity.
func NewPowerManagerWithStore(registry *InstanceRegistry, store Store, capacity int) *PowerManager {
	if capacity <= 0 {
		capacity = DefaultDedupCapacity
	}
	return &PowerManager{
		registry: registry,
		results:  make(map[string]*PowerResult),
		capacity: capacity,
		store:    store,
	}
}

// SetStore attaches (or detaches) the persistence sink used for dedup records.
func (p *PowerManager) SetStore(store Store) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.store = store
}

// Evicted returns how many dedup entries were dropped by the capacity limit.
func (p *PowerManager) Evicted() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.evicted
}

// Degraded reports that the persistence sink cannot accept writes, so an
// accepted command could be replayed differently after a restart (S-4). It is
// false when no store is configured.
func (p *PowerManager) Degraded() (bool, string) {
	p.mu.Lock()
	store := p.store
	p.mu.Unlock()
	if store == nil {
		return false, ""
	}
	reporter, ok := store.(HealthReporter)
	if !ok {
		return false, ""
	}
	healthy, reason := reporter.Health()
	if healthy {
		return false, ""
	}
	return true, reason
}

// PowerOn issues a boot command. Replaying the same requestId returns the
// first outcome without re-applying the transition (idempotency, FR-21).
func (p *PowerManager) PowerOn(instanceID, requestID string) (*PowerResult, error) {
	return p.applyCommand(instanceID, requestID, PowerCommandOn, EventPowerOn)
}

// PowerOff issues a shutdown command; the instance first leaves any active
// session (IN_USE is a legal source) before power-off completes.
func (p *PowerManager) PowerOff(instanceID, requestID string) (*PowerResult, error) {
	return p.applyCommand(instanceID, requestID, PowerCommandOff, EventPowerOff)
}

// applyCommand dedups by requestId, resolves the instance and applies the
// state event, recording the outcome either way.
//
// The whole decision runs under the manager lock, so "first request for this
// requestId" and "the outcome of that request" are one atomic fact: exactly
// one caller observes Replayed == false, which is what lets the API layer
// write the audit record exactly once (no check-then-act window).
func (p *PowerManager) applyCommand(instanceID, requestID string, cmd PowerCommand, ev StateEvent) (*PowerResult, error) {
	if requestID == "" {
		return nil, fmt.Errorf("mgmt: power command requires a non-empty requestId")
	}
	if len(requestID) > maxRequestIDBytes {
		// Same cap as the API layer (M-3), enforced here as well so a direct
		// embedded caller cannot bypass it: the rejected key never enters the
		// table and is never persisted.
		return nil, fmt.Errorf("mgmt: power command requestId must be 1..%d bytes", maxRequestIDBytes)
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if prev, dup := p.results[requestID]; dup {
		replay := prev.clone()
		replay.Replayed = true
		return replay, nil // idempotent replay of the first outcome
	}

	reject := func(err error) (*PowerResult, error) {
		res := &PowerResult{
			RequestID:  requestID,
			Command:    cmd,
			InstanceID: instanceID,
			Accepted:   false,
			Err:        err.Error(),
			At:         time.Now().UTC(),
		}
		p.rememberLocked(res)
		return res.clone(), fmt.Errorf("mgmt: %s for instance %q rejected: %w", cmd, instanceID, err)
	}

	inst, err := p.registry.Get(instanceID)
	if err != nil {
		return reject(err)
	}
	if err := inst.ApplyStateEvent(ev); err != nil {
		return reject(err)
	}
	res := &PowerResult{
		RequestID:  requestID,
		Command:    cmd,
		InstanceID: instanceID,
		Accepted:   true,
		At:         time.Now().UTC(),
	}
	p.rememberLocked(res)
	return res.clone(), nil
}

// rememberLocked records one outcome: capacity-trimmed map insert plus the
// durable append. Caller holds mu.
func (p *PowerManager) rememberLocked(res *PowerResult) {
	p.results[res.RequestID] = res
	p.order = append(p.order, res.RequestID)
	p.trimLocked()
	if p.store == nil {
		return
	}
	if err := p.store.AppendCommand(commandRecordOf(res)); err != nil {
		log.Printf("mgmt: persist power command %q: %v", res.RequestID, err)
	}
}

// trimLocked evicts the oldest dedup entries beyond the capacity. Caller holds
// mu. Eviction only forgets the *answer*; the state transition it produced is
// already persisted on the instance, so replaying an evicted requestId is a
// new command against the current state (and therefore rejected when illegal).
func (p *PowerManager) trimLocked() {
	for len(p.results) > p.capacity && len(p.order) > 0 {
		oldest := p.order[0]
		p.order = p.order[1:]
		if _, ok := p.results[oldest]; !ok {
			continue
		}
		delete(p.results, oldest)
		p.evicted++
	}
}

// RestoreCommands replays persisted outcomes into the dedup table without
// re-persisting or re-applying anything, and returns how many entries were
// restored. A requestId present twice in the log keeps its last outcome.
func (p *PowerManager) RestoreCommands(records []CommandRecord) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	restored := 0
	for _, rec := range records {
		if rec.RequestID == "" || rec.InstanceID == "" {
			continue
		}
		command := PowerCommandOn
		if rec.Action == PowerCommandOff.String() {
			command = PowerCommandOff
		}
		p.results[rec.RequestID] = &PowerResult{
			RequestID:  rec.RequestID,
			Command:    command,
			InstanceID: rec.InstanceID,
			Accepted:   rec.Accepted,
			Err:        rec.Reason,
			At:         recordTime(rec.AtMs),
		}
		p.order = append(p.order, rec.RequestID)
		restored++
	}
	p.trimLocked()
	return restored
}

// Result returns the recorded outcome for a requestId (the stored record; its
// Replayed flag is always false because it describes the first attempt).
func (p *PowerManager) Result(requestID string) (PowerResult, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if res, ok := p.results[requestID]; ok {
		return *res, true
	}
	return PowerResult{}, false
}

// Results returns all recorded outcomes (audit snapshot).
func (p *PowerManager) Results() []PowerResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]PowerResult, 0, len(p.results))
	for _, res := range p.results {
		out = append(out, *res)
	}
	return out
}

// ReportAgentReady advances BOOTING -> READY (agent ready report).
func (p *PowerManager) ReportAgentReady(instanceID string) error {
	inst, err := p.registry.Get(instanceID)
	if err != nil {
		return err
	}
	return inst.ApplyStateEvent(EventAgentReady)
}

// ConfirmShutdown advances SHUTTING_DOWN -> OFF (agent confirmation or
// timeout fallback).
func (p *PowerManager) ConfirmShutdown(instanceID string) error {
	inst, err := p.registry.Get(instanceID)
	if err != nil {
		return err
	}
	return inst.ApplyStateEvent(EventShutdownConfirmed)
}

// ReportBootTimeout advances BOOTING -> BOOT_FAILED and records the cause
// on the instance; a later POWER_ON retries the boot.
func (p *PowerManager) ReportBootTimeout(instanceID, reason string) error {
	inst, err := p.registry.Get(instanceID)
	if err != nil {
		return err
	}
	if err := inst.ApplyStateEvent(EventBootTimeout); err != nil {
		return err
	}
	inst.machine.SetFailureReason(reason)
	// The reason lands after the transition, so the state-change listener could
	// not see it: append a second record so replay restores BOOT_FAILED with
	// its cause (the newest record per instance wins).
	p.registry.Persist(inst)
	return nil
}
