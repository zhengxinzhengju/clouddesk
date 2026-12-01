package mgmt

import (
	"fmt"
	"log"
)

// bootInterruptedReason is recorded on instances whose boot was cut short by a
// process restart: the agent handshake never completed, so BOOTING cannot be
// trusted anymore and the instance is placed in BOOT_FAILED (retry with a
// fresh POWER_ON requestId).
const bootInterruptedReason = "recovered: boot was interrupted by a process restart"

// RecoveryReport summarises one restart replay (logged at startup).
type RecoveryReport struct {
	// Instances is the number of instances re-created from the log.
	Instances int
	// Commands is the number of dedup entries restored.
	Commands int
	// Skipped is the number of corrupted lines the store discarded.
	Skipped int
	// Adopted maps instance ID -> state adopted after the restart.
	Adopted map[string]string
	// Interrupted lists instances whose in-flight state was re-mapped
	// (BOOTING / SHUTTING_DOWN / IN_USE at crash time).
	Interrupted []string
}

// Recover replays a store into the registry and the power manager.
//
// Order matters: instances are restored first (so a replayed command always
// resolves its instance), then the requestId dedup table. Once this returns, a
// retried requestId from before the restart replays its first outcome instead
// of driving a second transition — the core of R-3.
func Recover(store Store, registry *InstanceRegistry, power *PowerManager) (RecoveryReport, error) {
	report := RecoveryReport{Adopted: make(map[string]string)}
	if store == nil {
		return report, fmt.Errorf("mgmt: recover requires a store")
	}
	if registry == nil || power == nil {
		return report, fmt.Errorf("mgmt: recover requires a registry and a power manager")
	}
	instances, commands, err := store.LoadAll()
	if err != nil {
		return report, err
	}
	for _, rec := range collapseInstanceRecords(instances) {
		inst, restoreErr := registry.RestoreInstance(rec)
		if restoreErr != nil {
			log.Printf("mgmt: recover instance %q: %v", rec.ID, restoreErr)
			continue
		}
		state, _ := inst.State()
		report.Adopted[inst.ID] = state.String()
		report.Instances++
		if _, interrupted := interruptedStates[rec.State]; interrupted {
			report.Interrupted = append(report.Interrupted, inst.ID)
		}
	}
	report.Commands = power.RestoreCommands(commands)
	return report, nil
}

// collapseInstanceRecords keeps the newest record per instance ID, preserving
// the order in which instances first appeared in the log.
func collapseInstanceRecords(records []InstanceRecord) []InstanceRecord {
	index := make(map[string]int, len(records))
	out := make([]InstanceRecord, 0, len(records))
	for _, rec := range records {
		if rec.ID == "" {
			continue
		}
		if at, seen := index[rec.ID]; seen {
			out[at] = rec // newest wins, position preserved
			continue
		}
		index[rec.ID] = len(out)
		out = append(out, rec)
	}
	return out
}

// interruptedStates are the states that cannot survive a restart: the process
// is the only witness of the in-flight transition.
var interruptedStates = map[string]bool{
	StateBooting.String():      true,
	StateShuttingDown.String(): true,
	StateInUse.String():        true,
}

// adoptRecoveredState maps a persisted state onto the state an instance adopts
// after the restart, plus the failure reason to record.
//
// Policy (documented in docs/ARCHITECTURE.md):
//   - OFF / READY / BOOT_FAILED  -> kept as-is (stable, observable states)
//   - IN_USE                     -> READY (the session died with the process;
//     the desktop itself is still running)
//   - BOOTING                    -> BOOT_FAILED with a recovered-* reason
//     (never keep a state no one will ever complete)
//   - SHUTTING_DOWN              -> OFF (the shutdown the operator asked for is
//     completed rather than left pending forever)
//   - unknown                    -> OFF (fail safe)
func adoptRecoveredState(state InstanceState, failureReason string) (InstanceState, string) {
	switch state {
	case StateOff, StateReady, StateBootFailed:
		return state, failureReason
	case StateInUse:
		return StateReady, ""
	case StateBooting:
		return StateBootFailed, bootInterruptedReason
	case StateShuttingDown:
		return StateOff, ""
	default:
		return StateOff, ""
	}
}

// parseInstanceState parses a persisted state name.
func parseInstanceState(name string) (InstanceState, bool) {
	switch name {
	case StateOff.String():
		return StateOff, true
	case StateBooting.String():
		return StateBooting, true
	case StateReady.String():
		return StateReady, true
	case StateInUse.String():
		return StateInUse, true
	case StateShuttingDown.String():
		return StateShuttingDown, true
	case StateBootFailed.String():
		return StateBootFailed, true
	default:
		return StateOff, false
	}
}
