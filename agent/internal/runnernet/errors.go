package runnernet

import (
	"errors"
	"fmt"
)

// Reason says why the package refused. The values are assigned IDs (ARCH-ID):
// logs and #1219's refusals carry them, so they never change.
type Reason string

// The refusal reasons.
const (
	// ReasonNoPolicy: no network policy was given (a nil Spec).
	ReasonNoPolicy Reason = "worker_network.no_policy"
	// ReasonInvalidPolicy: the policy has an entry or mode the unit cannot take.
	ReasonInvalidPolicy Reason = "worker_network.invalid_policy"
	// ReasonNoInventory: the cluster roster is absent, unreadable or malformed.
	ReasonNoInventory Reason = "worker_network.no_inventory"
	// ReasonNoLAN: Home network is on and the node has no LAN prefix.
	ReasonNoLAN Reason = "worker_network.no_lan"
	// ReasonNotWatching: the Service is not following the roster (Run).
	ReasonNotWatching Reason = "worker_network.not_watching"
	// ReasonExists: the unit is already prepared, being prepared, or broken.
	ReasonExists Reason = "worker_network.exists"
	// ReasonRules: a rule restore failed, a missing table included.
	ReasonRules Reason = "worker_network.rules"
	// ReasonNotConfirmed: a rule failed -C, the order check failed, or the
	// unit is broken.
	ReasonNotConfirmed Reason = "worker_network.not_confirmed"
	// ReasonProxy: the proxy's files, start, readiness or bound failed.
	ReasonProxy Reason = "worker_network.proxy"
	// ReasonResidue: something of the unit remains after removal.
	ReasonResidue Reason = "worker_network.residue"
	// ReasonUnknownUnit: the unit ID is invalid or not known.
	ReasonUnknownUnit Reason = "worker_network.unknown_unit"
	// ReasonInvalidLabels: Prepare's proxy labels hold a key outside
	// io.rasputin.runner., the worker label, or the unit label.
	ReasonInvalidLabels Reason = "worker_network.invalid_labels"
)

// Refusal is the error every refusing call returns. Err carries the detail;
// for a policy refusal it is a sentence that names the entry.
type Refusal struct {
	Reason Reason
	Unit   UnitID
	Err    error
}

func (r *Refusal) Error() string {
	if r.Err == nil {
		return string(r.Reason)
	}
	return r.Err.Error()
}

func (r *Refusal) Unwrap() error { return r.Err }

func refuse(reason Reason, unit UnitID, err error) *Refusal {
	return &Refusal{Reason: reason, Unit: unit, Err: err}
}

// ReasonOf returns the Reason of the first Refusal in err's chain, or "".
func ReasonOf(err error) Reason {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

// sentence is an error message a person reads (ERR-MESSAGE): a capital, and a
// full stop.
type sentence struct{ msg string }

func (s *sentence) Error() string { return s.msg }

func sentencef(format string, args ...any) error {
	return &sentence{msg: fmt.Sprintf(format, args...)}
}

// entryError is a policy refusal that names an entry. Its message is for the
// owner who wrote the entry; logRedacted is what a log line carries, because
// no entry value is ever logged.
type entryError struct {
	field string // "home", "mesh", "egress", "mode"
	index int    // position in its list, from 1; 0 for the mode
	msg   string
}

func (e *entryError) Error() string { return e.msg }

func (e *entryError) logRedacted() string {
	if e.index == 0 {
		return fmt.Sprintf("the %s was refused", e.field)
	}
	return fmt.Sprintf("%s entry %d was refused", e.field, e.index)
}

func entryErr(field string, index int, format string, args ...any) error {
	return &entryError{field: field, index: index, msg: fmt.Sprintf(format, args...)}
}
