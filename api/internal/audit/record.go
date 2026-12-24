package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// ErrUnavailable is a record that could not be written or read: the store
// failed, or the budgets' counts could not be loaded. A started or opened
// write that returns it refuses the action (AR §4.4, ERR-CLOSED).
var ErrUnavailable = errors.New("audit: the audit record is unavailable")

// ErrInvalid is a record the Recorder refuses as built: an unknown class or
// outcome, an empty id, a detail over 1 KiB or one that can carry a secret,
// or a job event of a type it does not know.
var ErrInvalid = errors.New("audit: the record is invalid")

// Class is what kind of record it is (AR §3). The fixed set is Classes.
type Class string

// The classes #322 writes. #323 and #324 add theirs to Classes.
const (
	ClassJob           Class = "job"
	ClassRoleEffective Class = "role-effective"
	ClassRoute         Class = "route"
	ClassBreakGlass    Class = "break-glass"
	ClassTrimmed       Class = "audit-trimmed"
	ClassRestored      Class = "restored"
)

// Classes is every class the Recorder accepts, in the order ClassCounts
// reports them.
var Classes = []Class{ClassJob, ClassRoleEffective, ClassRoute, ClassBreakGlass, ClassTrimmed, ClassRestored, ClassFirewallIntent,
	ClassSignIn, ClassSignInFailed, ClassSignOut, ClassAccountCreated, ClassMethodAdded, ClassMethodRemoved,
	ClassPasswordChanged, ClassMethodFailed, ClassAccountLocked, ClassSessionEnded, ClassIdentityChange, ClassRoleDefinition}

// Outcome is one of AR §3's six outcomes.
type Outcome string

// The outcomes.
const (
	OutcomeStarted   Outcome = "started"
	OutcomeSucceeded Outcome = "succeeded"
	OutcomeFailed    Outcome = "failed"
	OutcomeRefused   Outcome = "refused"
	OutcomeOpened    Outcome = "opened"
	OutcomeClosed    Outcome = "closed"
)

var outcomes = map[Outcome]bool{
	OutcomeStarted: true, OutcomeSucceeded: true, OutcomeFailed: true,
	OutcomeRefused: true, OutcomeOpened: true, OutcomeClosed: true,
}

// The two budgets (AR §9).
const (
	BudgetActions  = "actions"
	BudgetPersonal = "personal"
)

// The actors that are not an account id (AR §1).
const (
	ActorSystem     = "system"
	ActorBreakGlass = "break-glass"
)

// CapabilitySelf is Record.Capability for an action that passed as the
// person's own: it goes to the personal budget, as "" does (AR §9).
const CapabilitySelf = "self"

// Record is one record as a feed builds it. The Recorder stamps its time,
// classifies its source and chooses its budget.
type Record struct {
	// ID is the source's own idempotency key: a retried write never doubles.
	ID      string
	Class   Class
	Outcome Outcome
	// Actor is the account id, ActorBreakGlass, ActorSystem, or "".
	Actor string
	// Via is the client id that carried the action.
	Via     string
	Subject string
	// TargetKind and TargetID are what was acted on, such as node and its id.
	TargetKind string
	TargetID   string
	// Action is the Job kind or the route pattern.
	Action string
	// Ref is the job id or the request's correlation id.
	Ref string
	// Source is the address the request came from; the zero Addr is none.
	Source netip.Addr
	// Capability is what the action passed under: "" or CapabilitySelf is
	// the personal budget, anything else actions (AR §9).
	Capability string
	// Follows is the id of the started (or opened) record this outcome
	// belongs to. When set, the outcome is written only if that record
	// exists, and it takes that record's budget.
	Follows string
	// At is when the record's event happened, such as a drained event's own
	// time; the zero time is now, on the Recorder's clock.
	At time.Time
	// Join is the ref whose started record this one takes its actor and
	// budget from, when that record exists (a drained admin event joining the
	// Job or route that made it). With none, the record keeps its own.
	Join string
	// Detail is the class's typed detail, encoded as JSON, at most 1 KiB.
	Detail Detail
}

// Detail is a record's typed detail. It is sealed: only this package's types
// implement it, so a feed cannot put a request body or a spec in a record
// (AR §7).
type Detail interface{ auditDetail() }

// RouteDetail is a route outcome's HTTP status.
type RouteDetail struct {
	Status int `json:"status"`
}

// BreakGlassDetail is why a repair session ended.
type BreakGlassDetail struct {
	Reason string `json:"reason"`
}

// RoleEffective is an accounts.role_effective job event's data
// (identity-authz §3.5.6): ids and role names only. A role edit's event
// (geekdojo/geekdojo-brain#1289) also names the role and carries the
// account's whole set of operations before and after; its record carries
// them, or what was added and removed, within the 1 KiB bound (boundOps).
// Each of those fields is absent when empty, so every other event encodes
// as before.
type RoleEffective struct {
	Account   string               `json:"account"`
	Before    []string             `json:"before"`
	After     []string             `json:"after"`
	Cause     string               `json:"cause"`
	GroupID   string               `json:"groupId,omitempty"`
	RoleID    string               `json:"roleId,omitempty"`
	OpsBefore []authz.OperationRef `json:"opsBefore,omitempty"`
	OpsAfter  []authz.OperationRef `json:"opsAfter,omitempty"`
	OpsChange
}

// TrimDetail is an audit-trimmed record's detail: the budget, how many were
// removed and the time range they covered.
type TrimDetail struct {
	Budget  string `json:"budget"`
	Removed int    `json:"removed"`
	From    int64  `json:"from"`
	To      int64  `json:"to"`
}

// RestoredDetail is a restored record's detail: the generation the database
// rolled back to and the restore that applied it. The gap is
// [GenerationCreatedAt, the record's at].
type RestoredDetail struct {
	Generation          string `json:"generation"`
	GenerationCreatedAt int64  `json:"generationCreatedAt"`
	RestoreID           string `json:"restoreId"`
}

func (RouteDetail) auditDetail()      {}
func (BreakGlassDetail) auditDetail() {}
func (RoleEffective) auditDetail()    {}
func (TrimDetail) auditDetail()       {}
func (RestoredDetail) auditDetail()   {}

// EventRoleEffective and EventRoleDefinition are the job event types the
// Recorder takes in (AR §4.2 (a); geekdojo/geekdojo-brain#1289).
const (
	EventRoleEffective  = proto.JobEventType("accounts.role_effective")
	EventRoleDefinition = proto.JobEventType("accounts.role_definition")
)

// KnownEvent reports whether FromJobEvent can build a record for t.
func KnownEvent(t proto.JobEventType) bool {
	return t == EventRoleEffective || t == EventRoleDefinition
}

// FromJobEvent is the record of job jobID's event eventID of type t, under
// actor, built from the event's data. It knows EventRoleEffective and
// EventRoleDefinition only, and refuses any other type, or data that does
// not decode, with ErrInvalid. A role edit's operation sets are bounded to
// 1 KiB (boundOps), never refused.
func FromJobEvent(jobID string, eventID int64, t proto.JobEventType, actor string, data json.RawMessage) (Record, error) {
	id := "job:" + jobID + ":event:" + strconv.FormatInt(eventID, 10)
	switch t {
	case EventRoleEffective:
		var d RoleEffective
		if err := json.Unmarshal(data, &d); err != nil {
			return Record{}, fmt.Errorf("%w: %s data: %w", ErrInvalid, t, err)
		}
		if d.RoleID != "" {
			ev := d
			d = boundOps(ev.OpsBefore, ev.OpsAfter, func(t opsTier) RoleEffective {
				out := ev
				out.OpsBefore, out.OpsAfter, out.OpsChange = t.before, t.after, t.change
				return out
			})
		}
		return Record{
			ID: id, Class: ClassRoleEffective,
			Outcome: OutcomeSucceeded, Actor: actor, Subject: d.Account, TargetKind: "account", TargetID: d.Account,
			Action: string(t), Ref: jobID, Detail: d,
		}, nil
	case EventRoleDefinition:
		var d RoleDefinition
		if err := json.Unmarshal(data, &d); err != nil {
			return Record{}, fmt.Errorf("%w: %s data: %w", ErrInvalid, t, err)
		}
		detail := boundOps(d.Before, d.After, func(t opsTier) RoleDefinition {
			return RoleDefinition{Role: d.Role, Change: d.Change, Before: t.before, After: t.after, OpsChange: t.change}
		})
		return Record{
			ID: id, Class: ClassRoleDefinition, Outcome: OutcomeSucceeded, Actor: actor,
			TargetKind: "role", TargetID: d.Role, Action: string(t), Ref: jobID, Detail: detail,
		}, nil
	}
	return Record{}, fmt.Errorf("%w: job event type %q is not recorded", ErrInvalid, t)
}

// JobStartedID is the id of job jobID's started record. The runner writes it
// and every outcome follows it, so it is built here and only here (F-322-15):
// two builders that drifted would silently drop every outcome.
func JobStartedID(jobID string) string { return "job:" + jobID + ":started" }

// JobOutcome is the one builder of a Job's outcome record, used by the runner
// and the restore reconciler (F-322-09). It follows the Job's started record,
// so a system or child Job, which has none, gets no outcome.
func JobOutcome(jobID string, succeeded bool, actor string) Record {
	out := OutcomeFailed
	if succeeded {
		out = OutcomeSucceeded
	}
	return Record{
		ID: "job:" + jobID + ":outcome", Class: ClassJob, Outcome: out, Actor: actor, Ref: jobID,
		Follows: JobStartedID(jobID),
	}
}
