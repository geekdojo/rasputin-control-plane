package audit

import (
	"encoding/json"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// The custom roles' audit records (geekdojo/geekdojo-brain#1289; AR §3,
// §7): a role-definition record for each define, edit and delete, which
// names the role by its id and its operations by number and name, and
// never a person or the role's own name.

// ClassRoleDefinition is a custom role defined, edited or deleted. Its
// target kind is role and its target id the role's id.
const ClassRoleDefinition Class = "role-definition"

// RoleDefinition is an accounts.role_definition job event's data: the
// role's id, the change (define, edit or delete), and its operations
// before and after, sorted by number. Its record carries them, or what was
// added and removed, within the 1 KiB bound (boundOps).
type RoleDefinition struct {
	Role   string               `json:"role"`
	Change string               `json:"change"`
	Before []authz.OperationRef `json:"before,omitzero"`
	After  []authz.OperationRef `json:"after,omitzero"`
	OpsChange
}

func (RoleDefinition) auditDetail() {}

// OpsChange is what a change did to a set of operations, in the two tiers
// a record falls back to when its sets before and after don't fit in
// 1 KiB: the operations added and removed with their names, or only their
// numbers.
type OpsChange struct {
	Added     []authz.OperationRef `json:"added,omitempty"`
	Removed   []authz.OperationRef `json:"removed,omitempty"`
	AddedNo   []authz.Operation    `json:"addedNo,omitempty"`
	RemovedNo []authz.Operation    `json:"removedNo,omitempty"`
}

// opsTier is one of boundOps' tiers: the sets before and after, or a
// change.
type opsTier struct {
	before, after []authz.OperationRef
	change        OpsChange
}

// boundOps is the first of three tiers whose detail, as build makes it,
// encodes within maxDetail: before and after with names; what was added
// and removed, with names; what was added and removed, by number only,
// which always fits, since no change names more than every operation once
// (AR §3, §7). A record is never refused for its operations.
func boundOps[D Detail](before, after []authz.OperationRef, build func(opsTier) D) D {
	added, removed := opsDiff(before, after)
	for _, t := range []opsTier{
		{before: nonNilRefs(before), after: nonNilRefs(after)},
		{change: OpsChange{Added: added, Removed: removed}},
	} {
		d := build(t)
		if b, err := json.Marshal(d); err == nil && len(b) <= maxDetail {
			return d
		}
	}
	return build(opsTier{change: OpsChange{AddedNo: numbers(added), RemovedNo: numbers(removed)}})
}

// opsDiff is the operations in after and not before, and those in before
// and not after, each in after's or before's order.
func opsDiff(before, after []authz.OperationRef) (added, removed []authz.OperationRef) {
	has := func(refs []authz.OperationRef, o authz.Operation) bool {
		return slices.ContainsFunc(refs, func(r authz.OperationRef) bool { return r.No == o })
	}
	for _, r := range after {
		if !has(before, r.No) {
			added = append(added, r)
		}
	}
	for _, r := range before {
		if !has(after, r.No) {
			removed = append(removed, r)
		}
	}
	return added, removed
}

// numbers is refs' operation numbers.
func numbers(refs []authz.OperationRef) []authz.Operation {
	out := make([]authz.Operation, 0, len(refs))
	for _, r := range refs {
		out = append(out, r.No)
	}
	return out
}

// nonNilRefs is refs, or an empty list for none.
func nonNilRefs(refs []authz.OperationRef) []authz.OperationRef {
	if refs == nil {
		return []authz.OperationRef{}
	}
	return refs
}
