package authz

import (
	"cmp"
	"errors"
	"regexp"
	"slices"
	"sync/atomic"
)

// Roles as data (geekdojo/geekdojo-brain#1286, Identity 11.2). The built-in
// roles come from code (roleSets); a custom role is a row of the role store,
// read into a RoleTable, which For reads a principal's roles from. A table is
// immutable and complete: a change builds a new one, and Roles swaps it whole,
// so a request decided on one table never sees half of another.

// RoleDef is a custom role as the store holds it. Ops may hold numbers this
// release doesn't know, or numbers no role may carry (the self and repair
// operations); they count as nothing.
type RoleDef struct {
	ID, Name, Description string
	Ops                   []Operation
}

// customRoleID is the shape of a custom role's assigned ID. Any other ID in
// the store, a built-in role's included, is ignored, so the store can't
// override a built-in role.
var customRoleID = regexp.MustCompile(`^r-[0-9a-f]{12}$`)

// builtinRoleViews are the built-in roles in the order Roles lists them, with
// their display names: the one place a role's name appears beside its ID.
var builtinRoleViews = []struct {
	role Role
	name string
}{{Admin, "Administrator"}, {Operator, "Operator"}, {Viewer, "Viewer"}}

// RoleTable is every role a principal can hold: the built-in roles and the
// custom roles read from the store. The zero value is not used; build one
// with NewRoleTable or BuiltinRoleTable.
type RoleTable struct {
	// custom is each counted custom role's operations, by ID.
	custom map[string]Set
	// defs are the counted custom roles, sorted by name, for Roles.
	defs     []RoleDef
	degraded bool
}

// NewRoleTable is the complete table: the built-in roles plus each custom
// role whose ID has the assigned shape, with only its assignable operations.
// A live number no role may carry, such as 138 repair, counts as nothing, so
// a stored row can never give a console session break-glass repair.
func NewRoleTable(custom []RoleDef) *RoleTable {
	t := &RoleTable{custom: make(map[string]Set, len(custom))}
	for _, d := range custom {
		if !customRoleID.MatchString(d.ID) {
			continue
		}
		var s Set
		for _, o := range d.Ops {
			if assignable(o) {
				s = s.withOp(o)
			}
		}
		t.custom[d.ID] = s
		t.defs = append(t.defs, RoleDef{ID: d.ID, Name: d.Name, Description: d.Description, Ops: slices.Clone(d.Ops)})
	}
	slices.SortFunc(t.defs, func(a, b RoleDef) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
	return t
}

// assignable reports whether o is a live operation a role may carry.
func assignable(o Operation) bool {
	op, ok := operations[o]
	return ok && !op.Retired && op.Assignable
}

// BuiltinRoleTable is the table of the built-in roles alone, marked degraded:
// what the api runs on while the role store can't be read. A custom role
// grants nothing under it.
func BuiltinRoleTable() *RoleTable {
	t := NewRoleTable(nil)
	t.degraded = true
	return t
}

// Degraded reports whether t holds the built-in roles only because the store
// couldn't be read.
func (t *RoleTable) Degraded() bool { return t != nil && t.degraded }

// set is the union of the operations of every role in ids. A role t lacks
// counts as none. A nil table is the built-in roles only.
func (t *RoleTable) set(ids []string) Set {
	if t == nil {
		return rolesSet(ids)
	}
	var s Set
	for _, id := range ids {
		if b, ok := roleSets[Role(id)]; ok {
			s = s.union(b)
			continue
		}
		s = s.union(t.custom[id])
	}
	return s
}

// OperationRef is an operation by its number and name.
type OperationRef struct {
	No   Operation `json:"no"`
	Name string    `json:"name"`
}

// RoleView is one role as GET /api/roles answers it.
type RoleView struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	BuiltIn     bool           `json:"builtIn"`
	Operations  []OperationRef `json:"operations"`
}

// Roles is every role in t: the built-in roles first, in the order admin,
// operator, viewer, then the custom roles by name. Each lists only the
// operations it gives, in number order: a custom role, only its assignable
// ones. A nil table lists the built-in roles.
func (t *RoleTable) Roles() []RoleView {
	out := make([]RoleView, 0, len(builtinRoleViews))
	for _, b := range builtinRoleViews {
		out = append(out, RoleView{ID: string(b.role), Name: b.name, BuiltIn: true, Operations: opsOf(roleSets[b.role])})
	}
	if t == nil {
		return out
	}
	for _, d := range t.defs {
		out = append(out, RoleView{ID: d.ID, Name: d.Name, Description: d.Description, Operations: opsOf(t.custom[d.ID])})
	}
	return out
}

// opsOf lists s's operations in number order. It is never nil.
func opsOf(s Set) []OperationRef {
	out := []OperationRef{}
	for _, op := range operationTable {
		if !op.Retired && s.HasOp(op.No) {
			out = append(out, OperationRef{No: op.No, Name: op.Name})
		}
	}
	return out
}

// Roles holds the current role table. Current reads it without a lock;
// Replace swaps it whole.
type Roles struct{ p atomic.Pointer[RoleTable] }

// errNoTable is a nil table given to Roles.
var errNoTable = errors.New("authz: the role table is nil")

// NewRoles holds t. It refuses a nil table.
func NewRoles(t *RoleTable) (*Roles, error) {
	if t == nil {
		return nil, errNoTable
	}
	r := &Roles{}
	r.p.Store(t)
	return r, nil
}

// Current is the table now. A nil Roles has none, which For reads as the
// built-in roles only.
func (r *Roles) Current() *RoleTable {
	if r == nil {
		return nil
	}
	return r.p.Load()
}

// Replace makes t the current table. It refuses a nil table and leaves the
// current one.
func (r *Roles) Replace(t *RoleTable) error {
	if t == nil {
		return errNoTable
	}
	r.p.Store(t)
	return nil
}
