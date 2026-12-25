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
// their display names and descriptions: the one place a role's name appears
// beside its ID.
var builtinRoleViews = []struct {
	role              Role
	name, description string
}{
	{Admin, "Administrator", "Changes anything, including accounts."},
	{Operator, "Operator", "Deploys and updates catalog apps, sets their secrets and runs system updates; sees the rest."},
	{Viewer, "Viewer", "Sees the cluster, changes nothing."},
}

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
			s = s.withOp(o)
		}
		t.custom[d.ID] = s.and(assignableOps)
		t.defs = append(t.defs, RoleDef{ID: d.ID, Name: d.Name, Description: d.Description, Ops: slices.Clone(d.Ops)})
	}
	slices.SortFunc(t.defs, func(a, b RoleDef) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
	return t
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

// Gives is the operations the roles in ids give, read through t: a role t
// lacks gives none, and a nil table is the built-in roles only. It holds no
// self operation, which For adds for a principal.
func (t *RoleTable) Gives(ids []string) Set { return t.set(ids) }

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
		out = append(out, RoleView{ID: string(b.role), Name: b.name, Description: b.description, BuiltIn: true, Operations: roleSets[b.role].Operations()})
	}
	if t == nil {
		return out
	}
	for _, d := range t.defs {
		out = append(out, RoleView{ID: d.ID, Name: d.Name, Description: d.Description, Operations: t.custom[d.ID].Operations()})
	}
	return out
}

// RoleName is a role's stable ID beside its display name: what a page shows
// for a role, never what decides access (geekdojo/geekdojo-brain#1290).
type RoleName struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Named is each role of ids that t holds, by ID and name, in Roles order:
// the built-in roles first, then the custom roles by name. A role t lacks is
// left out, and a nil table names the built-in roles only. It is never nil.
func (t *RoleTable) Named(ids []string) []RoleName {
	out := []RoleName{}
	if len(ids) == 0 {
		return out
	}
	for _, b := range builtinRoleViews {
		if slices.Contains(ids, string(b.role)) {
			out = append(out, RoleName{ID: string(b.role), Name: b.name})
		}
	}
	if t == nil {
		return out
	}
	for _, d := range t.defs {
		if slices.Contains(ids, d.ID) {
			out = append(out, RoleName{ID: d.ID, Name: d.Name})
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

// Has reports whether id is a role of t: a built-in role, or a custom role t
// counts. A nil table is the built-in roles only, and a degraded one counts
// no custom role (geekdojo/geekdojo-brain#1287): the guard's vocabulary.
func (t *RoleTable) Has(id string) bool {
	if known(id) {
		return true
	}
	if t == nil {
		return false
	}
	_, ok := t.custom[id]
	return ok
}

// Held is every role a person holds through t (D30): their own roles and
// every role of every group they are directly in, as a RoleSet, each one t
// lacks counting as none. A person's access is For over these roles.
func (t *RoleTable) Held(own []string, groups []GroupFacts) []string {
	var all []string
	keep := func(rs []string) {
		for _, r := range rs {
			if t.Has(r) {
				all = append(all, r)
			}
		}
	}
	keep(own)
	for _, g := range groups {
		keep(g.Roles)
	}
	return RoleSet(all)
}

// gained is the operations the roles after give that the roles before
// don't, read through t: a set comparison, so no role is ranked.
func (t *RoleTable) gained(before, after []string) Set { return t.set(after).andNot(t.set(before)) }

// raises is the one rule for a console raise (C24, capabilities.md §1.5):
// the roles after give a privileged operation the roles before lack.
func (t *RoleTable) raises(before, after []string) bool { return t.gained(before, after).privileged() }

// gains reports whether the roles after give any operation the roles before
// lack: own_gain's test (capabilities.md §4.2).
func (t *RoleTable) gains(before, after []string) bool { return !t.gained(before, after).empty() }

// Covers reports whether the operations of roles cover every operation of
// other, read through t: whether changing other to roles lowers no access.
func (t *RoleTable) Covers(roles, other []string) bool { return t.set(roles).covers(t.set(other)) }

// BuiltinCover is the built-in role among roles whose operations cover every
// other built-in role among them, "" when roles names none: the value of a
// designation's console_role column, which an older release reads
// (geekdojo/geekdojo-brain#1287, F-1287-02). Only the built-in IDs in roles
// are read, never a custom role's operations, so the column never names a
// built-in role the person wasn't given. The built-in roles nest, so one of
// them always covers the rest.
func BuiltinCover(roles []string) string {
	var present []string
	for _, r := range roles {
		if known(r) {
			present = append(present, r)
		}
	}
	for _, r := range RoleNames() {
		if slices.Contains(present, r) && roleSets[Role(r)].covers(rolesSet(present)) {
			return r
		}
	}
	return ""
}
