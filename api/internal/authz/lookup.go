package authz

// The lookups over the operation table that the route, kind and guard
// checks, the me view and the UI's generated file read
// (geekdojo/geekdojo-brain#1285; capabilities.md §1.3). Each is a pure
// function of operationTable. None panics: an unknown, retired or malformed
// input answers the zero value, which nothing holds (ERR-CLOSED).

// opsByName is every live operation by its name.
var opsByName = func() map[string]Operation {
	out := make(map[string]Operation, len(operationTable))
	for _, op := range operationTable {
		if !op.Retired {
			out[op.Name] = op.No
		}
	}
	return out
}()

// OperationNamed is the live operation name names, matched exactly and
// case-sensitively, and 0 for a name that is unknown or retired. Nothing
// holds 0.
func OperationNamed(name string) Operation { return opsByName[name] }

// Name is o's name, and "" when o is not a live operation.
func (o Operation) Name() string {
	if !live(o) {
		return ""
	}
	return operations[o].Name
}

// OperationFlags reports o's read and self flags (§1.2), and false and false
// for an operation that is not live, 0 included.
func OperationFlags(o Operation) (read, self bool) {
	if !live(o) {
		return false, false
	}
	op := operations[o]
	return op.Read, op.Self
}

// OperationRef is one operation as GET /api/auth/me lists it: its number and
// its name.
type OperationRef struct {
	No   Operation `json:"no"`
	Name string    `json:"name"`
}

// Operations lists the live operations s holds, by number. It is never nil.
func (s Set) Operations() []OperationRef {
	out := []OperationRef{}
	for o := Operation(1); o <= lastOperation; o++ {
		if s.HasOp(o) && live(o) {
			out = append(out, OperationRef{No: o, Name: operations[o].Name})
		}
	}
	return out
}

// assignableOps is every operation a role may carry.
var assignableOps = opsWhere(func(op operationInfo) bool { return op.Assignable })

// HoldsAssignable reports whether s holds any operation a role may carry:
// false for a person who holds only what every account holds, and for a
// repair session.
func (s Set) HoldsAssignable() bool { return !s.and(assignableOps).empty() }

// TaskOperations is every live operation of the given tasks. Only the ROLES
// matrix reads it (accounts.RoleMatrix), to keep its columns until story
// 11.6; no check does (TC-1285-06).
func TaskOperations(ts ...Task) Set { return tasksSet(ts...) }

// Privileged reports whether s holds any privileged operation (§1.2).
func (s Set) Privileged() bool { return s.privileged() }

// Covers reports whether s holds every operation t holds.
func (s Set) Covers(t Set) bool { return s.covers(t) }
