package authz

// PermitsKindRoute is the floor of a route that submits jobs of kind
// (geekdojo/geekdojo-brain#1002): the least that any person who passes kind's
// rule must hold. It is decided on the operations s holds alone, with no
// spec and no target, so the router can refuse a person who can never run
// kind before the handler reads the body or writes anything. The runner still decides the
// job itself, on its spec and its target (KindPolicy.Authorize).
//
// It returns nil or a *KindRefusal with the kind table's code and sentence:
// unknown_kind for a kind the table does not hold, system_only and
// not_submittable for kinds no person submits, and not_permitted otherwise.
func (s Set) PermitsKindRoute(kind string) error {
	r, ok := kindTable[kind]
	if !ok {
		return refuseKind(CodeUnknownKind)
	}
	return s.permitsRule(r)
}

// permitsRule is r's floor for s: the kind's own operation, decided with no
// spec and no target (capabilities.md §1.4).
func (s Set) permitsRule(r rule) error {
	switch r.shape {
	case control, others, othersOrOwn, self, appTier:
		// For appTier, the least an app job needs: apps.host is the
		// runner's to ask for, from the app's facts.
		return allowIf(s.HasOp(r.op), CodeNotPermitted)
	case selfOrOthers:
		// On one's own account me.edit, which every account holds; on
		// someone else's the kind's operation. The floor reads no target.
		return allowIf(s.HasOp(opMeEdit) || s.HasOp(r.op), CodeNotPermitted)
	case repairOnly:
		return allowIf(s.HasOp(opRepair), CodeNotPermitted)
	case repairOr:
		return allowIf(s.HasOp(opRepair) || s.HasOp(r.op), CodeNotPermitted)
	case bridge:
		// A bridge grant never holds a console session.
		return refuseKind(CodeNotPermitted)
	case sysOnly:
		return refuseKind(CodeSystemOnly)
	case never:
		return refuseKind(CodeNotSubmittable)
	}
	// A shape this switch does not know is refused (ERR-CLOSED).
	return refuseKind(CodeNotPermitted)
}
