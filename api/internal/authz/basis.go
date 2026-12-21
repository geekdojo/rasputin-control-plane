package authz

// PassesAsSelf reports whether by's submission of kind with spec, already
// authorized, passed as by's own action rather than under a control
// capability: the audit record's budget rule (geekdojo/geekdojo-brain#322;
// audit-record.md §9). It reads the kind table only.
//
// True for the self and bridge shapes, and for selfOrOthers on by's own
// account. False for the control, repair, app and others shapes, and for
// othersOrOwn, which needs iam even on one's own account. Any other shape, or
// a kind the table does not know, is true: the personal budget is the one a
// person on the home network can fill, so a basis this cannot name never
// reaches actions (audit-record.md §8).
func PassesAsSelf(kind string, spec []byte, by Submitter) bool {
	r, ok := kindTable[kind]
	if !ok {
		return true
	}
	switch r.shape {
	case self, bridge:
		return true
	case selfOrOthers:
		target, ok := SpecTarget(spec, accountTarget)
		return !ok || (by.account != "" && target == by.account)
	case control, repairOnly, repairOr, appTier, others, othersOrOwn:
		return false
	}
	return true
}
