package authz

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
)

// Op is a change to an account's console role or to the account itself.
type Op int

// The changes the guard decides. The zero value is no change and is
// refused.
const (
	// OpSetRole makes RoleChange.Roles the account's whole set of own
	// console roles, none to clear them (geekdojo/geekdojo-brain#1287).
	OpSetRole Op = iota + 1
	// OpDisable disables the account.
	OpDisable
	// OpDelete deletes the account.
	OpDelete
	// OpSetAppAccess sets the account's app access to RoleChange.AppRole:
	// user or admin (geekdojo/geekdojo-brain#994).
	OpSetAppAccess
	// OpSetNetwork sets the account's network grants to RoleChange.Network:
	// any of join and gear-read.
	OpSetNetwork
	// OpRemoveSecondSteps removes the account's second steps. No role is
	// taken (geekdojo/geekdojo-brain#1167, #1287).
	OpRemoveSecondSteps
	// OpSetGroups makes RoleChange.Groups the account's whole set of groups
	// (geekdojo/geekdojo-brain#1194).
	OpSetGroups
	// OpSetGroupRole sets RoleChange.Group's console roles to
	// RoleChange.Roles, none to clear them (geekdojo/geekdojo-brain#1195).
	OpSetGroupRole
	// OpDeleteGroup deletes RoleChange.Group.
	OpDeleteGroup
)

// The role definition ops (geekdojo/geekdojo-brain#1289). Each value is
// written out, never taken from iota (ARCH-ID): the block above ends at
// OpDeleteGroup, 9.
const (
	// OpDefineRole adds the custom role RoleChange.RoleID, carrying
	// RoleChange.Ops or, for a duplicate, RoleChange.Source's operations.
	OpDefineRole Op = 10
	// OpEditRole makes RoleChange.Ops the custom role RoleChange.RoleID's
	// whole set of operations.
	OpEditRole Op = 11
	// OpDeleteRole deletes the custom role RoleChange.RoleID.
	OpDeleteRole Op = 12
)

// RoleChange is one requested change: its target account's subject and
// the Op. Roles is OpSetRole's whole set of the person's own roles and
// OpSetGroupRole's whole set of the group's roles: each carries zero to many
// (D30, geekdojo/geekdojo-brain#1287). AppRole
// is OpSetAppAccess's level and Network OpSetNetwork's grants. Group is the
// group OpSetGroupRole and OpDeleteGroup act on, which name no Target, and
// Groups OpSetGroups' whole new set. Fresh says the change arrived at a
// fresh sign-in's callback (C24): a change that raises privilege is refused
// without it.
//
// RoleID is the custom role an edit or a delete acts on, or the ID a define
// assigns. Ops is a define's or an edit's whole set of operations: nil when
// the change gives none, and empty for a role with no operations. Source is
// the role a define duplicates (geekdojo/geekdojo-brain#1289).
type RoleChange struct {
	Target  string
	Op      Op
	Roles   []string
	AppRole string
	Network []string
	Group   string
	Groups  []string
	Fresh   bool
	RoleID  string
	Ops     []Operation
	Source  string
}

// AccountFacts are what the guard reads about one account.
type AccountFacts struct {
	Sub string
	// Name is the display name; Username the sign-in name, used in a
	// sentence when Name is empty.
	Name, Username string
	// Roles are the account's console roles.
	Roles   []string
	Enabled bool
	// RequiredActionPending is a required action the account has not
	// finished; RequireMFA is its "require a second step" setting
	// (geekdojo/geekdojo-brain#1167).
	RequiredActionPending, RequireMFA bool
	// AppRole is the app access (rasputin_app_role): "", user or admin.
	// Network is the network grants (rasputin_network).
	AppRole string
	Network []string
}

// Kind is what a Decision does.
type Kind int

// The decisions. The zero value is no decision, which an error returns.
const (
	// Apply makes the change now.
	Apply Kind = iota + 1
	// Designate records the role as a designation that starts once the
	// account completes its setup (C29). The current role stays.
	Designate
)

// Decision is the guard's answer to a change it allows: what to do, the
// roles it concerns, and for Designate the sentence for the administrator.
// Raises is whether the change raises privilege on the facts read under the
// lock. Unnamed is Sentence naming "this person", for a record that must
// carry no name, such as a job's step outcome. Effects are, for a console
// role op, every account it affects with its held roles before and after,
// unchanged ones included (geekdojo/geekdojo-brain#1195).
//
// For a set_roles decided Designate (geekdojo/geekdojo-brain#1287,
// F-1287-05), Keep is the target's own roles that stay at once: those the
// new set also names, so a role taken away is gone now. Applied is the one
// Effect of that part, from the held roles before to those Keep leaves; it
// is nil when Keep is every own role, so nothing is applied before the
// designation.
//
// For a role definition op (geekdojo/geekdojo-brain#1289), RoleBefore and
// RoleAfter are the role's own operations before and after, by number.
type Decision struct {
	Kind       Kind
	Roles      []string
	Sentence   string
	Unnamed    string
	Raises     bool
	Effects    []Effect
	Keep       []string
	Applied    []Effect
	RoleBefore []OperationRef
	RoleAfter  []OperationRef
}

// Effect is one account a console role op affects: its subject and its
// HeldRoles before and after the change. For an edit of a role it holds
// (geekdojo/geekdojo-brain#1289), its roles stay as they are, and OpsBefore
// and OpsAfter are its whole set of operations before and after.
type Effect struct {
	Sub                 string
	Before, After       []string
	OpsBefore, OpsAfter []OperationRef
}

// Refusal is a change the guard refuses: a stable code and the sentence
// the administrator reads.
type Refusal struct {
	Code     string
	Sentence string
}

// Error names the code only. The sentence is for the response.
func (r *Refusal) Error() string { return "authz: role change refused: " + r.Code }

// ErrNoAccount is what RoleAccounts.Facts and RoleSources return for an
// account that does not exist.
var ErrNoAccount = errors.New("authz: no such account")

// ErrNoGroup is what RoleAccounts.Group returns for a group that does not
// exist.
var ErrNoGroup = errors.New("authz: no such group")

// GroupFacts are what the guard reads about one group: its id, its console
// roles and, from RoleAccounts.Group, its direct members' subjects.
type GroupFacts struct {
	ID      string
	Roles   []string
	Members []string
}

// Sources are where one account's console role comes from: its own direct
// roles and each group it is directly a member of, with that group's roles
// (identity-authz.md §3.5.1). HeldRoles reads them.
type Sources struct {
	Own    []string
	Groups []GroupFacts
}

// RoleHolding is every holder of one role (geekdojo/geekdojo-brain#1289):
// the accounts holding it directly, each group carrying it, at the identity
// service or in the api's group record, with its direct members, and each
// designation naming it, by subject, with every role that designation
// names.
type RoleHolding struct {
	Direct     []string
	Groups     []GroupFacts
	Designated map[string][]string
}

// Held reports whether any account, group or designation holds the role.
func (h RoleHolding) Held() bool {
	return len(h.Direct) > 0 || len(h.Groups) > 0 || len(h.Designated) > 0
}

// subjects is every account h names, each once and sorted: the direct
// holders, every group's members and every designation's subject.
func (h RoleHolding) subjects() []string {
	all := slices.Clone(h.Direct)
	for _, g := range h.Groups {
		all = append(all, g.Members...)
	}
	for sub := range h.Designated {
		all = append(all, sub)
	}
	return RoleSet(all)
}

// RoleAccounts is what the guard reads accounts through. Identity 4.12
// (geekdojo/geekdojo-brain#994) implements it over the identity service.
type RoleAccounts interface {
	// Facts returns the account sub names, or ErrNoAccount. Its Roles are
	// the console roles as the account holds them, groups included.
	Facts(ctx context.Context, sub string) (AccountFacts, error)
	// RoleSources returns sub's own roles and groups, or ErrNoAccount.
	RoleSources(ctx context.Context, sub string) (Sources, error)
	// Group returns the group id names, or ErrNoGroup.
	Group(ctx context.Context, id string) (GroupFacts, error)
	// EnabledAdmins is the subjects of the enabled accounts holding admin,
	// directly or through any group, each once.
	EnabledAdmins(ctx context.Context) ([]string, error)
	// RoleHolders returns every holder of the role id
	// (geekdojo/geekdojo-brain#1289).
	RoleHolders(ctx context.Context, id string) (RoleHolding, error)
}

// RoleTables is the current role table (*Roles).
type RoleTables interface {
	Current() *RoleTable
}

// RoleGuard decides role changes, disables and deletes (identity-authz.md
// §3.2) under the one accounts lock.
type RoleGuard struct {
	accounts RoleAccounts
	lock     sync.Locker
	roles    RoleTables
}

// NewRoleGuard returns a guard reading accounts through accounts and holding
// lock, the one lock that serializes every account change, while it decides
// and applies. Each decision reads its roles through one snapshot of roles'
// current table (geekdojo/geekdojo-brain#1287). It refuses a nil argument.
func NewRoleGuard(accounts RoleAccounts, lock sync.Locker, roles RoleTables) (*RoleGuard, error) {
	switch {
	case accounts == nil:
		return nil, errors.New("authz: NewRoleGuard: accounts is nil")
	case lock == nil:
		return nil, errors.New("authz: NewRoleGuard: lock is nil")
	case roles == nil:
		return nil, errors.New("authz: NewRoleGuard: roles is nil")
	}
	return &RoleGuard{accounts: accounts, lock: lock, roles: roles}, nil
}

// Change decides ch, asked for by the account actorSub, and runs apply with
// the Decision when the change is allowed. It holds the guard's lock while
// it reads the facts, decides and runs apply, so the facts it judged are
// still the facts when apply runs. The lock is not re-entrant: a caller
// must not hold it around Change, and apply must not take it.
//
// The actor's authority is read under the lock from the actor's own facts,
// never taken from the caller. A refused change returns a *Refusal and
// never runs apply. A read error or an apply error is returned wrapped,
// with a zero Decision.
func (g *RoleGuard) Change(ctx context.Context, actorSub string, ch RoleChange, apply func(context.Context, Decision) error) (Decision, error) {
	if apply == nil {
		return Decision{}, errors.New("authz: role change: apply is nil")
	}
	g.lock.Lock()
	defer g.lock.Unlock()
	d, err := g.decide(ctx, actorSub, ch)
	if err != nil {
		return Decision{}, err
	}
	if err := apply(ctx, d); err != nil {
		return Decision{}, fmt.Errorf("authz: role change: apply: %w", err)
	}
	return d, nil
}

func refuse(code, sentence string) *Refusal { return &Refusal{Code: code, Sentence: sentence} }

// knownOps are the ops the guard decides; any other is refused.
var knownOps = []Op{OpSetRole, OpDisable, OpDelete, OpSetAppAccess, OpSetNetwork, OpRemoveSecondSteps,
	OpSetGroups, OpSetGroupRole, OpDeleteGroup, OpDefineRole, OpEditRole, OpDeleteRole}

// changeOps is the operation each change needs its actor to hold (row
// A-guard; capabilities.md §1.3). An Op missing here needs 0, which nobody
// holds, so it is refused not_permitted (ERR-CLOSED).
var changeOps = map[Op]Operation{
	OpSetRole:           OperationNamed("accounts.set_roles"),
	OpSetGroups:         OperationNamed("accounts.set_groups"),
	OpSetGroupRole:      OperationNamed("accounts.set_group_role"),
	OpDeleteGroup:       OperationNamed("accounts.delete_group"),
	OpDisable:           OperationNamed("accounts.disable"),
	OpDelete:            OperationNamed("accounts.delete"),
	OpSetAppAccess:      OperationNamed("accounts.grant_access"),
	OpSetNetwork:        OperationNamed("accounts.set_network"),
	OpRemoveSecondSteps: OperationNamed("accounts.remove_second_steps"),
	OpDefineRole:        OperationNamed("accounts.define_role"),
	OpEditRole:          OperationNamed("accounts.edit_role"),
	OpDeleteRole:        OperationNamed("accounts.delete_role"),
}

// roleDefOps are the ops that define, edit and delete a custom role
// (geekdojo/geekdojo-brain#1289), which decideRole decides.
var roleDefOps = []Op{OpDefineRole, OpEditRole, OpDeleteRole}

// roleOps are the ops judged by held console roles
// (geekdojo/geekdojo-brain#1194, #1195): before and after, for every account
// they affect.
var roleOps = []Op{OpSetRole, OpSetGroups, OpSetGroupRole, OpDeleteGroup, OpDisable, OpDelete}

// ownRefusals are the refusals of a change to one's own account, by op. An
// administrator may change their own role, directly or through groups,
// unless that leaves no administrator (Bryce, 2026-12-20), and their own
// network access, at a fresh sign-in for a grant they lack (Bryce,
// 2026-12-24; geekdojo/geekdojo-brain#1054).
var ownRefusals = map[Op]*Refusal{
	OpDisable:           {Code: "own_account_disable", Sentence: "You can't disable your own account."},
	OpDelete:            {Code: "own_account_delete", Sentence: "You can't delete your own account."},
	OpSetAppAccess:      {Code: "own_app_access", Sentence: "You can't change your own app access."},
	OpRemoveSecondSteps: {Code: "own_second_steps", Sentence: "You can't remove your own second steps here."},
}

// sentenceLastAdmin is the refusal of a change that would leave no enabled
// administrator.
const sentenceLastAdmin = "This would leave nobody with the Administrator role. Give it to someone else first."

// CodeOwnGain is the refusal of a change that gives its actor an operation
// they don't hold (capabilities.md §4.2, geekdojo/geekdojo-brain#1287).
const CodeOwnGain = "own_gain"

// sentenceOwnGain is its sentence (ERR-MESSAGE).
const sentenceOwnGain = "You can't give yourself access. Ask another administrator."

// decide is the guards, in order (identity-authz.md §9.1). Authorization is
// judged before any fact about the target is read, so a caller without the
// change's operation learns nothing about it. One snapshot of the role table
// decides the actor's right, the vocabulary, the effects, own_gain and the
// raise (geekdojo/geekdojo-brain#1287).
func (g *RoleGuard) decide(ctx context.Context, actorSub string, ch RoleChange) (Decision, error) {
	t := g.roles.Current()
	if !slices.Contains(knownOps, ch.Op) {
		return Decision{}, refuse("unknown_change", "That change isn't supported.")
	}
	if own, ok := ownRefusals[ch.Op]; ok && ch.Target == actorSub {
		return Decision{}, refuse(own.Code, own.Sentence)
	}
	actor, err := g.accounts.Facts(ctx, actorSub)
	switch {
	case errors.Is(err, ErrNoAccount):
		return Decision{}, notPermitted()
	case err != nil:
		return Decision{}, readFailed(err)
	case !actor.Enabled || !For(Subject{Sub: actorSub, Roles: actor.Roles, Table: t}).HasOp(changeOps[ch.Op]):
		return Decision{}, notPermitted()
	}
	if slices.Contains(roleDefOps, ch.Op) {
		return g.decideRole(ctx, t, actorSub, ch)
	}
	if r := unknownValue(t, ch); r != nil {
		return Decision{}, r
	}
	// A person's or a group's roles are written whole, and a degraded table
	// can't see the custom roles the set would drop, so it refuses the write
	// as decideRole does (ERR-CLOSED, geekdojo/geekdojo-brain#1290).
	if t.Degraded() && (ch.Op == OpSetRole || ch.Op == OpSetGroupRole) {
		return Decision{}, refuse(CodeRolesUnavailable, SentenceRolesUnavailable)
	}
	if slices.Contains(roleOps, ch.Op) {
		effs, target, err := g.effects(ctx, t, ch)
		if err != nil {
			return Decision{}, err
		}
		if r := ownGain(t, actorSub, effs); r != nil {
			return Decision{}, r
		}
		if err := g.keepsAdmin(ctx, effs); err != nil {
			return Decision{}, err
		}
		d, err := decision(target, ch, anyRaise(t, effs), ch.Op == OpSetRole)
		if err != nil {
			return Decision{}, err
		}
		d.Effects = exported(effs)
		if d.Kind == Designate && ch.Op == OpSetRole {
			d.Keep, d.Applied = kept(t, effs[0], ch.Roles)
		}
		return d, nil
	}
	target, err := g.accounts.Facts(ctx, ch.Target)
	switch {
	case errors.Is(err, ErrNoAccount):
		return Decision{}, noAccount()
	case err != nil:
		return Decision{}, readFailed(err)
	}
	// A designation is only for a privileged level (C29): a raise that is
	// only one's own new network grant applies at once, so it never records
	// a designation nobody asked for (geekdojo/geekdojo-brain#1054).
	own := ch.Target == actorSub
	return decision(target, ch, RaisesPrivilege(target, ch, own), RaisesPrivilege(target, ch, false))
}

// Raises reports whether ch, one of the console role ops, raises any
// affected account's held roles (C24, RoleTable.raises), on facts read now
// and one snapshot of the current role table, the one decide reads too
// (F-1287-04). It takes no lock and reads no actor: it is the request's
// early answer, and the guard decides again under the lock when the change
// runs. A refusal the facts give (a missing account or group) is returned as
// a *Refusal, a read error wrapped.
func (g *RoleGuard) Raises(ctx context.Context, ch RoleChange) (bool, error) {
	if ch.Op == OpEditRole {
		return g.raisesEdit(ctx, ch)
	}
	if !slices.Contains(roleOps, ch.Op) {
		return false, refuse("unknown_change", "That change isn't supported.")
	}
	t := g.roles.Current()
	effs, _, err := g.effects(ctx, t, ch)
	if err != nil {
		return false, err
	}
	return anyRaise(t, effs), nil
}

// decision is the guard's answer to an allowed change: refused without a
// fresh sign-in when it raises, a designation when it raises, designable
// and the target has not finished its setup (C29), and Apply otherwise.
func decision(target AccountFacts, ch RoleChange, raises, designable bool) (Decision, error) {
	switch {
	case raises && !ch.Fresh:
		return Decision{}, refuse(CodeFreshSignIn, "Giving a privileged role needs you to sign in again first. Start it again from Accounts.")
	case raises && designable && !DesignationComplete(target):
		unnamed := target
		unnamed.Name, unnamed.Username = "", ""
		return Decision{Kind: Designate, Roles: ch.Roles, Sentence: designationSentence(target), Unnamed: designationSentence(unnamed), Raises: true}, nil
	}
	return Decision{Kind: Apply, Roles: ch.Roles, Raises: raises}, nil
}

// effect is one account a role op affects: its held console roles and
// enabled state before and after. For an op with a target, own and groups
// are the target's own roles and groups before the change.
type effect struct {
	sub                         string
	before, after               []string
	enabledBefore, enabledAfter bool
	own                         []string
	groups                      []GroupFacts
}

// kept is a designated set_roles' part applied at once (F-1287-05): the
// target's own roles the new set also names, and, when that is not every
// own role, its one Effect from the held roles before to those it leaves.
func kept(t *RoleTable, e effect, roles []string) ([]string, []Effect) {
	own := RoleSet(e.own)
	keep := slices.DeleteFunc(slices.Clone(own), func(r string) bool { return !slices.Contains(roles, r) })
	if slices.Equal(keep, own) {
		return keep, nil
	}
	return keep, []Effect{{Sub: e.sub, Before: e.before, After: t.Held(keep, e.groups)}}
}

// ownGain refuses effs with own_gain when the actor's own effect gives them
// an operation they don't hold now, read through t (capabilities.md §4.2):
// a role on their own account, a group they join or a group of theirs given
// a role, a designation included, since an effect's after holds the
// requested roles whatever the decision.
func ownGain(t *RoleTable, actorSub string, effs []effect) *Refusal {
	for _, e := range effs {
		if e.sub == actorSub && t.gains(e.before, e.after) {
			return refuse(CodeOwnGain, sentenceOwnGain)
		}
	}
	return nil
}

// exported is effs as the Decision reports them.
func exported(effs []effect) []Effect {
	out := make([]Effect, 0, len(effs))
	for _, e := range effs {
		out = append(out, Effect{Sub: e.sub, Before: e.before, After: e.after})
	}
	return out
}

// effects reads every account ch affects and works out its effect. The
// target of set_roles, set_groups, disable and delete must exist
// (no_account); set_groups' every group must exist (unknown_group);
// set_group_role's group must exist (no_group), and delete_group of one
// already gone affects nobody. A group member that no longer exists is
// skipped. It returns the target's facts for the designation, when the op
// has a target. Held roles are read through t.
func (g *RoleGuard) effects(ctx context.Context, t *RoleTable, ch RoleChange) ([]effect, AccountFacts, error) {
	if ch.Op == OpSetGroupRole || ch.Op == OpDeleteGroup {
		grp, err := g.accounts.Group(ctx, ch.Group)
		switch {
		case errors.Is(err, ErrNoGroup) && ch.Op == OpDeleteGroup:
			return nil, AccountFacts{}, nil
		case errors.Is(err, ErrNoGroup):
			return nil, AccountFacts{}, refuse("no_group", "That group no longer exists.")
		case err != nil:
			return nil, AccountFacts{}, readFailed(err)
		}
		var out []effect
		for _, m := range grp.Members {
			f, src, err := g.sources(ctx, m)
			switch {
			case errors.Is(err, ErrNoAccount):
				continue
			case err != nil:
				return nil, AccountFacts{}, readFailed(err)
			}
			out = append(out, effect{sub: m, before: t.Held(src.Own, src.Groups), after: t.Held(src.Own, regroup(src.Groups, ch)),
				enabledBefore: f.Enabled, enabledAfter: f.Enabled})
		}
		return out, AccountFacts{}, nil
	}
	f, src, err := g.sources(ctx, ch.Target)
	switch {
	case errors.Is(err, ErrNoAccount):
		return nil, AccountFacts{}, noAccount()
	case err != nil:
		return nil, AccountFacts{}, readFailed(err)
	}
	own, groups, enabled := src.Own, src.Groups, f.Enabled
	switch ch.Op {
	case OpSetRole:
		own = slices.Clone(ch.Roles)
	case OpSetGroups:
		groups = nil
		for _, id := range ch.Groups {
			grp, err := g.accounts.Group(ctx, id)
			switch {
			case errors.Is(err, ErrNoGroup):
				return nil, AccountFacts{}, refuse("unknown_group", "One of the chosen groups doesn't exist, so nothing was changed.")
			case err != nil:
				return nil, AccountFacts{}, readFailed(err)
			}
			groups = append(groups, grp)
		}
	case OpDisable, OpDelete:
		enabled = false
	}
	return []effect{{sub: ch.Target, before: t.Held(src.Own, src.Groups), after: t.Held(own, groups),
		enabledBefore: f.Enabled, enabledAfter: enabled, own: src.Own, groups: src.Groups}}, f, nil
}

// sources reads sub's facts and role sources.
func (g *RoleGuard) sources(ctx context.Context, sub string) (AccountFacts, Sources, error) {
	f, err := g.accounts.Facts(ctx, sub)
	if err != nil {
		return AccountFacts{}, Sources{}, err
	}
	src, err := g.accounts.RoleSources(ctx, sub)
	if err != nil {
		return AccountFacts{}, Sources{}, err
	}
	return f, src, nil
}

// regroup is groups after ch, set_group_role or delete_group, on ch.Group.
func regroup(groups []GroupFacts, ch RoleChange) []GroupFacts {
	out := make([]GroupFacts, 0, len(groups))
	for _, gr := range groups {
		if gr.ID == ch.Group {
			if ch.Op == OpDeleteGroup {
				continue
			}
			gr.Roles = slices.Clone(ch.Roles)
		}
		out = append(out, gr)
	}
	return out
}

// keepsAdmin refuses effs with last_admin when they would leave no enabled
// administrator. The enabled administrators are read only when an affected
// account loses the role, as a set: every affected account is taken out,
// and each one still an enabled administrator afterwards put back.
func (g *RoleGuard) keepsAdmin(ctx context.Context, effs []effect) error {
	if !slices.ContainsFunc(effs, removesAdmin) {
		return nil
	}
	admins, err := g.accounts.EnabledAdmins(ctx)
	if err != nil {
		return readFailed(err)
	}
	left := map[string]bool{}
	for _, a := range admins {
		left[a] = true
	}
	for _, e := range effs {
		delete(left, e.sub)
	}
	for _, e := range effs {
		if e.enabledAfter && HoldsAdministrator(e.after) {
			left[e.sub] = true
		}
	}
	if len(left) == 0 {
		return refuse("last_admin", sentenceLastAdmin)
	}
	return nil
}

// removesAdmin reports whether e takes an enabled administrator out of the
// administrators: by a role, a group, a disable or a delete.
func removesAdmin(e effect) bool {
	return e.enabledBefore && HoldsAdministrator(e.before) && (!e.enabledAfter || !HoldsAdministrator(e.after))
}

// anyRaise reports whether any effect raises its account's held roles,
// read through t.
func anyRaise(t *RoleTable, effs []effect) bool {
	return slices.ContainsFunc(effs, func(e effect) bool { return t.raises(e.before, e.after) })
}

// CodeFreshSignIn is the refusal of a change that raises privilege and did
// not arrive at a fresh sign-in's callback (C24).
const CodeFreshSignIn = "fresh_signin"

// unknownValue refuses a role, a level or a grant the change names that
// does not exist. A role is one of t's (RoleTable.Has): the one vocabulary
// of console roles, a person's and a group's alike, so a custom role under a
// degraded table is refused (geekdojo/geekdojo-brain#1287, row E7).
func unknownValue(t *RoleTable, ch RoleChange) *Refusal {
	switch ch.Op {
	case OpSetRole, OpSetGroupRole:
		if slices.ContainsFunc(ch.Roles, func(r string) bool { return !t.Has(r) }) {
			return refuse("unknown_role", "That role doesn't exist.")
		}
	case OpSetAppAccess:
		if ch.AppRole != AppRoleUser && ch.AppRole != AppRoleAdmin {
			return refuse("unknown_access", "That level of app access doesn't exist.")
		}
	case OpSetNetwork:
		for _, g := range ch.Network {
			if !slices.Contains(NetworkGrants(), g) {
				return refuse("unknown_network", "That network access doesn't exist.")
			}
		}
	case OpDefineRole, OpEditRole:
		// A define takes either its operations or a role to copy, and an
		// edit always its whole set (geekdojo/geekdojo-brain#1289).
		if ch.Op == OpDefineRole && (ch.Source == "") == (ch.Ops == nil) || ch.Op == OpEditRole && (ch.Ops == nil || ch.Source != "") {
			return refuse(CodeRoleSpec, sentenceRoleSpec)
		}
		if ch.Source != "" && !t.Has(ch.Source) {
			return refuse("unknown_role", "That role doesn't exist.")
		}
		if slices.ContainsFunc(ch.Ops, func(o Operation) bool { return !assignableOps.HasOp(o) }) {
			return refuse(CodeUnknownOperation, sentenceUnknownOperation)
		}
	}
	return nil
}

func notPermitted() *Refusal {
	return refuse("not_permitted", "Only an administrator can change roles.")
}

func noAccount() *Refusal { return refuse("no_account", "That account no longer exists.") }

// readFailed is a failed read of the facts a decision needs.
func readFailed(err error) error { return fmt.Errorf("authz: role change: read facts: %w", err) }

// DesignationComplete reports whether a privileged role can start now on
// the account f describes: it has no required action pending. No role waits
// for a second step or recovery codes (geekdojo/geekdojo-brain#1167; C29's
// privileged clause superseded). Identity 4.8's
// accounts.grant_designated_role (geekdojo/geekdojo-brain#990) and 4.12's
// app-administrator grant decide on the same fact.
func DesignationComplete(f AccountFacts) bool {
	return !f.RequiredActionPending
}

// designationSentence says what f must do before its role starts.
func designationSentence(f AccountFacts) string {
	name := f.Name
	if name == "" {
		name = f.Username
	}
	if name == "" {
		name = "this person"
	}
	return "This role starts after " + name + " finishes setting up their account at the next sign-in."
}

// The role definition refusals (geekdojo/geekdojo-brain#1289): each code
// and its sentence (ERR-MESSAGE).
const (
	CodeRolesUnavailable = "roles_unavailable"
	CodeRoleSpec         = "role_spec"
	CodeUnknownOperation = "unknown_operation"
	CodeBuiltinRole      = "builtin_role"
	CodeNoRole           = "no_role"
	CodeRoleHeld         = "role_held"

	sentenceRoleSpec         = "Rasputin couldn't read this request, so nothing was changed."
	sentenceUnknownOperation = "One of the chosen operations can't be given to a role, so nothing was changed."
	sentenceBuiltinRole      = "Built-in roles keep the operations Rasputin gives them. Duplicate this role to change it."
	sentenceNoRole           = "That role no longer exists."
	sentenceEditFresh        = "Adding these operations needs you to sign in again first. Start it again from Accounts."

	// SentenceRolesUnavailable is roles_unavailable's sentence.
	SentenceRolesUnavailable = "Rasputin can't read the roles right now, so nothing was changed. Try again."
	// SentenceRoleHeld is role_held's sentence, which names nobody: a
	// job's error is shown on the Tasks page.
	SentenceRoleHeld = "People or groups still hold this role, or are waiting to be given it. Remove it from them first."
)

// RoleDefRefusal is the refusal of a role definition change that names a
// value that can't be: a define with both or neither of its operations and
// a source, an edit with no set, a source that is no role of t, an
// operation no role may carry (a number that isn't live and assignable),
// or an edit or a delete of a built-in role. It reads no account, so the
// request and the step decide it alike; nil when none applies.
func RoleDefRefusal(t *RoleTable, ch RoleChange) *Refusal {
	if r := unknownValue(t, ch); r != nil {
		return r
	}
	if (ch.Op == OpEditRole || ch.Op == OpDeleteRole) && known(ch.RoleID) {
		return refuse(CodeBuiltinRole, sentenceBuiltinRole)
	}
	return nil
}

// opEffect is one holder of an edited role (decideRole): its held roles
// through the table, its operations before and after the edit, and whether
// it holds the role now at the identity service, directly or through a
// group there, so the edit reaches it at once.
type opEffect struct {
	sub           string
	held          []string
	before, after Set
	current       bool
}

// gained is the operations e's edit gives it that it lacks now.
func (e opEffect) gained() Set { return e.after.andNot(e.before) }

// decideRole decides a role definition op, after the actor's right: a
// degraded table refuses (ERR-CLOSED), then the value rules
// (RoleDefRefusal). A define is applied with its operations, or its
// source's. A delete of a role that is gone but has the custom shape is a
// retry that affects nobody; of any other role that isn't there, no_role;
// of a role anyone holds or waits for, role_held. An edit is judged for
// every holder (roleEffects): the actor gaining any operation is own_gain,
// and a holder gaining a privileged one needs a fresh sign-in. A removal
// always passes, and the last administrator isn't read: an edit can't
// change who holds Administrator.
func (g *RoleGuard) decideRole(ctx context.Context, t *RoleTable, actorSub string, ch RoleChange) (Decision, error) {
	if t.Degraded() {
		return Decision{}, refuse(CodeRolesUnavailable, SentenceRolesUnavailable)
	}
	if r := RoleDefRefusal(t, ch); r != nil {
		return Decision{}, r
	}
	none := []OperationRef{}
	switch ch.Op {
	case OpDefineRole:
		after := opSet(ch.Ops)
		if ch.Source != "" {
			after = t.Gives([]string{ch.Source})
		}
		return Decision{Kind: Apply, RoleBefore: none, RoleAfter: after.Operations()}, nil
	case OpDeleteRole:
		if !t.Has(ch.RoleID) {
			if customRoleID.MatchString(ch.RoleID) {
				return Decision{Kind: Apply, RoleBefore: none, RoleAfter: none}, nil
			}
			return Decision{}, refuse(CodeNoRole, sentenceNoRole)
		}
		h, err := g.accounts.RoleHolders(ctx, ch.RoleID)
		switch {
		case err != nil:
			return Decision{}, readFailed(err)
		case h.Held():
			return Decision{}, refuse(CodeRoleHeld, SentenceRoleHeld)
		}
		return Decision{Kind: Apply, RoleBefore: t.Gives([]string{ch.RoleID}).Operations(), RoleAfter: none}, nil
	}
	if !t.Has(ch.RoleID) {
		return Decision{}, refuse(CodeNoRole, sentenceNoRole)
	}
	effs, err := g.roleEffects(ctx, t, ch)
	if err != nil {
		return Decision{}, err
	}
	if slices.ContainsFunc(effs, func(e opEffect) bool { return e.sub == actorSub && !e.gained().empty() }) {
		return Decision{}, refuse(CodeOwnGain, sentenceOwnGain)
	}
	raises := editRaises(effs)
	if raises && !ch.Fresh {
		return Decision{}, refuse(CodeFreshSignIn, sentenceEditFresh)
	}
	d := Decision{Kind: Apply, Raises: raises, RoleBefore: t.Gives([]string{ch.RoleID}).Operations(), RoleAfter: opSet(ch.Ops).Operations()}
	for _, e := range effs {
		if e.current {
			d.Effects = append(d.Effects, Effect{Sub: e.sub, Before: e.held, After: e.held,
				OpsBefore: e.before.Operations(), OpsAfter: e.after.Operations()})
		}
	}
	return d, nil
}

// raisesEdit is Raises for an edit of a role: whether any holder gains a
// privileged operation (editRaises), on one snapshot of the current table,
// as decideRole reads it. A degraded table, a value the rules refuse and a
// role that isn't there are returned as a *Refusal.
func (g *RoleGuard) raisesEdit(ctx context.Context, ch RoleChange) (bool, error) {
	t := g.roles.Current()
	switch {
	case t.Degraded():
		return false, refuse(CodeRolesUnavailable, SentenceRolesUnavailable)
	case RoleDefRefusal(t, ch) != nil:
		return false, RoleDefRefusal(t, ch)
	case !t.Has(ch.RoleID):
		return false, refuse(CodeNoRole, sentenceNoRole)
	}
	effs, err := g.roleEffects(ctx, t, ch)
	if err != nil {
		return false, err
	}
	return editRaises(effs), nil
}

// editRaises reports whether any holder gains a privileged operation (C24).
func editRaises(effs []opEffect) bool {
	return slices.ContainsFunc(effs, func(e opEffect) bool { return e.gained().privileged() })
}

// roleEffects reads every holder of ch.RoleID, each once, and works out its
// operations before and after the edit (capabilities.md §4.2). H is the
// roles it holds through t, ch.RoleID itself whichever source named it, and
// its designation's roles: before is H's operations, and after the
// operations of H without ch.RoleID plus ch.Ops. A holder whose account no
// longer exists is skipped; any other failed read refuses.
func (g *RoleGuard) roleEffects(ctx context.Context, t *RoleTable, ch RoleChange) ([]opEffect, error) {
	h, err := g.accounts.RoleHolders(ctx, ch.RoleID)
	if err != nil {
		return nil, readFailed(err)
	}
	set := opSet(ch.Ops)
	var out []opEffect
	for _, sub := range h.subjects() {
		_, src, err := g.sources(ctx, sub)
		switch {
		case errors.Is(err, ErrNoAccount):
			continue
		case err != nil:
			return nil, readFailed(err)
		}
		held := t.Held(src.Own, src.Groups)
		all := RoleSet(append(append(slices.Clone(held), ch.RoleID), h.Designated[sub]...))
		others := slices.DeleteFunc(slices.Clone(all), func(r string) bool { return r == ch.RoleID })
		out = append(out, opEffect{sub: sub, held: held, before: t.Gives(all), after: t.Gives(others).union(set),
			current: slices.Contains(held, ch.RoleID)})
	}
	return out, nil
}

// opSet is the live operations in ops, as a Set.
func opSet(ops []Operation) Set {
	var s Set
	for _, o := range ops {
		s = s.withOp(o)
	}
	return s
}
