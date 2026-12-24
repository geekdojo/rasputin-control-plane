package accounts

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// Identity 4.12's account changes (geekdojo/geekdojo-brain#994;
// identity-authz.md §9.1): every change to a person's account is one Job of
// one of these kinds, submitted through POST /api/accounts/jobs
// (Requests) or POST /api/jobs, authorized by the kind table, and run
// under the one accounts lock (Changes).

// The account kinds this item registers.
const (
	KindSetRoles          = "accounts.set_roles"
	KindGrantAccess       = "accounts.grant_access"
	KindRevokeAccess      = "accounts.revoke_access"
	KindSetNetwork        = "accounts.set_network"
	KindDisable           = "accounts.disable"
	KindEnable            = "accounts.enable"
	KindDelete            = "accounts.delete"
	KindDecline           = "accounts.decline"
	KindUnlock            = "accounts.unlock"
	KindSignOut           = "accounts.sign_out"
	KindSetEmail          = "accounts.set_email"
	KindConfirmEmail      = "accounts.confirm_email"
	KindSetDisplayName    = "accounts.set_display_name"
	KindRemoveSecondSteps = "accounts.remove_second_steps"
	KindRemoveCredential  = "accounts.remove_credential"
	KindRenameCredential  = "accounts.rename_credential"
	// KindGrantWaiting grants a waiting entry's pre-fill in one action
	// (geekdojo/geekdojo-brain#1004, F-1004-01).
	KindGrantWaiting = "accounts.grant_waiting"
)

// The network credential kinds (geekdojo/geekdojo-brain#1044, Identity 9.3).
// Their workflows are package radius's (radius.Credentials). A person sets
// their own network password and is issued their own device certificates
// only through a fresh sign-in's action, never through these requests; an
// administrator clears another person's network password, and anyone with
// the right revokes a device certificate, through POST /api/accounts/jobs.
const (
	KindSetNetworkPassword      = "accounts.set_network_password"
	KindIssueDeviceCertificate  = "accounts.issue_device_certificate"
	KindRevokeDeviceCertificate = "accounts.revoke_device_certificate"
	KindClearNetworkPassword    = "accounts.clear_network_password"
)

// KindRemoveMeshDevice removes one of a person's own devices from the
// private network (geekdojo/geekdojo-brain#1036, Identity 8.2). Its workflow
// is package mesh's (mesh.RemovalWorkflow). It needs an acknowledgement and
// no fresh sign-in: C24's list doesn't name it.
const KindRemoveMeshDevice = "accounts.remove_mesh_device"

// FreshKinds are the kinds that run only from a fresh sign-in's callback
// (C18, C24): always for removing second steps or a credential, and for
// the three grants when they raise privilege; always for granting a
// waiting entry and for the "require a second step" setting, on or off
// (geekdojo/geekdojo-brain#1167 P5); and setting your own groups
// (geekdojo/geekdojo-brain#1021).
// Clearing a network password always needs one, and revoking another
// person's device certificate does (geekdojo/geekdojo-brain#1044). A role
// edit that adds a privileged operation to anyone needs one
// (geekdojo/geekdojo-brain#1289).
var FreshKinds = []string{KindSetRoles, KindGrantAccess, KindSetNetwork, KindRemoveSecondSteps, KindRemoveCredential, KindGrantWaiting,
	KindSetRequireMFA, KindSetGroups, KindSetGroupRole, KindClearNetworkPassword, KindRevokeDeviceCertificate, KindEditRole}

// The specs. Each carries opaque ids and enums only, never a name, an
// email or a label: a spec is persisted, shown on the Tasks page and
// carried in backups. A value travels beside the job in Held.
type (
	// AccountSpec names the account only.
	AccountSpec struct {
		AccountID string `json:"accountId"`
	}
	// RoleSpec is set_roles': the person's whole set of own console roles,
	// as a RoleSet, [] for none (geekdojo/geekdojo-brain#1287).
	RoleSpec struct {
		AccountID string   `json:"accountId"`
		Roles     []string `json:"roles"`
	}
	// AccessSpec is grant_access': user or admin.
	AccessSpec struct {
		AccountID string `json:"accountId"`
		Level     string `json:"level"`
	}
	// NetworkSpec is set_network's: the whole set of grants.
	NetworkSpec struct {
		AccountID string   `json:"accountId"`
		Grants    []string `json:"grants"`
	}
	// SignOutSpec is sign_out's. KeepSID is the request's own session,
	// set by Requests, never by the client.
	SignOutSpec struct {
		AccountID string `json:"accountId"`
		KeepSID   string `json:"keepSid,omitempty"`
	}
	// CredentialSpec is remove_credential's and rename_credential's.
	CredentialSpec struct {
		AccountID    string `json:"accountId"`
		CredentialID string `json:"credentialId"`
		KeepSID      string `json:"keepSid,omitempty"`
	}
	// DeviceSpec is revoke_device_certificate's: the account and its
	// device record's id (geekdojo/geekdojo-brain#1044). It is also
	// remove_mesh_device's, whose id is the private network's
	// (geekdojo/geekdojo-brain#1036).
	DeviceSpec struct {
		AccountID string `json:"accountId"`
		DeviceID  string `json:"deviceId"`
	}
)

// requestSpec is a request's spec as the client wrote it, every field a
// pointer so a missing one is told from an empty one.
type requestSpec struct {
	AccountID    *string   `json:"accountId"`
	Level        *string   `json:"level"`
	Grants       *[]string `json:"grants"`
	CredentialID *string   `json:"credentialId"`
	KeepSID      *string   `json:"keepSid"`
	// On is set_require_mfa's.
	On *bool `json:"on"`
	// The definitions' fields (PR 2): a group's or a claim's name, a
	// claim's kind, allowed values and chosen clients, and group ids.
	Name     *string   `json:"name"`
	Kind     *string   `json:"kind"`
	Values   *[]string `json:"values"`
	Clients  *[]string `json:"clients"`
	GroupID  *string   `json:"groupId"`
	GroupIDs *[]string `json:"groupIds"`
	// Roles is set_group_role's whole set (geekdojo/geekdojo-brain#1195),
	// and set_roles' (geekdojo/geekdojo-brain#1287).
	Roles *[]string `json:"roles"`
	// DeviceID is revoke_device_certificate's (geekdojo/geekdojo-brain#1044)
	// and remove_mesh_device's (geekdojo/geekdojo-brain#1036).
	DeviceID *string `json:"deviceId"`
	// The role kinds' fields (geekdojo/geekdojo-brain#1289): the role, its
	// description, its whole set of operations and the role a define
	// duplicates.
	RoleID      *string            `json:"roleId"`
	Description *string            `json:"description"`
	Operations  *[]authz.Operation `json:"operations"`
	Source      *string            `json:"source"`
}

// fields is which of s's fields are present, accountId aside.
func (s requestSpec) fields() map[string]bool {
	return map[string]bool{"level": s.Level != nil, "grants": s.Grants != nil,
		"credentialId": s.CredentialID != nil, "keepSid": s.KeepSID != nil, "on": s.On != nil, "name": s.Name != nil, "kind": s.Kind != nil,
		"values": s.Values != nil, "clients": s.Clients != nil, "groupId": s.GroupID != nil, "groupIds": s.GroupIDs != nil,
		"roles": s.Roles != nil, "deviceId": s.DeviceID != nil, "roleId": s.RoleID != nil, "description": s.Description != nil,
		"operations": s.Operations != nil, "source": s.Source != nil}
}

// valueRule is what a kind's value must be.
type valueRule int

const (
	valueNone valueRule = iota
	valueEmail
	valueText
	// valueClaims is set_claims' values, a JSON object (parseClaimValues).
	valueClaims
)

// freshRule is when a kind needs a fresh sign-in.
type freshRule int

const (
	freshNever freshRule = iota
	freshAlways
	freshOnRaise
	// freshOnOwn asks for one when the change is to the requester's own
	// account (set_groups, geekdojo/geekdojo-brain#1021), or raises any
	// affected account's held console roles (geekdojo/geekdojo-brain#1194;
	// set_group_role, which names no account, #1195).
	freshOnOwn
	// freshOnOthers asks for one when the change is to another person's
	// account: revoking a device certificate (C24,
	// geekdojo/geekdojo-brain#1044).
	freshOnOthers
	// freshOnRoleRaise asks for one when the change raises the account's
	// held console roles, judged by the guard's Raises over the role table
	// (set_roles, geekdojo/geekdojo-brain#1287, F-1287-04).
	freshOnRoleRaise
)

// kindRule is one kind's request rule: the fields its spec takes beside
// accountId (each required, or optional), whether it names no account,
// its value, when it needs a fresh sign-in, and whether the request's own
// session is kept.
type kindRule struct {
	fields    []string
	optional  []string
	noAccount bool
	value     valueRule
	fresh     freshRule
	keep      bool
	op        authz.Op
	build     func(s requestSpec, keep string) any
}

func account(s requestSpec, _ string) any { return AccountSpec{AccountID: *s.AccountID} }

var requestKinds = map[string]kindRule{
	KindSetRoles: {fields: []string{"roles"}, fresh: freshOnRoleRaise, op: authz.OpSetRole,
		build: func(s requestSpec, _ string) any {
			return RoleSpec{AccountID: *s.AccountID, Roles: authz.RoleSet(*s.Roles)}
		}},
	KindGrantAccess: {fields: []string{"level"}, fresh: freshOnRaise, op: authz.OpSetAppAccess,
		build: func(s requestSpec, _ string) any { return AccessSpec{AccountID: *s.AccountID, Level: *s.Level} }},
	KindSetNetwork: {fields: []string{"grants"}, fresh: freshOnRaise, op: authz.OpSetNetwork,
		build: func(s requestSpec, _ string) any {
			return NetworkSpec{AccountID: *s.AccountID, Grants: append([]string{}, *s.Grants...)}
		}},
	KindRevokeAccess: {build: account},
	KindDisable:      {build: account},
	KindEnable:       {build: account},
	KindDelete:       {build: account},
	KindDecline:      {build: account},
	KindUnlock:       {build: account},
	KindConfirmEmail: {build: account},
	KindSignOut: {keep: true,
		build: func(s requestSpec, keep string) any { return SignOutSpec{AccountID: *s.AccountID, KeepSID: keep} }},
	KindSetEmail:          {value: valueEmail, build: account},
	KindSetDisplayName:    {value: valueText, build: account},
	KindRemoveSecondSteps: {fresh: freshAlways, build: account},
	KindGrantWaiting:      {fresh: freshAlways, op: authz.OpSetRole, build: account},
	KindSetRequireMFA: {fields: []string{"on"}, fresh: freshAlways,
		build: func(s requestSpec, _ string) any { return RequireMFASpec{AccountID: *s.AccountID, On: *s.On} }},
	KindRemoveCredential: {fields: []string{"credentialId"}, fresh: freshAlways, keep: true,
		build: func(s requestSpec, keep string) any {
			return CredentialSpec{AccountID: *s.AccountID, CredentialID: *s.CredentialID, KeepSID: keep}
		}},
	KindRenameCredential: {fields: []string{"credentialId"}, value: valueText,
		build: func(s requestSpec, _ string) any {
			return CredentialSpec{AccountID: *s.AccountID, CredentialID: *s.CredentialID}
		}},
	KindDefineGroup: {fields: []string{"name"}, noAccount: true,
		build: func(s requestSpec, _ string) any { return GroupSpec{Name: *s.Name} }},
	KindDeleteGroup: {fields: []string{"groupId"}, noAccount: true,
		build: func(s requestSpec, _ string) any { return GroupIDSpec{GroupID: *s.GroupID} }},
	KindSetGroups: {fields: []string{"groupIds"}, fresh: freshOnOwn, op: authz.OpSetGroups,
		build: func(s requestSpec, _ string) any {
			return GroupsSpec{AccountID: *s.AccountID, GroupIDs: append([]string{}, *s.GroupIDs...)}
		}},
	KindSetGroupRole: {fields: []string{"groupId", "roles"}, noAccount: true, fresh: freshOnOwn, op: authz.OpSetGroupRole,
		build: func(s requestSpec, _ string) any {
			return GroupRoleSpec{GroupID: *s.GroupID, Roles: append([]string{}, *s.Roles...)}
		}},
	KindSetGroupApps: {fields: []string{"groupId", "clients"}, noAccount: true,
		build: func(s requestSpec, _ string) any {
			return GroupAppsSpec{GroupID: *s.GroupID, Clients: append([]string{}, *s.Clients...)}
		}},
	KindDefineClaim: {fields: []string{"name", "kind"}, optional: []string{"values", "clients"}, noAccount: true,
		build: func(s requestSpec, _ string) any {
			c := ClaimSpec{Name: *s.Name, Kind: *s.Kind}
			if s.Values != nil {
				c.Values = *s.Values
			}
			if s.Clients != nil {
				c.Clients = *s.Clients
			}
			return c
		}},
	KindDeleteClaim: {fields: []string{"name"}, noAccount: true,
		build: func(s requestSpec, _ string) any { return ClaimNameSpec{Name: *s.Name} }},
	KindSetClaims: {value: valueClaims, build: account},
	// geekdojo/geekdojo-brain#1044: the kind table refuses one's own
	// account for a clear (shape others).
	KindClearNetworkPassword: {fresh: freshAlways, build: account},
	KindRevokeDeviceCertificate: {fields: []string{"deviceId"}, fresh: freshOnOthers,
		build: func(s requestSpec, _ string) any { return DeviceSpec{AccountID: *s.AccountID, DeviceID: *s.DeviceID} }},
	KindRemoveMeshDevice: {fields: []string{"deviceId"},
		build: func(s requestSpec, _ string) any { return DeviceSpec{AccountID: *s.AccountID, DeviceID: *s.DeviceID} }},
	// The custom roles (geekdojo/geekdojo-brain#1289).
	KindDefineRole: {fields: []string{"name"}, optional: []string{"description", "operations", "source"}, noAccount: true,
		op: authz.OpDefineRole, build: func(s requestSpec, _ string) any {
			r := RoleDefSpec{Name: *s.Name}
			if s.Description != nil {
				r.Description = *s.Description
			}
			if s.Operations != nil {
				ops := roleOperations(*s.Operations)
				r.Operations = &ops
			}
			if s.Source != nil {
				r.Source = *s.Source
			}
			return r
		}},
	KindEditRole: {fields: []string{"roleId", "name", "description", "operations"}, noAccount: true, fresh: freshOnRoleRaise,
		op: authz.OpEditRole, build: func(s requestSpec, _ string) any {
			return RoleEditSpec{RoleID: *s.RoleID, Name: *s.Name, Description: *s.Description, Operations: roleOperations(*s.Operations)}
		}},
	KindDeleteRole: {fields: []string{"roleId"}, noAccount: true,
		build: func(s requestSpec, _ string) any { return RoleIDSpec{RoleID: *s.RoleID} }},
}

// roleOperations is a role's set of operations as a spec carries it:
// sorted, each once, and [] for none, never nil.
func roleOperations(ops []authz.Operation) []authz.Operation {
	return append([]authz.Operation{}, slices.Compact(slices.Sorted(slices.Values(ops)))...)
}

// ErrUnknownRequest is a kind POST /api/accounts/jobs does not take.
var ErrUnknownRequest = errors.New("accounts: not an account change this route takes")

// InvalidRequest is a request whose spec or value is malformed. Cause is a
// fixed word for the log, never the input.
type InvalidRequest struct{ Cause string }

func (e *InvalidRequest) Error() string { return "accounts: invalid request: " + e.Cause }

func invalid(cause string) error { return &InvalidRequest{Cause: cause} }

// RequestInput is one request: its kind, its spec as the client wrote it,
// and its value, when HasValue. Request owns Value from then on.
type RequestInput struct {
	Kind     string
	Spec     json.RawMessage
	Value    secret.Value
	HasValue bool
	// StateToken is the acknowledgement's token the request carries back,
	// "" for none (Acks, geekdojo/geekdojo-brain#1020).
	StateToken string
}

// FreshChange is one change a fresh sign-in starts: its kind and the spec
// Requests decided.
type FreshChange struct {
	Kind string
	Spec any
}

// FreshPayload is what a fresh sign-in holds for the changes it must start,
// in order: one, or a batch's (RequestAll, geekdojo/geekdojo-brain#1020).
// Return is where the browser lands once they are submitted, "" for the
// first job on the Tasks page: only the api's own code sets it, never a
// request body (profile.Changes and RequireMFA.Enable,
// geekdojo/geekdojo-brain#319).
type FreshPayload struct {
	Changes []FreshChange
	Return  string
}

// Key is the payload's fresh-sign-in action: its first fresh kind, a
// registered action (auth.Service.PrepareAction).
func (p *FreshPayload) Key() string {
	for _, c := range p.Changes {
		if slices.Contains(FreshKinds, c.Kind) {
			return c.Kind
		}
	}
	return ""
}

// Destroy is a no-op: a fresh kind carries no value (auth.ActionPayload).
func (*FreshPayload) Destroy() {}

// Answer is Request's answer: the acknowledgement the change needs first,
// the fresh sign-in it needs, the job it started (or a batch's jobs), or,
// for turning on "require a second step" with a requirement missing, the
// setup that meets it (geekdojo/geekdojo-brain#1167 P2).
type Answer struct {
	Confirm *Confirmation
	Fresh   *FreshPayload
	Job     *jobs.Job
	Jobs    []*jobs.Job
	Setup   *auth.Setup
}

// Acknowledger decides a change's acknowledgement (*Acks).
type Acknowledger interface {
	Confirm(ctx context.Context, kind string, spec []byte, token string) (*Confirmation, error)
}

// RequestsDeps are a Requests' collaborators. NewRequests refuses a
// missing one, ClaimApps, GroupApps and Raises aside.
type RequestsDeps struct {
	// Authorizer is the kind table (*authz.KindPolicy), the dry run.
	Authorizer ResetAuthorizer
	// Runner submits the job (*jobs.Runner).
	Runner Submitter
	Held   *Held
	// Facts reads the target without the lock, to tell whether a grant
	// raises privilege; the job decides again under the lock.
	Facts FactsReader
	// Credentials and Clock decide, without the lock, what turning on
	// "require a second step" still needs (SetupNeeded); the job decides
	// again under the lock (F-1167-33).
	Credentials CredentialReader
	Clock       auth.ClockFact
	// Acks decides the acknowledgement a change needs before anything else
	// (geekdojo/geekdojo-brain#1020).
	Acks Acknowledger
	// ClaimApps are the apps a claim can be sent to, which define_claim's
	// chosen apps are checked against when the request arrives
	// (geekdojo/geekdojo-brain#1021). Optional: nil reads as no apps, so
	// every chosen app is refused.
	ClaimApps ClaimApps
	// GroupApps are the apps a group can list, which set_group_apps' chosen
	// apps are checked against when the request arrives
	// (geekdojo/geekdojo-brain#1196). Optional: nil reads as no apps, so
	// every chosen app is refused.
	GroupApps GroupAppSource
	// Raises tells whether a set_groups raises the account's effective
	// console role, read without the lock; the job decides again under it
	// (geekdojo/geekdojo-brain#1194). Optional: nil, like a failed read,
	// asks for a fresh sign-in (ERR-CLOSED).
	Raises RaiseJudge
	// Roles is the current role table the role kinds' rules read, and
	// RoleHolders a role's holders and their names, which a delete's
	// refusal names (geekdojo/geekdojo-brain#1289). Optional: nil Roles
	// reads the built-in roles only, and nil RoleHolders leaves a held
	// role's refusal to the step.
	Roles       authz.RoleTables
	RoleHolders RoleHolderNames
	Log         *slog.Logger
}

// RaiseJudge tells whether a role change raises any affected account's
// effective console role to a privileged one (*authz.RoleGuard).
type RaiseJudge interface {
	Raises(ctx context.Context, ch authz.RoleChange) (bool, error)
}

// errNoRaiseJudge is the cause logged when no RaiseJudge is wired.
var errNoRaiseJudge = errors.New("accounts: no raise judge")

// Requests decides an account change request (geekdojo/geekdojo-brain#994).
type Requests struct {
	d   RequestsDeps
	log *slog.Logger
}

// NewRequests checks d and returns a Requests. It does no I/O.
func NewRequests(d RequestsDeps) (*Requests, error) {
	if d.Authorizer == nil || d.Runner == nil || d.Held == nil || d.Facts == nil || d.Credentials == nil || d.Clock == nil ||
		d.Acks == nil || d.Log == nil {
		return nil, errors.New("accounts: NewRequests: a collaborator is nil")
	}
	return &Requests{d: d, log: d.Log.With("component", "accounts")}, nil
}

// Request decides in for by, whose request came from the identity session
// sid, in order: the kind must be one this route takes (ErrUnknownRequest);
// the spec is decoded strictly and the value checked (*InvalidRequest);
// keepSid is the request's own session, on one's own account only; the
// kind table's dry run decides (*authz.KindRefusal, or an error wrapping
// authz.ErrCheckFailed); a group or claim definition its own rules refuse is
// *DefinitionRefused, and submits nothing (checkDefinition); a change that
// needs an acknowledgement and does not
// carry its current token answers Confirm and submits nothing (a failed read
// of the facts it needs is an error wrapping ErrIdentityUnavailable);
// turning on "require a second step" with a
// requirement missing answers Setup, and submits nothing; a change that
// needs a fresh sign-in answers Fresh and submits nothing; anything else is
// submitted, its value held beside the job. Request owns in.Value and destroys it unless it is held.
func (rq *Requests) Request(ctx context.Context, by authz.Submitter, sid string, in RequestInput) (Answer, error) {
	held := false
	defer func() {
		if !held {
			in.Value.Destroy()
		}
	}()
	dc, err := rq.decide(ctx, by, sid, in)
	if err != nil {
		return Answer{}, err
	}
	rule, raw, spec := dc.rule, dc.raw, dc.spec
	conf, err := rq.d.Acks.Confirm(ctx, in.Kind, dc.encoded, in.StateToken)
	if err != nil {
		return Answer{}, err
	}
	if conf != nil {
		return Answer{Confirm: conf}, nil
	}
	if in.Kind == KindSetRequireMFA && *raw.On {
		types, err := rq.d.Credentials.Credentials(ctx, *raw.AccountID)
		if err != nil {
			return Answer{}, fmt.Errorf("accounts: read what the account holds: %w", err)
		}
		if s := SetupNeeded(types, rq.d.Clock.Synced(ctx)); !s.Met() {
			return Answer{Setup: &s}, nil
		}
	}
	if rq.needsFresh(ctx, in.Kind, rule, raw, dc.own) {
		return Answer{Fresh: &FreshPayload{Changes: []FreshChange{{Kind: in.Kind, Spec: spec}}}}, nil
	}
	var prepare func(string) error
	if rule.value != valueNone {
		v := in.Value
		prepare = func(jobID string) error {
			rq.d.Held.Put(jobID, v)
			held = true
			return nil
		}
	}
	j, err := rq.d.Runner.SubmitFor(ctx, by, in.Kind, spec, prepare)
	if err != nil {
		return Answer{}, err
	}
	return Answer{Job: j}, nil
}

// decided is one request as decide checked it: its rule, its spec as
// written, as built and as encoded, and whether it names the requester's
// own account.
type decided struct {
	kind    string
	rule    kindRule
	raw     requestSpec
	spec    any
	encoded []byte
	own     bool
}

// decide checks in for by, whose request came from the identity session
// sid: the kind, the spec, the value, keepSid, and the kind table's dry
// run, as Request documents.
func (rq *Requests) decide(ctx context.Context, by authz.Submitter, sid string, in RequestInput) (decided, error) {
	rule, ok := requestKinds[in.Kind]
	if !ok {
		return decided{}, ErrUnknownRequest
	}
	raw, err := decodeRequestSpec(in.Spec, rule)
	if err != nil {
		return decided{}, err
	}
	switch {
	case rule.value == valueNone && in.HasValue:
		return decided{}, invalid("value_unexpected")
	case rule.value != valueNone && !in.HasValue:
		return decided{}, invalid("value_missing")
	case rule.value != valueNone:
		if cause := validValue(rule.value, in.Value); cause != "" {
			return decided{}, invalid(cause)
		}
	}
	own := raw.AccountID != nil && *raw.AccountID == by.CreatedBy()
	keep := ""
	if rule.keep && own {
		keep = sid
	}
	spec := rule.build(raw, keep)
	b, err := json.Marshal(spec)
	if err != nil {
		return decided{}, fmt.Errorf("accounts: encode the spec: %w", err)
	}
	if err := rq.d.Authorizer.Authorize(ctx, in.Kind, b, by); err != nil {
		return decided{}, err
	}
	if err := checkDefinition(ctx, in.Kind, b, rq.d.ClaimApps, rq.d.GroupApps); err != nil {
		return decided{}, err
	}
	if err := checkRole(ctx, in.Kind, b, by, rq.d.Roles, rq.d.RoleHolders); err != nil {
		return decided{}, err
	}
	return decided{kind: in.Kind, rule: rule, raw: raw, spec: spec, encoded: b, own: own}, nil
}

// RequestAll decides a batch of changes for by, as one drawer or GIVE
// ACCESS sends them (geekdojo/geekdojo-brain#1020). Every change must be of
// a kind that takes no value, and not "require a second step"; any other is
// *InvalidRequest batch_kind, and an empty batch batch_empty. Each change is
// decided as Request decides it, and then, before anything is submitted:
// when any change needs an acknowledgement, the batch answers one Confirm,
// its sentences joined and its token stateToken over each change's token in
// order, unless token is that token; when any change needs a fresh
// sign-in, it answers one Fresh holding every change in order; otherwise
// each change is submitted, in order, and Jobs lists them. A submission that
// fails returns its error, and the jobs already submitted stand.
func (rq *Requests) RequestAll(ctx context.Context, by authz.Submitter, sid string, ins []RequestInput, token string) (Answer, error) {
	defer func() {
		for _, in := range ins {
			in.Value.Destroy()
		}
	}()
	if len(ins) == 0 {
		return Answer{}, invalid("batch_empty")
	}
	for _, in := range ins {
		rule, ok := requestKinds[in.Kind]
		if ok && (rule.value != valueNone || in.Kind == KindSetRequireMFA) {
			return Answer{}, invalid("batch_kind")
		}
	}
	dcs := make([]decided, 0, len(ins))
	for _, in := range ins {
		dc, err := rq.decide(ctx, by, sid, in)
		if err != nil {
			return Answer{}, err
		}
		dcs = append(dcs, dc)
	}
	var sentences, tokens []string
	for _, dc := range dcs {
		conf, err := rq.d.Acks.Confirm(ctx, dc.kind, dc.encoded, "")
		if err != nil {
			return Answer{}, err
		}
		if conf != nil {
			sentences, tokens = append(sentences, conf.Sentence), append(tokens, conf.Token)
		}
	}
	if len(tokens) > 0 {
		want := stateToken(tokens...)
		if subtle.ConstantTimeCompare([]byte(token), []byte(want)) != 1 {
			return Answer{Confirm: &Confirmation{Sentence: strings.Join(sentences, " "), Token: want}}, nil
		}
	}
	fresh := false
	for _, dc := range dcs {
		if rq.needsFresh(ctx, dc.kind, dc.rule, dc.raw, dc.own) {
			fresh = true
		}
	}
	if fresh {
		pl := &FreshPayload{}
		for _, dc := range dcs {
			pl.Changes = append(pl.Changes, FreshChange{Kind: dc.kind, Spec: dc.spec})
		}
		return Answer{Fresh: pl}, nil
	}
	var out []*jobs.Job
	for _, dc := range dcs {
		j, err := rq.d.Runner.SubmitFor(ctx, by, dc.kind, dc.spec, nil)
		if err != nil {
			return Answer{}, err
		}
		out = append(out, j)
	}
	return Answer{Jobs: out}, nil
}

// needsFresh reports whether the change needs a fresh sign-in: always for
// the kinds that remove a second step or a credential, when own for a
// change to the requester's own account, and for a grant that raises
// privilege on the facts read now, without the lock, or, on one's own
// account, a network grant the account lacks (geekdojo/geekdojo-brain#1054).
// A read that fails needs one (ERR-CLOSED).
func (rq *Requests) needsFresh(ctx context.Context, kind string, rule kindRule, s requestSpec, own bool) bool {
	switch rule.fresh {
	case freshAlways:
		return true
	case freshNever:
		return false
	case freshOnOwn:
		return own || rq.raises(ctx, kind, rule, s)
	case freshOnOthers:
		return !own
	case freshOnRoleRaise:
		return rq.raises(ctx, kind, rule, s)
	}
	f, err := rq.d.Facts.Facts(ctx, *s.AccountID)
	if err != nil {
		rq.unreadable(ctx, kind, err)
		return true
	}
	ch := authz.RoleChange{Op: rule.op}
	switch {
	case s.Level != nil:
		ch.AppRole = *s.Level
	case s.Grants != nil:
		ch.Network = *s.Grants
	}
	return authz.RaisesPrivilege(f, ch, own)
}

// raises reports whether the change raises any affected account's held
// console roles, on facts read now through Raises. A failed read, or no
// Raises, needs a fresh sign-in. Target is set only when the spec names an
// account: set_group_role names a group and its roles instead.
func (rq *Requests) raises(ctx context.Context, kind string, rule kindRule, s requestSpec) bool {
	err := errNoRaiseJudge
	if rq.d.Raises != nil {
		ch := authz.RoleChange{Op: rule.op}
		if s.AccountID != nil {
			ch.Target = *s.AccountID
		}
		if s.GroupIDs != nil {
			ch.Groups = *s.GroupIDs
		}
		if s.GroupID != nil {
			ch.Group = *s.GroupID
		}
		if s.Roles != nil {
			ch.Roles = authz.RoleSet(*s.Roles)
		}
		if s.RoleID != nil && s.Operations != nil {
			ch.RoleID, ch.Ops = *s.RoleID, roleOperations(*s.Operations)
		}
		var up bool
		if up, err = rq.d.Raises.Raises(ctx, ch); err == nil {
			return up
		}
	}
	rq.unreadable(ctx, kind, err)
	return true
}

// unreadable logs that the facts deciding a fresh sign-in could not be
// read, so one is asked for.
func (rq *Requests) unreadable(ctx context.Context, kind string, err error) {
	rq.log.LogAttrs(ctx, slog.LevelWarn, "An account could not be read to decide on a fresh sign-in, so one is asked for.",
		slog.String("event", "accounts.request.facts_unreadable"), slog.String("kind", tableKind(kind)), slog.String("err_kind", ErrKind(err)))
}

// tableKind is the request table's own key equal to kind, "" for none: the
// kind constant a record names, never the requester's text (CodeQL
// go/log-injection, F-994-15).
func tableKind(kind string) string {
	for k := range requestKinds {
		if k == kind {
			return k
		}
	}
	return ""
}

// decodeRequestSpec decodes raw strictly: a JSON object with no unknown
// field, no field the kind does not take, a non-empty accountId (none for a
// kind naming no account) and every field the kind needs, an id among them
// not empty. keepSid is taken and ignored where the kind keeps a session:
// it is Request's to set.
func decodeRequestSpec(raw json.RawMessage, rule kindRule) (requestSpec, error) {
	if t := bytes.TrimSpace(raw); len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return requestSpec{}, invalid("spec_missing")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s requestSpec
	if err := dec.Decode(&s); err != nil {
		return requestSpec{}, invalid("spec_not_json")
	}
	if dec.More() {
		return requestSpec{}, invalid("spec_not_json")
	}
	for field, there := range s.fields() {
		takes := slices.Contains(rule.fields, field) || slices.Contains(rule.optional, field) || field == "keepSid" && rule.keep
		switch {
		case there && !takes:
			return requestSpec{}, invalid("spec_field")
		case !there && slices.Contains(rule.fields, field):
			return requestSpec{}, invalid("spec_field")
		}
	}
	switch {
	case rule.noAccount && s.AccountID != nil:
		return requestSpec{}, invalid("spec_field")
	case !rule.noAccount && (s.AccountID == nil || *s.AccountID == ""),
		s.CredentialID != nil && *s.CredentialID == "", s.GroupID != nil && *s.GroupID == "":
		return requestSpec{}, invalid("spec_target")
	case s.DeviceID != nil && *s.DeviceID == "", s.RoleID != nil && *s.RoleID == "":
		return requestSpec{}, invalid("spec_target")
	}
	return s, nil
}

// maxText is the longest display name or credential label, in characters.
const maxText = 255

// validValue checks a value against its rule, and returns the fixed cause
// of a refusal or "". An email must parse back exactly as one bare
// address; a display name or a label is 1 to 255 characters of valid UTF-8
// with no control character.
func validValue(rule valueRule, v secret.Value) string {
	b := v.Reveal()
	switch rule {
	case valueEmail:
		a, err := mail.ParseAddress(string(b))
		if err != nil || a.Name != "" || a.Address != string(b) {
			return "value_email"
		}
	case valueText:
		if !validText(b) {
			return "value_text"
		}
	case valueClaims:
		if _, ok := parseClaimValues(b); !ok {
			return "value_claims"
		}
	}
	return ""
}

// validText reports whether b is 1 to 255 characters of valid UTF-8 with
// no control character: a display name, a label or a claim value.
func validText(b []byte) bool {
	n := utf8.RuneCount(b)
	return utf8.Valid(b) && n >= 1 && n <= maxText && !bytes.ContainsFunc(b, unicode.IsControl)
}
