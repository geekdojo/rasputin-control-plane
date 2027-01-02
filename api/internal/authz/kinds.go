package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// The Job kind table (geekdojo/geekdojo-brain#1001; accounts-and-sign-in.md
// Appendix E): who may submit each kind, decided at jobs.Submit before a job
// id, a prepare call, a row or a step exists.

// submitterKind is who a Submitter is. The zero value is nobody.
type submitterKind int

const (
	kindNone submitterKind = iota
	kindSystem
	kindPerson
	kindRepair
	kindBridge
)

// Submitter is who asks for a job: the system, a signed-in person, a
// break-glass repair session or a bridge grant. Its fields are unexported, so
// only its constructors make one. The zero Submitter holds nothing, is not
// the system, and every rule refuses it.
type Submitter struct {
	kind      submitterKind
	caps      Set
	account   string
	createdBy string
}

// SystemSubmitter is the system starting a job, under the subsystem's name.
// Only package jobs calls it, from its system path (specargs_test.go pins
// this).
func SystemSubmitter(name string) Submitter {
	return Submitter{kind: kindSystem, createdBy: name}
}

// Person is a signed-in person. Their operations come from For, the one
// function that maps a principal to its operations, and the job records their account id. An empty Sub is
// the zero Submitter. Only package auth calls it (Principal.Submitter).
func Person(s Subject) Submitter {
	if s.Sub == "" {
		return Submitter{}
	}
	return Submitter{kind: kindPerson, caps: For(s), account: s.Sub, createdBy: s.Sub}
}

// RepairSession is a break-glass repair session (geekdojo/geekdojo-brain#321):
// it holds the repair operation only. Only package breakglass constructs it
// (breakglass.Session.Submitter; specargs_test.go pins this).
func RepairSession() Submitter {
	return Submitter{kind: kindRepair, caps: repairSet, createdBy: "break-glass"}
}

// BridgeGrant is a live bridge grant for accountID (Identity 5.2): it holds
// the self task only, and passes only the bridge rule for its own account. Only
// package auth's bridge constructs it. An empty accountID is the zero Submitter.
func BridgeGrant(accountID string) Submitter {
	if accountID == "" {
		return Submitter{}
	}
	return Submitter{kind: kindBridge, caps: selfSet, account: accountID, createdBy: accountID}
}

// CreatedBy is what the job records as its submitter: the subsystem's name,
// the account id, or "break-glass".
func (s Submitter) CreatedBy() string { return s.createdBy }

// IsSystem reports whether s is the system.
func (s Submitter) IsSystem() bool { return s.kind == kindSystem }

// Capabilities is the operations s holds, for a router deciding a route's
// floor for a submitter that is not a person (a repair session's routes,
// geekdojo/geekdojo-brain#321). The zero Submitter holds nothing.
func (s Submitter) Capabilities() Set { return s.caps }

// KindRefusal is a submission the kind table refuses: a stable code and the
// sentence the person reads.
type KindRefusal struct {
	Code     string
	Sentence string
}

// Error names the code only. The sentence is for the response.
func (r *KindRefusal) Error() string { return "authz: job refused: " + r.Code }

// The refusal codes. The api answers each as "job_" + code.
const (
	CodeUnknownKind    = "unknown_kind"
	CodeSystemOnly     = "system_only"
	CodeNotSubmittable = "not_submittable"
	CodeNotPermitted   = "not_permitted"
	CodeNotYourAccount = "not_your_account"
	CodeOwnAccount     = "own_account"
	CodeNoTarget       = "no_target"
	CodeNoApp          = "no_app"
	CodeUnknownTier    = "unknown_tier"
)

// sentences is each code's own sentence (ERR-MESSAGE).
var sentences = map[string]string{
	CodeUnknownKind:    "This kind of job isn't recognised.",
	CodeSystemOnly:     "This job runs only when the system starts it.",
	CodeNotSubmittable: "This job is recorded from what the operating system reports, so it can't be submitted.",
	CodeNotPermitted:   "You don't have permission to run this job.",
	CodeNotYourAccount: "You can only do this for your own account.",
	CodeOwnAccount:     "This can't be done to your own account.",
	CodeNoTarget:       "This job doesn't say which account or app it acts on.",
	CodeNoApp:          "That app doesn't exist.",
	CodeUnknownTier:    "This app's privilege tier isn't one this control plane recognises, so the job wasn't started.",
}

func refuseKind(code string) *KindRefusal { return &KindRefusal{Code: code, Sentence: sentences[code]} }

// ErrNoApp is what AppReader.AppFacts returns for an app that does not exist.
var ErrNoApp = errors.New("authz: no such app")

// ErrCheckFailed wraps a read the policy needed and could not make. The job
// is refused (ERR-CLOSED); the caller logs the cause.
var ErrCheckFailed = errors.New("authz: the job could not be checked")

// AppFacts are what the app rule reads about the app a job acts on: whether
// its compose is custom, and every privilege tier the job would run it at.
type AppFacts struct {
	Custom bool
	Tiers  []string
}

// AppReader reads an app's facts for kind, or ErrNoApp.
type AppReader interface {
	AppFacts(ctx context.Context, kind, appID string) (AppFacts, error)
}

// shape is one rule of the kind table.
type shape int

const (
	shapeNone shape = iota
	sysOnly
	control
	self
	selfOrOthers
	others
	othersOrOwn
	appTier
	repairOnly
	repairOr
	bridge
	never
)

// rule is one kind's entry: its shape and, for a shape a person may submit,
// the kind's own operation (capabilities.md §1.4). op is 0 for sysOnly,
// never, repairOnly and bridge, which their shape alone decides, and for a
// person kind the operation table does not name, which is then refused to
// every person (ERR-CLOSED; TC-1285-04 fails the build on one).
type rule struct {
	shape shape
	op    Operation
}

// personShape reports whether a person may submit a kind of shape sh, so
// the kind is an operation.
func personShape(sh shape) bool {
	switch sh {
	case control, self, selfOrOthers, others, othersOrOwn, appTier, repairOr:
		return true
	}
	return false
}

// The targets the account and app rules read from a spec.
const (
	accountTarget = "accountId"
	appTarget     = "appId"
)

// The operations the shapes read besides a kind's own: repair for the repair
// shapes, me.edit for a selfOrOthers kind on one's own account, and apps.host
// beside an app kind's operation (capabilities.md §1.4, §1.6).
var (
	opRepair   = OperationNamed("repair")
	opMeEdit   = OperationNamed("me.edit")
	opAppsHost = OperationNamed("apps.host")
)

// kindTable is every kind a runner may be asked for. A kind not here is
// refused to everyone, the system included.
var kindTable = func() map[string]rule {
	t := map[string]rule{}
	add := func(sh shape, kinds ...string) {
		for _, k := range kinds {
			if _, dup := t[k]; dup {
				panic("authz: kind " + k + " is in the table twice")
			}
			r := rule{shape: sh}
			if personShape(sh) {
				r.op = OperationNamed(k)
			}
			t[k] = r
		}
	}
	// Appendix E: accounts.
	add(others,
		"accounts.grant_access", "accounts.revoke_access",
		"accounts.set_claims", "accounts.set_email", "accounts.confirm_email",
		"accounts.disable", "accounts.enable", "accounts.delete", "accounts.decline", "accounts.unlock",
		"accounts.reset_password", "accounts.remove_second_steps", "accounts.clear_network_password",
		"accounts.grant_waiting")
	// An administrator may also set their own groups; the job's step then
	// asks for the fresh sign-in mark (Bryce, 2026-12-16;
	// geekdojo/geekdojo-brain#1021).
	add(othersOrOwn, "accounts.set_groups")
	// An administrator may lower their own role; the guard refuses the
	// change that would leave no administrator (Bryce, 2026-12-20;
	// geekdojo/geekdojo-brain#1194).
	add(othersOrOwn, "accounts.set_roles")
	// An administrator may change their own network access; giving
	// themselves a grant they lack needs a fresh sign-in, removing one needs
	// none, and its network_change steps end their sessions, the console's
	// included (Bryce, 2026-12-24; geekdojo/geekdojo-brain#1054).
	add(othersOrOwn, "accounts.set_network")
	add(selfOrOthers,
		"accounts.sign_out", "accounts.set_display_name", "accounts.revoke_device_certificate", "accounts.remove_mesh_device")
	add(self,
		"accounts.remove_credential", "accounts.rename_credential", "accounts.set_network_password",
		"accounts.issue_device_certificate", "accounts.set_require_mfa")
	add(control, "accounts.define_group", "accounts.delete_group", "accounts.define_claim", "accounts.delete_claim",
		"accounts.set_group_role", "accounts.set_group_apps")
	// The custom roles' kinds (geekdojo/geekdojo-brain#1289): each needs its
	// own operation, which only Administrator and a custom role given it hold.
	add(control, "accounts.define_role", "accounts.edit_role", "accounts.delete_role")
	add(sysOnly, "accounts.grant_designated_role")
	add(bridge, "accounts.set_first_password")
	add(repairOnly, "accounts.repair_reset")
	// Appendix E: identity.
	add(sysOnly,
		"identity.revoke", "identity.arm", "identity.migrate", "identity.reference_check",
		"identity.recover", "identity.recover_admin", "identity.move")
	add(control, "identity.converge")
	add(repairOr, "identity.restart")
	add(repairOnly, "identity.restore_data")
	add(control, "identity.clients.add", "identity.clients.edit", "identity.clients.remove", "identity.rotate_signing_key",
		"identity.acknowledge_reimport")
	add(never, "os.identity_db_init", "os.identity_rollback", "identity.service_exit")
	add(appTier, "app.sso_reopen_window")
	// The logout relay (geekdojo/geekdojo-brain#1029) is a System workflow
	// the api submits for a verified logout token: no person starts it.
	add(sysOnly, "app.backchannel_logout")
	add(control,
		"radius.enable", "radius.disable", "radius.device_add", "radius.device_edit", "radius.device_remove",
		"radius.set_password_wifi", "radius.set_wifi_names")
	add(sysOnly, "radius.converge", "radius.disconnect", "firewall.radius_forward")
	// Every kind registered today.
	add(control, "diag.ping", "node.reboot", "console.root_push")
	add(control, "bmc.power", "bmc.configure")
	add(control, "firewall.apply", "firewall.reconcile", "firewall.set_active", "firewall.dns_forward")
	add(control, "mesh.apply", "mesh.reconcile", "mesh.enroll_node")
	add(control, "system.update", "node.update")
	add(control, "obs.enable", "obs.disable", "backup.run", "backup.target.claim", "secretstore.seal_rotate")
	add(appTier,
		"app.deploy", "app.edit", "app.upgrade", "app.revert", "app.stop", "app.delete", "backup.restore_app")
	add(sysOnly,
		"apps.reconcile", "apps.leaf_rotate", "trust.converge", "mesh.leaf_sweep", "storage.reconcile",
		"secretstore.audit_rotate", "secretstore.recover", "secretstore.migrate", "secretstore.cert_alias_tune",
		"store.reference_check", "updates.security_check",
		"obs.collectors.reconcile", "obs.collectors.deploy_node", "obs.collectors.teardown_node")
	// The app sign-in clients' sweep, submitted by its trigger on facts
	// (geekdojo/geekdojo-brain#1027).
	add(sysOnly, "apps.sso_converge")
	// The private network's sign-in converge, submitted by its trigger on
	// facts (geekdojo/geekdojo-brain#1035).
	add(sysOnly, "mesh.signin_converge")
	// The SSH guard's cluster roster delivery, submitted by its inventory
	// trigger and the scheduler's refresh (geekdojo/geekdojo-brain#1299).
	add(sysOnly, "roster.converge")
	// The app drawer's sign-in switch, under the app's tier like the other
	// app sagas (geekdojo/geekdojo-brain#1027).
	add(appTier, "app.sso")
	// The runner pool's owner settings, and the start job the relay's pool
	// handler submits (geekdojo/geekdojo-brain#1228).
	add(control, "runner_pool.set_members", "runner_pool.set_network", "runner_pool.set_limit")
	add(sysOnly, "runner_pool.start")
	// The runner pool's cleanup jobs: release and retire, submitted by the
	// ledger's cleanup and by StopJobs (geekdojo/geekdojo-brain#1229).
	add(sysOnly, "runner_pool.release", "runner_pool.retire")
	// The OS outcome kinds: recorded from what the OS reports.
	add(never, "os.seal_key", "os.store_init", "os.store_provision", "os.store_rollback", "os.store_migrate")
	return t
}()

// Known reports whether kind is in the table.
func Known(kind string) bool {
	_, ok := kindTable[kind]
	return ok
}

// KindOperation is the operation a person submitting kind needs: the kind's
// own (capabilities.md §1.3), and 0 for a kind of the sysOnly, never,
// repairOnly or bridge shape, which no role carries, and for an unknown kind.
func KindOperation(kind string) Operation { return kindTable[kind].op }

// SystemOnly reports whether only the system may submit kind: a kind every
// non-system submitter is refused.
func SystemOnly(kind string) bool {
	r, ok := kindTable[kind]
	return ok && r.shape == sysOnly
}

// KindPolicy decides job submissions by kind.
type KindPolicy struct {
	apps AppReader
}

// NewKindPolicy returns the policy reading apps through apps. It refuses nil.
func NewKindPolicy(apps AppReader) (*KindPolicy, error) {
	if apps == nil {
		return nil, errors.New("authz: NewKindPolicy: apps is nil")
	}
	return &KindPolicy{apps: apps}, nil
}

// Authorize decides whether by may submit a job of kind with spec, the bytes
// the job will record. It returns nil, a *KindRefusal, or an error wrapping
// ErrCheckFailed when a read the decision needs fails. It never logs.
func (p *KindPolicy) Authorize(ctx context.Context, kind string, spec []byte, by Submitter) error {
	r, ok := kindTable[kind]
	if !ok {
		return refuseKind(CodeUnknownKind)
	}
	if r.shape == never {
		return refuseKind(CodeNotSubmittable)
	}
	if by.kind == kindNone {
		return refuseKind(CodeNotPermitted)
	}
	switch r.shape {
	case sysOnly:
		return allowIf(by.IsSystem(), CodeSystemOnly)
	case control:
		return allowIf(by.IsSystem() || by.caps.HasOp(r.op), CodeNotPermitted)
	case repairOnly:
		return allowIf(by.caps.HasOp(opRepair), CodeNotPermitted)
	case repairOr:
		return allowIf(by.IsSystem() || by.caps.HasOp(opRepair) || by.caps.HasOp(r.op), CodeNotPermitted)
	case self:
		return p.selfRule(spec, by, r.op)
	case selfOrOthers:
		if by.IsSystem() {
			return nil
		}
		target, ok := SpecTarget(spec, accountTarget)
		if !ok {
			return refuseKind(CodeNoTarget)
		}
		if target == by.account {
			// One's own account: the self operation every account holds
			// (capabilities.md §1.4), never the kind's.
			return selfOn(target, by, opMeEdit)
		}
		return allowIf(by.caps.HasOp(r.op), CodeNotPermitted)
	case others:
		if by.IsSystem() {
			return nil
		}
		target, ok := SpecTarget(spec, accountTarget)
		if !ok {
			return refuseKind(CodeNoTarget)
		}
		if target == by.account {
			return refuseKind(CodeOwnAccount)
		}
		return allowIf(by.caps.HasOp(r.op), CodeNotPermitted)
	case othersOrOwn:
		if by.IsSystem() {
			return nil
		}
		if _, ok := SpecTarget(spec, accountTarget); !ok {
			return refuseKind(CodeNoTarget)
		}
		return allowIf(by.caps.HasOp(r.op), CodeNotPermitted)
	case bridge:
		if by.kind != kindBridge {
			return refuseKind(CodeNotPermitted)
		}
		target, ok := SpecTarget(spec, accountTarget)
		if !ok {
			return refuseKind(CodeNoTarget)
		}
		return allowIf(target == by.account, CodeNotYourAccount)
	case appTier:
		return p.appRule(ctx, kind, spec, by, r.op)
	}
	// A shape this switch does not know is refused (ERR-CLOSED).
	return refuseKind(CodeNotPermitted)
}

// selfRule is the self shape: the kind's operation, which every account
// holds, on the submitter's own account, and never a bridge grant.
func (p *KindPolicy) selfRule(spec []byte, by Submitter, op Operation) error {
	target, ok := SpecTarget(spec, accountTarget)
	if !ok {
		return refuseKind(CodeNoTarget)
	}
	return selfOn(target, by, op)
}

// selfOn decides the self shape for target under op.
func selfOn(target string, by Submitter, op Operation) error {
	if by.kind == kindBridge || !by.caps.HasOp(op) {
		return refuseKind(CodeNotPermitted)
	}
	return allowIf(by.account != "" && target == by.account, CodeNotYourAccount)
}

// appRule is the app shape: the system, or the kind's operation op, and
// apps.host beside it when the app's compose and tiers need it (§1.6).
func (p *KindPolicy) appRule(ctx context.Context, kind string, spec []byte, by Submitter, op Operation) error {
	if by.IsSystem() {
		return nil
	}
	target, ok := SpecTarget(spec, appTarget)
	if !ok {
		return refuseKind(CodeNoTarget)
	}
	facts, err := p.apps.AppFacts(ctx, kind, target)
	switch {
	case errors.Is(err, ErrNoApp):
		return refuseKind(CodeNoApp)
	case err != nil:
		return fmt.Errorf("%w: read the app for %s: %w", ErrCheckFailed, kind, err)
	}
	host, refusal := appNeed(facts)
	if refusal != nil {
		return refusal
	}
	return allowIf(by.caps.HasOp(op) && (!host || by.caps.HasOp(opAppsHost)), CodeNotPermitted)
}

// appNeed reports whether an app job needs apps.host beside its kind's
// operation (E23): for a custom compose, or when any tier the job runs the
// app at ranks at or above host-trusting. The empty tier is routine, as an
// install from before tiers were recorded carries it. A tier tileschema does
// not know is refused with unknown_tier.
func appNeed(f AppFacts) (host bool, refusal *KindRefusal) {
	host = f.Custom
	for _, t := range f.Tiers {
		eff := tileschema.Privilege{Tier: t}.EffectiveTier()
		if !tileschema.KnownTier(eff) {
			return false, refuseKind(CodeUnknownTier)
		}
		if tileschema.TierRank[eff] >= tileschema.TierRank[tileschema.TierHostTrusting] {
			host = true
		}
	}
	return host, nil
}

func allowIf(ok bool, code string) error {
	if ok {
		return nil
	}
	return refuseKind(code)
}

// SpecTarget reads the target name from spec the way a workflow's tagged
// struct decode reads it. spec must be a JSON object. Every top-level key
// that strings.EqualFold matches name is counted, a superset of
// encoding/json's case-insensitive field match; anything but exactly one such
// key, holding a non-empty JSON string, is no target. So a case-folded or
// exact duplicate, which a decode would resolve to one of the values, is
// refused rather than decided on a value the job may not act on.
func SpecTarget(spec []byte, name string) (string, bool) {
	dec := json.NewDecoder(bytes.NewReader(spec))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return "", false
	}
	var value string
	found := 0
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return "", false
		}
		key, ok := kt.(string)
		if !ok {
			return "", false
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return "", false
		}
		if !strings.EqualFold(key, name) {
			continue
		}
		found++
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return "", false
		}
		value = s
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return "", false
	}
	if found != 1 || value == "" {
		return "", false
	}
	return value, true
}
