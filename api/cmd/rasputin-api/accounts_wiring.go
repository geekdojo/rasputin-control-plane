package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/markers"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/pwpolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/removednames"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/sessions"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The accounts' wiring (geekdojo/geekdojo-brain#991, Identity 4.9): the
// identity.revoke job, the app-access grant, and the removed-name list the
// home door's registration filter reads, under keycloak only, as
// identity.recover_admin is. Identity 4.10 (#992) adds the administrator's
// password reset: its policy pre-check, its held passwords, its check, its
// fresh-sign-in action and its job. Identity 4.8 (#990) adds the first-run
// claim's first account, the waiting count, the in-use email check, and the
// designated-role grant with its observer, over the one Designations main
// opened before the console sessions. Identity 4.12 (#994) adds every
// account change: the request seam, the fresh-sign-in action of the
// fresh-gated kinds, and their workflows, all under the one accounts lock;
// and the observer as a sink of the sign-in history drain.

// accountsStepTimeout bounds one identity.revoke step: it marks work gone
// far outside normal and decides nothing else.
const accountsStepTimeout = 5 * time.Minute

// removedList is the removed-name list as the door and the alerts read it:
// *removednames.Store, or removednames.Unavailable when it didn't open.
type removedList interface {
	Removed(ctx context.Context, name, email string) (bool, error)
	Record(ctx context.Context, name, email string) error
	Alerts(ctx context.Context, now time.Time) []proto.Alert
}

// accessFacts is the app-access fact: removednames.AccessFacts, or
// removednames.UnavailableFacts.
type accessFacts interface {
	Record(ctx context.Context, sub string) error
	Held(ctx context.Context, sub string) (bool, error)
}

// accountsDeps are wireAccounts' collaborators.
type accountsDeps struct {
	mode    string
	admin   accounts.Admin
	dbPath  string
	mac     removednames.MAC
	console accounts.RevokeConsole
	moved   *auth.Store
	// kinds is the kind table, the reset's dry run; runner submits the
	// reset; listDir holds the password deny list (#992).
	kinds   accounts.ResetAuthorizer
	runner  accountsRunner
	listDir string
	// designations is main's one Designations (#990); markers is the one
	// second-step marker writer (markerWriter).
	designations *accounts.Designations
	markers      *markers.Writer
	// firstAdmins is the first account's row (geekdojo/geekdojo-brain#1167);
	// clock is main's one clock-sync fact, which the require-a-second-step
	// request reads (F-1167-33).
	firstAdmins *auth.FirstAdmins
	clock       auth.ClockFact
	// lock is the one accounts lock, main's, which the marker writer's drain
	// sink holds too (#994).
	lock sync.Locker
	// networkHook builds the revoker's network step over the accounts'
	// Users (geekdojo/geekdojo-brain#1044); nil is NoHook, as before.
	networkHook func(*accounts.Users) (accounts.Hook, error)
	// appsHook is the revoker's apps step and wrapSessions wraps its session
	// ender, both the logout relay's (geekdojo/geekdojo-brain#1029); nil is
	// NoHook and the bare ender, as before. signInApps builds the apps a
	// person signs in to over the accounts' Users, which the consequence
	// sentences and Profile's APPS block read; nil is NoAppSignIns.
	appsHook     accounts.Hook
	wrapSessions func(accounts.RevokeSessions) accounts.RevokeSessions
	signInApps   func(*accounts.Users) (*apps.SignInApps, error)
	// devicesHook is the revoker's devices step (geekdojo/geekdojo-brain#1036);
	// nil is NoHook, as before.
	devicesHook accounts.Hook
	// tiles are the catalog apps whose tiles declare a claim shape
	// (*apps.SSOClients), which a group can be offered
	// (geekdojo/geekdojo-brain#1205).
	tiles shapedApps
	// roles is the current role table, roleLoader the loader that reloads
	// it at a pass end while it is degraded, and roleAlerts raises the
	// console-role put-back alert (geekdojo/geekdojo-brain#1286). The
	// role Jobs swap the table after each write (geekdojo/geekdojo-brain#1289).
	roles      accounts.LoaderRoles
	roleLoader *accounts.RoleLoader
	roleAlerts accounts.ConsoleRoleAlerts
	// outside is the outside apps a group can list
	// (geekdojo/geekdojo-brain#1032); nil lists none.
	outside accounts.GroupAppSource
	log     *slog.Logger
}

// accountsRunner is the job runner as the accounts submit to it
// (*jobs.Runner): a person's job, and the system's designated-role grant.
type accountsRunner interface {
	accounts.Submitter
	accounts.GrantSubmitter
}

// accountsWiring is what wireAccounts built: nothing outside keycloak.
type accountsWiring struct {
	revoker *accounts.Revoker
	// access is the app-access grant, for Identity 4.8's and 4.12's jobs.
	access  *accounts.Access
	removed removedList
	// sessions is #991's session ender, which the reset returns use too.
	sessions sessions.Ender
	// resetter decides an administrator's reset request; resetAction
	// submits it after the fresh sign-in; reset is its job (#992).
	resetter    *accounts.Resetter
	resetAction *accounts.ResetAction
	reset       jobs.Workflow
	// users is the in-use email check the door reads; first names the
	// first-run claim's account; waiting is the count; observer submits the
	// grant, granter is its job (#990).
	users    *accounts.Users
	first    *accounts.FirstAccount
	waiting  *accounts.Waiting
	observer *accounts.Observer
	granter  *accounts.Granter
	// requests decides every account change; freshAction submits a
	// fresh-gated one after the fresh sign-in; changes are their
	// workflows (#994).
	requests    *accounts.Requests
	freshAction *accounts.FreshAction
	changes     *accounts.Changes
	// fresh is the one set of fresh sign-in marks, which the network
	// credentials' jobs take too; network is the revoker's network step
	// (geekdojo/geekdojo-brain#1044).
	fresh   *accounts.Fresh
	network accounts.Hook
	// signInApps is the apps each person signs in to, which GET
	// /api/me/apps answers and the logout relay resolves its targets from
	// (geekdojo/geekdojo-brain#1029); nil when not built.
	signInApps *apps.SignInApps
	// more are fresh-sign-in actions another package owns, which actions
	// adds: the network credentials' (geekdojo/geekdojo-brain#1044).
	more map[string]auth.Action
	// definitions are the groups' and claims' workflows (#994 PR 2), and
	// roles the custom roles' (geekdojo/geekdojo-brain#1289).
	definitions []jobs.Workflow
	roles       []jobs.Workflow
	// roleHolders is the guard's and the requests' reader of a role's
	// holders, and roleJobs the role Jobs' collaborators
	// (geekdojo/geekdojo-brain#1289).
	roleHolders accounts.RoleAccounts
	roleJobs    accounts.RoleJobDeps
	// grantWaiting is the one-action grant of a waiting entry; lock is the
	// one accounts lock and facts the app-access fact, which the move
	// shares (#1004).
	grantWaiting jobs.Workflow
	lock         sync.Locker
	facts        accessFacts
	// checker is the password policy, which the move's bridge checks a
	// first password against too (#1005).
	checker *pwpolicy.Checker
	// repairResets decides a break-glass repair session's reset, and
	// repairReset is its job (#321, C1).
	repairResets *accounts.RepairResets
	repairReset  jobs.Workflow
	// signIn are the first account's give and the require-a-second-step
	// setup the console's sign-in takes (geekdojo/geekdojo-brain#1167).
	signIn signInAccounts
	// acks decides the acknowledgements, directory lists the people, and
	// notifier tells the open Accounts pages of a change, in process
	// (geekdojo/geekdojo-brain#1020).
	acks      *accounts.Acks
	directory *accounts.Directory
	// groups is the groups read, each group's roles and apps (#1197).
	groups   *accounts.GroupsView
	notifier *accounts.Notifier
	// claims is the CLAIMS tab's read and policy the SIGN-IN POLICY tab's
	// rules (geekdojo/geekdojo-brain#1021).
	claims *accounts.ClaimsReader
	policy accounts.SignInPolicy
	// codes derives the codes-running-low warnings
	// (geekdojo/geekdojo-brain#330).
	codes *accounts.CodesWatch
	// groupSink refreshes the open consoles a group change at the identity
	// service affects, and integrity puts a group's roles back to the
	// api's record and locks control while it can't
	// (geekdojo/geekdojo-brain#1195).
	groupSink *accounts.GroupRoleSink
	integrity *accounts.GroupRoleIntegrity
	// appSync gives each member of a group what the apps it lists receive
	// (geekdojo/geekdojo-brain#1196), on the drain as on the group Jobs.
	appSync *accounts.GroupAppSync
	// groupApps is the one record of each group's apps, which an app's
	// delete removes its client's rows from (geekdojo/geekdojo-brain#1205).
	groupApps *accounts.GroupApps
	// roleLoader reloads the role table at a pass end while it is
	// degraded, and consoleRoles keeps the console client's roles equal
	// to it (geekdojo/geekdojo-brain#1286).
	roleLoader   *accounts.RoleLoader
	consoleRoles *accounts.ConsoleRoleIntegrity
	// groupRoles is the group roles' record and designations main's one
	// Designations, which the start sweep prunes and normalises; sweep is
	// the start sweep, gated the account requests behind it and sweepCheck
	// its commit check, all built by withSweep (geekdojo/geekdojo-brain#1287).
	groupRoles   *accounts.GroupRoles
	designations *accounts.Designations
	sweep        *accounts.StartSweep
	gated        apipkg.AccountRequester
	sweepCheck   *accounts.SweepCheck
}

// signInAccounts are the accounts' parts of the console's sign-in
// (geekdojo/geekdojo-brain#1167): the first account's row and its give, the
// require-a-second-step setup (what is missing, the codes action beside it,
// and the turn-on at its end), and the role reader the role-change sink
// refreshes an open console from. All nil outside keycloak.
type signInAccounts struct {
	firstAdmins auth.FirstAdminReader
	firstAdmin  firstAdminGiver
	setup       auth.SetupChecker
	codesSetup  auth.CodesSetup
	requireMFA  auth.RequireMFA
	roles       auth.RoleReader
}

// firstAdminGiver is the first account's give as the sign-in and the move
// take it (*accounts.FirstAdmin).
type firstAdminGiver interface {
	auth.FirstAdminGiver
	GiveLocked(ctx context.Context, sub string) error
}

// complete reports whether every part was built.
func (s signInAccounts) complete() bool {
	return s.firstAdmins != nil && s.firstAdmin != nil && s.setup != nil && s.codesSetup != nil && s.requireMFA != nil && s.roles != nil
}

// wireAccounts builds the accounts under keycloak. A removed-name list that
// doesn't open is one ERROR record, and Unavailable stands in: sign-up
// pauses with its alert, a held-access delete fails before it deletes, and
// the api starts. Any other error is a programming error, fatal to main.
func wireAccounts(ctx context.Context, d accountsDeps) (accountsWiring, error) {
	if d.mode != identityModeKeycloak {
		return accountsWiring{}, nil
	}
	if d.admin == nil || d.mac == nil || d.console == nil || d.moved == nil || d.kinds == nil || d.runner == nil || d.log == nil ||
		d.designations == nil || d.markers == nil || d.lock == nil || d.dbPath == "" || d.listDir == "" ||
		d.firstAdmins == nil || d.clock == nil || d.tiles == nil || d.roles == nil || d.roleLoader == nil || d.roleAlerts == nil {
		return accountsWiring{}, errors.New("accounts: a collaborator is nil under keycloak")
	}
	var removed removedList
	var facts accessFacts
	store, err := removednames.OpenStore(ctx, d.dbPath, d.mac, d.log)
	if err != nil {
		d.log.ErrorContext(ctx, "The removed-name list didn't open, so sign-up is paused.",
			"configfault", false, "component", "accounts", "event", "accounts.removed_names.open_failed", "err", err.Error())
		u := removednames.Unavailable{Err: err}
		removed, facts = u, u.Facts()
	} else {
		removed, facts = store, store.Facts()
	}
	users, err := accounts.NewUsers(accounts.UsersDeps{Admin: d.admin, Realm: identityRealm, ConsoleClient: flows.ConsoleClient})
	if err != nil {
		return accountsWiring{}, err
	}
	roleAccounts, err := accounts.NewRoleAccounts(users)
	if err != nil {
		return accountsWiring{}, err
	}
	// The api's record of each group's roles, which the integrity check
	// puts the identity service back to (geekdojo/geekdojo-brain#1195), in
	// rasputin.db on the designations' one handle. The guard reads a role's
	// holders from it and the designations too (geekdojo/geekdojo-brain#1289).
	groupRoles, err := d.designations.GroupRoles(ctx)
	if err != nil {
		return accountsWiring{}, err
	}
	roleAccounts = roleAccounts.WithRecords(d.designations, groupRoles)
	// The one accounts lock: the guard, the revoker, the grant and the marker
	// writer share it.
	lock := d.lock
	guard, err := authz.NewRoleGuard(roleAccounts, lock, d.roles)
	if err != nil {
		return accountsWiring{}, err
	}
	ender := sessions.Ender{Admin: d.admin}
	// Identity 9.3 replaces the network step (geekdojo/geekdojo-brain#1044).
	var network accounts.Hook = accounts.NoHook{What: "network"}
	if d.networkHook != nil {
		if network, err = d.networkHook(users); err != nil {
			return accountsWiring{}, err
		}
	}
	// Identity 8.2 replaces the devices step (geekdojo/geekdojo-brain#1036).
	var devices accounts.Hook = accounts.NoHook{What: "devices"}
	if d.devicesHook != nil {
		devices = d.devicesHook
	}
	var appsStep accounts.Hook = accounts.NoHook{What: "apps"}
	if d.appsHook != nil {
		appsStep = d.appsHook
	}
	var revokeSessions accounts.RevokeSessions = ender
	if d.wrapSessions != nil {
		revokeSessions = d.wrapSessions(ender)
	}
	rev, err := accounts.NewRevoker(accounts.RevokerDeps{
		Sessions: revokeSessions, Users: users, Guard: guard, Lock: lock, Console: d.console, Moved: d.moved,
		Removed: removed, Facts: facts,
		Devices: devices, Apps: appsStep, Network: network,
		Log: d.log, StepTimeout: accountsStepTimeout,
	})
	if err != nil {
		return accountsWiring{}, err
	}
	access, err := accounts.NewAccess(accounts.AccessDeps{Users: users, Sessions: ender, Facts: facts, Lock: lock})
	if err != nil {
		return accountsWiring{}, err
	}
	checker, err := pwpolicy.New(d.listDir, flows.PasswordPolicy)
	if err != nil {
		return accountsWiring{}, err
	}
	held := accounts.NewHeld()
	reset, err := accounts.ResetPasswordWorkflow(accounts.ResetDeps{Users: users, Held: held, Checker: checker, Revoker: rev,
		Lock: lock, Log: d.log, StepTimeout: accountsStepTimeout})
	if err != nil {
		return accountsWiring{}, err
	}
	resetter, err := accounts.NewResetter(accounts.ResetterDeps{Authorizer: d.kinds, Users: users, Checker: checker, Log: d.log})
	if err != nil {
		return accountsWiring{}, err
	}
	action, err := accounts.NewResetAction(d.runner, held)
	if err != nil {
		return accountsWiring{}, err
	}
	first, err := accounts.NewFirstAccount(users)
	if err != nil {
		return accountsWiring{}, err
	}
	waiting, err := accounts.NewWaiting(users, d.designations)
	if err != nil {
		return accountsWiring{}, err
	}
	granter, err := accounts.NewGranter(accounts.GranterDeps{
		Designations: d.designations, Facts: roleAccounts, Roles: users, Users: users, Access: access, Lock: lock, Log: d.log,
		StepTimeout: accountsStepTimeout, Table: d.roles,
	})
	if err != nil {
		return accountsWiring{}, err
	}
	firstAdmin, err := accounts.NewFirstAdmin(accounts.FirstAdminDeps{Roles: users, Users: users, Access: access, Facts: d.firstAdmins, Lock: lock})
	if err != nil {
		return accountsWiring{}, err
	}
	observer, err := accounts.NewObserver(accounts.ObserverDeps{Designations: d.designations, Facts: roleAccounts, Runner: d.runner, Log: d.log})
	if err != nil {
		return accountsWiring{}, err
	}
	fresh := accounts.NewFresh()
	// The apps each group lists, in rasputin.db on the same handle, the
	// apps a group can list, and the sync of what they receive
	// (geekdojo/geekdojo-brain#1196).
	groupAppRecord, err := d.designations.GroupApps(ctx)
	if err != nil {
		return accountsWiring{}, err
	}
	groupApps := groupAppSource(d.tiles, d.outside)
	appSync, err := accounts.NewGroupAppSync(accounts.GroupAppSyncDeps{Users: users, Record: groupAppRecord, Apps: groupApps,
		Lock: lock, Log: d.log})
	if err != nil {
		return accountsWiring{}, err
	}
	changes, err := accounts.NewChanges(accounts.ChangesDeps{
		Guard: guard, Users: users, Access: access, Markers: d.markers, Designations: d.designations,
		Facts: roleAccounts, Revoker: rev, Removed: removed, Held: held, Fresh: fresh, Lock: lock, Log: d.log,
		Console: d.console, GroupRoles: groupRoles, GroupApps: groupAppRecord, AppSync: appSync,
		StepTimeout: accountsStepTimeout, Roles: d.roles,
	})
	if err != nil {
		return accountsWiring{}, err
	}
	// The apps that keep their own session name themselves in the
	// consequence sentences (geekdojo/geekdojo-brain#1029).
	// Deleting a group reads its members (#1021).
	// Adding an app to a group reads its roles and the record (#1196).
	var appSignIns accounts.AppSignIns = accounts.NoAppSignIns{}
	var signIn *apps.SignInApps
	if d.signInApps != nil {
		if signIn, err = d.signInApps(users); err != nil {
			return accountsWiring{}, err
		}
		appSignIns = apps.ConsequenceApps{Apps: signIn}
	}
	acks, err := accounts.NewAcks(accounts.AcksDeps{Facts: roleAccounts, Apps: appSignIns, Groups: users,
		GroupRoles: users, GroupAppRows: groupAppRecord, Roles: d.roles})
	if err != nil {
		return accountsWiring{}, err
	}
	directory, err := accounts.NewDirectory(accounts.DirectoryDeps{Users: users, Designations: d.designations, Roles: d.roles})
	if err != nil {
		return accountsWiring{}, err
	}
	// The groups read: the directory's groups, which carry their roles, the
	// record and the one source of each app's shape (#1197).
	groupsView, err := accounts.NewGroupsView(accounts.GroupsViewDeps{Groups: directory, Record: groupAppRecord, Apps: groupApps, Roles: d.roles})
	if err != nil {
		return accountsWiring{}, err
	}
	codes, err := accounts.NewCodesWatch(users)
	if err != nil {
		return accountsWiring{}, err
	}
	// No app declares the claim names it reads for its own access yet
	// (Identity 7.4 and 7.8, geekdojo/geekdojo-brain#1025 and #1028), so no
	// app can be chosen to receive a claim (#1021).
	claimApps := accounts.NoClaimApps{}
	requests, err := accounts.NewRequests(accounts.RequestsDeps{Authorizer: d.kinds, Runner: d.runner, Held: held, Facts: roleAccounts,
		Credentials: users, Clock: d.clock, Acks: acks, ClaimApps: claimApps, GroupApps: groupApps, Raises: guard,
		Roles: d.roles, RoleHolders: roleAccounts, Log: d.log})
	if err != nil {
		return accountsWiring{}, err
	}
	freshAction, err := accounts.NewFreshAction(d.runner, fresh)
	if err != nil {
		return accountsWiring{}, err
	}
	mfaSetup, err := accounts.NewMFASetup(users, d.clock)
	if err != nil {
		return accountsWiring{}, err
	}
	codesSetup, err := accounts.NewCodesSetup(users, lock)
	if err != nil {
		return accountsWiring{}, err
	}
	requireMFA, err := accounts.NewRequireMFA(freshAction)
	if err != nil {
		return accountsWiring{}, err
	}
	grantWaiting, err := changes.GrantWaitingWorkflow(d.designations)
	if err != nil {
		return accountsWiring{}, err
	}
	definitions, err := changes.DefinitionWorkflows(users, claimApps, groupApps)
	if err != nil {
		return accountsWiring{}, err
	}
	// The custom roles' Jobs (geekdojo/geekdojo-brain#1289): each write
	// swaps the table it read back, and an edit ends its holders' SAML
	// sessions through the one session ender.
	roleDeps := accounts.RoleJobDeps{Store: d.designations.RoleRecords(), Roles: d.roles, Users: users, SAML: ender}
	roleJobs, err := changes.RoleWorkflows(roleDeps)
	if err != nil {
		return accountsWiring{}, err
	}
	claims, err := accounts.NewClaimsReader(users, claimApps)
	if err != nil {
		return accountsWiring{}, err
	}
	repairResets, err := accounts.NewRepairResets(accounts.RepairResetsDeps{Admins: users, Designations: d.designations, Users: users,
		Checker: checker, Runner: d.runner, Held: held, Log: d.log})
	if err != nil {
		return accountsWiring{}, err
	}
	repairReset, err := changes.RepairResetWorkflow(users, checker)
	if err != nil {
		return accountsWiring{}, err
	}
	groupSink, err := accounts.NewGroupRoleSink(users, d.console, users, d.log)
	if err != nil {
		return accountsWiring{}, err
	}
	integrity, err := accounts.NewGroupRoleIntegrity(accounts.GroupRoleIntegrityDeps{Users: users, Record: groupRoles, Lock: lock,
		Now: time.Now, Log: d.log})
	if err != nil {
		return accountsWiring{}, err
	}
	consoleRoles, err := accounts.NewConsoleRoleIntegrity(accounts.ConsoleRoleIntegrityDeps{Users: users, Roles: d.roles,
		Alerts: d.roleAlerts, Lock: lock, Now: time.Now, Log: d.log})
	if err != nil {
		return accountsWiring{}, err
	}
	return accountsWiring{roleLoader: d.roleLoader, consoleRoles: consoleRoles, revoker: rev, access: access, removed: removed, sessions: ender, signInApps: signIn,
		resetter: resetter, resetAction: action, reset: reset,
		users: users, first: first, waiting: waiting, observer: observer, granter: granter,
		requests: requests, freshAction: freshAction, changes: changes, definitions: definitions, roles: roleJobs, roleHolders: roleAccounts, roleJobs: roleDeps, fresh: fresh, network: network,
		grantWaiting: grantWaiting, lock: lock, facts: facts, checker: checker,
		repairResets: repairResets, repairReset: repairReset,
		acks: acks, directory: directory, groups: groupsView, notifier: accounts.NewNotifier(), claims: claims, policy: accountsPolicy(checker),
		codes: codes, groupSink: groupSink, integrity: integrity, appSync: appSync, groupApps: groupAppRecord,
		groupRoles: groupRoles, designations: d.designations,
		signIn: signInAccounts{firstAdmins: d.firstAdmins, firstAdmin: firstAdmin, setup: mfaSetup, codesSetup: codesSetup,
			requireMFA: requireMFA, roles: users}}, nil
}

// register registers identity.revoke, accounts.reset_password,
// accounts.grant_designated_role, every account change's workflow, the
// definitions' and accounts.repair_reset, under keycloak only.
func (w accountsWiring) register(r interface{ Register(jobs.Workflow) }) {
	if w.revoker != nil {
		r.Register(w.revoker.Workflow())
		r.Register(w.reset)
		r.Register(w.granter.Workflow())
		for _, wf := range w.changes.Workflows() {
			r.Register(wf)
		}
		for _, wf := range w.definitions {
			r.Register(wf)
		}
		for _, wf := range w.roles {
			r.Register(wf)
		}
		r.Register(w.grantWaiting)
		r.Register(w.repairReset)
	}
}

// installRequests gives the api the account changes behind the start
// sweep's gate (geekdojo/geekdojo-brain#1287), under keycloak only. Before
// withSweep built the gate nothing is installed, so the route answers 503
// identity_not_ready rather than pass a request the sweep hasn't cleared.
func (w accountsWiring) installRequests(srv interface{ SetAccountRequests(apipkg.AccountRequester) }) {
	if w.gated != nil {
		srv.SetAccountRequests(w.gated)
	}
}

// withSweep builds the start sweep, the account requests' gate over it and
// its commit check (geekdojo/geekdojo-brain#1287), under keycloak only: it
// runs once identity's readiness fact exists, after wireAccounts. ready is
// that fact and now the clock its duration is measured on.
func (w accountsWiring) withSweep(ready accounts.SweepReadiness, now func() time.Time, log *slog.Logger) (accountsWiring, error) {
	if w.requests == nil {
		return w, nil
	}
	if ready == nil || now == nil || log == nil {
		return w, errors.New("accounts: the start sweep's collaborator is nil under keycloak")
	}
	sweep, err := accounts.NewStartSweep(accounts.StartSweepDeps{Lock: w.lock, ConsoleRoles: w.consoleRoles, Groups: w.integrity,
		Record: w.groupRoles, Users: w.users, Designations: w.designations, Ready: ready, Now: now, Log: log})
	if err != nil {
		return w, err
	}
	check, err := accounts.NewSweepCheck(sweep, log)
	if err != nil {
		return w, err
	}
	w.sweep, w.sweepCheck = sweep, check
	w.gated = accounts.GatedRequests{Next: w.requests, Sweep: sweep}
	return w, nil
}

// drainSinks adds the designation observer to the drain's user sinks
// (F-994-01), the accounts notifier to its user and admin sinks
// (geekdojo/geekdojo-brain#1020), and the group sink and the group-role
// integrity check to its admin and pass sinks (geekdojo/geekdojo-brain#1195),
// and the group-app sync to both after them (geekdojo/geekdojo-brain#1196),
// then the role loader to its pass sinks and the console-role integrity
// check to its admin and pass sinks, the loader first, so a pass that
// recovers the table checks against it (geekdojo/geekdojo-brain#1286),
// under keycloak only. The start sweep goes last in the pass sinks, so it
// runs on the pass the checks before it saw (geekdojo/geekdojo-brain#1287).
func (w accountsWiring) drainSinks(sinks convergeSinks) convergeSinks {
	if w.observer != nil {
		sinks.user = append(append([]events.UserSink(nil), sinks.user...), w.observer, w.notifier)
		sinks.admin = append(append([]events.AdminSink(nil), sinks.admin...), w.notifier, w.groupSink, w.integrity, w.appSync,
			w.consoleRoles)
		sinks.pass = append(append([]events.PassSink(nil), sinks.pass...), w.groupSink, w.integrity, w.appSync,
			w.roleLoader, w.consoleRoles)
		if w.sweep != nil {
			sinks.pass = append(sinks.pass, w.sweep)
		}
	}
	return sinks
}

// groupAppSource is the apps a group can list (geekdojo/geekdojo-brain#1196):
// Rasputin's console, which takes a role Rasputin computes (rasputin_roles),
// so choosing it answers why it can't be chosen; the catalog apps, by the
// claim shape their tiles declare (tiles, geekdojo/geekdojo-brain#1205); and
// the outside apps, by their shape (outside, geekdojo/geekdojo-brain#1032),
// none when nil.
func groupAppSource(tiles shapedApps, outside accounts.GroupAppSource) accounts.GroupAppSource {
	if outside == nil {
		outside = accounts.StaticGroupApps{}
	}
	return accounts.GroupAppSources{
		accounts.StaticGroupApps{{ClientID: flows.ConsoleClient, Name: "Rasputin", Shape: accounts.ShapeRole}},
		catalogGroupApps{tiles: tiles},
		outside,
	}
}

// groupRoleGate is the group-role integrity check's control gate, nil
// outside keycloak (geekdojo/geekdojo-brain#1195).
func (w accountsWiring) groupRoleGate() auth.ControlGate {
	if w.integrity == nil {
		return nil
	}
	return w.integrity.ControlGate
}

// accountsPage is what the Accounts page's routes take from the accounts
// (geekdojo/geekdojo-brain#1020).
type accountsPage interface {
	SetResetAcks(a apipkg.AccountAcker)
	SetAccountsDirectory(d apipkg.AccountsDirectory, g apipkg.AccountGroups)
	SetAccountsNotifier(n apipkg.AccountsNotifier)
	SetAccountsDefinitions(d apipkg.AccountsDefsDeps)
}

// installAccountsPage gives the api the reset's acknowledgement, the people
// list, the groups read (each group's roles, the directory's, #1195, and
// its apps, #1197), the notifier,
// and the definitions' reads (#1021), under keycloak only; until then their
// routes answer 503 identity_not_ready.
func (w accountsWiring) installAccountsPage(srv accountsPage) {
	if w.directory != nil {
		srv.SetResetAcks(w.acks)
		srv.SetAccountsDirectory(w.directory, w.groups)
		srv.SetAccountsNotifier(w.notifier)
		srv.SetAccountsDefinitions(apipkg.AccountsDefsDeps{Claims: w.claims, Policy: w.policy})
	}
}

// doorWaiting, doorEmails and apiWaiting are the count and the in-use email
// check as the door and the api read them; nil outside keycloak, so the
// door builds none and the waiting route answers unwired.
func (w accountsWiring) doorWaiting() policy.Waiting {
	if w.waiting == nil {
		return nil
	}
	return w.waiting
}

func (w accountsWiring) doorEmails() policy.Emails {
	if w.users == nil {
		return nil
	}
	return w.users
}

// installWaiting gives the api the count, under keycloak only.
func (w accountsWiring) installWaiting(srv interface{ SetWaiting(apipkg.WaitingCounter) }) {
	if w.waiting != nil {
		srv.SetWaiting(w.waiting)
	}
}

// actions are the fresh-sign-in actions the accounts own, by kind: the
// reset's and every fresh-gated account change's; none outside keycloak.
func (w accountsWiring) actions() map[string]auth.Action {
	if w.resetAction == nil {
		return nil
	}
	out := map[string]auth.Action{accounts.ResetKind: w.resetAction}
	for _, k := range accounts.FreshKinds {
		out[k] = w.freshAction
	}
	for k, a := range w.more {
		out[k] = a
	}
	return out
}

// alerts are the removed-name list's warning, the codes-running-low
// warnings (geekdojo/geekdojo-brain#330) and the group-role integrity
// alert (#1195); none outside keycloak. Each source
// is read on its own, so one that is absent hides nothing of the other.
func (w accountsWiring) alerts(ctx context.Context, now time.Time) []proto.Alert {
	var out []proto.Alert
	if w.removed != nil {
		out = append(out, w.removed.Alerts(ctx, now)...)
	}
	if w.codes != nil {
		out = append(out, w.codes.Alerts(ctx, now)...)
	}
	if w.integrity != nil {
		out = append(out, w.integrity.Alerts(ctx, now)...)
	}
	return out
}

// claimer and observer are the first account and the designation observer
// as the console's sign-in takes them; nil outside keycloak, where no
// sign-in is built.
func (w accountsWiring) claimer() auth.Claimer {
	if w.first == nil {
		return nil
	}
	return w.first
}

func (w accountsWiring) signInObserver() auth.Observer {
	if w.observer == nil {
		return nil
	}
	return w.observer
}
