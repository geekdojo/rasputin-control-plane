package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/credmac"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/markers"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/removednames"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

type refusingAdmin struct{}

func (refusingAdmin) Admin(context.Context, string, string, any, any) (idclient.Response, error) {
	return idclient.Response{}, idclient.ErrDisabled
}

type nullConsole struct{}

func (nullConsole) EndBySub(context.Context, string) (int64, error)                { return 0, nil }
func (nullConsole) EndBySubExcept(context.Context, string, string) (int64, error)  { return 0, nil }
func (nullConsole) SetRolesBySub(context.Context, string, []string) (int64, error) { return 0, nil }

type registered struct{ kinds map[string]jobs.Workflow }

func (r *registered) Register(w jobs.Workflow) { r.kinds[w.Kind] = w }

func accountsFixture(t *testing.T, dbPath string) (accountsDeps, *logkittest.Recorder) {
	t.Helper()
	mac, err := credmac.New(secret.New([]byte("0123456789abcdef0123456789abcdef")))
	if err != nil {
		t.Fatal(err)
	}
	store, err := auth.OpenStore(t.Context(), filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	firstAdmins, err := auth.NewFirstAdmins(store, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	log, rec := logkittest.New()
	kinds, err := authz.NewKindPolicy(noAppFacts{})
	if err != nil {
		t.Fatal(err)
	}
	designations, err := accounts.OpenDesignations(t.Context(), filepath.Join(t.TempDir(), "rasputin.db"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = designations.Close() })
	lock := &sync.Mutex{}
	mw, err := markers.New(markers.Deps{Admin: refusingAdmin{}, Realm: identityRealm,
		DoorOf: func(string) (flows.Door, bool) { return "", false }, Lock: lock, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	// The role table and its loader (geekdojo/geekdojo-brain#1286).
	roles, err := authz.NewRoles(authz.NewRoleTable(nil))
	if err != nil {
		t.Fatal(err)
	}
	loader, err := accounts.NewRoleLoader(accounts.RoleLoaderDeps{Records: designations.RoleRecords(), Roles: roles, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return accountsDeps{mode: identityModeKeycloak, admin: refusingAdmin{}, dbPath: dbPath, mac: mac,
		console: nullConsole{}, moved: store, kinds: kinds, runner: refusingRunner{}, listDir: t.TempDir(),
		designations: designations, markers: mw, firstAdmins: firstAdmins, clock: syncedClock{}, lock: lock,
		tiles: fakeShapedApps{}, roles: roles, roleLoader: loader, roleAlerts: roleAlertsVia(&atomic.Pointer[roleAlertFunc]{}),
		log: log}, rec
}

// waitingSink counts SetWaiting calls.
type waitingSink struct{ n int }

func (s *waitingSink) SetWaiting(apipkg.WaitingCounter) { s.n++ }

// store is a fresh auth store.
func store(t *testing.T) *auth.Store {
	t.Helper()
	st, err := auth.OpenStore(t.Context(), filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

type noAppFacts struct{}

func (noAppFacts) AppFacts(context.Context, string, string) (authz.AppFacts, error) {
	return authz.AppFacts{}, authz.ErrNoApp
}

// refusingRunner is a runner no case here submits to.
type refusingRunner struct{}

func (refusingRunner) SubmitFor(context.Context, authz.Submitter, string, any, func(string) error) (*jobs.Job, error) {
	return nil, errors.New("not here")
}

func (refusingRunner) Submit(context.Context, string, any, string) (*jobs.Job, error) {
	return nil, errors.New("not here")
}

// Outside keycloak nothing is built, nothing registers and no alert rises;
// under keycloak identity.revoke registers as a System kind, and the list
// opens with no record and no alert.
func TestWireAccounts_ByMode(t *testing.T) {
	d, rec := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	for _, mode := range []string{identityModeOff, identityModeMock} {
		d.mode = mode
		w, err := wireAccounts(t.Context(), d)
		r := &registered{kinds: map[string]jobs.Workflow{}}
		w.register(r)
		if err != nil || len(r.kinds) != 0 || w.alerts(t.Context(), time.Now()) != nil {
			t.Errorf("mode %s: %v, %v", mode, err, r.kinds)
		}
	}
	d.mode = identityModeKeycloak
	w, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	r := &registered{kinds: map[string]jobs.Workflow{}}
	w.register(r)
	if wf, ok := r.kinds[accounts.Kind]; !ok || !wf.System {
		t.Errorf("identity.revoke registered %v, System %v", ok, wf.System)
	}
	// #992: the reset registers, its action is the fresh sign-in's, and
	// its check and #991's ender are there for the server and the returns.
	if wf, ok := r.kinds[accounts.ResetKind]; !ok || wf.Steps[0].Name != accounts.StepSetTemporary || wf.OnTerminal == nil {
		t.Errorf("accounts.reset_password registered %v", ok)
	}
	if w.actions()[accounts.ResetKind] == nil || w.resetter == nil || w.sessions.Admin == nil {
		t.Error("the reset's action, check or the session ender is missing")
	}
	if w.access == nil {
		t.Error("no access grant")
	}
	// TC-321-52: the break-glass repair reset registers as a person's kind
	// with the terminal hook, and its decider is built.
	if wf, ok := r.kinds[accounts.RepairResetKind]; !ok || wf.System || wf.OnTerminal == nil ||
		wf.Steps[0].Name != accounts.StepClearSecondSteps || wf.Steps[1].Name != accounts.StepSetTemporary || w.repairResets == nil {
		t.Errorf("accounts.repair_reset registered %v", ok)
	}
	// #994: the accounts are under main's one lock, the marker writer's.
	if w.lock != d.lock {
		t.Error("the accounts lock is not the one main handed over")
	}
	// TC-990-28: the designated-role grant registers as a System kind, and
	// the claim's first account, the count, the email check and the
	// observer are there for the sign-in, the door and the server.
	if wf, ok := r.kinds[accounts.GrantKind]; !ok || !wf.System || len(wf.Steps) != 3 {
		t.Errorf("accounts.grant_designated_role registered %v", ok)
	}
	if w.claimer() == nil || w.signInObserver() == nil || w.doorWaiting() == nil || w.doorEmails() == nil {
		t.Error("the first account, the observer, the count or the email check is missing")
	}
	if a := w.alerts(t.Context(), time.Now()); len(a) != 0 {
		t.Errorf("alerts %+v", a)
	}
	if len(rec.Records()) != 0 {
		t.Errorf("records:\n%s", rec.Text())
	}
	d.moved = nil
	if _, err := wireAccounts(t.Context(), d); err == nil {
		t.Error("a nil collaborator was accepted")
	}
	d.moved = store(t)
	lock := d.lock
	d.lock = nil
	if _, err := wireAccounts(t.Context(), d); err == nil {
		t.Error("no accounts lock was accepted under keycloak")
	}
	d.lock = lock
	designations := d.designations
	d.designations = nil
	if _, err := wireAccounts(t.Context(), d); err == nil {
		t.Error("no designations was accepted under keycloak")
	}
	// TC-1205-21: no catalog lister under keycloak is refused; outside
	// keycloak a nil one is accepted.
	d.designations = designations
	d.tiles = nil
	if _, err := wireAccounts(t.Context(), d); err == nil || !strings.Contains(err.Error(), "a collaborator is nil under keycloak") {
		t.Errorf("TC-1205-21: no tiles under keycloak: %v, want the nil-collaborator error", err)
	}
	d.tiles = fakeShapedApps{}
	for _, mode := range []string{identityModeOff, identityModeMock} {
		if _, err := wireAccounts(t.Context(), accountsDeps{mode: mode}); err != nil {
			t.Errorf("TC-1205-21: a nil tiles in mode %s: %v", mode, err)
		}
	}
	off, _ := wireAccounts(t.Context(), accountsDeps{mode: identityModeOff})
	if off.actions() != nil {
		t.Error("actions outside keycloak")
	}
	if off.claimer() != nil || off.signInObserver() != nil || off.doorWaiting() != nil || off.doorEmails() != nil {
		t.Error("the #990 collaborators exist outside keycloak")
	}
	srv := &waitingSink{}
	off.installWaiting(srv)
	w.installWaiting(srv)
	if srv.n != 1 {
		t.Errorf("SetWaiting called %d times, want once (keycloak only)", srv.n)
	}
}

// A list that doesn't open is one ERROR record with configfault=false and
// component=accounts; Unavailable stands in, so the api starts, sign-up
// pauses and the warning rises.
func TestWireAccounts_ListThatDoesNotOpen(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d, rec := accountsFixture(t, filepath.Join(notADir, "rasputin.db"))
	w, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	errs := rec.Matching(slog.LevelError, "")
	if len(errs) != 1 {
		t.Fatalf("records:\n%s", rec.Text())
	}
	for k, want := range map[string]string{"configfault": "false", "component": "accounts"} {
		if v, _ := logkittest.Attr(errs[0], k); v != want {
			t.Errorf("%s = %q", k, v)
		}
	}
	if _, ok := w.removed.(removednames.Unavailable); !ok {
		t.Errorf("removed is %T, want Unavailable", w.removed)
	}
	if a := w.alerts(t.Context(), time.Now()); len(a) != 1 || a[0].ID != removednames.AlertID {
		t.Errorf("alerts %+v", a)
	}
	if w.revoker == nil {
		t.Error("no revoker")
	}
}

// codesAdmin is an identity service holding one enabled administrator with
// "require MFA" on and 2 of 12 recovery codes left; every other read
// refuses.
type codesAdmin struct{}

func (codesAdmin) Admin(_ context.Context, method, path string, _, out any) (idclient.Response, error) {
	realm := "/admin/realms/" + identityRealm
	answers := []struct {
		prefix string
		v      any
	}{
		{realm + "/users?briefRepresentation=false", []map[string]any{{"id": "adm-1", "username": "adm", "enabled": true,
			"attributes": map[string]any{flows.AttrRequireMFA: []any{"true"}}}}},
		{realm + "/clients?clientId=", []map[string]any{{"id": "console-uuid"}}},
		{realm + "/clients/console-uuid/roles/admin/users", []map[string]any{{"id": "adm-1", "username": "adm", "enabled": true}}},
		// No group carries a role (geekdojo/geekdojo-brain#1195).
		{realm + "/groups?", []map[string]any{}},
		{realm + "/users/adm-1/credentials", []map[string]any{{"id": "c1", "type": "recovery-authn-codes",
			"credentialData": `{"remainingCodes":2,"totalCodes":12}`}}},
	}
	if method == http.MethodGet {
		for _, a := range answers {
			if strings.HasPrefix(path, a.prefix) {
				b, _ := json.Marshal(a.v)
				return idclient.Response{Status: http.StatusOK}, json.Unmarshal(b, out)
			}
		}
	}
	return idclient.Response{}, idclient.ErrDisabled
}

// TC-330-14: under keycloak the codes watch is built from the one users,
// and alerts returns the removed-name list's warning and the codes warning
// together; outside keycloak there is no watch and no alert.
func TestWireAccounts_TC330_14_CodesAlert(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d, _ := accountsFixture(t, filepath.Join(notADir, "rasputin.db"))
	d.admin = codesAdmin{}
	w, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	if w.codes == nil {
		t.Fatal("no codes watch under keycloak")
	}
	var ids []string
	for _, a := range w.alerts(t.Context(), time.Now()) {
		ids = append(ids, a.ID)
	}
	slices.Sort(ids)
	want := []string{accounts.CodesLowAlertPrefix + "adm-1", removednames.AlertID}
	slices.Sort(want)
	if !slices.Equal(ids, want) {
		t.Errorf("alerts %v, want %v", ids, want)
	}
	d.mode = identityModeOff
	off, err := wireAccounts(t.Context(), d)
	if err != nil || off.codes != nil || off.alerts(t.Context(), time.Now()) != nil {
		t.Errorf("outside keycloak: %v, codes %v", err, off.codes)
	}
}

// requestsSink counts SetAccountRequests calls.
type requestsSink struct{ n int }

func (s *requestsSink) SetAccountRequests(apipkg.AccountRequester) { s.n++ }

// geekdojo/geekdojo-brain#994 (wiring part of TC-994-31): under keycloak
// every account change registers as a person's kind, each fresh-gated kind
// has the fresh action, the api gets the requests, and the observer joins
// the drain's user sinks; outside keycloak none of it.
func TestWireAccounts_TC994_AccountChanges(t *testing.T) {
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	d.mode = identityModeOff
	off, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	var none requestsSink
	off.installRequests(&none)
	if none.n != 0 || len(off.drainSinks(convergeSinks{}).user) != 0 || len(off.drainSinks(convergeSinks{}).admin) != 0 || off.actions() != nil {
		t.Error("outside keycloak the account changes were wired")
	}
	d.mode = identityModeKeycloak
	w, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	r := &registered{kinds: map[string]jobs.Workflow{}}
	w.register(r)
	for _, k := range []string{accounts.KindSetRoles, accounts.KindGrantAccess, accounts.KindRevokeAccess, accounts.KindSetNetwork,
		accounts.KindDisable, accounts.KindEnable, accounts.KindDelete, accounts.KindDecline, accounts.KindUnlock,
		accounts.KindSignOut, accounts.KindSetEmail, accounts.KindConfirmEmail, accounts.KindSetDisplayName,
		accounts.KindRemoveSecondSteps, accounts.KindRemoveCredential, accounts.KindRenameCredential,
		accounts.KindDefineGroup, accounts.KindDeleteGroup, accounts.KindSetGroups, accounts.KindSetGroupRole,
		accounts.KindDefineClaim, accounts.KindDeleteClaim, accounts.KindSetClaims} {
		wf, ok := r.kinds[k]
		if !ok || wf.System || wf.OnTerminal == nil || !authz.Known(k) {
			t.Errorf("%s registered %v, System %v", k, ok, wf.System)
		}
	}
	for _, k := range accounts.FreshKinds {
		if w.actions()[k] == nil {
			t.Errorf("%s has no fresh-sign-in action", k)
		}
	}
	// TC-1287-37: the requests are installed only behind the start sweep's
	// gate, which withSweep builds.
	var got requestsSink
	w.installRequests(&got)
	if got.n != 0 {
		t.Errorf("SetAccountRequests called %d times before withSweep", got.n)
	}
	if w, err = w.withSweep(readyFact{}, time.Now, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	w.installRequests(&got)
	if got.n != 1 {
		t.Errorf("SetAccountRequests called %d times", got.n)
	}
	// geekdojo/geekdojo-brain#1020: the notifier joins the drain's user and
	// admin sinks beside the observer; TC-1195-17: the group sink and the
	// group-role integrity check join the admin and pass sinks, exactly;
	// geekdojo/geekdojo-brain#1196: the group-app sync after them;
	// TC-1286-27: then the role loader (pass) ahead of the console-role
	// check (admin and pass).
	s := w.drainSinks(convergeSinks{})
	if len(s.user) != 2 || s.user[0] != w.observer || s.user[1] != w.notifier ||
		len(s.admin) != 5 || s.admin[0] != w.notifier || s.admin[1] != w.groupSink || s.admin[2] != w.integrity || s.admin[3] != w.appSync ||
		s.admin[4] != w.consoleRoles ||
		len(s.pass) != 6 || s.pass[0] != w.groupSink || s.pass[1] != w.integrity || s.pass[2] != w.appSync ||
		s.pass[3] != w.roleLoader || s.pass[4] != w.consoleRoles || s.pass[5] != w.sweep ||
		w.groupSink == nil || w.integrity == nil || w.appSync == nil || w.roleLoader == nil || w.consoleRoles == nil {
		t.Errorf("user sinks %v, admin sinks %v, pass sinks %v, want [observer notifier], [notifier groupSink integrity appSync consoleRoles], [groupSink integrity appSync roleLoader consoleRoles sweep]",
			s.user, s.admin, s.pass)
	}
	if off.groupRoleGate() != nil || len(off.drainSinks(convergeSinks{}).pass) != 0 || w.groupRoleGate() == nil {
		t.Error("TC-1195-17: the group-role gate is wired outside keycloak, or not under it")
	}
}

// pageSink records what installAccountsPage gives the api.
type pageSink struct {
	acks      apipkg.AccountAcker
	directory apipkg.AccountsDirectory
	groups    apipkg.AccountGroups
	notifier  apipkg.AccountsNotifier
	defs      *apipkg.AccountsDefsDeps
}

func (p *pageSink) SetResetAcks(a apipkg.AccountAcker) { p.acks = a }
func (p *pageSink) SetAccountsDirectory(d apipkg.AccountsDirectory, g apipkg.AccountGroups) {
	p.directory, p.groups = d, g
}
func (p *pageSink) SetAccountsNotifier(n apipkg.AccountsNotifier)    { p.notifier = n }
func (p *pageSink) SetAccountsDefinitions(d apipkg.AccountsDefsDeps) { p.defs = &d }

// geekdojo/geekdojo-brain#1020: under keycloak the api gets the reset's
// acknowledgement, the people, the groups and the notifier, the one the
// drain feeds; outside keycloak, none of it; the door reader stands in when the doors
// are off.
func TestWireAccounts_TC1020_AccountsPage(t *testing.T) {
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	d.mode = identityModeOff
	off, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	var none pageSink
	off.installAccountsPage(&none)
	if none.acks != nil || none.directory != nil || none.notifier != nil || none.defs != nil {
		t.Error("outside keycloak the Accounts page was wired")
	}
	d.mode = identityModeKeycloak
	w, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	var got pageSink
	w.installAccountsPage(&got)
	// TC-1197-29 (rewrites TC-1195-17's identity check on purpose,
	// geekdojo/geekdojo-brain#1197): the groups read is the wiring's
	// GroupsView; its page is tested below on a role-carrying fixture.
	if got.acks != w.acks || got.directory != w.directory || w.groups == nil || got.groups != apipkg.AccountGroups(w.groups) ||
		got.notifier != w.notifier || w.notifier == nil {
		t.Errorf("installed %+v", got)
	}
	// TC-1021-19: the definitions' reads are the claims reader and the
	// policy from the wiring's checker.
	if got.defs == nil || got.defs.Claims != apipkg.ClaimsReading(w.claims) || w.claims == nil || got.defs.Policy != accountsPolicy(w.checker) {
		t.Errorf("the definitions' reads: %+v", got.defs)
	}
	if up, err := accountsDoors(nil).DoorUp(t.Context(), "home"); up || err != nil {
		t.Errorf("doors off: %v, %v", up, err)
	}
	m := &doorMetrics{}
	if accountsDoors(m) != apipkg.DoorReader(m) {
		t.Error("the built door metrics are not the reader")
	}
}

// TC-1197-29: under keycloak the installed groups read is the GroupsView
// over the directory, whose groups carry their roles (only RoleGroups fills
// them), and over the one groupAppSource, so g1 reads operator and the only
// app is Rasputin's console, role-shaped.
func TestWireAccounts_TC1197_29_GroupsView(t *testing.T) {
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	d.admin = roleGroupsAdmin{}
	w, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	var got pageSink
	w.installAccountsPage(&got)
	view, ok := got.groups.(*accounts.GroupsView)
	if !ok || view != w.groups || got.directory != apipkg.AccountsDirectory(w.directory) {
		t.Fatalf("TC-1197-29: installed groups %T %v, directory %v", got.groups, got.groups, got.directory)
	}
	page, err := view.Page(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := accounts.GroupsPage{
		Groups: []accounts.GroupRow{{ID: "g1", Name: "Family", Roles: []string{"operator"},
			Operations: (*authz.RoleTable)(nil).Gives([]string{"operator"}).Operations()}},
		Apps: []accounts.GroupAppRow{{ClientID: flows.ConsoleClient, Name: "Rasputin", Shape: accounts.ShapeRole}},
	}
	if !reflect.DeepEqual(page, want) {
		t.Errorf("TC-1197-29: the page %+v, want %+v", page, want)
	}
	d.mode = identityModeOff
	off, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	var none pageSink
	off.installAccountsPage(&none)
	if none.groups != nil {
		t.Error("TC-1197-29: outside keycloak the groups read was installed")
	}
}

// TC-1021-19: under keycloak no app can be chosen for a claim
// (accounts.NoClaimApps reaches Requests, the definitions and the claims
// read), and deleting a group reads its members through Users.
func TestWireAccounts_TC1021_19_Definitions(t *testing.T) {
	d, _ := accountsFixture(t, filepath.Join(t.TempDir(), "rasputin.db"))
	w, err := wireAccounts(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	admin := auth.Principal{Sub: "sub-a", Roles: []string{"admin"}}.Submitter()
	_, err = w.requests.Request(t.Context(), admin, "sid", accounts.RequestInput{Kind: accounts.KindDefineClaim,
		Spec: []byte(`{"name":"team","kind":"text","clients":["rasputin-test-app"]}`)})
	var dr *accounts.DefinitionRefused
	if !errors.As(err, &dr) || dr.Code != "claim_app_unknown" {
		t.Errorf("a claim sent to an app: %v", err)
	}
	// The apps read succeeds (no app), so the claims read fails at the
	// identity service, never at the apps.
	var re *accounts.ReadError
	if _, err := w.claims.Read(t.Context()); !errors.As(err, &re) || re.Cause != "claims" {
		t.Errorf("the claims read: %v", err)
	}
	_, err = w.acks.Confirm(t.Context(), accounts.KindDeleteGroup, []byte(`{"groupId":"g1"}`), "")
	if !errors.Is(err, accounts.ErrIdentityUnavailable) || !errors.Is(err, idclient.ErrDisabled) {
		t.Errorf("delete_group's members read: %v, want the identity service's answer", err)
	}
	var names []string
	for _, wf := range w.definitions {
		names = append(names, wf.Kind)
	}
	// geekdojo/geekdojo-brain#1196 adds set_group_apps.
	if len(names) != 8 {
		t.Errorf("the definitions' workflows: %v", names)
	}
}
