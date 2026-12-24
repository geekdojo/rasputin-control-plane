package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// geekdojo/geekdojo-brain#1289's rig: #994's change harness with a guard
// that reads a role's holders from the designations and the group record,
// the role Jobs over the real role store on the harness's rasputin.db, and
// a Requests that checks the role rules. The identity service's console
// client role writes, the SAML ender and the store's writes are recorded
// in the harness's call log, so a case reads their order.

type roleRig struct {
	*changeHarness
	guard    *authz.RoleGuard
	rchanges *Changes
	rreq     *Requests
	records  *RoleRecords
	store    *recStore
	users    *recRoleUsers
	saml     *fakeSAML
	names    *recNames
	tables   *recRoles
	wfs      map[string]jobs.Workflow
}

// recStore records the role store's writes, or fails them.
type recStore struct {
	inner RoleStore
	log   *callLog
	err   error
}

func (s *recStore) Define(ctx context.Context, def authz.RoleDef) (*authz.RoleTable, error) {
	s.log.add("store-define:" + def.ID)
	if s.err != nil {
		return nil, s.err
	}
	return s.inner.Define(ctx, def)
}

func (s *recStore) Edit(ctx context.Context, def authz.RoleDef) (*authz.RoleTable, error) {
	s.log.add("store-edit:" + def.ID)
	if s.err != nil {
		return nil, s.err
	}
	return s.inner.Edit(ctx, def)
}

func (s *recStore) Delete(ctx context.Context, id string) (*authz.RoleTable, error) {
	s.log.add("store-delete:" + id)
	if s.err != nil {
		return nil, s.err
	}
	return s.inner.Delete(ctx, id)
}

// recRoleUsers is the console client role writes over the fake's client
// roles: a create of one there is the identity service's 409, a delete of
// one gone its 404, both accepted as Users accepts them.
type recRoleUsers struct {
	h                    *harness
	createErr, deleteErr error
}

func (u *recRoleUsers) CreateConsoleClientRole(_ context.Context, name string) error {
	u.h.log.add("kc-create:" + name)
	if u.createErr != nil {
		return u.createErr
	}
	u.h.kc.mu.Lock()
	defer u.h.kc.mu.Unlock()
	if !slices.Contains(u.h.kc.clientRoles, name) {
		u.h.kc.clientRoles = append(u.h.kc.clientRoles, name)
	}
	return nil
}

func (u *recRoleUsers) DeleteConsoleClientRole(_ context.Context, name string) error {
	u.h.log.add("kc-delete:" + name)
	if u.deleteErr != nil {
		return u.deleteErr
	}
	u.h.kc.mu.Lock()
	defer u.h.kc.mu.Unlock()
	u.h.kc.clientRoles = slices.DeleteFunc(u.h.kc.clientRoles, func(r string) bool { return r == name })
	return nil
}

func (u *recRoleUsers) has(name string) bool {
	u.h.kc.mu.Lock()
	defer u.h.kc.mu.Unlock()
	return slices.Contains(u.h.kc.clientRoles, name)
}

// fakeSAML ends SAML sessions, recording each account, or fails.
type fakeSAML struct {
	mu   sync.Mutex
	subs []string
	err  error
}

func (f *fakeSAML) EndSAML(_ context.Context, sub string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subs = append(f.subs, sub)
	return 1, f.err
}

func (f *fakeSAML) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.subs)
}

// recNames counts HolderNames calls, and fails RoleHolders on err.
type recNames struct {
	inner RoleAccounts
	n     int
	err   error
}

func (r *recNames) RoleHolders(ctx context.Context, id string) (authz.RoleHolding, error) {
	if r.err != nil {
		return authz.RoleHolding{}, r.err
	}
	return r.inner.RoleHolders(ctx, id)
}

func (r *recNames) HolderNames(ctx context.Context, h authz.RoleHolding) ([]string, []string, error) {
	r.n++
	return r.inner.HolderNames(ctx, h)
}

// recRoles records each Replace of the guard's table.
type recRoles struct {
	inner *authz.Roles
	log   *callLog
}

func (r recRoles) Current() *authz.RoleTable { return r.inner.Current() }

func (r recRoles) Replace(t *authz.RoleTable) error {
	r.log.add("replace")
	return r.inner.Replace(t)
}

func newRoleRig(t *testing.T) *roleRig {
	t.Helper()
	c := newChangeHarness(t)
	r := &roleRig{changeHarness: c, records: c.designations.RoleRecords(), saml: &fakeSAML{}, tables: &recRoles{inner: c.roles, log: c.log}}
	r.users = &recRoleUsers{h: c.harness}
	r.store = &recStore{inner: r.records, log: c.log}
	ra := c.ra.WithRecords(c.designations, c.groupRoles)
	var err error
	if r.guard, err = authz.NewRoleGuard(ra, c.lock, c.roles); err != nil {
		t.Fatal(err)
	}
	d := c.changes.d
	d.Guard = r.guard
	if r.rchanges, err = NewChanges(d); err != nil {
		t.Fatal(err)
	}
	wfs, err := r.rchanges.RoleWorkflows(RoleJobDeps{Store: r.store, Roles: r.tables, Users: r.users, SAML: r.saml})
	if err != nil {
		t.Fatal(err)
	}
	r.wfs = map[string]jobs.Workflow{}
	for _, wf := range wfs {
		c.runner.Register(wf)
		r.wfs[wf.Kind] = wf
	}
	r.names = &recNames{inner: ra}
	rd := c.requests.d
	rd.Raises, rd.Roles, rd.RoleHolders = r.guard, c.roles, r.names
	if r.rreq, err = NewRequests(rd); err != nil {
		t.Fatal(err)
	}
	return r
}

// seed stores defs and makes the guard's table the store's, each a console
// client role at the fake.
func (r *roleRig) seed(t *testing.T, defs ...authz.RoleDef) {
	t.Helper()
	var tab *authz.RoleTable
	var err error
	for _, d := range defs {
		if tab, err = r.records.Define(t.Context(), d); err != nil {
			t.Fatal(err)
		}
		r.kc.mu.Lock()
		r.kc.clientRoles = append(r.kc.clientRoles, d.ID)
		r.kc.mu.Unlock()
	}
	if err := r.roles.Replace(tab); err != nil {
		t.Fatal(err)
	}
}

// holdDirect makes sub, a new enabled account named name with display name
// display, hold roles directly.
func (r *roleRig) holdDirect(sub, name, display string, roles ...string) {
	r.kc.add(person{sub: sub, name: name, email: sub + "@example.invalid", enabled: true, console: roles, roles: roles, creds: completeCreds,
		actions: []any{}})
	r.kc.mu.Lock()
	defer r.kc.mu.Unlock()
	r.kc.users[sub].rep["firstName"] = display
}

// group puts a group id named name carrying roles at the fake, with
// members.
func (r *roleRig) group(id, name string, roles []string, members ...string) {
	r.kc.mu.Lock()
	defer r.kc.mu.Unlock()
	r.kc.defs.groups = append(r.kc.defs.groups, Group{ID: id, Name: name})
	if r.kc.defs.roles == nil {
		r.kc.defs.roles = map[string][]string{}
	}
	if r.kc.defs.members == nil {
		r.kc.defs.members = map[string][]string{}
	}
	r.kc.defs.roles[id] = slices.Clone(roles)
	for _, m := range members {
		r.kc.defs.members[m] = append(r.kc.defs.members[m], id)
	}
}

// ask is a role request by by, its spec raw.
func (r *roleRig) ask(t *testing.T, by authz.Submitter, kind, raw string) (Answer, error) {
	t.Helper()
	ans, err := r.rreq.Request(t.Context(), by, "sid", RequestInput{Kind: kind, Spec: json.RawMessage(raw)})
	r.runner.Wait()
	return ans, err
}

// refusedCode is a request's refusal code: a role rule's or a decoding
// cause, "" for none.
func refusedCode(err error) string {
	var dr *DefinitionRefused
	var bad *InvalidRequest
	switch {
	case errors.As(err, &dr):
		return dr.Code
	case errors.As(err, &bad):
		return bad.Cause
	}
	return ""
}

// roleStepCtx is a role step's context outside the runner, for job id.
func roleStepCtx(t *testing.T, id string, spec any) *jobs.StepCtx {
	t.Helper()
	b, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	return &jobs.StepCtx{Ctx: t.Context(), JobID: id, Spec: b, CreatedBy: adminA}
}

// opsOf is the operation numbers named.
func opsOf(names ...string) []authz.Operation {
	out := make([]authz.Operation, 0, len(names))
	for _, n := range names {
		o := authz.OperationNamed(n)
		if o == 0 {
			panic("no operation " + n)
		}
		out = append(out, o)
	}
	return out
}

// ptrOps is ops as a spec's present set.
func ptrOps(ops ...authz.Operation) *[]authz.Operation {
	s := append([]authz.Operation{}, ops...)
	return &s
}
