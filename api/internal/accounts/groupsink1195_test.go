package accounts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

var now1195 = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

// integrityRig is a GroupRoleIntegrity with its log.
type integrityRig struct {
	g   *GroupRoleIntegrity
	rec *logkittest.Recorder
}

func newIntegrity(t *testing.T, users IntegrityUsers, record GroupRoleRecord, lock sync.Locker) integrityRig {
	t.Helper()
	slogger, rec := logkittest.New()
	g, err := NewGroupRoleIntegrity(GroupRoleIntegrityDeps{Users: users, Record: record, Lock: lock,
		Now: func() time.Time { return now1195 }, Log: slogger})
	if err != nil {
		t.Fatal(err)
	}
	return integrityRig{g: g, rec: rec}
}

// events are the records of event at level.
func eventsAt(rec *logkittest.Recorder, level slog.Level, event string) []slog.Record {
	var out []slog.Record
	for _, r := range rec.Records() {
		if ev, _ := logkittest.Attr(r, "event"); ev == event && r.Level == level {
			out = append(out, r)
		}
	}
	return out
}

// TC-1195-07: SetGroupRoles leaves exactly the wanted set, by one DELETE of
// what goes and one POST of what comes, read back; an unchanged set writes
// nothing; a missing group is authz.ErrNoGroup; a set not kept ErrNotKept.
func TestUsers_TC1195_07_SetGroupRoles(t *testing.T) {
	for _, c := range []struct {
		from, to []string
		writes   []string
	}{
		{nil, []string{"operator"}, []string{"group-add:g:operator"}},
		{[]string{"operator"}, []string{"admin"}, []string{"group-remove:g:operator", "group-add:g:admin"}},
		{[]string{"operator", "viewer"}, []string{"viewer"}, []string{"group-remove:g:operator"}},
		{[]string{"viewer"}, []string{"operator", "viewer"}, []string{"group-add:g:operator"}},
		{[]string{"admin", "viewer"}, []string{}, []string{"group-remove:g:admin", "group-remove:g:viewer"}},
		{[]string{"operator", "viewer"}, []string{"operator", "viewer"}, nil},
	} {
		h := newChangeHarness(t)
		h.kc.mu.Lock()
		h.kc.defs.groups = []Group{{ID: "g", Name: "G"}}
		h.kc.mu.Unlock()
		h.setRoles("g", c.from...)
		before := len(h.kc.reqs)
		if err := h.users.SetGroupRoles(t.Context(), "g", c.to); err != nil {
			t.Errorf("TC-1195-07 %v→%v: %v", c.from, c.to, err)
		}
		h.kc.mu.Lock()
		reqs := slices.Clone(h.kc.reqs[before:])
		h.kc.mu.Unlock()
		if got := h.roleWrites(); !slices.Equal(got, c.writes) || len(reqs) > 2 || !slices.Equal(h.rolesOf("g"), authz.RoleSet(c.to)) {
			t.Errorf("TC-1195-07 %v→%v: writes %v (%d requests), roles %v", c.from, c.to, got, len(reqs), h.rolesOf("g"))
		}
	}
	h := newChangeHarness(t)
	if err := h.users.SetGroupRoles(t.Context(), "g-gone", []string{"viewer"}); !errors.Is(err, authz.ErrNoGroup) {
		t.Errorf("TC-1195-07 a missing group: %v", err)
	}
	h.kc.mu.Lock()
	h.kc.defs.groups = []Group{{ID: "g", Name: "G"}}
	h.kc.defs.dropRoleWrite = true
	h.kc.mu.Unlock()
	if err := h.users.SetGroupRoles(t.Context(), "g", []string{"viewer"}); !errors.Is(err, ErrNotKept) {
		t.Errorf("TC-1195-07 not kept: %v", err)
	}
	if err := h.users.SetGroupRoles(t.Context(), "g", []string{"auditor"}); err == nil {
		t.Error("TC-1195-07 an unknown role was written")
	}
}

// TC-1195-08: set_group_role's request-time judgement and its spec.
func TestRequests_TC1195_08_SetGroupRole(t *testing.T) {
	h := newChangeHarness(t)
	empty := h.groupWith(t, "Empty", target)
	viewers := h.groupWith(t, "Viewers", target)
	admins := h.groupWith(t, "Admins", adminB)
	in := func(g, roles string) RequestInput {
		return change(KindSetGroupRole, `{"groupId":"`+g+`","roles":`+roles+`}`)
	}
	if ans, err := h.requests.Request(t.Context(), adminSubmitter, "sid", in(empty, `["operator"]`)); err != nil || ans.Fresh == nil || ans.Job != nil {
		t.Errorf("TC-1195-08 a raise: %+v, %v, want Fresh", ans, err)
	}
	h.setRoles(viewers, "operator", "viewer")
	for name, c := range map[string]RequestInput{
		"viewer":                     in(empty, `["viewer"]`),
		"removing a role":            in(viewers, `["viewer"]`),
		"clearing":                   in(viewers, `[]`),
		"operator to administrators": in(admins, `["operator"]`),
	} {
		if ans, err := h.requests.Request(t.Context(), adminSubmitter, "sid", c); err != nil || ans.Fresh != nil || ans.Job == nil {
			t.Errorf("TC-1195-08 %s: %+v, %v, want a job", name, ans, err)
		}
	}
	h.runner.Wait()
	for name, raw := range map[string]string{
		"no groupId":    `{"roles":["viewer"]}`,
		"no roles":      `{"groupId":"` + empty + `"}`,
		"null roles":    `{"groupId":"` + empty + `","roles":null}`,
		"an accountId":  `{"groupId":"` + empty + `","roles":[],"accountId":"` + target + `"}`,
		"a single role": `{"groupId":"` + empty + `","roles":[],"role":"viewer"}`,
	} {
		var ir *InvalidRequest
		if _, err := h.requests.Request(t.Context(), adminSubmitter, "sid", change(KindSetGroupRole, raw)); !errors.As(err, &ir) {
			t.Errorf("TC-1195-08 %s: %v, want an InvalidRequest", name, err)
		}
	}
	if !slices.Contains(FreshKinds, KindSetGroupRole) {
		t.Error("TC-1195-08: FreshKinds lacks set_group_role")
	}

	kp, err := authz.NewKindPolicy(noApps{})
	if err != nil {
		t.Fatal(err)
	}
	for name, raises := range map[string]RaiseJudge{"failing": &fixedRaise{err: errors.New("down")}, "nil": nil} {
		slogger, rec := logkittest.New()
		facts, runner := &countFacts{}, &recSubmit{}
		rq, err := NewRequests(RequestsDeps{Authorizer: kp, Runner: runner, Held: NewHeld(), Facts: facts, Credentials: &fakeCreds{},
			Clock: fixedClock(true), Acks: acksOver(t, facts), Raises: raises, Log: slogger})
		if err != nil {
			t.Fatal(err)
		}
		ans, err := rq.Request(t.Context(), adminSubmitter, "sid", in(empty, `["viewer"]`))
		if err != nil || ans.Fresh == nil || len(runner.kinds) != 0 {
			t.Errorf("TC-1195-08 %s Raises: %+v, %v, want Fresh", name, ans, err)
		}
		var warns int
		for _, r := range rec.Matching(slog.LevelWarn, "") {
			if ev, _ := logkittest.Attr(r, "event"); ev == "accounts.request.facts_unreadable" {
				warns++
			}
		}
		if warns != 1 {
			t.Errorf("TC-1195-08 %s Raises: %d facts_unreadable WARNs:\n%s", name, warns, rec.Text())
		}
	}
}

// sinkSessions records the console-session calls by account.
type sinkSessions struct {
	mu             sync.Mutex
	set, end       []string
	setErr, endErr error
}

func (s *sinkSessions) SetRolesBySub(_ context.Context, sub string, _ []string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.set = append(s.set, sub)
	return 1, s.setErr
}

func (s *sinkSessions) EndBySub(_ context.Context, sub string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.end = append(s.end, sub)
	return 1, s.endErr
}

type sinkRoles struct{}

func (sinkRoles) ConsoleRoles(context.Context, string) ([]string, error) {
	return []string{"viewer"}, nil
}

// sinkMembers is each group's members; fail fails every read.
type sinkMembers struct {
	members map[string][]string
	fail    bool
}

func (m *sinkMembers) GroupMembers(_ context.Context, id string) ([]string, error) {
	if m.fail {
		return nil, &idclient.Error{Op: "admin", Status: http.StatusServiceUnavailable, Kind: idclient.ErrUnreachable}
	}
	return m.members[id], nil
}

// TC-1195-10: the drain sink refreshes the accounts a group change names,
// and retries a group whose members it couldn't read at the next pass.
func TestGroupRoleSink_TC1195_10(t *testing.T) {
	sess := &sinkSessions{}
	members := &sinkMembers{members: map[string][]string{"G": {"m1", "m2"}}}
	slogger, rec := logkittest.New()
	k, err := NewGroupRoleSink(members, sess, sinkRoles{}, slogger)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	k.AdminEvent(ctx, events.AdminEvent{ResourceType: "GROUP_MEMBERSHIP", ResourcePath: "users/U/groups/G"})
	if !slices.Equal(sess.set, []string{"U"}) {
		t.Errorf("TC-1195-10 GROUP_MEMBERSHIP: %v", sess.set)
	}
	for _, typ := range []string{"CLIENT_ROLE_MAPPING", "REALM_ROLE_MAPPING"} {
		sess.set = nil
		k.AdminEvent(ctx, events.AdminEvent{ResourceType: typ, ResourcePath: "groups/G/role-mappings/clients/C"})
		if !slices.Equal(sess.set, []string{"m1", "m2"}) {
			t.Errorf("TC-1195-10 %s: %v", typ, sess.set)
		}
	}
	sess.set = nil
	for _, e := range []events.AdminEvent{
		{ResourceType: "CLIENT_ROLE_MAPPING", ResourcePath: "users/U/role-mappings/clients/C"},
		{ResourceType: "GROUP", ResourcePath: "groups/G"},
		{ResourceType: "USER", ResourcePath: "users/U"},
		{ResourceType: "GROUP_MEMBERSHIP", ResourcePath: "users/U/groups"},
		{ResourceType: "GROUP_MEMBERSHIP", ResourcePath: "users//groups/G"},
		{ResourceType: "CLIENT_ROLE_MAPPING", ResourcePath: "groups//role-mappings/clients/C"},
		{ResourceType: "CLIENT_ROLE_MAPPING", ResourcePath: "groups/G/members"},
	} {
		k.AdminEvent(ctx, e)
	}
	if len(sess.set) != 0 {
		t.Errorf("TC-1195-10 events not the sink's refreshed %v", sess.set)
	}
	if n := len(eventsAt(rec, slog.LevelInfo, "accounts.group_change.refreshed")); n != 5 {
		t.Errorf("TC-1195-10: %d refreshed INFOs, want 5:\n%s", n, rec.Text())
	}

	members.fail = true
	k.AdminEvent(ctx, events.AdminEvent{ResourceType: "CLIENT_ROLE_MAPPING", ResourcePath: "groups/G/role-mappings/clients/C"})
	warns := eventsAt(rec, slog.LevelWarn, "accounts.group_change.members_unreadable")
	if g, _ := logkittest.Attr(warns[0], "group"); len(warns) != 1 || g != "G" || len(sess.set) != 0 {
		t.Errorf("TC-1195-10 a failed members read: %d WARNs, group %q, refreshed %v", len(warns), g, sess.set)
	}
	k.PassStarted(ctx, 1)
	k.PassEnded(ctx, 1)
	if len(sess.set) != 0 || len(eventsAt(rec, slog.LevelWarn, "accounts.group_change.members_unreadable")) != 2 {
		t.Errorf("TC-1195-10 still failing: %v", sess.set)
	}
	members.fail = false
	k.PassEnded(ctx, 2)
	if !slices.Equal(sess.set, []string{"m1", "m2"}) {
		t.Errorf("TC-1195-10 the retry: %v", sess.set)
	}
	sess.set = nil
	k.PassEnded(ctx, 3)
	if len(sess.set) != 0 {
		t.Errorf("TC-1195-10 a group no longer pending was refreshed again: %v", sess.set)
	}

	sess.setErr = errors.New("the store is down")
	k.AdminEvent(ctx, events.AdminEvent{ResourceType: "GROUP_MEMBERSHIP", ResourcePath: "users/U/groups/G"})
	if n := len(eventsAt(rec, slog.LevelWarn, "accounts.group_change.refresh_failed")); n != 1 || !slices.Equal(sess.end, []string{"U"}) {
		t.Errorf("TC-1195-10 ended: %d WARNs, ended %v", n, sess.end)
	}
	sess.endErr = errors.New("the store is down")
	k.AdminEvent(ctx, events.AdminEvent{ResourceType: "GROUP_MEMBERSHIP", ResourcePath: "users/U/groups/G"})
	if n := len(eventsAt(rec, slog.LevelError, "accounts.group_change.refresh_failed")); n != 1 {
		t.Errorf("TC-1195-10 neither: %d ERRORs, want 1", n)
	}
	if _, err := NewGroupRoleSink(nil, sess, sinkRoles{}, slogger); err == nil {
		t.Error("NewGroupRoleSink accepted no members reader")
	}
}

// intUsers is the identity service's groups with roles, for the integrity
// check: setErr fails SetGroupRoles, readErr RoleGroups.
type intUsers struct {
	mu      sync.Mutex
	groups  map[string][]string
	writes  []string
	setErr  error
	readErr error
}

func (u *intUsers) RoleGroups(context.Context) ([]Group, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.readErr != nil {
		return nil, u.readErr
	}
	var out []Group
	for _, id := range slices.Sorted(maps.Keys(u.groups)) {
		out = append(out, Group{ID: id, Name: id, Roles: slices.Sorted(slices.Values(u.groups[id]))})
	}
	return out, nil
}

func (u *intUsers) SetGroupRoles(_ context.Context, id string, roles []string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.writes = append(u.writes, id+"="+strings.Join(roles, ","))
	if u.setErr != nil {
		return u.setErr
	}
	u.groups[id] = slices.Clone(roles)
	return nil
}

// memRecord is a GroupRoleRecord in memory.
type memRecord struct{ rows map[string][]string }

func (m *memRecord) Set(_ context.Context, id string, roles []string) error {
	m.rows[id] = authz.RoleSet(roles)
	return nil
}
func (m *memRecord) Delete(_ context.Context, id string) error { delete(m.rows, id); return nil }
func (m *memRecord) All(context.Context) (map[string][]string, error) {
	return maps.Clone(m.rows), nil
}

// lockReason is auth's optional control-lock reason, as auth finds it.
type lockReasoner interface {
	ControlLockReason() (code, sentence, logMsg string)
}

// heldLock records whether it was held at each SetGroupRoles.
type heldLock struct {
	sync.Mutex
	held bool
}

func (l *heldLock) Lock()   { l.Mutex.Lock(); l.held = true }
func (l *heldLock) Unlock() { l.held = false; l.Mutex.Unlock() }

// TC-1195-11: the integrity check over role sets, its alert and the
// control lock's reason.
func TestGroupRoleIntegrity_TC1195_11(t *testing.T) {
	ctx := t.Context()
	// Upgrade from the previous release: no record, no mappings.
	u := &intUsers{groups: map[string][]string{"G": nil}}
	rig := newIntegrity(t, u, &memRecord{rows: map[string][]string{}}, &sync.Mutex{})
	rig.g.PassEnded(ctx, 1)
	if len(u.writes) != 0 || rig.g.Alerts(ctx, now1195) != nil || rig.g.ControlGate(ctx) != nil {
		t.Errorf("TC-1195-11 the upgrade: writes %v", u.writes)
	}

	for _, c := range []struct {
		record, kc []string
	}{
		{nil, []string{"operator"}},
		{[]string{"operator", "viewer"}, []string{"operator"}},
		{[]string{"viewer"}, []string{"admin", "viewer"}},
		{nil, []string{"auditor"}},
	} {
		u := &intUsers{groups: map[string][]string{"G": c.kc}}
		lock := &heldLock{}
		rec := &memRecord{rows: map[string][]string{}}
		if c.record != nil {
			rec.rows["G"] = c.record
		}
		rig := newIntegrity(t, u, rec, lock)
		var heldAtWrite bool
		u2 := &lockCheck{intUsers: u, lock: lock, held: &heldAtWrite}
		rig.g.d.Users = u2
		rig.g.PassEnded(ctx, 1)
		want := strings.Join(authz.RoleSet(c.record), ",")
		if !slices.Equal(u.writes, []string{"G=" + want}) || !heldAtWrite || strings.Join(u.groups["G"], ",") != want {
			t.Errorf("TC-1195-11 %v→%v: writes %v, held %v", c.kc, c.record, u.writes, heldAtWrite)
		}
		w := eventsAt(rig.rec, slog.LevelWarn, "accounts.group_roles.restored")
		if gs, _ := logkittest.Attr(w[0], "groups"); len(w) != 1 || gs != "G" {
			t.Errorf("TC-1195-11 %v: restored records %d", c.kc, len(w))
		}
		a := rig.g.Alerts(ctx, now1195)
		if len(a) != 1 || a[0].ID != GroupRolesAlertID || a[0].Severity != proto.AlertWarn ||
			a[0].Title != "A group's role was changed outside Rasputin and was put back." || rig.g.ControlGate(ctx) != nil {
			t.Errorf("TC-1195-11 %v: alerts %+v, gate %v", c.kc, a, rig.g.ControlGate(ctx))
		}
		rig.g.PassEnded(ctx, 2)
		if rig.g.Alerts(ctx, now1195) != nil || len(u.writes) != 1 {
			t.Errorf("TC-1195-11 %v: the next clean check left %+v, writes %v", c.kc, rig.g.Alerts(ctx, now1195), u.writes)
		}
	}

	// A failed put-back.
	u = &intUsers{groups: map[string][]string{"G": {"operator"}}, setErr: errors.New("refused")}
	rig = newIntegrity(t, u, &memRecord{rows: map[string][]string{}}, &sync.Mutex{})
	rig.g.PassEnded(ctx, 1)
	err := rig.g.ControlGate(ctx)
	var lr lockReasoner
	if err == nil || !errors.As(err, &lr) {
		t.Fatalf("TC-1195-11 a failed put-back: gate %v", err)
	}
	if code, sentence, msg := lr.ControlLockReason(); code != "group_roles_differ" ||
		sentence != "Administrator tools are locked because a group's role was changed outside Rasputin and couldn't be put back. They unlock when Rasputin puts it back; see Alerts." ||
		msg != "A control request was refused: a group's role differs from Rasputin's record." {
		t.Errorf("TC-1195-11 the reason: %q %q %q", code, sentence, msg)
	}
	if n := len(eventsAt(rig.rec, slog.LevelError, "accounts.group_roles.restore_failed")); n != 1 {
		t.Errorf("TC-1195-11: %d restore_failed ERRORs", n)
	}
	a := rig.g.Alerts(ctx, now1195)
	if len(a) != 1 || a[0].ID != GroupRolesAlertID || a[0].Severity != proto.AlertCrit ||
		a[0].Title != "A group's role was changed outside Rasputin and couldn't be put back. Administrator tools are locked until it is." {
		t.Errorf("TC-1195-11 the critical alert: %+v", a)
	}
	rig.g.PassEnded(ctx, 2)
	if len(u.writes) != 2 {
		t.Errorf("TC-1195-11 the next pass didn't check again: %v", u.writes)
	}
	u.setErr = nil
	rig.g.PassEnded(ctx, 3)
	if rig.g.ControlGate(ctx) != nil || len(rig.g.Alerts(ctx, now1195)) != 1 || rig.g.Alerts(ctx, now1195)[0].Severity != proto.AlertWarn {
		t.Errorf("TC-1195-11 a later put-back: gate %v, alerts %+v", rig.g.ControlGate(ctx), rig.g.Alerts(ctx, now1195))
	}
	rig.g.PassEnded(ctx, 4)
	if rig.g.Alerts(ctx, now1195) != nil {
		t.Errorf("TC-1195-11 the clean check after: %+v", rig.g.Alerts(ctx, now1195))
	}

	// A read failure leaves the state, one WARN per outage.
	u.setErr = errors.New("refused")
	u.groups["G"] = []string{"operator"}
	rig.g.AdminEvent(ctx, events.AdminEvent{ResourceType: "CLIENT_ROLE_MAPPING", ResourcePath: "groups/G/role-mappings/clients/C"})
	rig.g.PassEnded(ctx, 5)
	u.readErr = errors.New("down")
	rig.g.PassEnded(ctx, 6)
	rig.g.PassEnded(ctx, 7)
	if n := len(eventsAt(rig.rec, slog.LevelWarn, "accounts.group_roles.unreadable")); n != 1 || rig.g.ControlGate(ctx) == nil ||
		rig.g.Alerts(ctx, now1195)[0].Severity != proto.AlertCrit {
		t.Errorf("TC-1195-11 a read outage: %d WARNs, gate %v", n, rig.g.ControlGate(ctx))
	}

	// Due on the first pass and after a group role-mapping event only.
	u = &intUsers{groups: map[string][]string{}}
	rig = newIntegrity(t, u, &memRecord{rows: map[string][]string{}}, &sync.Mutex{})
	rig.g.PassEnded(ctx, 1)
	u.groups["G"] = []string{"operator"}
	for _, e := range []events.AdminEvent{
		{ResourceType: "CLIENT_ROLE_MAPPING", ResourcePath: "users/U/role-mappings/clients/C"},
		{ResourceType: "GROUP_MEMBERSHIP", ResourcePath: "users/U/groups/G"},
		{ResourceType: "GROUP", ResourcePath: "groups/G"},
	} {
		rig.g.AdminEvent(ctx, e)
		rig.g.PassEnded(ctx, 2)
	}
	if len(u.writes) != 0 {
		t.Errorf("TC-1195-11 a check ran with none due: %v", u.writes)
	}
	rig.g.AdminEvent(ctx, events.AdminEvent{ResourceType: "REALM_ROLE_MAPPING", ResourcePath: "groups/G/role-mappings/realm"})
	rig.g.PassStarted(ctx, 3)
	rig.g.PassEnded(ctx, 3)
	if !slices.Equal(u.writes, []string{"G="}) {
		t.Errorf("TC-1195-11 after a group mapping event: %v", u.writes)
	}
	if _, err := NewGroupRoleIntegrity(GroupRoleIntegrityDeps{}); err == nil {
		t.Error("NewGroupRoleIntegrity accepted no collaborators")
	}
}

// lockCheck notes whether lock was held at SetGroupRoles.
type lockCheck struct {
	*intUsers
	lock *heldLock
	held *bool
}

func (l *lockCheck) SetGroupRoles(ctx context.Context, id string, roles []string) error {
	*l.held = l.lock.held
	return l.intUsers.SetGroupRoles(ctx, id, roles)
}

// TC-1195-12: the record store over a real SQLite file.
func TestGroupRoles_TC1195_12_Store(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rasputin.db")
	des, err := OpenDesignations(t.Context(), path, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := des.Designate(t.Context(), Designation{Sub: "s", ConsoleRole: "operator", Reason: ReasonPrivileged}); err != nil {
		t.Fatal(err)
	}
	if err := des.Close(); err != nil {
		t.Fatal(err)
	}
	g, err := OpenGroupRoles(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	all := func() map[string][]string {
		t.Helper()
		m, err := g.All(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if err := g.Set(t.Context(), "G", []string{"viewer", "operator"}); err != nil || !maps.EqualFunc(all(), map[string][]string{"G": {"operator", "viewer"}}, slices.Equal) {
		t.Errorf("TC-1195-12 Set two: %v, %v", all(), err)
	}
	if err := g.Set(t.Context(), "G", []string{"viewer"}); err != nil || !slices.Equal(all()["G"], []string{"viewer"}) {
		t.Errorf("TC-1195-12 Set one: %v, %v", all(), err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	if g, err = OpenGroupRoles(t.Context(), path); err != nil || !slices.Equal(all()["G"], []string{"viewer"}) {
		t.Errorf("TC-1195-12 reopened: %v, %v", all(), err)
	}
	if err := g.Set(t.Context(), "G", nil); err != nil || len(all()) != 0 {
		t.Errorf("TC-1195-12 Set none: %v, %v", all(), err)
	}
	_ = g.Set(t.Context(), "G", []string{"admin"})
	if err := g.Delete(t.Context(), "G"); err != nil || len(all()) != 0 {
		t.Errorf("TC-1195-12 Delete: %v, %v", all(), err)
	}
	if err := g.Set(t.Context(), "", []string{"admin"}); err == nil {
		t.Error("TC-1195-12 Set with no group id")
	}
	_ = g.Close()
	des, err = OpenDesignations(t.Context(), path, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer des.Close()
	if x, err := des.List(t.Context()); err != nil || len(x) != 1 || x[0].Sub != "s" {
		t.Errorf("TC-1195-12 the designations after the open: %+v, %v", x, err)
	}
	shared, err := des.GroupRoles(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := shared.Set(t.Context(), "H", []string{"viewer"}); err != nil {
		t.Fatal(err)
	}
	if err := shared.Close(); err != nil {
		t.Fatal(err)
	}
	if x, err := des.List(t.Context()); err != nil || len(x) != 1 {
		t.Errorf("TC-1195-12 the shared handle's Close closed the designations: %v", err)
	}
	db, err := sql.Open("sqlite", path)
	if err == nil {
		defer db.Close()
		var n int
		if err := db.QueryRowContext(t.Context(), "SELECT count(*) FROM group_roles WHERE group_id = 'H'").Scan(&n); err != nil || n != 1 {
			t.Errorf("TC-1195-12 the shared table: %d rows, %v", n, err)
		}
	}
}

// TC-1195-14 and TC-1195-24: the people list's own, held and by-group
// roles, the one waiting rule, ConsoleRoleHolders, and the groups read.
func TestDirectory_TC1195_14_HeldRoles(t *testing.T) {
	h := newChangeHarness(t)
	h.kc.mu.Lock()
	h.kc.users = map[string]*kcUser{}
	h.kc.mu.Unlock()
	for _, p := range []person{
		{sub: "own", name: "own", enabled: true, console: []string{"viewer"}, roles: []string{"viewer"}},
		{sub: "both", name: "both", enabled: true, console: []string{"viewer"}, roles: []string{"viewer"}},
		{sub: "two", name: "two", enabled: true},
		{sub: "twice", name: "twice", enabled: true},
		{sub: "adm", name: "adm", enabled: true, console: []string{"admin"}, directAdmin: true},
		{sub: "gone", name: "gone", enabled: true},
		{sub: "none", name: "none", enabled: true},
		{sub: "odd", name: "odd", enabled: true},
	} {
		h.kc.add(p)
	}
	h.kc.mu.Lock()
	h.kc.defs.groups = []Group{{ID: "G", Name: "Ops"}, {ID: "G2", Name: "Ops2"}, {ID: "GV", Name: "Both"}, {ID: "GX", Name: "Gone"},
		{ID: "GA", Name: "Odd"}}
	h.kc.defs.members = map[string][]string{"both": {"G"}, "two": {"GV"}, "twice": {"G", "G2"}, "adm": {"G"}, "gone": {"GX"}, "odd": {"GA"}}
	h.kc.defs.roles = map[string][]string{"G": {"operator"}, "G2": {"operator"}, "GV": {"operator", "viewer"}, "GA": {"auditor"}}
	h.kc.mu.Unlock()
	h.kc.fail = func(method, path string) error {
		if strings.HasPrefix(path, "/groups/GX/role-mappings") {
			return notFound(path)
		}
		return nil
	}
	d, err := NewDirectory(DirectoryDeps{Users: unlockedUsers{h.users}, Designations: h.designations})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := d.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]PersonRow{}
	for _, r := range rows {
		by[r.ID] = r
		if r.Role != r.OwnRole {
			t.Errorf("TC-1195-14 %s: role %q, ownRole %q", r.ID, r.Role, r.OwnRole)
		}
	}
	for sub, want := range map[string]struct {
		eff  []string
		from map[string][]string
	}{
		"own":   {[]string{"viewer"}, nil},
		"both":  {[]string{"operator", "viewer"}, map[string][]string{"operator": {"Ops"}}},
		"two":   {[]string{"operator", "viewer"}, map[string][]string{"operator": {"Both"}, "viewer": {"Both"}}},
		"twice": {[]string{"operator"}, map[string][]string{"operator": {"Ops", "Ops2"}}},
		"adm":   {[]string{"admin", "operator"}, map[string][]string{"operator": {"Ops"}}},
		"gone":  {[]string{}, nil},
		"none":  {[]string{}, nil},
	} {
		r := by[sub]
		if !slices.Equal(r.EffectiveRoles, want.eff) || r.EffectiveRoles == nil || !maps.EqualFunc(r.RoleFrom, want.from, slices.Equal) {
			t.Errorf("TC-1195-14 %s: effective %v, from %v; want %v, %v", sub, r.EffectiveRoles, r.RoleFrom, want.eff, want.from)
		}
	}
	b, _ := json.Marshal(by["none"])
	if !strings.Contains(string(b), `"effectiveRoles":[]`) || strings.Contains(string(b), "roleFrom") {
		t.Errorf("TC-1195-14 no roles: %s", b)
	}
	// A group carrying any role, one the table lacks included, means not
	// waiting (geekdojo/geekdojo-brain#1288, row A16).
	if by["two"].Waiting || by["odd"].Waiting || !by["none"].Waiting {
		t.Errorf("TC-1195-14 waiting: two %v, odd %v, none %v", by["two"].Waiting, by["odd"].Waiting, by["none"].Waiting)
	}
	holders, err := h.users.ConsoleRoleHolders(t.Context())
	if err != nil || !holders["two"] || !holders["own"] || !holders["twice"] || !holders["odd"] || holders["none"] || holders["gone"] {
		t.Errorf("TC-1195-14 ConsoleRoleHolders: %v, %v", holders, err)
	}
	w, err := NewWaiting(h.users, h.designations)
	if err != nil {
		t.Fatal(err)
	}
	waiting := 0
	for _, r := range rows {
		if r.Waiting {
			waiting++
		}
	}
	if n, err := w.Count(t.Context()); err != nil || n != waiting {
		t.Errorf("TC-1195-14 Count %d, %v; the list has %d waiting", n, err, waiting)
	}

	// TC-1195-24: the groups read.
	groups, err := d.Groups(t.Context())
	wantGroups := []Group{{ID: "G", Name: "Ops", Roles: []string{"operator"}}, {ID: "G2", Name: "Ops2", Roles: []string{"operator"}},
		{ID: "GV", Name: "Both", Roles: []string{"operator", "viewer"}}, {ID: "GA", Name: "Odd", Roles: []string{"auditor"}}}
	if err != nil || !slices.EqualFunc(groups, wantGroups, func(a, b Group) bool {
		return a.ID == b.ID && a.Name == b.Name && slices.Equal(a.Roles, b.Roles)
	}) {
		t.Errorf("TC-1195-24 Directory.Groups: %+v, %v", groups, err)
	}
	plain, err := h.users.Groups(t.Context())
	if err != nil || len(plain) != 5 || plain[0].Roles != nil {
		t.Errorf("TC-1195-24 Users.Groups changed: %+v, %v", plain, err)
	}
	if b, _ := json.Marshal(Group{ID: "g", Name: "n"}); string(b) != `{"id":"g","name":"n"}` {
		t.Errorf("TC-1195-24 no roles: %s", b)
	}
	if b, _ := json.Marshal(Group{ID: "g", Name: "n", Roles: []string{"operator", "viewer"}}); !strings.Contains(string(b), `"roles":["operator","viewer"]`) {
		t.Errorf("TC-1195-24 two roles: %s", b)
	}

	for _, fail := range []string{"/groups?", "/groups/G/role-mappings"} {
		h.kc.fail = func(method, path string) error {
			if strings.HasPrefix(path, fail) {
				return &idclient.Error{Op: "admin", Path: path, Status: http.StatusServiceUnavailable, Kind: idclient.ErrUnreachable}
			}
			return nil
		}
		var re *ReadError
		if _, err := d.List(t.Context()); !errors.As(err, &re) {
			t.Errorf("TC-1195-14 List with %s failing: %v", fail, err)
		}
		if _, err := w.Count(t.Context()); err == nil {
			t.Errorf("TC-1195-14 Count with %s failing", fail)
		}
		if _, err := d.Groups(t.Context()); err == nil {
			t.Errorf("TC-1195-24 Groups with %s failing", fail)
		}
	}
}

// TC-1195-15: Administrators is keyed on the admin role, held directly or
// through a group of any set that holds it.
func TestUsers_TC1195_15_Administrators(t *testing.T) {
	h := newRepairHarness(t)
	h.kc.mu.Lock()
	h.kc.users = map[string]*kcUser{}
	h.kc.mu.Unlock()
	h.kc.add(person{sub: "A", name: "a", enabled: true, console: []string{"admin"}, directAdmin: true})
	h.kc.add(person{sub: "B", name: "b", enabled: false})
	h.kc.add(person{sub: "C", name: "c", enabled: true})
	h.kc.add(person{sub: "D", name: "d", enabled: true, console: []string{"admin"}, directAdmin: true})
	h.kc.mu.Lock()
	h.kc.defs.groups = []Group{{ID: "ga", Name: "Admins"}, {ID: "go", Name: "Ops"}}
	h.kc.defs.members = map[string][]string{"B": {"ga"}, "C": {"go"}, "D": {"ga"}}
	h.kc.defs.roles = map[string][]string{"ga": {"admin", "viewer"}, "go": {"operator", "viewer"}}
	h.kc.mu.Unlock()
	admins, err := h.users.Administrators(t.Context())
	var ids []string
	for _, a := range admins {
		ids = append(ids, a.ID)
	}
	if slices.Sort(ids); err != nil || !slices.Equal(ids, []string{"A", "B", "D"}) {
		t.Errorf("TC-1195-15 Administrators: %v, %v", ids, err)
	}
	en, err := h.users.EnabledAdmins(t.Context())
	if slices.Sort(en); err != nil || !slices.Equal(en, []string{"A", "D"}) {
		t.Errorf("TC-1195-15 EnabledAdmins: %v, %v", en, err)
	}
	targets, err := h.resets(t, &recSubmit{}, acceptAll{}).Targets(t.Context())
	if err != nil || !slices.ContainsFunc(targets, func(x RepairTarget) bool { return x.ID == "B" }) {
		t.Errorf("TC-1195-15 Targets: %+v, %v", targets, err)
	}

	// The only enabled administrator, through a group, gets the
	// last-administrator line.
	h.kc.mu.Lock()
	h.kc.users = map[string]*kcUser{}
	h.kc.mu.Unlock()
	h.kc.add(person{sub: "G", name: "g", enabled: true})
	h.kc.mu.Lock()
	h.kc.defs.members = map[string][]string{"G": {"ga"}}
	h.kc.mu.Unlock()
	// The listing and the codes are the watch's own fakes; Administrators
	// is the real one over the fake Admin API.
	wu := newWatchUsers()
	wu.add(Listed{ID: "G", Person: Person{Username: "g", Enabled: true, RequireMFA: true}}, 2, false)
	cw, err := NewCodesWatch(adminsOver{watchUsers: wu, admins: h.users})
	if err != nil {
		t.Fatal(err)
	}
	if a := cw.Alerts(t.Context(), now1195); len(a) != 1 || a[0].Title != "An administrator's recovery codes are running low. This is the last administrator." {
		t.Errorf("TC-1195-15 CodesWatch: %+v", a)
	}
	h.kc.fail = func(method, path string) error {
		if strings.HasPrefix(path, "/groups/ga/role-mappings") {
			return &idclient.Error{Op: "admin", Path: path, Status: http.StatusServiceUnavailable, Kind: idclient.ErrUnreachable}
		}
		return nil
	}
	if _, err := h.resets(t, &recSubmit{}, acceptAll{}).Targets(t.Context()); err == nil {
		t.Error("TC-1195-15 Targets with the group roles read failing")
	}
	if a := cw.Alerts(t.Context(), now1195); a != nil {
		t.Errorf("TC-1195-15 CodesWatch with the group roles read failing: %+v", a)
	}
}

// adminsOver is watchUsers whose Administrators are admins'.
type adminsOver struct {
	*watchUsers
	admins *Users
}

func (a adminsOver) Administrators(ctx context.Context) ([]Account, error) {
	return a.admins.Administrators(ctx)
}

// unlockedUsers is Users whose accounts are never locked and never signed
// in, reads the fake Admin API doesn't serve.
type unlockedUsers struct{ *Users }

func (unlockedUsers) Locked(context.Context, string) (bool, error)      { return false, nil }
func (unlockedUsers) LastSignIn(context.Context, string) (int64, error) { return 0, nil }
