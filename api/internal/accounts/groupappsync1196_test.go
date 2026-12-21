package accounts

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The sync of what each group's apps receive, its drain sink and the
// set_group_apps acknowledgement (geekdojo/geekdojo-brain#1196).

// syncUsers is GroupAppSyncUsers in memory: the groups, their members, each
// account's rasputin_groups_* values and the declared names; each read can
// fail, and each write is counted. dropWrite keeps no write (ErrNotKept);
// failWrite fails the write of the accounts it names.
type syncUsers struct {
	mu        sync.Mutex
	groups    []Group
	members   map[string][]string
	attrs     map[string]map[string][]string
	declared  map[string]bool
	gone      map[string]bool
	fail      map[string]error
	failWrite map[string]error
	dropWrite bool
	puts      map[string]int
	groupsN   int
}

func newSyncUsers() *syncUsers {
	return &syncUsers{members: map[string][]string{}, attrs: map[string]map[string][]string{}, declared: map[string]bool{},
		gone: map[string]bool{}, fail: map[string]error{}, failWrite: map[string]error{}, puts: map[string]int{}}
}

func (u *syncUsers) Groups(context.Context) ([]Group, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.groupsN++
	return slices.Clone(u.groups), u.fail["groups"]
}

func (u *syncUsers) GroupMembers(_ context.Context, id string) ([]string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.members[id]), u.fail["members"]
}

func (u *syncUsers) GroupsAttrs(context.Context) (map[string]map[string][]string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := map[string]map[string][]string{}
	for sub, a := range u.attrs {
		if len(a) > 0 {
			out[sub] = maps.Clone(a)
		}
	}
	return out, u.fail["attrs"]
}

func (u *syncUsers) DeclaredGroupsAttrs(context.Context) (map[string]bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return maps.Clone(u.declared), u.fail["declared"]
}

func (u *syncUsers) SetGroupsAttrs(_ context.Context, sub string, want map[string][]string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.puts[sub]++
	switch {
	case u.gone[sub]:
		return idclient.ErrNotFound
	case u.failWrite[sub] != nil:
		return u.failWrite[sub]
	case u.dropWrite:
		return ErrNotKept
	}
	u.attrs[sub] = maps.Clone(want)
	return nil
}

func (u *syncUsers) put(sub string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.puts[sub]
}

func (u *syncUsers) totalPuts() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := 0
	for _, x := range u.puts {
		n += x
	}
	return n
}

// mapRecord is a GroupAppReader in memory, whose read can fail.
type mapRecord struct {
	rows map[string][]string
	err  error
}

func (m *mapRecord) All(context.Context) (map[string][]string, error) { return m.rows, m.err }

type syncRig struct {
	s     *GroupAppSync
	users *syncUsers
	rec   *mapRecord
	apps  *fakeGroupApps
	log   *logkittest.Recorder
	lock  *countingLock
}

// newSyncRig is the sync over G "Family" listing ext-a, with member m1,
// ext-a declared.
func newSyncRig(t *testing.T) syncRig {
	t.Helper()
	slogger, rec := logkittest.New()
	r := syncRig{users: newSyncUsers(), rec: &mapRecord{rows: map[string][]string{"g": {"ext-a"}}}, apps: &fakeGroupApps{},
		log: rec, lock: &countingLock{}}
	r.users.groups = []Group{{ID: "g", Name: "Family"}}
	r.users.members["g"] = []string{"m1"}
	r.users.declared["rasputin_groups_ext-a"] = true
	r.apps.set(gaA, gaB)
	s, err := NewGroupAppSync(GroupAppSyncDeps{Users: r.users, Record: r.rec, Apps: r.apps, Lock: r.lock, Log: slogger})
	if err != nil {
		t.Fatal(err)
	}
	r.s = s
	return r
}

// TC-1196-09: Sync's upkeep over the real Users: a missing attribute
// written, a member who left cleared, a match untouched, a gone account
// skipped, the count returned; a shape change or an app unlisted clears
// it, the rows staying; no rows, as after an upgrade, writes nothing.
func TestGroupAppSync_TC1196_09_Upkeep(t *testing.T) {
	h := newGroupAppHarness(t)
	ctx := t.Context()
	g := h.groupWith(t, "Family", target, adminB)
	h.seedProfileAttr(groupsDeclaration("rasputin_groups_ext-a"))
	if n, err := h.appSync.Sync(ctx); err != nil || n != 0 || h.userPuts(target)+h.userPuts(adminB) != 0 {
		t.Errorf("TC-1196-09 no rows: %d, %v, %d PUTs", n, err, h.userPuts(target)+h.userPuts(adminB))
	}
	if err := h.groupApps.Set(ctx, g, []string{"ext-a"}); err != nil {
		t.Fatal(err)
	}
	// A member of G whose account is gone between the read and the write.
	h.kc.mu.Lock()
	h.kc.defs.members["ghost"] = []string{g}
	h.kc.mu.Unlock()
	h.kc.mu.Lock()
	h.kc.users[adminA].rep["attributes"].(map[string]any)["rasputin_groups_ext-a"] = []any{"Family"}
	h.kc.mu.Unlock()
	n, err := h.appSync.Sync(ctx)
	if err != nil || n != 3 {
		t.Fatalf("TC-1196-09: %d, %v", n, err)
	}
	family := map[string][]string{"rasputin_groups_ext-a": {"Family"}}
	if !reflect.DeepEqual(h.groupsAttrsOfSub(target), family) || !reflect.DeepEqual(h.groupsAttrsOfSub(adminB), family) ||
		len(h.groupsAttrsOfSub(adminA)) != 0 {
		t.Errorf("TC-1196-09: %v, %v, the non-member %v", h.groupsAttrsOfSub(target), h.groupsAttrsOfSub(adminB), h.groupsAttrsOfSub(adminA))
	}
	before := h.userPuts(target)
	if n, err := h.appSync.Sync(ctx); err != nil || n != 0 || h.userPuts(target) != before {
		t.Errorf("TC-1196-09 a match: %d, %v, %d PUTs", n, err, h.userPuts(target)-before)
	}
	// A member who left.
	h.kc.mu.Lock()
	h.kc.defs.members[adminB] = nil
	h.kc.mu.Unlock()
	if n, err := h.appSync.Sync(ctx); err != nil || n != 1 || len(h.groupsAttrsOfSub(adminB)) != 0 {
		t.Errorf("TC-1196-09 a member who left: %d, %v, %v", n, err, h.groupsAttrsOfSub(adminB))
	}
	// The shape changes, then the app is unlisted: cleared, rows kept.
	for what, apps := range map[string][]GroupApp{"to role": {{ClientID: "ext-a", Name: "App A", Shape: ShapeRole}}, "unlisted": nil} {
		h.groupAppSrc.set(gaA)
		if _, err := h.appSync.Sync(ctx); err != nil || len(h.groupsAttrsOfSub(target)) == 0 {
			t.Fatalf("TC-1196-09 %s: not restored: %v", what, err)
		}
		h.groupAppSrc.set(apps...)
		if n, err := h.appSync.Sync(ctx); err != nil || n != 1 || len(h.groupsAttrsOfSub(target)) != 0 {
			t.Errorf("TC-1196-09 %s: %d, %v, %v", what, n, err, h.groupsAttrsOfSub(target))
		}
		if rows := h.appRows(t); !reflect.DeepEqual(rows, map[string][]string{g: {"ext-a"}}) {
			t.Errorf("TC-1196-09 %s: the rows %v", what, rows)
		}
	}
}

// TC-1196-10: every failed read errors, writes nothing and leaves a run
// due; an outage is one WARN with err_kind, re-armed by a success; a failed
// write errors after the others were tried; the logs name clients only.
func TestGroupAppSync_TC1196_10_Failures(t *testing.T) {
	down := &idclient.Error{Op: "admin", Status: 503, Kind: idclient.ErrProtocol}
	for _, what := range []string{"groups", "record", "source", "members", "attrs", "declared"} {
		r := newSyncRig(t)
		switch what {
		case "record":
			r.rec.err = down
		case "source":
			r.apps.fail(down)
		default:
			r.users.fail[what] = down
		}
		for range 3 {
			if _, err := r.s.Sync(t.Context()); err == nil {
				t.Errorf("TC-1196-10 %s: no error", what)
			}
		}
		if r.users.totalPuts() != 0 || !r.s.isDue() {
			t.Errorf("TC-1196-10 %s: %d PUTs, due %v", what, r.users.totalPuts(), r.s.isDue())
		}
		warns := eventsAt(r.log, slog.LevelWarn, "accounts.group_apps.unsynced")
		if len(warns) != 1 {
			t.Fatalf("TC-1196-10 %s: %d WARNs", what, len(warns))
		}
		if k, _ := logkittest.Attr(warns[0], "err_kind"); k == "" {
			t.Errorf("TC-1196-10 %s: no err_kind", what)
		}
		r.rec.err, r.users.fail = nil, map[string]error{}
		r.apps.fail(nil)
		if _, err := r.s.Sync(t.Context()); err != nil || r.s.isDue() {
			t.Fatalf("TC-1196-10 %s: the recovery %v", what, err)
		}
		r.users.fail["groups"] = down
		_, _ = r.s.Sync(t.Context())
		if n := len(eventsAt(r.log, slog.LevelWarn, "accounts.group_apps.unsynced")); n != 2 {
			t.Errorf("TC-1196-10 %s: after a success the next outage logged %d WARNs in all", what, n)
		}
	}

	// One account's write fails: the others are tried, the run errors and
	// stays due.
	r := newSyncRig(t)
	r.users.members["g"] = []string{"m1", "m2", "m3"}
	r.users.failWrite["m2"] = down
	if _, err := r.s.Sync(t.Context()); err == nil || !r.s.isDue() || r.users.put("m1") != 1 || r.users.put("m3") != 1 {
		t.Errorf("TC-1196-10 a failed write: %v, due %v, puts %v", err, r.s.isDue(), r.users.puts)
	}

	// The undeclared and not-kept records carry client ids and counts, and
	// no group name or user id.
	r = newSyncRig(t)
	r.rec.rows = map[string][]string{"g": {"ext-a", "ext-b"}}
	r.users.dropWrite = true
	_, _ = r.s.Sync(t.Context())
	und := eventsAt(r.log, slog.LevelError, "accounts.group_apps.undeclared")
	nk := eventsAt(r.log, slog.LevelWarn, "accounts.group_apps.not_kept")
	if len(und) != 1 || len(nk) != 1 {
		t.Fatalf("TC-1196-10: %d undeclared, %d not kept:\n%s", len(und), len(nk), r.log.Text())
	}
	if c, _ := logkittest.Attr(und[0], "clients"); c != "ext-b" {
		t.Errorf("TC-1196-10: undeclared clients %q", c)
	}
	if a, _ := logkittest.Attr(und[0], "attrs"); a != "1" {
		t.Errorf("TC-1196-10: undeclared attrs %q", a)
	}
	if c, _ := logkittest.Attr(nk[0], "clients"); c != "ext-a" {
		t.Errorf("TC-1196-10: not-kept clients %q", c)
	}
	if a, _ := logkittest.Attr(nk[0], "accounts"); a != "1" {
		t.Errorf("TC-1196-10: not-kept accounts %q", a)
	}
	for _, rec := range r.log.Records() {
		if text := recText(rec); strings.Contains(text, "Family") || strings.Contains(text, "m1") {
			t.Errorf("TC-1196-10: a record names a group or an account: %s", text)
		}
	}
}

// TC-1196-11: the drain sink: due on the first pass and after a group, a
// membership or an account update, nothing else; PassEnded runs only when
// due and under the lock; the sync's own writes don't loop; the constructor.
func TestGroupAppSync_TC1196_11_DrainSink(t *testing.T) {
	ctx := t.Context()
	r := newSyncRig(t)
	if !r.s.isDue() {
		t.Error("TC-1196-11: a new sync is not due")
	}
	r.s.PassStarted(ctx, 1)
	r.s.PassEnded(ctx, 1)
	if r.s.isDue() || r.users.groupsN != 1 || r.users.put("m1") != 1 {
		t.Errorf("TC-1196-11: after the first pass: due %v, %d runs, %d PUTs", r.s.isDue(), r.users.groupsN, r.users.put("m1"))
	}
	r.s.PassEnded(ctx, 2)
	if r.users.groupsN != 1 {
		t.Error("TC-1196-11: a pass with nothing due ran the sync")
	}
	for _, e := range []events.AdminEvent{{ResourceType: "GROUP", OperationType: "UPDATE"}, {ResourceType: "GROUP", OperationType: "DELETE"},
		{ResourceType: "GROUP_MEMBERSHIP", OperationType: "CREATE"}, {ResourceType: "USER", OperationType: "UPDATE"}} {
		r.s.AdminEvent(ctx, e)
		if !r.s.isDue() {
			t.Errorf("TC-1196-11: %+v didn't make it due", e)
		}
		r.s.PassEnded(ctx, 3)
	}
	for _, e := range []events.AdminEvent{{ResourceType: "USER", OperationType: "CREATE"}, {ResourceType: "USER", OperationType: "DELETE"},
		{ResourceType: "USER", OperationType: "ACTION"}, {ResourceType: "CLIENT_ROLE_MAPPING", OperationType: "CREATE"},
		{ResourceType: "CLIENT", OperationType: "UPDATE"}} {
		r.s.AdminEvent(ctx, e)
		if r.s.isDue() {
			t.Errorf("TC-1196-11: %+v made it due", e)
		}
	}
	// Under the lock: PassEnded waits for it.
	r.s.AdminEvent(ctx, events.AdminEvent{ResourceType: "GROUP"})
	r.lock.Lock()
	done := make(chan struct{})
	go func() { r.s.PassEnded(ctx, 4); close(done) }()
	waitFor(t, "PassEnded waiting for the accounts lock", func() bool { return r.lock.waiting.Load() == 1 })
	select {
	case <-done:
		t.Error("TC-1196-11: PassEnded ran without the lock")
	default:
	}
	r.lock.Unlock()
	<-done

	// No loop: k accounts written, their k USER UPDATE events, one run, no
	// PUT, not due after.
	r = newSyncRig(t)
	r.users.members["g"] = []string{"m1", "m2", "m3"}
	k, err := r.s.Sync(ctx)
	if err != nil || k != 3 {
		t.Fatalf("TC-1196-11: %d, %v", k, err)
	}
	runs, puts := r.users.groupsN, r.users.totalPuts()
	for range k {
		r.s.AdminEvent(ctx, events.AdminEvent{ResourceType: "USER", OperationType: "UPDATE", ResourcePath: "users/m"})
	}
	r.s.PassEnded(ctx, 5)
	r.s.PassEnded(ctx, 6)
	if r.users.groupsN != runs+1 || r.users.totalPuts() != puts || r.s.isDue() {
		t.Errorf("TC-1196-11 no loop: %d runs, %d PUTs, due %v", r.users.groupsN-runs, r.users.totalPuts()-puts, r.s.isDue())
	}

	slogger, _ := logkittest.New()
	full := GroupAppSyncDeps{Users: r.users, Record: r.rec, Apps: r.apps, Lock: r.lock, Log: slogger}
	for i := range 5 {
		d := full
		switch i {
		case 0:
			d.Users = nil
		case 1:
			d.Record = nil
		case 2:
			d.Apps = nil
		case 3:
			d.Lock = nil
		case 4:
			d.Log = nil
		}
		if _, err := NewGroupAppSync(d); err == nil {
			t.Errorf("TC-1196-11: NewGroupAppSync took a nil collaborator (%d)", i)
		}
	}
}

// TC-1196-28: neither an undeclared attribute nor a write not kept loops
// (F-1196-07).
func TestGroupAppSync_TC1196_28_NoLoop(t *testing.T) {
	ctx := t.Context()
	r := newSyncRig(t)
	r.users.declared = map[string]bool{}
	if _, err := r.s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		r.s.PassEnded(ctx, uint64(i))
	}
	r.s.AdminEvent(ctx, events.AdminEvent{ResourceType: "GROUP"})
	r.s.PassEnded(ctx, 9)
	und := eventsAt(r.log, slog.LevelError, "accounts.group_apps.undeclared")
	if r.users.put("m1") != 0 || r.s.isDue() || r.users.groupsN != 2 || len(und) != 1 {
		t.Errorf("TC-1196-28 undeclared: %d PUTs, due %v, %d runs, %d ERRORs", r.users.put("m1"), r.s.isDue(), r.users.groupsN, len(und))
	} else if c, _ := logkittest.Attr(und[0], "clients"); c != "ext-a" {
		t.Errorf("TC-1196-28: clients %q", c)
	}

	r = newSyncRig(t)
	r.users.dropWrite = true
	if _, err := r.s.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	r.s.AdminEvent(ctx, events.AdminEvent{ResourceType: "USER", OperationType: "UPDATE"})
	for i := range 3 {
		r.s.PassEnded(ctx, uint64(i))
	}
	nk := eventsAt(r.log, slog.LevelWarn, "accounts.group_apps.not_kept")
	if r.users.put("m1") != 1 || r.s.isDue() || len(nk) != 1 {
		t.Errorf("TC-1196-28 not kept: %d PUTs, due %v, %d WARNs", r.users.put("m1"), r.s.isDue(), len(nk))
	} else if c, _ := logkittest.Attr(nk[0], "clients"); c != "ext-a" {
		t.Errorf("TC-1196-28: clients %q", c)
	}
	// A new want allows exactly one more PUT.
	r.users.groups = []Group{{ID: "g", Name: "Household"}}
	r.s.AdminEvent(ctx, events.AdminEvent{ResourceType: "GROUP", OperationType: "UPDATE"})
	for i := range 3 {
		r.s.AdminEvent(ctx, events.AdminEvent{ResourceType: "USER", OperationType: "UPDATE"})
		r.s.PassEnded(ctx, uint64(10+i))
	}
	if r.users.put("m1") != 2 {
		t.Errorf("TC-1196-28: %d PUTs after the want changed, want 2", r.users.put("m1"))
	}
}

// groupRolesFake is a GroupRolesReader in memory.
type groupRolesFake struct {
	roles map[string][]string
	err   error
}

func (g *groupRolesFake) GroupRoles(_ context.Context, id string) ([]string, error) {
	if g.err != nil {
		return nil, g.err
	}
	r, ok := g.roles[id]
	if !ok {
		return nil, authz.ErrNoGroup
	}
	return r, nil
}

func groupAppsAcks(t *testing.T, roles GroupRolesReader, rows GroupAppReader) *Acks {
	t.Helper()
	a, err := NewAcks(AcksDeps{Facts: &factsCheck{}, Apps: NoAppSignIns{}, GroupRoles: roles, GroupAppRows: rows})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TC-1196-15: the privileged warning: its sentence and plural forms, its
// token, the same for a catalog-style app, and no confirmation where none
// is needed.
func TestGroupAppAcks_TC1196_15_PrivilegedWarning(t *testing.T) {
	ctx := context.Background()
	roles := &groupRolesFake{roles: map[string][]string{"g-op": {"operator", "viewer"}, "g-admin": {"admin"}, "g-both": {"admin", "operator"},
		"g-view": {"viewer"}, "g-none": {}}}
	rows := &mapRecord{rows: map[string][]string{"g-op": {"ext-z"}}}
	a := groupAppsAcks(t, roles, rows)
	confirm := func(gid string, clients []string, token string) *Confirmation {
		t.Helper()
		spec := `{"groupId":"` + gid + `","clients":["` + strings.Join(clients, `","`) + `"]}`
		if clients == nil {
			spec = `{"groupId":"` + gid + `","clients":[]}`
		}
		c, err := a.Confirm(ctx, KindSetGroupApps, []byte(spec), token)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	const one = "People in this group get the Operator role in Rasputin. This app will also receive the group's name. Some apps give administrator rights from group names."
	for _, app := range []string{"ext-a", "app-g"} {
		c := confirm("g-op", []string{app, "ext-z"}, "")
		if c == nil || c.Sentence != one || c.Token != stateToken(KindSetGroupApps, "g-op", "operator", app) {
			t.Errorf("TC-1196-15 %s: %+v", app, c)
		}
		if confirm("g-op", []string{app, "ext-z"}, c.Token) != nil {
			t.Errorf("TC-1196-15 %s: its token didn't pass", app)
		}
	}
	if c := confirm("g-admin", []string{"ext-a"}, ""); c == nil ||
		c.Sentence != "People in this group get the Administrator role in Rasputin. This app will also receive the group's name. Some apps give administrator rights from group names." {
		t.Errorf("TC-1196-15 admin: %+v", c)
	}
	if c := confirm("g-both", []string{"ext-a", "ext-b"}, ""); c == nil ||
		c.Sentence != "People in this group get the Administrator and Operator roles in Rasputin. These apps will also receive the group's name. Some apps give administrator rights from group names." {
		t.Errorf("TC-1196-15 plural: %+v", c)
	}
	for what, c := range map[string]*Confirmation{
		"viewer only":   confirm("g-view", []string{"ext-a"}, ""),
		"no role":       confirm("g-none", []string{"ext-a"}, ""),
		"nothing added": confirm("g-op", []string{"ext-z"}, ""),
		"cleared":       confirm("g-op", nil, ""),
		"a gone group":  confirm("g-gone", []string{"ext-a"}, ""),
	} {
		if c != nil {
			t.Errorf("TC-1196-15 %s: %+v", what, c)
		}
	}
}

// TC-1196-16: the token is bound to the roles and the added apps; a missing
// or failing reader is ErrIdentityUnavailable, never no confirmation.
func TestGroupAppAcks_TC1196_16_TokenAndReaders(t *testing.T) {
	ctx := context.Background()
	roles := &groupRolesFake{roles: map[string][]string{"g": {"operator"}}}
	rows := &mapRecord{rows: map[string][]string{}}
	a := groupAppsAcks(t, roles, rows)
	specA := []byte(`{"groupId":"g","clients":["ext-a"]}`)
	c, err := a.Confirm(ctx, KindSetGroupApps, specA, "")
	if err != nil || c == nil {
		t.Fatalf("TC-1196-16: %+v, %v", c, err)
	}
	roles.roles["g"] = []string{"admin"}
	if again, err := a.Confirm(ctx, KindSetGroupApps, specA, c.Token); err != nil || again == nil {
		t.Errorf("TC-1196-16: the token passed after the role changed: %+v, %v", again, err)
	}
	roles.roles["g"] = []string{"operator"}
	if again, err := a.Confirm(ctx, KindSetGroupApps, []byte(`{"groupId":"g","clients":["ext-b"]}`), c.Token); err != nil || again == nil {
		t.Errorf("TC-1196-16: the token passed for another app: %+v, %v", again, err)
	}
	down := errors.New("down")
	for what, acks := range map[string]*Acks{
		"no roles reader": groupAppsAcks(t, nil, rows),
		"no rows reader":  groupAppsAcks(t, roles, nil),
		"roles fail":      groupAppsAcks(t, &groupRolesFake{err: down}, rows),
		"rows fail":       groupAppsAcks(t, roles, &mapRecord{err: down}),
	} {
		if c, err := acks.Confirm(ctx, KindSetGroupApps, specA, ""); !errors.Is(err, ErrIdentityUnavailable) || c != nil {
			t.Errorf("TC-1196-16 %s: %+v, %v", what, c, err)
		}
	}
	if !Acknowledged(KindSetGroupApps) {
		t.Error("TC-1196-16: set_group_apps is not acknowledged")
	}
}
