package accounts

import (
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// Roles on groups 2 (geekdojo/geekdojo-brain#1195): a group carries a set
// of console roles, over #991's change harness: the real Users, guard,
// record and runner over the fake Admin API.

// setRoles gives the group id the console roles in the fake.
func (c *changeHarness) setRoles(id string, roles ...string) {
	c.kc.mu.Lock()
	defer c.kc.mu.Unlock()
	if c.kc.defs.roles == nil {
		c.kc.defs.roles = map[string][]string{}
	}
	c.kc.defs.roles[id] = slices.Clone(roles)
}

// rolesOf is the group's console roles in the fake, sorted.
func (c *changeHarness) rolesOf(id string) []string {
	c.kc.mu.Lock()
	defer c.kc.mu.Unlock()
	return slices.Sorted(slices.Values(c.kc.defs.roles[id]))
}

// roleWrites are the group console role writes sent.
func (c *changeHarness) roleWrites() []string {
	return c.log.only("group-add", "group-remove")
}

// record is the group-role record's rows.
func (c *changeHarness) record(t *testing.T) map[string][]string {
	t.Helper()
	all, err := c.groupRoles.All(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// setGroupRoleJob runs set_group_role for adminA.
func (c *changeHarness) setGroupRoleJob(t *testing.T, id string, fresh bool, roles ...string) result {
	t.Helper()
	if roles == nil {
		roles = []string{}
	}
	return c.run(t, adminSubmitter, KindSetGroupRole, GroupRoleSpec{GroupID: id, Roles: roles}, fresh, "")
}

// accountsOut is the change step's recorded accounts, sorted.
func accountsOut(r result) []string {
	var out []string
	for _, a := range r.out(StepChange)["accounts"].([]any) {
		out = append(out, a.(string))
	}
	slices.Sort(out)
	return out
}

// TC-1195-03: set_group_role normalises the set once, writes G's console
// roles and reads them back under the accounts lock, then records the same
// set; the outcome lists the members' ids and no names.
func TestGroupRole_TC1195_03_StoresTheSet(t *testing.T) {
	h := newChangeHarness(t)
	g := h.groupWith(t, "Family", target, adminB)
	var mu sync.Mutex
	var seq, free []string
	h.kc.observe = func(method, rel string) {
		if !strings.HasPrefix(rel, "/groups/"+g+"/role-mappings") {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		seq = append(seq, method)
		if h.lock.mu.TryLock() {
			h.lock.mu.Unlock()
			free = append(free, method+" "+rel)
		}
	}
	r := h.setGroupRoleJob(t, g, true, "viewer", "operator", "viewer")
	h.kc.observe = nil
	if r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("TC-1195-03: %s %q", r.job.Status, r.job.Error)
	}
	if w := h.roleWrites(); !slices.Equal(w, []string{"group-add:" + g + ":operator", "group-add:" + g + ":viewer"}) {
		t.Errorf("TC-1195-03: writes %v", w)
	}
	// The guard's read, the helper's read, one POST, the read-back.
	if i := slices.Index(seq, http.MethodPost); i < 0 || i == len(seq)-1 || seq[len(seq)-1] != http.MethodGet || slices.Contains(seq, http.MethodDelete) {
		t.Errorf("TC-1195-03: the role-mapping calls %v, want the POST then the read-back", seq)
	}
	if len(free) != 0 {
		t.Errorf("TC-1195-03: calls with the accounts lock free: %v", free)
	}
	if rec := h.record(t); !maps.EqualFunc(rec, map[string][]string{g: {"operator", "viewer"}}, slices.Equal) ||
		!slices.Equal(h.rolesOf(g), rec[g]) {
		t.Errorf("TC-1195-03: record %v, Keycloak %v", rec, h.rolesOf(g))
	}
	if got := accountsOut(r); !slices.Equal(got, []string{adminB, target}) {
		t.Errorf("TC-1195-03: accounts %v", got)
	}
	res := string(r.step(StepChange).Result)
	for _, name := range []string{"targetname", "adminb", "Family", "@example.invalid"} {
		if strings.Contains(res, name) {
			t.Errorf("TC-1195-03: the outcome names %q: %s", name, res)
		}
	}
}

// TC-1195-04: the guard's refusals of set_group_role: the last
// administrator (keyed on admin), the fresh mark for a raise, and a missing
// group; none writes or records anything.
func TestGroupRole_TC1195_04_Refusals(t *testing.T) {
	h := newChangeHarness(t)
	g := h.onlyAdminThrough(t)
	h.setRoles(g, "admin", "viewer")
	for _, roles := range [][]string{{}, {"viewer"}, {"operator"}} {
		r := h.setGroupRoleJob(t, g, true, roles...)
		if r.job.Status != jobs.StatusFailed || r.job.Error != sentenceLastAdmin {
			t.Errorf("TC-1195-04 %v: %s %q, want %q", roles, r.job.Status, r.job.Error, sentenceLastAdmin)
		}
	}
	if w := h.roleWrites(); len(w) != 0 || len(h.record(t)) != 0 {
		t.Errorf("TC-1195-04: writes %v, record %v", w, h.record(t))
	}
	if r := h.setGroupRoleJob(t, g, true, "admin"); r.job.Status != jobs.StatusSucceeded || !slices.Equal(h.rolesOf(g), []string{"admin"}) {
		t.Errorf("TC-1195-04 dropping viewer: %s %q, roles %v", r.job.Status, r.job.Error, h.rolesOf(g))
	}

	h = newChangeHarness(t)
	const sentenceRaise = "Giving a privileged role needs you to sign in again first. Start it again from Accounts."
	empty := h.groupWith(t, "Empty", target)
	if r := h.setGroupRoleJob(t, empty, false, "operator"); r.job.Status != jobs.StatusFailed || r.job.Error != sentenceRaise {
		t.Errorf("TC-1195-04 operator without the mark: %s %q", r.job.Status, r.job.Error)
	}
	viewers := h.groupWith(t, "Viewers", target)
	h.setRoles(viewers, "viewer")
	if r := h.setGroupRoleJob(t, viewers, false, "operator", "viewer"); r.job.Status != jobs.StatusFailed || r.job.Error != sentenceRaise {
		t.Errorf("TC-1195-04 adding operator without the mark: %s %q", r.job.Status, r.job.Error)
	}
	if w := h.roleWrites(); len(w) != 0 || len(h.record(t)) != 0 {
		t.Errorf("TC-1195-04 refused raises wrote %v, recorded %v", w, h.record(t))
	}
	if r := h.setGroupRoleJob(t, empty, false, "viewer"); r.job.Status != jobs.StatusSucceeded {
		t.Errorf("TC-1195-04 viewer without the mark: %s %q", r.job.Status, r.job.Error)
	}
	admins := h.groupWith(t, "Admins", adminB)
	if r := h.setGroupRoleJob(t, admins, false, "operator"); r.job.Status != jobs.StatusSucceeded {
		t.Errorf("TC-1195-04 operator to administrators without the mark: %s %q", r.job.Status, r.job.Error)
	}
	if r := h.setGroupRoleJob(t, "g-gone", true, "viewer"); r.job.Status != jobs.StatusFailed || r.job.Error != "That group no longer exists." {
		t.Errorf("TC-1195-04 a missing group: %s %q", r.job.Status, r.job.Error)
	}
}

// TC-1195-05: a failed write keeps the definition's sentence and records
// nothing; a set not kept is the not-kept sentence at ERROR; a record write
// that fails after the identity service kept the set has its own sentence.
func TestGroupRole_TC1195_05_FailurePaths(t *testing.T) {
	for _, method := range []string{http.MethodDelete, http.MethodPost} {
		h := newChangeHarness(t)
		g := h.groupWith(t, "Family", target)
		h.setRoles(g, "operator")
		h.kc.fail = func(m, path string) error {
			if m == method && strings.HasPrefix(path, "/groups/"+g+"/role-mappings") {
				return &idclient.Error{Op: "admin", Path: path, Status: http.StatusServiceUnavailable, Kind: idclient.ErrUnreachable}
			}
			return nil
		}
		if r := h.setGroupRoleJob(t, g, true, "viewer"); r.job.Error != sentenceDefinition || len(h.record(t)) != 0 {
			t.Errorf("TC-1195-05 a failed %s: %q, record %v", method, r.job.Error, h.record(t))
		}
	}

	h := newChangeHarness(t)
	g := h.groupWith(t, "Family", target)
	h.kc.mu.Lock()
	h.kc.defs.dropRoleWrite = true
	h.kc.mu.Unlock()
	if r := h.setGroupRoleJob(t, g, true, "viewer"); r.job.Error != sentenceNotKept || len(h.record(t)) != 0 {
		t.Errorf("TC-1195-05 not kept: %q, record %v", r.job.Error, h.record(t))
	}
	h.failedRecord(t, "TC-1195-05", slog.LevelError, "accounts.set_group_role.failed")

	h = newChangeHarness(t)
	g = h.groupWith(t, "Family", target)
	if err := h.groupRoles.Close(); err != nil {
		t.Fatal(err)
	}
	if r := h.setGroupRoleJob(t, g, true, "viewer"); r.job.Error != sentenceGroupRoleRecord || !slices.Equal(h.rolesOf(g), []string{"viewer"}) {
		t.Errorf("TC-1195-05 a failed record: %q, Keycloak %v", r.job.Error, h.rolesOf(g))
	}
}

// TC-1195-06: delete_group removes the group's record rows; rows of a group
// that no longer exists are no difference to the integrity check.
func TestGroupRole_TC1195_06_DeleteGroupAndTheRecord(t *testing.T) {
	h := newChangeHarness(t)
	g := h.groupWith(t, "Family", target)
	if r := h.setGroupRoleJob(t, g, true, "operator", "viewer"); r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("TC-1195-06: %s %q", r.job.Status, r.job.Error)
	}
	if r := h.run(t, adminSubmitter, KindDeleteGroup, GroupIDSpec{GroupID: g}, false, ""); r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("TC-1195-06 delete: %s %q", r.job.Status, r.job.Error)
	}
	if rec := h.record(t); len(rec) != 0 {
		t.Errorf("TC-1195-06: the record after delete_group: %v", rec)
	}
	if err := h.groupRoles.Set(t.Context(), "g-gone", []string{"operator"}); err != nil {
		t.Fatal(err)
	}
	before := len(h.roleWrites())
	ic := newIntegrity(t, h.users, h.groupRoles, h.lock)
	ic.g.Check(t.Context())
	if len(h.roleWrites()) != before || ic.g.Alerts(t.Context(), now1195) != nil || ic.g.ControlGate(t.Context()) != nil {
		t.Errorf("TC-1195-06: a vanished group's rows: writes %v, alerts %v", h.roleWrites(), ic.g.Alerts(t.Context(), now1195))
	}
}

// TC-1195-09: each group Job's console_sessions step refreshes every
// account its change step recorded, once; a store failure ends that
// account's sessions with one WARN naming no one; sessions neither
// rewritten nor ended fail the step; no account is a zero count.
func TestGroupRole_TC1195_09_ConsoleSessions(t *testing.T) {
	jobsOf := map[string]func(h *changeHarness, g string) result{
		KindSetGroups: func(h *changeHarness, g string) result {
			return h.run(t, adminSubmitter, KindSetGroups, GroupsSpec{AccountID: target, GroupIDs: []string{}}, false, "")
		},
		KindSetGroupRole: func(h *changeHarness, g string) result { return h.setGroupRoleJob(t, g, true, "viewer") },
		KindDeleteGroup: func(h *changeHarness, g string) result {
			return h.run(t, adminSubmitter, KindDeleteGroup, GroupIDSpec{GroupID: g}, false, "")
		},
	}
	for kind, run := range jobsOf {
		h := newChangeHarness(t)
		g := h.groupWith(t, "Family", target)
		h.setRoles(g, "operator")
		before := h.log.exact("console-refresh")
		r := run(h, g)
		out := r.out(StepConsoleSessions)
		n := len(accountsOut(r))
		if r.job.Status != jobs.StatusSucceeded || n == 0 || h.log.exact("console-refresh")-before != n || out["refreshed"] != float64(n) {
			t.Errorf("TC-1195-09 %s: %s %q, %d accounts, %d refreshes, outcome %v", kind, r.job.Status, r.job.Error, n,
				h.log.exact("console-refresh")-before, out)
		}
	}

	h := newChangeHarness(t)
	g := h.groupWith(t, "Family", target)
	h.rc.setErr = errors.New("the store is down")
	r := h.setGroupRoleJob(t, g, true, "viewer")
	if out := r.out(StepConsoleSessions); r.job.Status != jobs.StatusSucceeded || out["ended"] != float64(1) || h.log.exact("console") != 1 {
		t.Errorf("TC-1195-09 a store failure: %s %q, outcome %v", r.job.Status, r.job.Error, out)
	}
	var warns []slog.Record
	for _, rec := range h.clog.Matching(slog.LevelWarn, "") {
		if ev, _ := logkittest.Attr(rec, "event"); ev == KindSetGroupRole+".refresh_failed" {
			warns = append(warns, rec)
		}
	}
	if len(warns) != 1 {
		t.Fatalf("TC-1195-09: %d refresh_failed WARNs, want 1:\n%s", len(warns), h.clog.Text())
	}
	text := warns[0].Message
	warns[0].Attrs(func(a slog.Attr) bool { text += " " + a.Key + "=" + a.Value.String(); return true })
	if strings.Contains(text, target) || strings.Contains(text, "targetname") || strings.Contains(text, "sub=") {
		t.Errorf("TC-1195-09: the WARN names a person: %s", text)
	}
	h.rc.endErr = errors.New("the store is down")
	if r := h.setGroupRoleJob(t, g, true, "operator"); r.job.Status != jobs.StatusFailed || r.job.Error != sentenceConsoles {
		t.Errorf("TC-1195-09 neither rewritten nor ended: %s %q", r.job.Status, r.job.Error)
	}
	h.rc.setErr, h.rc.endErr = nil, nil
	nobody := h.groupWith(t, "Nobody")
	if r := h.setGroupRoleJob(t, nobody, true, "viewer"); r.job.Status != jobs.StatusSucceeded || r.out(StepConsoleSessions)["refreshed"] != float64(0) {
		t.Errorf("TC-1195-09 no account: %s %q, outcome %v", r.job.Status, r.job.Error, r.out(StepConsoleSessions))
	}
}

// roleEventsOf are the job's accounts.role_effective events, decoded, by
// account, each checked to decode into the audit record of its account.
func (c *changeHarness) roleEventsOf(t *testing.T, r result) map[string]audit.RoleEffective {
	t.Helper()
	evs, err := c.jobs.ListEvents(t.Context(), r.job.ID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]audit.RoleEffective{}
	for _, e := range evs {
		if e.Type != string(audit.EventRoleEffective) {
			continue
		}
		var d audit.RoleEffective
		if err := json.Unmarshal(e.Data, &d); err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"targetname", "adminb", "admina", "@example.invalid", "Family"} {
			if strings.Contains(string(e.Data), s) {
				t.Errorf("the event carries %q: %s", s, e.Data)
			}
		}
		if d.Before == nil || d.After == nil || !slices.IsSorted(d.Before) || !slices.IsSorted(d.After) {
			t.Errorf("the event's sets: %s", e.Data)
		}
		rec, err := audit.FromJobEvent(r.job.ID, e.ID, audit.EventRoleEffective, adminA, e.Data)
		if err != nil || rec.Subject != d.Account || rec.Class != "role-effective" || rec.Ref != r.job.ID {
			t.Errorf("the event's record: %+v, %v", rec, err)
		}
		out[d.Account] = d
	}
	return out
}

// TC-1195-13: each role Job declares accounts.role_effective recorded, and
// its step appends one event for each account whose held set changed, with
// its cause; none for an unchanged account or a designation.
func TestGroupRole_TC1195_13_AuditEvents(t *testing.T) {
	h := newChangeHarness(t)
	wfs := h.changes.Workflows()
	defs, err := h.changes.DefinitionWorkflows(h.defUsers, h.apps, h.groupAppSrc)
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]bool{}
	for _, wf := range append(wfs, defs...) {
		if slices.Contains(wf.RecordedEvents, audit.EventRoleEffective) {
			declared[wf.Kind] = true
		}
	}
	for _, k := range []string{KindSetRoles, KindSetGroups, KindSetGroupRole, KindDeleteGroup} {
		if !declared[k] {
			t.Errorf("TC-1195-13: %s doesn't declare accounts.role_effective recorded", k)
		}
	}

	g := h.groupWith(t, "Family", target, adminB)
	// Viewer is already target's own: target's set is unchanged.
	r := h.setGroupRoleJob(t, g, true, "viewer")
	if evs := h.roleEventsOf(t, r); len(evs) != 1 || evs[adminB].Cause != causeGroupRole ||
		!slices.Equal(evs[adminB].Before, []string{"admin"}) || !slices.Equal(evs[adminB].After, []string{"admin", "viewer"}) {
		t.Errorf("TC-1195-13 an unchanged member: %+v", evs)
	}
	r = h.setGroupRoleJob(t, g, true, "operator", "viewer")
	evs := h.roleEventsOf(t, r)
	want := audit.RoleEffective{Account: target, Before: []string{"viewer"}, After: []string{"operator", "viewer"}, Cause: causeGroupRole, GroupID: g}
	if e, ok := evs[target]; !ok || len(evs) != 2 || !slices.Equal(e.Before, want.Before) || !slices.Equal(e.After, want.After) ||
		e.Cause != want.Cause || e.GroupID != g {
		t.Errorf("TC-1195-13 set_group_role: %+v, want %+v and admin-b", evs, want)
	}
	r = h.run(t, adminSubmitter, KindSetGroups, GroupsSpec{AccountID: target, GroupIDs: []string{}}, false, "")
	if evs := h.roleEventsOf(t, r); len(evs) != 1 || evs[target].Cause != causeGroupMembership ||
		!slices.Equal(evs[target].After, []string{"viewer"}) {
		t.Errorf("TC-1195-13 set_groups: %+v", evs)
	}
	r = h.run(t, adminSubmitter, KindDeleteGroup, GroupIDSpec{GroupID: g}, false, "")
	if evs := h.roleEventsOf(t, r); len(evs) != 1 || evs[adminB].Cause != causeGroupDeleted || evs[adminB].GroupID != g {
		t.Errorf("TC-1195-13 delete_group: %+v", evs)
	}
	r = h.run(t, adminSubmitter, KindSetRoles, RoleSpec{AccountID: adminB, Role: "operator"}, true, "")
	if evs := h.roleEventsOf(t, r); len(evs) != 1 || evs[adminB].Cause != causeOwn || evs[adminB].GroupID != "" ||
		!slices.Equal(evs[adminB].Before, []string{"admin"}) || !slices.Equal(evs[adminB].After, []string{"operator"}) {
		t.Errorf("TC-1195-13 set_roles: %s %q, %+v", r.job.Status, r.job.Error, evs)
	}
	h.kc.add(person{sub: "pc", name: "pc", email: "pc@example.invalid", enabled: true, creds: completeCreds, actions: []any{}})
	ops := h.groupWith(t, "Ops", "pc")
	h.setRoles(ops, "operator")
	r = h.run(t, adminSubmitter, KindSetRoles, RoleSpec{AccountID: "pc", Role: "operator"}, true, "")
	if evs := h.roleEventsOf(t, r); r.job.Status != jobs.StatusSucceeded || len(evs) != 0 {
		t.Errorf("TC-1195-13 own operator already held through a group: %s %q, %+v", r.job.Status, r.job.Error, evs)
	}
	h.kc.add(person{sub: "maya", name: "maya", email: "maya@example.invalid", enabled: true, creds: completeCreds, actions: []any{"CONFIGURE_TOTP"}})
	r = h.run(t, adminSubmitter, KindSetRoles, RoleSpec{AccountID: "maya", Role: "operator"}, true, "")
	if evs := h.roleEventsOf(t, r); r.out(StepChange)["outcome"] != outcomeDesignated || len(evs) != 0 {
		t.Errorf("TC-1195-13 a designation: %v, %+v", r.out(StepChange), evs)
	}
}

// TC-1195-16: a password reset converts only own roles into a designation,
// never roles held through a group; a break-glass repair reset never
// records admin held only through a group.
func TestGroupRole_TC1195_16_ResetsKeepGroupRoles(t *testing.T) {
	h := newRedesignateHarness(t)
	h.kc.add(person{sub: "gm", name: "gm", email: "gm@example.invalid", enabled: true, actions: []any{}, creds: completeCreds})
	g := h.groupWith(t, "Ops", "gm")
	h.setRoles(g, "operator", "viewer")
	r := h.reset(t, "gm")
	if r.job.Status != jobs.StatusSucceeded || r.outcome(t, StepRedesignate) != outcomeNotNeeded || h.log.exact("console") == 0 {
		t.Errorf("TC-1195-16 group roles only: %s %q, redesignate %q, calls %v", r.job.Status, r.job.Error, r.outcome(t, StepRedesignate), h.log.all())
	}
	if _, ok := h.designation(t, "gm"); ok || len(h.log.only("remove-console")) != 0 || !slices.Equal(h.rolesOf(g), []string{"operator", "viewer"}) {
		t.Errorf("TC-1195-16 group roles only: designated %v, writes %v", ok, h.writes())
	}

	h = newRedesignateHarness(t)
	admins := h.groupWith(t, "Admins", privTarget)
	h.setRoles(admins, "admin")
	if r := h.reset(t, privTarget); r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("TC-1195-16 own operator: %s %q", r.job.Status, r.job.Error)
	}
	x, ok := h.designation(t, privTarget)
	if !ok || x.ConsoleRole != "operator" || len(h.consoleOf(privTarget)) != 0 {
		t.Errorf("TC-1195-16 own operator: designation %+v (%v), own %v", x, ok, h.consoleOf(privTarget))
	}
	h.complete(privTarget)
	if g := h.grant(t, privTarget); g.job.Status != jobs.StatusSucceeded || !slices.Equal(h.consoleOf(privTarget), []string{"operator"}) {
		t.Errorf("TC-1195-16 the grant: %s %q, own %v", g.job.Status, g.job.Error, h.consoleOf(privTarget))
	}
	if r := h.run(t, adminSubmitter, KindSetGroups, GroupsSpec{AccountID: privTarget, GroupIDs: []string{}}, false, ""); r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("TC-1195-16 leaving Admins: %s %q", r.job.Status, r.job.Error)
	}
	if src, err := h.ra.RoleSources(t.Context(), privTarget); err != nil ||
		!slices.Equal(authz.HeldRoles(src.Own, src.Groups), []string{"operator"}) {
		t.Errorf("TC-1195-16 after leaving Admins: %+v, %v", src, err)
	}

	rh := newRepairHarness(t)
	rh.kc.add(person{sub: "ga", name: "ga", email: "ga@example.invalid", enabled: true, actions: []any{}, creds: completeCreds})
	ga := rh.groupWith(t, "Admins", "ga")
	rh.setRoles(ga, "admin")
	if r := rh.reset(t, "ga", "a fresh long passphrase"); r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("TC-1195-16 repair: %s %q", r.job.Status, r.job.Error)
	}
	if x, ok := rh.designation(t, "ga"); ok && x.ConsoleRole == "admin" {
		t.Errorf("TC-1195-16 repair recorded %+v", x)
	}
	if len(rh.consoleOf("ga")) != 0 || len(rh.log.only("add-console")) != 0 {
		t.Errorf("TC-1195-16 repair added an own role: %v", rh.consoleOf("ga"))
	}
	rh.setRoles(ga)
	if src, err := rh.ra.RoleSources(t.Context(), "ga"); err != nil || len(authz.HeldRoles(src.Own, src.Groups)) != 0 {
		t.Errorf("TC-1195-16 after the group's admin goes: %+v, %v", src, err)
	}

	h = newFaultyRedesignateHarness(t, "")
	h.kc.fail = func(method, path string) error {
		if method == http.MethodGet && strings.HasPrefix(path, "/users/"+privTarget+"/groups") {
			return &idclient.Error{Op: "admin", Path: path, Status: http.StatusServiceUnavailable, Kind: idclient.ErrUnreachable}
		}
		return nil
	}
	if r := h.reset(t, privTarget); r.job.Status != jobs.StatusFailed || r.step(StepRedesignate) == nil ||
		r.step(StepRedesignate).Status != jobs.StepFailed {
		t.Errorf("TC-1195-16 a failed RoleSources read: %s %q", r.job.Status, r.job.Error)
	}
}
