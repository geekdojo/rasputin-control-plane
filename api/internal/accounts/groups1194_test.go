package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// Roles on groups 1 (geekdojo/geekdojo-brain#1194) over #991's harness: the
// real Users, RoleAccounts and guard over the fake Admin API.

const sentenceLastAdmin = "This would leave nobody with the Administrator role. Give it to someone else first."

// setGroupRole gives the group id the console role in the fake ("" for
// none).
func (c *changeHarness) setGroupRole(id, role string) {
	c.kc.mu.Lock()
	defer c.kc.mu.Unlock()
	if c.kc.defs.roles == nil {
		c.kc.defs.roles = map[string][]string{}
	}
	c.kc.defs.roles[id] = nil
	if role != "" {
		c.kc.defs.roles[id] = []string{role}
	}
}

// onlyAdminThrough makes admin-a the only administrator, holding admin only
// through a new group, which it returns: admin-b is gone and admin-a holds
// no role directly.
func (c *changeHarness) onlyAdminThrough(t *testing.T) string {
	t.Helper()
	g := c.groupWith(t, "Admins", adminA)
	c.setGroupRole(g, "admin")
	c.kc.mu.Lock()
	defer c.kc.mu.Unlock()
	a := c.kc.users[adminA]
	a.console, a.directAdmin, a.roles = nil, false, nil
	delete(c.kc.users, adminB)
	return g
}

// membershipWrites are the membership PUTs and DELETEs and the group
// deletes sent.
func (c *changeHarness) membershipWrites() []string {
	return c.log.only("join", "leave", "delete-group")
}

// failedRecord is the one WARN or ERROR "change: failed" record of event,
// checked to carry no person data.
func (c *changeHarness) failedRecord(t *testing.T, id string, level slog.Level, event string) slog.Record {
	t.Helper()
	var recs []slog.Record
	for _, r := range c.clog.Matching(level, "change: failed") {
		if e, _ := logkittest.Attr(r, "event"); e == event {
			recs = append(recs, r)
		}
	}
	if len(recs) != 1 {
		t.Fatalf("%s: %d %s records at %v, want 1", id, len(recs), event, level)
	}
	text := recs[0].Message
	recs[0].Attrs(func(a slog.Attr) bool { text += " " + a.Value.String(); return true })
	for _, pd := range []string{adminA, "admina", target, "targetname", "@example.invalid"} {
		if strings.Contains(text, pd) {
			t.Errorf("%s: the record carries person data %q: %s", id, pd, text)
		}
	}
	return recs[0]
}

// TC-1194-05 (the Job's half): the only administrator holds admin through
// G; deleting G fails with the last-administrator sentence and sends no
// DELETE, and one WARN carries code=last_admin.
func TestDefinitions_TC1194_05_DeleteGroupLastAdmin(t *testing.T) {
	h := newChangeHarness(t)
	g := h.onlyAdminThrough(t)
	r := h.run(t, adminSubmitter, KindDeleteGroup, GroupIDSpec{GroupID: g}, false, "")
	if r.job.Status != jobs.StatusFailed || r.job.Error != sentenceLastAdmin {
		t.Errorf("TC-1194-05: %s %q, want %q", r.job.Status, r.job.Error, sentenceLastAdmin)
	}
	if w := h.membershipWrites(); len(w) != 0 || !slices.Equal(h.memberOf(adminA), []string{g}) {
		t.Errorf("TC-1194-05: writes %v, admin-a in %v", w, h.memberOf(adminA))
	}
	rec := h.failedRecord(t, "TC-1194-05", slog.LevelWarn, "accounts.delete_group.failed")
	if code, _ := logkittest.Attr(rec, "code"); code != "last_admin" {
		t.Errorf("TC-1194-05: code %q", code)
	}
}

// TC-1194-17 (the Job's half): a group already gone is deleted; an empty
// id fails before any read.
func TestDefinitions_TC1194_17_DeleteGroupMissing(t *testing.T) {
	h := newChangeHarness(t)
	if r := h.run(t, adminSubmitter, KindDeleteGroup, GroupIDSpec{GroupID: "g-gone"}, false, ""); r.job.Status != jobs.StatusSucceeded ||
		r.outcome(t, StepChange) != outcomeRemoved {
		t.Errorf("TC-1194-17 a group already gone: %s %q", r.job.Status, r.job.Error)
	}
	h.kc.mu.Lock()
	h.kc.gets = nil
	h.kc.mu.Unlock()
	if r := h.run(t, adminSubmitter, KindDeleteGroup, GroupIDSpec{GroupID: ""}, false, ""); r.job.Status != jobs.StatusFailed ||
		r.job.Error != sentenceNoGroup {
		t.Errorf("TC-1194-17 an empty id: %s %q", r.job.Status, r.job.Error)
	}
	h.kc.mu.Lock()
	defer h.kc.mu.Unlock()
	if len(h.kc.gets) != 0 {
		t.Errorf("TC-1194-17 an empty id read %v", h.kc.gets)
	}
}

// notKeptUsers is Users whose group writes the identity service doesn't
// keep.
type notKeptUsers struct{ *Users }

func (notKeptUsers) DeleteGroup(context.Context, string) error { return ErrNotKept }
func (notKeptUsers) SetGroups(context.Context, string, []string) (int, int, error) {
	return 0, 0, ErrNotKept
}

// runStep runs kind's definition step over users directly, for adminA.
func (c *changeHarness) runStep(t *testing.T, kind string, users DefinitionUsers, do defDo, spec any) error {
	t.Helper()
	b, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.changes.defStep(kind, users, do).Do(&jobs.StepCtx{Ctx: t.Context(), JobID: "j-step", Spec: b, CreatedBy: adminA})
	return err
}

// stepSentence is the sentence a failed step shows.
func stepSentence(err error) string {
	var se *StepError
	if errors.As(err, &se) {
		return se.Sentence
	}
	return ""
}

// TC-1194-31: delete_group through the guard: under the lock, without
// deadlock; refused for a submitter no longer an administrator; a failed
// DELETE shows the definition's sentence, one not kept sentenceNotKept with
// an ERROR; a failed guard read the check sentence, with no DELETE.
func TestDefinitions_TC1194_31_DeleteGroupThroughTheGuard(t *testing.T) {
	h := newChangeHarness(t)
	g := h.groupWith(t, "Family", target)
	w := h.watchLock()
	if r := h.run(t, adminSubmitter, KindDeleteGroup, GroupIDSpec{GroupID: g}, false, ""); r.job.Status != jobs.StatusSucceeded ||
		r.outcome(t, StepChange) != outcomeRemoved || len(h.memberOf(target)) != 0 || index(h.log.all(), "delete-group:"+g) < 0 {
		t.Errorf("TC-1194-31 delete: %s %q, target in %v", r.job.Status, r.job.Error, h.memberOf(target))
	}
	if free := w.unlocked(); len(free) != 0 {
		t.Errorf("TC-1194-31: calls made with the accounts lock free: %v", free)
	}
	h.kc.observe = nil

	h = newChangeHarness(t)
	g = h.groupWith(t, "Family", target)
	h.kc.mu.Lock()
	h.kc.users[adminA].rep["enabled"] = false
	h.kc.mu.Unlock()
	if r := h.run(t, adminSubmitter, KindDeleteGroup, GroupIDSpec{GroupID: g}, false, ""); r.job.Error != "Only an administrator can change roles." ||
		len(h.membershipWrites()) != 0 {
		t.Errorf("TC-1194-31 a disabled submitter: %s %q, writes %v", r.job.Status, r.job.Error, h.membershipWrites())
	}

	h = newChangeHarness(t)
	g = h.groupWith(t, "Family", target)
	h.kc.fail = func(method, path string) error {
		if method == http.MethodDelete && path == "/groups/"+g {
			return &idclient.Error{Op: "admin", Path: path, Status: http.StatusServiceUnavailable, Kind: idclient.ErrUnreachable}
		}
		return nil
	}
	if r := h.run(t, adminSubmitter, KindDeleteGroup, GroupIDSpec{GroupID: g}, false, ""); r.job.Error != sentenceDefinition {
		t.Errorf("TC-1194-31 a failed DELETE: %q, want %q", r.job.Error, sentenceDefinition)
	}
	h.kc.fail = nil
	if err := h.runStep(t, KindDeleteGroup, notKeptUsers{h.defUsers}, h.changes.deleteGroup, GroupIDSpec{GroupID: g}); stepSentence(err) != sentenceNotKept {
		t.Errorf("TC-1194-31 a DELETE not kept: %v, want %q", err, sentenceNotKept)
	}
	h.failedRecord(t, "TC-1194-31", slog.LevelError, "accounts.delete_group.failed")

	h = newChangeHarness(t)
	g = h.groupWith(t, "Family", target)
	h.kc.fail = func(method, path string) error {
		if method == http.MethodGet && strings.HasPrefix(path, "/groups/"+g+"/members") {
			return &idclient.Error{Op: "admin", Path: path, Status: http.StatusServiceUnavailable, Kind: idclient.ErrUnreachable}
		}
		return nil
	}
	if r := h.run(t, adminSubmitter, KindDeleteGroup, GroupIDSpec{GroupID: g}, false, ""); r.job.Error != sentenceCheck ||
		len(h.membershipWrites()) != 0 {
		t.Errorf("TC-1194-31 a failed guard read: %q, writes %v", r.job.Error, h.membershipWrites())
	}
}

// TC-1194-24: set_groups through the guard: the writes under the lock; a
// refusal sends no membership write, fails with the guard's sentence and
// logs its code; one's own without the mark is refused before any read; a
// failed write keeps the account's sentences.
func TestDefinitions_TC1194_24_SetGroupsThroughTheGuard(t *testing.T) {
	h := newChangeHarness(t)
	n := h.groupWith(t, "Family")
	w := h.watchLock()
	if r := h.run(t, adminSubmitter, KindSetGroups, GroupsSpec{AccountID: target, GroupIDs: []string{n}}, false, ""); r.job.Status != jobs.StatusSucceeded ||
		!slices.Equal(h.memberOf(target), []string{n}) {
		t.Errorf("TC-1194-24 join: %s %q", r.job.Status, r.job.Error)
	}
	if free := w.unlocked(); len(free) != 0 {
		t.Errorf("TC-1194-24: calls made with the accounts lock free: %v", free)
	}
	h.kc.observe = nil

	const freshSentence = "Giving a privileged role needs you to sign in again first. Start it again from Accounts."
	refusals := []struct {
		code, sentence string
		setup          func(h *changeHarness) (authz.Submitter, GroupsSpec, bool)
	}{
		{"last_admin", sentenceLastAdmin, func(h *changeHarness) (authz.Submitter, GroupsSpec, bool) {
			h.onlyAdminThrough(t)
			return adminSubmitter, GroupsSpec{AccountID: adminA, GroupIDs: []string{}}, true
		}},
		{"unknown_group", sentenceUnknownGroup, func(*changeHarness) (authz.Submitter, GroupsSpec, bool) {
			return adminSubmitter, GroupsSpec{AccountID: target, GroupIDs: []string{"g-none"}}, false
		}},
		{authz.CodeFreshSignIn, freshSentence, func(h *changeHarness) (authz.Submitter, GroupsSpec, bool) {
			o := h.groupWith(t, "Operators")
			h.setGroupRole(o, "operator")
			return adminSubmitter, GroupsSpec{AccountID: target, GroupIDs: []string{o}}, false
		}},
	}
	for _, c := range refusals {
		h := newChangeHarness(t)
		by, spec, fresh := c.setup(h)
		before := h.memberOf(spec.AccountID)
		r := h.run(t, by, KindSetGroups, spec, fresh, "")
		if r.job.Status != jobs.StatusFailed || r.job.Error != c.sentence || len(h.log.only("join", "leave")) != 0 ||
			!slices.Equal(h.memberOf(spec.AccountID), before) {
			t.Errorf("TC-1194-24 %s: %s %q, writes %v", c.code, r.job.Status, r.job.Error, h.log.only("join", "leave"))
		}
		if code, _ := logkittest.Attr(h.failedRecord(t, "TC-1194-24 "+c.code, slog.LevelWarn, "accounts.set_groups.failed"), "code"); code != c.code {
			t.Errorf("TC-1194-24 %s: logged code %q", c.code, code)
		}
	}

	h = newChangeHarness(t)
	n = h.groupWith(t, "Family")
	h.kc.mu.Lock()
	h.kc.gets = nil
	h.kc.mu.Unlock()
	if r := h.run(t, adminSubmitter, KindSetGroups, GroupsSpec{AccountID: adminA, GroupIDs: []string{n}}, false, ""); r.job.Error != sentenceFresh {
		t.Errorf("TC-1194-24 own without the mark: %q", r.job.Error)
	}
	h.kc.mu.Lock()
	gets := slices.Clone(h.kc.gets)
	h.kc.mu.Unlock()
	if len(gets) != 0 {
		t.Errorf("TC-1194-24 own without the mark read %v", gets)
	}

	h.kc.fail = func(method, path string) error {
		if method == http.MethodPut && strings.HasPrefix(path, "/users/"+target+"/groups/") {
			return &idclient.Error{Op: "admin", Path: path, Status: http.StatusServiceUnavailable, Kind: idclient.ErrUnreachable}
		}
		return nil
	}
	if r := h.run(t, adminSubmitter, KindSetGroups, GroupsSpec{AccountID: target, GroupIDs: []string{n}}, false, ""); r.job.Error != sentenceChange {
		t.Errorf("TC-1194-24 a failed join: %q, want %q", r.job.Error, sentenceChange)
	}
	h.kc.fail = nil
	if err := h.runStep(t, KindSetGroups, notKeptUsers{h.defUsers}, h.changes.setGroups, GroupsSpec{AccountID: target, GroupIDs: []string{n}}); stepSentence(err) != sentenceNotKept {
		t.Errorf("TC-1194-24 a write not kept: %v, want %q", err, sentenceNotKept)
	}
}

// TC-1194-22: EnabledAdmins is the enabled direct holders and the enabled
// members of admin groups, each once; a full page or a failed group read is
// an error.
func TestUsers_TC1194_22_EnabledAdmins(t *testing.T) {
	h := newChangeHarness(t)
	h.kc.mu.Lock()
	h.kc.users = map[string]*kcUser{}
	h.kc.mu.Unlock()
	h.kc.add(person{sub: "A", name: "a", enabled: true, console: []string{"admin"}, directAdmin: true})
	h.kc.add(person{sub: "B", name: "b", enabled: true})
	h.kc.add(person{sub: "C", name: "c", enabled: true, console: []string{"admin"}, directAdmin: true})
	h.kc.add(person{sub: "D", name: "d", enabled: false})
	h.kc.add(person{sub: "E", name: "e", enabled: true})
	h.kc.mu.Lock()
	h.kc.defs.groups = []Group{{ID: "ga", Name: "Admins"}, {ID: "go", Name: "Operators"}}
	h.kc.defs.members = map[string][]string{"B": {"ga"}, "C": {"ga"}, "D": {"ga"}, "E": {"go"}}
	h.kc.defs.roles = map[string][]string{"ga": {"admin"}, "go": {"operator"}}
	h.kc.mu.Unlock()
	got, err := h.users.EnabledAdmins(t.Context())
	if slices.Sort(got); err != nil || !slices.Equal(got, []string{"A", "B", "C"}) {
		t.Errorf("TC-1194-22: %v, %v; want [A B C]", got, err)
	}
	faults := map[string]func(){
		"administrators full": func() { h.kc.fullPage = true },
		"members full":        func() { h.kc.defs.fullMembers = true },
		"groups full": func() {
			for i := range groupPage {
				h.kc.defs.groups = append(h.kc.defs.groups, Group{ID: "f" + strconv.Itoa(i)})
			}
		},
		"group roles fail": func() {
			h.kc.fail = func(method, path string) error {
				if strings.HasPrefix(path, "/groups/ga/role-mappings") {
					return &idclient.Error{Op: "admin", Path: path, Status: http.StatusServiceUnavailable, Kind: idclient.ErrUnreachable}
				}
				return nil
			}
		},
	}
	for name, fault := range faults {
		h.kc.mu.Lock()
		groups := slices.Clone(h.kc.defs.groups)
		fault()
		h.kc.mu.Unlock()
		if got, err := h.users.EnabledAdmins(t.Context()); err == nil {
			t.Errorf("TC-1194-22 %s: %v, want an error", name, got)
		}
		h.kc.mu.Lock()
		h.kc.fullPage, h.kc.defs.fullMembers, h.kc.fail, h.kc.defs.groups = false, false, nil, groups
		h.kc.mu.Unlock()
	}
}

// TC-1194-23: RoleSources, Group and GroupRoles over the fake.
func TestRoleAccounts_TC1194_23_RoleSources(t *testing.T) {
	h := newChangeHarness(t)
	h.kc.mu.Lock()
	h.kc.defs.groups = []Group{{ID: "g1", Name: "Ops"}, {ID: "g2", Name: "Family"}, {ID: "g3", Name: "Gone"}}
	h.kc.defs.members = map[string][]string{target: {"g1", "g2", "g3"}}
	h.kc.defs.roles = map[string][]string{"g1": {"operator"}}
	h.kc.mu.Unlock()
	// g3 is gone between the listing and its read.
	h.kc.fail = func(method, path string) error {
		if strings.HasPrefix(path, "/groups/g3/") {
			return notFound(path)
		}
		return nil
	}
	src, err := h.ra.RoleSources(t.Context(), target)
	want := authz.Sources{Own: []string{"viewer"}, Groups: []authz.GroupFacts{{ID: "g1", Roles: []string{"operator"}}, {ID: "g2", Roles: []string{}}}}
	if err != nil || !slices.Equal(src.Own, want.Own) || len(src.Groups) != 2 || src.Groups[0].ID != "g1" ||
		!slices.Equal(src.Groups[0].Roles, want.Groups[0].Roles) || src.Groups[1].ID != "g2" || len(src.Groups[1].Roles) != 0 {
		t.Errorf("TC-1194-23 RoleSources: %+v, %v; want %+v", src, err, want)
	}
	if _, err := h.ra.RoleSources(t.Context(), "nobody"); !errors.Is(err, authz.ErrNoAccount) {
		t.Errorf("TC-1194-23 RoleSources of nobody: %v", err)
	}
	if _, err := h.users.GroupRoles(t.Context(), "g3"); !errors.Is(err, authz.ErrNoGroup) {
		t.Errorf("TC-1194-23 GroupRoles of a missing group: %v", err)
	}
	g, err := h.ra.Group(t.Context(), "g1")
	if err != nil || g.ID != "g1" || !slices.Equal(g.Roles, []string{"operator"}) || !slices.Equal(g.Members, []string{target}) {
		t.Errorf("TC-1194-23 Group: %+v, %v", g, err)
	}
	if _, err := h.ra.Group(t.Context(), "g3"); !errors.Is(err, authz.ErrNoGroup) {
		t.Errorf("TC-1194-23 Group of a missing group: %v", err)
	}
	h.kc.fail = func(method, path string) error {
		if strings.Contains(path, "/role-mappings") {
			return &idclient.Error{Op: "admin", Path: path, Status: http.StatusServiceUnavailable, Kind: idclient.ErrUnreachable}
		}
		return nil
	}
	for name, read := range map[string]func() error{
		"RoleSources": func() error { _, err := h.ra.RoleSources(t.Context(), target); return err },
		"GroupRoles":  func() error { _, err := h.users.GroupRoles(t.Context(), "g1"); return err },
		"Group":       func() error { _, err := h.ra.Group(t.Context(), "g1"); return err },
	} {
		if err := read(); !errors.Is(err, idclient.ErrUnreachable) || errors.Is(err, authz.ErrNoGroup) || !strings.HasPrefix(err.Error(), "accounts:") {
			t.Errorf("TC-1194-23 %s on a failed read: %v", name, err)
		}
	}
}

// TC-1194-25: set_groups' request-time judgement: a raise answers Fresh, a
// no-role group submits, one's own answers Fresh; a failing or missing
// Raises answers Fresh and logs one WARN with no person data.
func TestRequests_TC1194_25_SetGroupsRaise(t *testing.T) {
	h := newChangeHarness(t)
	o := h.groupWith(t, "Operators")
	h.setGroupRole(o, "operator")
	nr := h.groupWith(t, "Family")
	in := func(sub, g string) RequestInput {
		return change(KindSetGroups, `{"accountId":"`+sub+`","groupIds":["`+g+`"]}`)
	}
	if ans, err := h.requests.Request(t.Context(), adminSubmitter, "sid", in(target, o)); err != nil || ans.Fresh == nil || ans.Job != nil {
		t.Errorf("TC-1194-25 joining an operator group: %+v, %v, want Fresh", ans, err)
	}
	if ans, err := h.requests.Request(t.Context(), adminSubmitter, "sid", in(target, nr)); err != nil || ans.Fresh != nil || ans.Job == nil {
		t.Errorf("TC-1194-25 joining a no-role group: %+v, %v, want a job", ans, err)
	}
	if ans, err := h.requests.Request(t.Context(), adminSubmitter, "sid", in(adminA, nr)); err != nil || ans.Fresh == nil {
		t.Errorf("TC-1194-25 one's own: %+v, %v, want Fresh", ans, err)
	}
	h.runner.Wait()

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
		ans, err := rq.Request(t.Context(), adminSubmitter, "sid", in(target, nr))
		if err != nil || ans.Fresh == nil || len(runner.kinds) != 0 {
			t.Errorf("TC-1194-25 %s Raises: %+v, %v, want Fresh", name, ans, err)
		}
		recs := rec.Matching(slog.LevelWarn, "fresh sign-in")
		if len(recs) != 1 {
			t.Fatalf("TC-1194-25 %s Raises: %d WARN records, want 1", name, len(recs))
		}
		ev, _ := logkittest.Attr(recs[0], "event")
		kind, _ := logkittest.Attr(recs[0], "kind")
		ek, ok := logkittest.Attr(recs[0], "err_kind")
		if ev != "accounts.request.facts_unreadable" || kind != KindSetGroups || !ok || ek == "" || strings.Contains(rec.Text(), target) ||
			strings.Contains(rec.Text(), nr) {
			t.Errorf("TC-1194-25 %s Raises: the record %s", name, rec.Text())
		}
	}
}
