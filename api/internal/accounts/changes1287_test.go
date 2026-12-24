package accounts

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// geekdojo/geekdojo-brain#1287: set_roles carries a role set; designations,
// grants and the request rule follow it.

const (
	// rPriv1287 carries a privileged operation Operator lacks; rOld1287 read
	// operations only.
	rPriv1287 = "r-cccccccccccc"
	rOld1287  = "r-eeeeeeeeeeee"
)

// customTable puts the cases' custom roles in the guard's table and the
// console client.
func (c *changeHarness) customTable(t *testing.T) {
	t.Helper()
	op := func(name string) authz.Operation { return authz.OperationNamed(name) }
	if err := c.roles.Replace(authz.NewRoleTable([]authz.RoleDef{
		{ID: rPriv1287, Name: "Privileged", Ops: []authz.Operation{op("accounts.set_roles")}},
		{ID: rOld1287, Name: "Old", Ops: []authz.Operation{op("jobs.read")}},
		{ID: r1287, Name: "Reader", Ops: []authz.Operation{op("nodes.read")}},
	})); err != nil {
		t.Fatal(err)
	}
	c.kc.mu.Lock()
	c.kc.clientRoles = []string{rPriv1287, rOld1287, r1287}
	c.kc.mu.Unlock()
}

// heldRoles is sub's console roles in the fake, as a set.
func (c *changeHarness) heldRoles(sub string) []string { return authz.RoleSet(c.consoleOf(sub)) }

// TC-1287-07: a set_roles spec carries roles. A set, and the empty set, are
// accepted and built as RoleSpec, normalised, the empty set kept as [];
// role alone, or no roles, is refused invalid_request and starts nothing.
func TestRequests_TC1287_07_RoleSpec(t *testing.T) {
	rule := requestKinds[KindSetRoles]
	for raw, want := range map[string]string{
		`{"accountId":"x","roles":["r-aaaaaaaaaaaa","operator","operator"]}`: `{"accountId":"x","roles":["operator","r-aaaaaaaaaaaa"]}`,
		`{"accountId":"x","roles":[]}`:                                       `{"accountId":"x","roles":[]}`,
	} {
		s, err := decodeRequestSpec(json.RawMessage(raw), rule)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		spec, ok := rule.build(s, "").(RoleSpec)
		b, _ := json.Marshal(spec)
		if !ok || string(b) != want {
			t.Errorf("%s: built %s, want %s", raw, b, want)
		}
	}
	h := newChangeHarness(t)
	for _, raw := range []string{`{"accountId":"` + target + `","role":"admin"}`, `{"accountId":"` + target + `"}`} {
		_, err := h.requests.Request(t.Context(), adminSubmitter, "sid", RequestInput{Kind: KindSetRoles, Spec: json.RawMessage(raw)})
		var bad *InvalidRequest
		if !errors.As(err, &bad) {
			t.Errorf("%s: %v, want an invalid request", raw, err)
		}
	}
	if js, _ := h.jobs.ListJobsByKind(t.Context(), KindSetRoles, 10); len(js) != 0 {
		t.Errorf("%d jobs started", len(js))
	}
}

// TC-1287-08: a set_roles Job held from the previous release, its spec
// naming role and no roles, fails with the spec sentence, one WARN with
// cause=spec, and writes nothing.
func TestChanges_TC1287_08_HeldPayload(t *testing.T) {
	h := newChangeHarness(t)
	h.complete(target)
	r := h.run(t, adminSubmitter, KindSetRoles, map[string]string{"accountId": target, "role": "admin"}, true, "")
	if r.job.Status != jobs.StatusFailed || r.job.Error != sentenceSpec {
		t.Errorf("job %s %q, want failed %q", r.job.Status, r.job.Error, sentenceSpec)
	}
	recs := h.clog.Matching(slog.LevelWarn, "change: failed")
	if len(recs) != 1 {
		t.Fatalf("%d WARN records", len(recs))
	}
	if c, _ := logkittest.Attr(recs[0], "cause"); c != "spec" {
		t.Errorf("cause %q", c)
	}
	if got := h.writes(); len(got) != 0 {
		t.Errorf("writes %v", got)
	}
	if _, ok := h.designation(t, target); ok {
		t.Error("a designation was written")
	}
}

// TC-1287-13: the request rule asks for a fresh sign-in where the guard's
// Raises over the table says the change raises: a privileged custom role
// asks, and the Job at a fresh sign-in applies; a failed read asks, with one
// WARN. For built-in roles it asks exactly where the previous rule asked.
func TestRequests_TC1287_13_FreshOnRoleRaise(t *testing.T) {
	h := newChangeHarness(t)
	h.customTable(t)
	h.complete(target)
	h.kc.add(person{sub: "none", name: "none", email: "none@example.invalid", enabled: true})
	h.kc.add(person{sub: "grp", name: "grp", email: "grp@example.invalid", enabled: true})
	gid := h.groupWith(t, "Ops", "grp")
	h.setRoles(gid, "operator")
	ask := func(sub string, roles []string) *FreshPayload {
		t.Helper()
		b, _ := json.Marshal(RoleSpec{AccountID: sub, Roles: roles})
		in := RequestInput{Kind: KindSetRoles, Spec: b}
		ans, err := h.requests.Request(t.Context(), adminSubmitter, "sid", in)
		if c := ans.Confirm; err == nil && c != nil {
			in.StateToken = c.Token
			ans, err = h.requests.Request(t.Context(), adminSubmitter, "sid", in)
		}
		if err != nil {
			t.Fatalf("%s %v: %v", sub, roles, err)
		}
		return ans.Fresh
	}
	if ask(target, []string{"viewer", rPriv1287}) == nil {
		t.Error("a privileged custom role asked no fresh sign-in")
	}
	r := h.run(t, adminSubmitter, KindSetRoles, RoleSpec{AccountID: target, Roles: []string{"viewer", rPriv1287}}, true, "")
	if r.job.Status != jobs.StatusSucceeded || r.outcome(t, StepChange) != outcomeApplied || !slices.Equal(h.heldRoles(target), []string{rPriv1287, "viewer"}) {
		t.Errorf("at a fresh sign-in: %s %q, held %v", r.job.Status, r.job.Error, h.heldRoles(target))
	}
	for _, c := range []struct {
		name  string
		sub   string
		roles []string
		asks  bool
	}{
		{"viewer to operator", "w-viewer", []string{"operator"}, true},
		{"admin to operator", adminB, []string{"operator"}, false},
		{"none to viewer", "none", []string{"viewer"}, false},
		{"operator through a group, given operator", "grp", []string{"operator"}, false},
	} {
		if c.sub == "w-viewer" {
			h.kc.add(person{sub: c.sub, name: c.sub, email: "wv@example.invalid", enabled: true, console: []string{"viewer"}})
		}
		if got := ask(c.sub, c.roles) != nil; got != c.asks {
			t.Errorf("%s: asks %v, want %v", c.name, got, c.asks)
		}
	}
	// The own-roles read Raises makes fails; the facts read the
	// acknowledgement makes does not. The Jobs the cases above submitted
	// finish first, so the fault reaches only this request's reads, and the
	// fault is swapped under the fake's lock.
	h.runner.Wait()
	own := "/users/" + target + "/role-mappings/clients/" + consoleUUID
	setFail := func(f func(m, p string) error) {
		h.kc.mu.Lock()
		h.kc.fail = f
		h.kc.mu.Unlock()
	}
	setFail(func(m, p string) error {
		if m == http.MethodGet && p == own {
			return &idclient.Error{Op: "admin", Path: p, Status: http.StatusServiceUnavailable, Kind: idclient.ErrUnreachable}
		}
		return nil
	})
	if ask(target, []string{"viewer"}) == nil {
		t.Error("a failed read asked no fresh sign-in")
	}
	setFail(nil)
	var unread int
	for _, rec := range h.clog.Records() {
		if ev, _ := logkittest.Attr(rec, "event"); ev == "accounts.request.facts_unreadable" && rec.Level == slog.LevelWarn {
			unread++
		}
	}
	if unread != 1 {
		t.Errorf("%d facts_unreadable records", unread)
	}
}

// TC-1287-14: set_roles asks for a confirmation exactly where the previous
// rank rule asked, for every pair of single built-in roles (frozen
// literals); a held custom role Operator lacks makes [operator] a lowering,
// [admin] not; a failed read wraps ErrIdentityUnavailable.
func TestAcks_TC1287_14_Lowering(t *testing.T) {
	asks := map[[2]string]bool{
		{"", ""}: false, {"", "viewer"}: false, {"", "operator"}: false, {"", "admin"}: false,
		{"viewer", ""}: true, {"viewer", "viewer"}: false, {"viewer", "operator"}: false, {"viewer", "admin"}: false,
		{"operator", ""}: true, {"operator", "viewer"}: true, {"operator", "operator"}: false, {"operator", "admin"}: false,
		{"admin", ""}: true, {"admin", "viewer"}: true, {"admin", "operator"}: true, {"admin", "admin"}: false,
	}
	tab, err := authz.NewRoles(authz.NewRoleTable([]authz.RoleDef{{ID: rPriv1287, Name: "P",
		Ops: []authz.Operation{authz.OperationNamed("accounts.set_roles")}}}))
	if err != nil {
		t.Fatal(err)
	}
	f := &mapFacts{m: map[string]authz.AccountFacts{}}
	a, err := NewAcks(AcksDeps{Facts: f, Apps: NoAppSignIns{}, Roles: tab})
	if err != nil {
		t.Fatal(err)
	}
	confirm := func(held []string, to []string) (bool, error) {
		f.m[ackTarget] = authz.AccountFacts{Sub: ackTarget, Username: "maya", Roles: held, Enabled: true}
		spec, _ := json.Marshal(RoleSpec{AccountID: ackTarget, Roles: authz.RoleSet(to)})
		c, err := a.Confirm(t.Context(), KindSetRoles, spec, "")
		return c != nil, err
	}
	one := func(r string) []string {
		if r == "" {
			return nil
		}
		return []string{r}
	}
	for pair, want := range asks {
		if got, err := confirm(one(pair[0]), one(pair[1])); err != nil || got != want {
			t.Errorf("%q to %q: confirm %v (%v), want %v", pair[0], pair[1], got, err, want)
		}
	}
	if got, _ := confirm([]string{"operator", rPriv1287}, []string{"operator"}); !got {
		t.Error("dropping a custom role Operator lacks asked no confirmation")
	}
	if got, _ := confirm([]string{"operator", rPriv1287}, []string{"admin"}); got {
		t.Error("[admin] over [operator, custom] asked a confirmation")
	}
	f.err = errors.New("down")
	if _, err := confirm(nil, []string{"viewer"}); !errors.Is(err, ErrIdentityUnavailable) {
		t.Errorf("a failed read: %v", err)
	}
}

// TC-1287-20 (the job's part): a designated set_roles applies the own roles
// the new set keeps, records that effect, then records the set; the grant
// later gives exactly the set, the dropped own role not back. When the set
// keeps every own role, nothing is applied before the designation.
func TestChanges_TC1287_20_KeepThenDesignate(t *testing.T) {
	h := newChangeHarness(t)
	h.customTable(t)
	h.kc.mu.Lock()
	h.kc.users[target].console = append(h.kc.users[target].console, rOld1287)
	h.kc.mu.Unlock()
	r := h.run(t, adminSubmitter, KindSetRoles, RoleSpec{AccountID: target, Roles: []string{"viewer", rPriv1287}}, true, "")
	if r.job.Status != jobs.StatusSucceeded || r.outcome(t, StepChange) != outcomeDesignated {
		t.Fatalf("job %s %q, change %q", r.job.Status, r.job.Error, r.outcome(t, StepChange))
	}
	calls := h.log.all()
	rm, choose := index(calls, "remove-console:"+rOld1287), index(calls, "choose-roles:"+rPriv1287+",viewer")
	if rm < 0 || choose < 0 || rm > choose {
		t.Errorf("order: remove %d, choose %d: %v", rm, choose, calls)
	}
	evs := h.roleEventsOf(t, r)
	if e, ok := evs[target]; !ok || len(evs) != 1 || !slices.Equal(e.Before, []string{rOld1287, "viewer"}) ||
		!slices.Equal(e.After, []string{"viewer"}) || e.Cause != causeOwn {
		t.Errorf("role events %+v", evs)
	}
	h.complete(target)
	if g := h.grant(t, target); g.outcome(t, StepGrantRole) != outcomeGranted || !slices.Equal(h.heldRoles(target), []string{rPriv1287, "viewer"}) {
		t.Errorf("grant %q, held %v", g.outcome(t, StepGrantRole), h.heldRoles(target))
	}

	h2 := newChangeHarness(t)
	h2.customTable(t)
	r = h2.run(t, adminSubmitter, KindSetRoles, RoleSpec{AccountID: target, Roles: []string{"viewer", rPriv1287}}, true, "")
	if r.outcome(t, StepChange) != outcomeDesignated || len(h2.log.only("remove-console", "add-console")) != 0 || len(h2.roleEventsOf(t, r)) != 0 {
		t.Errorf("every own role kept: %q, writes %v, events %v", r.outcome(t, StepChange), h2.log.only("remove-console", "add-console"),
			h2.roleEventsOf(t, r))
	}
}

// TC-1287-27 (the grant's part): a designation of a custom role alone is
// submitted by the Observer once setup completes, and the grant adds the
// role and clears the row.
func TestGrant_TC1287_27_CustomRoleAlone(t *testing.T) {
	h := newChangeHarness(t)
	h.customTable(t)
	if err := h.designations.ChooseRoles(t.Context(), target, []string{r1287}); err != nil {
		t.Fatal(err)
	}
	h.complete(target)
	sub := &countSubmit{}
	log, _ := logkittest.New()
	o, err := NewObserver(ObserverDeps{Designations: h.designations, Facts: h.ra, Runner: sub, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	o.SignedIn(t.Context(), target)
	if sub.n != 1 {
		t.Errorf("the Observer submitted %d grants", sub.n)
	}
	if g := h.grant(t, target); g.outcome(t, StepGrantRole) != outcomeGranted || !slices.Contains(h.consoleOf(target), r1287) {
		t.Errorf("grant %q, console %v", g.outcome(t, StepGrantRole), h.consoleOf(target))
	}
	if _, ok := h.designation(t, target); ok {
		t.Error("the row outlived the grant")
	}
}

// TC-1287-28: grant_waiting decides and gives the row's role set; a row
// whose set changed under the lock is refused not_waiting.
func TestGrantWaiting_TC1287_28_RoleSet(t *testing.T) {
	waiting := func(h *changeHarness, sub string) {
		t.Helper()
		h.kc.add(person{sub: sub, name: sub, enabled: true, appRole: "user", creds: []string{"password"}, actions: []any{}})
		h.complete(sub)
		if err := put(t.Context(), h.designations.db, Designation{Sub: sub, ConsoleRole: "operator", Roles: []string{"operator"},
			Reason: ReasonWaiting}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	h := newChangeHarness(t)
	waiting(h, "w")
	if r := h.grantWaiting(t, "w", true); r.job.Status != jobs.StatusSucceeded || !slices.Equal(h.heldRoles("w"), []string{"operator"}) {
		t.Errorf("job %s %q, held %v", r.job.Status, r.job.Error, h.heldRoles("w"))
	}

	h = newChangeHarness(t)
	waiting(h, "w")
	var once sync.Once
	h.kc.mu.Lock()
	h.kc.observe = func(method, rel string) {
		if method == http.MethodGet && strings.Contains(rel, "/users/w") {
			once.Do(func() {
				_, _ = h.designations.db.ExecContext(t.Context(), `UPDATE designations SET console_role = 'viewer', roles = '["viewer"]' WHERE sub = 'w'`)
			})
		}
	}
	h.kc.mu.Unlock()
	if r := h.grantWaiting(t, "w", true); r.job.Status != jobs.StatusFailed || r.job.Error != sentenceNotWaiting || len(h.consoleOf("w")) != 0 {
		t.Errorf("a changed set: %s %q, console %v", r.job.Status, r.job.Error, h.consoleOf("w"))
	}
}

// TC-1287-45: an applied set_roles. roles [] removes every own role and is
// applied; [admin] sets the roles and confirms the email; [operator]
// confirms none. Each withdraws the console designation field and records
// one role_effective with cause own when the held set changed.
func TestChanges_TC1287_45_Applied(t *testing.T) {
	for _, c := range []struct {
		name    string
		from    []string
		roles   []string
		fresh   bool
		confirm bool
	}{
		{"none", []string{"operator"}, []string{}, false, false},
		{"admin", []string{"operator"}, []string{"admin"}, true, true},
		{"operator", []string{"viewer"}, []string{"operator"}, true, false},
	} {
		h := newChangeHarness(t)
		h.kc.add(person{sub: "p", name: "p", email: "p@example.invalid", enabled: true, console: c.from, roles: c.from})
		h.complete("p")
		if err := h.designations.ChooseRoles(t.Context(), "p", []string{"admin"}); err != nil {
			t.Fatal(err)
		}
		if err := h.designations.Choose(t.Context(), "p", LevelApp, string(AppAdmin)); err != nil {
			t.Fatal(err)
		}
		r := h.run(t, adminSubmitter, KindSetRoles, RoleSpec{AccountID: "p", Roles: c.roles}, c.fresh, "")
		if r.job.Status != jobs.StatusSucceeded || r.outcome(t, StepChange) != outcomeApplied {
			t.Fatalf("%s: job %s %q, change %q", c.name, r.job.Status, r.job.Error, r.outcome(t, StepChange))
		}
		if !slices.Equal(h.heldRoles("p"), authz.RoleSet(c.roles)) {
			t.Errorf("%s: held %v", c.name, h.heldRoles("p"))
		}
		if confirmed := h.attr("p", "rasputin_email") != ""; confirmed != c.confirm {
			t.Errorf("%s: email confirmed %v", c.name, confirmed)
		}
		if x, ok := h.designation(t, "p"); !ok || len(x.Roles) != 0 || x.ConsoleRole != "" || x.AppRole != AppAdmin {
			t.Errorf("%s: designation %+v %v, want the console field withdrawn", c.name, x, ok)
		}
		evs := h.roleEventsOf(t, r)
		if e, ok := evs["p"]; !ok || len(evs) != 1 || e.Cause != causeOwn || !slices.Equal(e.After, authz.RoleSet(c.roles)) {
			t.Errorf("%s: events %+v", c.name, evs)
		}
	}
}
