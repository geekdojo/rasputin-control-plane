package accounts

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// accounts.set_group_apps and the group Jobs' group_apps step
// (geekdojo/geekdojo-brain#1196) over the change harness: the real Users,
// guard, record and sync over the fake Admin API and real SQLite.

// newGroupAppHarness is the change harness whose source lists the fixture
// apps, each of the fake's app clients but the console.
func newGroupAppHarness(t *testing.T) *changeHarness {
	t.Helper()
	h := newChangeHarness(t)
	h.kc.addAppClients("ext-a", "ext-b", "app-r", "app-g")
	h.groupAppSrc.set(gaA, gaB, gaG, gaR, gaConsole)
	return h
}

// setGroupAppsJob runs set_group_apps for adminA.
func (c *changeHarness) setGroupAppsJob(t *testing.T, gid string, clients ...string) result {
	t.Helper()
	if clients == nil {
		clients = []string{}
	}
	return c.run(t, adminSubmitter, KindSetGroupApps, GroupAppsSpec{GroupID: gid, Clients: clients}, false, "")
}

// appRows is the record of each group's apps.
func (c *changeHarness) appRows(t *testing.T) map[string][]string {
	t.Helper()
	all, err := c.groupApps.All(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// groupsAttrsOfSub is sub's rasputin_groups_* attributes in the fake.
func (c *changeHarness) groupsAttrsOfSub(sub string) map[string][]string {
	c.kc.mu.Lock()
	defer c.kc.mu.Unlock()
	u := c.kc.users[sub]
	if u == nil {
		return nil
	}
	return groupsAttrsOf(u.rep)
}

// userPuts is how many account PUTs sub has had.
func (c *changeHarness) userPuts(sub string) int {
	c.kc.mu.Lock()
	defer c.kc.mu.Unlock()
	n := 0
	for _, r := range c.kc.reqs {
		if r.method == http.MethodPut && r.path == "/users/"+sub {
			n++
		}
	}
	return n
}

// writesSince are the non-GET identity calls and the client mapper and
// record writes after the first n entries of the call log, and the
// non-GET requests after the first m.
func (c *changeHarness) appWrites(n, m int) ([]string, int) {
	var out []string
	for _, x := range c.log.all()[n:] {
		if strings.HasPrefix(x, "mapper-add") || strings.HasPrefix(x, "mapper-put") || strings.HasPrefix(x, "put-profile") ||
			strings.HasPrefix(x, "group-apps-") || strings.HasPrefix(x, "group-add") || strings.HasPrefix(x, "group-remove") {
			out = append(out, x)
		}
	}
	c.kc.mu.Lock()
	defer c.kc.mu.Unlock()
	return out, len(c.kc.reqs) - m
}

func (c *changeHarness) marks() (int, int) {
	c.kc.mu.Lock()
	defer c.kc.mu.Unlock()
	return len(c.log.all()), len(c.kc.reqs)
}

// TC-1196-05: the happy path: every claim check before any client write,
// each client's write before the record, the record sorted with no repeat,
// both steps' outcomes; the group's roles untouched.
func TestGroupApps_TC1196_05_SetGroupApps(t *testing.T) {
	h := newGroupAppHarness(t)
	g := h.groupWith(t, "Family", target)
	h.setRoles(g, "viewer")
	if err := h.groupRoles.Set(t.Context(), g, []string{"viewer"}); err != nil {
		t.Fatal(err)
	}
	n0, _ := h.marks()
	r := h.setGroupAppsJob(t, g, "ext-b", "ext-a", "ext-a")
	if r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("TC-1196-05: %s %q", r.job.Status, r.job.Error)
	}
	calls := h.log.all()[n0:]
	firstWrite := slices.IndexFunc(calls, func(c string) bool {
		return c == "put-profile" || strings.HasPrefix(c, "mapper-add") || strings.HasPrefix(c, "mapper-put")
	})
	for _, c := range []string{"mapper-get:uuid-ext-a", "mapper-get:uuid-ext-b"} {
		if i := slices.Index(calls, c); i < 0 || i > firstWrite {
			t.Errorf("TC-1196-05: %s at %d, the first client write at %d: %v", c, i, firstWrite, calls)
		}
	}
	set := slices.Index(calls, "group-apps-set:"+g)
	for _, c := range []string{"mapper-add:uuid-ext-a", "mapper-add:uuid-ext-b"} {
		if i := slices.Index(calls, c); i < 0 || i > set || slices.Index(calls[i+1:], c) >= 0 {
			t.Errorf("TC-1196-05: %s at %d, the record write at %d: %v", c, i, set, calls)
		}
	}
	if rows := h.appRows(t); !reflect.DeepEqual(rows, map[string][]string{g: {"ext-a", "ext-b"}}) {
		t.Errorf("TC-1196-05: the record %v", rows)
	}
	if out := r.out(StepChange); !reflect.DeepEqual(out, map[string]any{"outcome": "changed", "clients": []any{"ext-a", "ext-b"}}) {
		t.Errorf("TC-1196-05: the change step's outcome %v", out)
	}
	if out := r.out(StepGroupApps); out["accounts"] != float64(1) {
		t.Errorf("TC-1196-05: the group_apps step's outcome %v", out)
	}
	if got := h.groupsAttrsOfSub(target); !reflect.DeepEqual(got, map[string][]string{"rasputin_groups_ext-a": {"Family"}, "rasputin_groups_ext-b": {"Family"}}) {
		t.Errorf("TC-1196-05: the member's attributes %v", got)
	}
	if !reflect.DeepEqual(h.record(t), map[string][]string{g: {"viewer"}}) || !slices.Equal(h.rolesOf(g), []string{"viewer"}) ||
		len(h.log.only("group-add", "group-remove")) != 0 {
		t.Errorf("TC-1196-05: the group's roles changed: %v, %v", h.record(t), h.rolesOf(g))
	}
}

// TC-1196-06: each refusal fails the change step with its code and exact
// sentence, and writes nothing to a client, the profile or the record.
func TestGroupApps_TC1196_06_Refusals(t *testing.T) {
	h := newGroupAppHarness(t)
	g := h.groupWith(t, "Family", target)
	h.seedMapper("ext-b", map[string]any{"name": "proxmox groups", "protocolMapper": "oidc-group-membership-mapper",
		"config": map[string]any{"claim.name": "groups"}})
	cases := []struct {
		name, gid       string
		clients         []string
		code, sentence  string
		noClaimCheckFor string
	}{
		{"no group id", "", []string{"ext-a"}, "no_group", "This request doesn't say which group it acts on, so nothing was changed.", ""},
		{"a gone group", "g-gone", []string{"ext-a"}, "no_group", "That group no longer exists.", ""},
		{"one unlisted", g, []string{"ext-a", "ext-zz"}, "group_app_unknown", "One of the chosen apps can't receive groups, so nothing was changed.", ""},
		{"TC-1196-01 a plumbing client in the step", g, []string{"rasputin-mesh"}, "group_app_unknown",
			"One of the chosen apps can't receive groups, so nothing was changed.", ""},
		{"role-shaped", g, []string{"app-r"}, "group_app_takes_role", fmt.Sprintf(sentenceGroupAppTakesRole, "Immich"), ""},
		{"the console", g, []string{consoleClient}, "group_app_takes_role", fmt.Sprintf(sentenceGroupAppTakesRole, "Rasputin"), ""},
		{"claim taken", g, []string{"ext-a", "ext-b"}, "group_app_claim_taken",
			"Proxmox already receives something else as groups, so it can't also receive group names. Nothing was changed.", ""},
	}
	for _, c := range cases {
		n0, m0 := h.marks()
		seen := len(eventsAt(h.clog, slog.LevelWarn, KindSetGroupApps+".failed"))
		r := h.setGroupAppsJob(t, c.gid, c.clients...)
		if r.job.Status != jobs.StatusFailed || r.job.Error != c.sentence {
			t.Errorf("TC-1196-06 %s: %s %q, want %q", c.name, r.job.Status, r.job.Error, c.sentence)
		}
		recs := eventsAt(h.clog, slog.LevelWarn, KindSetGroupApps+".failed")[seen:]
		if len(recs) != 1 {
			t.Errorf("TC-1196-06 %s: %d failed WARNs", c.name, len(recs))
		} else if code, _ := logkittest.Attr(recs[0], "code"); code != c.code {
			t.Errorf("TC-1196-06 %s: code %q, want %q", c.name, code, c.code)
		}
		if writes, reqs := h.appWrites(n0, m0); len(writes) != 0 || reqs != 0 {
			t.Errorf("TC-1196-06 %s: writes %v, %d requests", c.name, writes, reqs)
		}
		if rows := h.appRows(t); len(rows) != 0 {
			t.Errorf("TC-1196-06 %s: the record %v", c.name, rows)
		}
	}
	if h.kc.profileAttr("rasputin_groups_ext-a") != nil || len(h.mappersOf("ext-a")) != 0 {
		t.Error("TC-1196-06: ext-a was written before the claim check refused ext-b")
	}
}

// TC-1196-07: the write failures, each stopping before the record.
func TestGroupApps_TC1196_07_WriteFailures(t *testing.T) {
	down := errors.New("down")
	t.Run("the claim check fails", func(t *testing.T) {
		h := newGroupAppHarness(t)
		g := h.groupWith(t, "Family", target)
		h.kc.fail = func(method, rel string) error {
			if strings.Contains(rel, "/protocol-mappers") {
				return down
			}
			return nil
		}
		n0, m0 := h.marks()
		if r := h.setGroupAppsJob(t, g, "ext-a"); r.job.Status != jobs.StatusFailed || r.job.Error != sentenceDefinition {
			t.Errorf("TC-1196-07: %s %q", r.job.Status, r.job.Error)
		}
		h.kc.fail = nil
		h.groupAppSrc.set(gaA, GroupApp{ClientID: "ext-unknown", Name: "Unknown", Shape: ShapeGroups})
		if r := h.setGroupAppsJob(t, g, "ext-unknown"); r.job.Status != jobs.StatusFailed || r.job.Error != sentenceDefinition {
			t.Errorf("TC-1196-07 an unknown client: %s %q", r.job.Status, r.job.Error)
		}
		if writes, reqs := h.appWrites(n0, m0); len(writes) != 0 || reqs != 0 {
			t.Errorf("TC-1196-07: writes %v, %d requests", writes, reqs)
		}
	})
	t.Run("the client write fails", func(t *testing.T) {
		h := newGroupAppHarness(t)
		g := h.groupWith(t, "Family", target)
		h.kc.fail = func(method, rel string) error {
			if method == http.MethodPut && rel == "/users/profile" {
				return down
			}
			return nil
		}
		if r := h.setGroupAppsJob(t, g, "ext-a"); r.job.Status != jobs.StatusFailed || r.job.Error != sentenceDefinition {
			t.Errorf("TC-1196-07: %s %q", r.job.Status, r.job.Error)
		}
		if h.log.exact("group-apps-set:"+g) != 0 {
			t.Error("TC-1196-07: the record was written after a failed client write")
		}
	})
	t.Run("the client write isn't kept", func(t *testing.T) {
		h := newGroupAppHarness(t)
		g := h.groupWith(t, "Family", target)
		h.kc.defs.dropMapperWrite = true
		if r := h.setGroupAppsJob(t, g, "ext-a"); r.job.Status != jobs.StatusFailed || r.job.Error != sentenceNotKept {
			t.Errorf("TC-1196-07: %s %q", r.job.Status, r.job.Error)
		}
		if len(eventsAt(h.clog, slog.LevelError, KindSetGroupApps+".failed")) != 1 || h.log.exact("group-apps-set:"+g) != 0 {
			t.Errorf("TC-1196-07: not kept logged %d ERRORs, record writes %d", len(eventsAt(h.clog, slog.LevelError, KindSetGroupApps+".failed")),
				h.log.exact("group-apps-set:"+g))
		}
	})
	t.Run("the record write fails", func(t *testing.T) {
		h := newGroupAppHarness(t)
		g := h.groupWith(t, "Family", target)
		h.groupAppRec.setErr = down
		if r := h.setGroupAppsJob(t, g, "ext-a"); r.job.Status != jobs.StatusFailed ||
			r.job.Error != "Rasputin couldn't record which apps receive this group, so what they receive hasn't changed. Try again." {
			t.Errorf("TC-1196-07: %s %q", r.job.Status, r.job.Error)
		}
	})
	t.Run("the sync step fails", func(t *testing.T) {
		h := newGroupAppHarness(t)
		g := h.groupWith(t, "Family", target)
		h.kc.fail = func(method, rel string) error {
			if method == http.MethodGet && strings.HasPrefix(rel, "/users?") {
				return down
			}
			return nil
		}
		r := h.setGroupAppsJob(t, g, "ext-a")
		if r.job.Status != jobs.StatusFailed || r.job.Error != "Rasputin made this change but couldn't update what the group's apps receive. Try again." ||
			r.outcome(t, StepChange) != outcomeChanged || !h.appSync.isDue() {
			t.Errorf("TC-1196-07: %s %q, change %q, due %v", r.job.Status, r.job.Error, r.outcome(t, StepChange), h.appSync.isDue())
		}
	})
}

// TC-1196-08: clearing a group's list removes each attribute no other
// group gives; a member of another group listing ext-a keeps it.
func TestGroupApps_TC1196_08_Clearing(t *testing.T) {
	h := newGroupAppHarness(t)
	g := h.groupWith(t, "Family", target, adminB)
	g2 := h.groupWith(t, "Kids", adminB)
	for _, x := range []result{h.setGroupAppsJob(t, g, "ext-a", "ext-b"), h.setGroupAppsJob(t, g2, "ext-a")} {
		if x.job.Status != jobs.StatusSucceeded {
			t.Fatalf("TC-1196-08: %s %q", x.job.Status, x.job.Error)
		}
	}
	if got := h.groupsAttrsOfSub(adminB); !reflect.DeepEqual(got, map[string][]string{"rasputin_groups_ext-a": {"Family", "Kids"},
		"rasputin_groups_ext-b": {"Family"}}) {
		t.Fatalf("TC-1196-08: before %v", got)
	}
	if r := h.setGroupAppsJob(t, g); r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("TC-1196-08: %s %q", r.job.Status, r.job.Error)
	}
	if rows := h.appRows(t); !reflect.DeepEqual(rows, map[string][]string{g2: {"ext-a"}}) {
		t.Errorf("TC-1196-08: the record %v", rows)
	}
	if got := h.groupsAttrsOfSub(target); len(got) != 0 {
		t.Errorf("TC-1196-08: the member only in G holds %v", got)
	}
	if got := h.groupsAttrsOfSub(adminB); !reflect.DeepEqual(got, map[string][]string{"rasputin_groups_ext-a": {"Kids"}}) {
		t.Errorf("TC-1196-08: the member also in G2 holds %v", got)
	}
}

// TC-1196-12: the workflows' steps, in order.
func TestGroupApps_TC1196_12_WorkflowShapes(t *testing.T) {
	h := newGroupAppHarness(t)
	defs, err := h.changes.DefinitionWorkflows(h.defUsers, h.apps, h.groupAppSrc)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		KindSetGroupApps: {StepChange, StepGroupApps},
		KindSetGroups:    {StepChange, StepConsoleSessions, StepGroupApps},
		KindDeleteGroup:  {StepChange, StepConsoleSessions, StepGroupApps},
		KindSetGroupRole: {StepChange, StepConsoleSessions},
	}
	for _, wf := range defs {
		w, ok := want[wf.Kind]
		if !ok {
			continue
		}
		var names []string
		for _, s := range wf.Steps {
			names = append(names, s.Name)
		}
		if !slices.Equal(names, w) {
			t.Errorf("TC-1196-12 %s: %v, want %v", wf.Kind, names, w)
		}
		delete(want, wf.Kind)
	}
	if len(want) != 0 {
		t.Errorf("TC-1196-12: no workflow for %v", want)
	}
	if _, err := h.changes.DefinitionWorkflows(h.defUsers, h.apps, nil); err == nil {
		t.Error("DefinitionWorkflows took a nil group-app source")
	}
}

// TC-1196-13: a failure in the new work never skips the console refresh
// (F-1196-01).
func TestGroupApps_TC1196_13_ConsoleRefreshFirst(t *testing.T) {
	down := errors.New("down")
	failAfterRefresh := func(h *changeHarness) {
		h.kc.fail = func(string, string) error {
			if h.log.exact("console-refresh") > 0 {
				return down
			}
			return nil
		}
	}
	syncSentence := "Rasputin made this change but couldn't update what the group's apps receive. Try again."
	t.Run("delete_group with the sync failing", func(t *testing.T) {
		h := newGroupAppHarness(t)
		g := h.groupWith(t, "Family", target)
		h.setRoles(g, "operator")
		cookie := h.openConsole(t, target, "sid-m", "operator", "viewer")
		failAfterRefresh(h)
		r := h.run(t, adminSubmitter, KindDeleteGroup, GroupIDSpec{GroupID: g}, false, "")
		h.kc.fail = nil
		if r.job.Status != jobs.StatusFailed || r.job.Error != syncSentence || r.outcome(t, StepConsoleSessions) != outcomeRefreshed {
			t.Errorf("TC-1196-13: %s %q, console_sessions %q", r.job.Status, r.job.Error, r.outcome(t, StepConsoleSessions))
		}
		if roles, ok := h.resolve(t, cookie); !ok || !slices.Equal(roles, []string{"viewer"}) {
			t.Errorf("TC-1196-13: the open console holds %v (%v)", roles, ok)
		}
	})
	t.Run("delete_group with the record delete failing", func(t *testing.T) {
		h := newGroupAppHarness(t)
		g := h.groupWith(t, "Family", target)
		h.setRoles(g, "operator")
		cookie := h.openConsole(t, target, "sid-m", "operator", "viewer")
		h.groupAppRec.deleteErr = down
		r := h.run(t, adminSubmitter, KindDeleteGroup, GroupIDSpec{GroupID: g}, false, "")
		if r.job.Status != jobs.StatusSucceeded {
			t.Errorf("TC-1196-13: %s %q", r.job.Status, r.job.Error)
		}
		recs := eventsAt(h.clog, slog.LevelWarn, "accounts.delete_group.apps_record_kept")
		if len(recs) != 1 {
			t.Fatalf("TC-1196-13: %d apps_record_kept WARNs:\n%s", len(recs), h.clog.Text())
		}
		if k, ok := logkittest.Attr(recs[0], "err_kind"); !ok || k == "" || strings.Contains(recText(recs[0]), "Family") {
			t.Errorf("TC-1196-13: the WARN %s", recText(recs[0]))
		}
		if roles, ok := h.resolve(t, cookie); !ok || !slices.Equal(roles, []string{"viewer"}) {
			t.Errorf("TC-1196-13: the open console holds %v (%v)", roles, ok)
		}
	})
	t.Run("set_groups with the sync failing", func(t *testing.T) {
		h := newGroupAppHarness(t)
		g := h.groupWith(t, "Family", target)
		h.setRoles(g, "operator")
		cookie := h.openConsole(t, target, "sid-m", "operator", "viewer")
		failAfterRefresh(h)
		r := h.run(t, adminSubmitter, KindSetGroups, GroupsSpec{AccountID: target, GroupIDs: []string{}}, false, "")
		h.kc.fail = nil
		if r.job.Status != jobs.StatusFailed || r.job.Error != syncSentence || r.outcome(t, StepConsoleSessions) != outcomeRefreshed {
			t.Errorf("TC-1196-13: %s %q", r.job.Status, r.job.Error)
		}
		if roles, ok := h.resolve(t, cookie); !ok || !slices.Equal(roles, []string{"viewer"}) {
			t.Errorf("TC-1196-13: the open console holds %v (%v)", roles, ok)
		}
	})
}

// recText is a record's message and attributes as one line.
func recText(r slog.Record) string {
	text := r.Message
	r.Attrs(func(a slog.Attr) bool { text += " " + a.Key + "=" + a.Value.String(); return true })
	return text
}

// TC-1196-14: delete_group removes the group's app rows, as it removes its
// role rows.
func TestGroupApps_TC1196_14_DeleteGroupCleansTheRecord(t *testing.T) {
	h := newGroupAppHarness(t)
	g := h.groupWith(t, "Family", target)
	keep := h.groupWith(t, "Kids")
	h.setGroupAppsJob(t, g, "ext-a")
	h.setGroupAppsJob(t, keep, "ext-a")
	if err := h.groupRoles.Set(t.Context(), g, []string{"viewer"}); err != nil {
		t.Fatal(err)
	}
	if r := h.run(t, adminSubmitter, KindDeleteGroup, GroupIDSpec{GroupID: g}, false, ""); r.job.Status != jobs.StatusSucceeded {
		t.Fatalf("TC-1196-14: %s %q", r.job.Status, r.job.Error)
	}
	if rows := h.appRows(t); !reflect.DeepEqual(rows, map[string][]string{keep: {"ext-a"}}) || len(h.record(t)) != 0 {
		t.Errorf("TC-1196-14: app rows %v, role rows %v", rows, h.record(t))
	}
	if got := h.groupsAttrsOfSub(target); len(got) != 0 {
		t.Errorf("TC-1196-14: the former member holds %v", got)
	}
}

// TC-1196-17: the request rule, the request-time check, the confirmation and
// a batch, through Requests.
func TestGroupApps_TC1196_17_Requests(t *testing.T) {
	h := newGroupAppHarness(t)
	g := h.groupWith(t, "Family", target)
	h.setRoles(g, "operator")
	ask := func(spec string, token string) (Answer, error) {
		return h.requests.Request(t.Context(), adminSubmitter, "sid", RequestInput{Kind: KindSetGroupApps, Spec: json.RawMessage(spec), StateToken: token})
	}
	var ir *InvalidRequest
	for _, spec := range []string{`{"groupId":"` + g + `"}`, `{"clients":["ext-a"]}`,
		`{"groupId":"` + g + `","clients":[],"accountId":"` + target + `"}`, `{"groupId":"` + g + `","clients":[],"ack":"x"}`,
		`{"groupId":"` + g + `","clients":[],"roles":[]}`} {
		if _, err := ask(spec, ""); !errors.As(err, &ir) {
			t.Errorf("TC-1196-17 %s: %v, want InvalidRequest", spec, err)
		}
	}
	jobsBefore := h.jobCount(t)
	var dr *DefinitionRefused
	if _, err := ask(`{"groupId":"`+g+`","clients":["ext-zz"]}`, ""); !errors.As(err, &dr) || dr.Code != "group_app_unknown" {
		t.Errorf("TC-1196-17 unlisted: %v", err)
	}
	if _, err := ask(`{"groupId":"`+g+`","clients":["app-r"]}`, ""); !errors.As(err, &dr) || dr.Code != "group_app_takes_role" ||
		dr.Sentence != fmt.Sprintf(sentenceGroupAppTakesRole, "Immich") {
		t.Errorf("TC-1196-17 role-shaped: %v", err)
	}
	ans, err := ask(`{"groupId":"`+g+`","clients":["ext-a"]}`, "")
	if err != nil || ans.Confirm == nil || ans.Job != nil || ans.Fresh != nil {
		t.Fatalf("TC-1196-17 privileged: %+v, %v", ans, err)
	}
	if n := h.jobCount(t); n != jobsBefore {
		t.Errorf("TC-1196-17: %d jobs submitted before the token came back", n-jobsBefore)
	}
	ans, err = ask(`{"groupId":"`+g+`","clients":["ext-a"]}`, ans.Confirm.Token)
	if err != nil || ans.Job == nil || ans.Fresh != nil {
		t.Fatalf("TC-1196-17 with the token: %+v, %v", ans, err)
	}
	var spec GroupAppsSpec
	if err := json.Unmarshal(ans.Job.Spec, &spec); err != nil || spec.GroupID != g || !slices.Equal(spec.Clients, []string{"ext-a"}) {
		t.Errorf("TC-1196-17: the submitted spec %s", ans.Job.Spec)
	}
	h.runner.Wait()

	// A batch: set_group_apps adding ext-b to the operator group, and a
	// delete of a group with a member, one Confirm, both sentences.
	other := h.groupWith(t, "Other", adminB)
	ins := func() []RequestInput {
		return []RequestInput{
			{Kind: KindSetGroupApps, Spec: json.RawMessage(`{"groupId":"` + g + `","clients":["ext-a","ext-b"]}`)},
			{Kind: KindDeleteGroup, Spec: json.RawMessage(`{"groupId":"` + other + `"}`)},
		}
	}
	ans, err = h.requests.RequestAll(t.Context(), adminSubmitter, "sid", ins(), "")
	if err != nil || ans.Confirm == nil || ans.Jobs != nil {
		t.Fatalf("TC-1196-17 the batch: %+v, %v", ans, err)
	}
	if want := groupAppsSentence(nil, []string{"operator"}, 1) + " " + groupSentence(1); ans.Confirm.Sentence != want {
		t.Errorf("TC-1196-17 the batch's sentence %q, want %q", ans.Confirm.Sentence, want)
	}
	ans, err = h.requests.RequestAll(t.Context(), adminSubmitter, "sid", ins(), ans.Confirm.Token)
	if err != nil || len(ans.Jobs) != 2 || ans.Jobs[0].Kind != KindSetGroupApps || ans.Jobs[1].Kind != KindDeleteGroup {
		t.Fatalf("TC-1196-17 the batch with its token: %+v, %v", ans, err)
	}
	h.runner.Wait()
}

// TC-1196-18: accounts.set_group_apps is control(iam): an administrator
// passes the kind table, an operator and a viewer are refused.
func TestGroupApps_TC1196_18_Authorization(t *testing.T) {
	h := newGroupAppHarness(t)
	g := h.groupWith(t, "Nobody")
	spec := json.RawMessage(`{"groupId":"` + g + `","clients":[]}`)
	for _, by := range []authz.Submitter{who("op", "operator"), who("vw", "viewer")} {
		var kr *authz.KindRefusal
		if _, err := h.requests.Request(t.Context(), by, "sid", RequestInput{Kind: KindSetGroupApps, Spec: spec}); !errors.As(err, &kr) ||
			kr.Code != authz.CodeNotPermitted {
			t.Errorf("TC-1196-18 %v: %v", by.Capabilities().Operations(), err)
		}
	}
	ans, err := h.requests.Request(t.Context(), adminSubmitter, "sid", RequestInput{Kind: KindSetGroupApps, Spec: spec})
	if err != nil || ans.Job == nil {
		t.Fatalf("TC-1196-18 the administrator: %+v, %v", ans, err)
	}
	if r := h.result(t, h.waitJob(t, ans.Job.ID)); r.job.Status != jobs.StatusSucceeded ||
		!reflect.DeepEqual(r.out(StepChange), map[string]any{"outcome": "changed", "clients": []any{}}) {
		t.Errorf("TC-1196-18: %s %q %v", r.job.Status, r.job.Error, r.out(StepChange))
	}
	if !Acknowledged(KindSetGroupApps) {
		t.Error("TC-1196-16: set_group_apps is not acknowledged, so POST /api/jobs takes it")
	}
}

// waitJob waits for the runner and returns id.
func (c *changeHarness) waitJob(t *testing.T, id string) string {
	t.Helper()
	c.runner.Wait()
	return id
}
