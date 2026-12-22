package apps

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// Identity 7.4's app sign-in (geekdojo/geekdojo-brain#1028): the
// administrators-first window, its fact, its close and its reopen.

const appD = "01JQ3K7Z9V2M8X4N6R5T0B1C2D"
const appE = "01JQ3K7Z9V2M8X4N6R5T0B1C2E"

// firstAdmin is a tile whose first user becomes the app's administrator.
func firstAdmin() *tileschema.SSO {
	s := publicSSO()
	s.FirstUserIsAdmin = true
	return s
}

// setFact records id's first-sign-in fact straight in the store.
func (r *ssoRig) setFact(id string, seen bool) {
	r.t.Helper()
	if _, err := r.store.SetSSOFirstExchange(r.t.Context(), id, seen); err != nil {
		r.t.Fatal(err)
	}
}

// TC-1028-03 (R88, F-1028-01): Bindings binds (a) an open window
// administrators-first, (b) the same app once its fact is set, and (c) an app
// whose tile has no window, to the app-client flow; (d) a pending record has
// no entry; (e) a hash record whose sso block is gone gets the app-client
// flow with no panic; a List failure is an error, never a map.
func TestBindings_TC1028_03(t *testing.T) {
	r := newSSORig(t, false)
	hash := func(a *App) { a.SSOClient = aHash }
	r.add(appA, firstAdmin(), hash)
	r.add(appC, confidential(), hash)
	r.add(appD, firstAdmin(), func(a *App) { a.SSOClient = SSOClientPending })
	r.add(appE, nil, hash)
	cases := []struct {
		name   string
		client string
		want   flows.Variant
		absent bool
	}{
		{name: "(a) open window", client: "app-" + appA, want: flows.AdminsFirst},
		{name: "(c) no window", client: "app-" + appC, want: flows.AppClients},
		{name: "(d) pending", client: "app-" + appD, absent: true},
		{name: "(e) sso gone beside a hash", client: "app-" + appE, want: flows.AppClients},
	}
	b, err := r.svc.Bindings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		got, ok := b[c.client]
		switch {
		case c.absent && ok:
			t.Errorf("%s: bound %v, want no entry", c.name, got)
		case !c.absent && (!ok || got != c.want):
			t.Errorf("%s: %v (present %t), want %v", c.name, got, ok, c.want)
		}
	}
	r.setFact(appA, true)
	if b, err := r.svc.Bindings(t.Context()); err != nil || b["app-"+appA] != flows.AppClients {
		t.Errorf("(b) the fact set: %v %v, want AppClients", b["app-"+appA], err)
	}
	_ = r.store.Close()
	if b, err := r.svc.Bindings(t.Context()); err == nil || b != nil {
		t.Errorf("a List failure: %v %v, want an error and no map", b, err)
	}
}

// TC-1028-04: FirstExchange records an app client's fact once, with one INFO
// record; a repeat writes and logs nothing; a client id that is not an
// app's, and an unknown app, return nil and write nothing; a store error is
// returned with context; an app with no window has its fact recorded too.
func TestFirstExchange_TC1028_04(t *testing.T) {
	r := newSSORig(t, false)
	r.add(appA, firstAdmin(), func(a *App) { a.SSOClient = aHash })
	r.add(appC, confidential(), func(a *App) { a.SSOClient = aHash })
	for range 2 {
		if err := r.svc.FirstExchange(t.Context(), "app-"+appA); err != nil {
			t.Fatal(err)
		}
	}
	if !r.get(appA).SSOFirstExchange {
		t.Error("the fact was not recorded")
	}
	recs := r.rec.Matching(slog.LevelInfo, "An app's first sign-in was recorded.")
	if len(recs) != 1 {
		t.Fatalf("%d INFO records, want 1", len(recs))
	}
	for k, want := range map[string]string{"event": "apps.sso_first_exchange", "app_id": appA, "client_id": "app-" + appA, "admins_first": "true"} {
		if got, _ := logkittest.Attr(recs[0], k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	before := len(r.callLog())
	for _, id := range []string{"rasputin-account", "app-", "app-not-a-ulid", "app-" + appB} {
		if err := r.svc.FirstExchange(t.Context(), id); err != nil {
			t.Errorf("%s: %v, want nil", id, err)
		}
	}
	for _, c := range r.callLog()[before:] {
		if strings.HasPrefix(c, "fact") {
			t.Errorf("a non-app or unknown client wrote %q", c)
		}
	}
	if err := r.svc.FirstExchange(t.Context(), "app-"+appC); err != nil || !r.get(appC).SSOFirstExchange {
		t.Errorf("an app with no window: %v, fact %t", err, r.get(appC).SSOFirstExchange)
	}
	if got, _ := logkittest.Attr(r.rec.Matching(slog.LevelInfo, "An app's first sign-in was recorded.")[1], "admins_first"); got != "false" {
		t.Errorf("an app with no window logged admins_first=%s", got)
	}
	r.failFact = true
	r.add(appD, firstAdmin(), func(a *App) { a.SSOClient = aHash })
	if err := r.svc.FirstExchange(t.Context(), "app-"+appD); err == nil || !strings.Contains(err.Error(), "app-"+appD) {
		t.Errorf("a store write error: %v, want it with the client id", err)
	}
	_ = r.store.Close()
	if err := r.svc.FirstExchange(t.Context(), "app-"+appA); err == nil {
		t.Error("a store read error was not returned")
	}
}

// TC-1028-05: a database from the previous release's schema gains
// sso_first_exchange reading false; SetSSOFirstExchange reports a change
// once, not on a repeat, and false clears it; the fact never appears in the
// app's JSON.
func TestStore_SSOFirstExchange_TC1028_05(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	old := schema
	i := strings.Index(old, "    sso_first_exchange ")
	j := strings.Index(old[i:], "\n")
	old = old[:i] + old[i+j+1:]
	old = strings.Replace(old, "sso_client_hash         TEXT NOT NULL DEFAULT '',  --", "sso_client_hash         TEXT NOT NULL DEFAULT ''   --", 1)
	if strings.Contains(old, "sso_first_exchange") || !strings.Contains(old, "sso_client_hash") {
		t.Fatal("the fixture is not the previous release's schema")
	}
	if _, err := db.Exec(old); err != nil {
		t.Fatalf("previous schema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO apps (id, name, compose_yaml, target_node, created_at, updated_at) VALUES (?, 'old', 'services: {}', 'n', 0, 0)`, appA); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	store, err := OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	read := func() *App {
		t.Helper()
		a, err := store.Get(ctx, appA)
		if err != nil || a == nil {
			t.Fatalf("get: %v %v", a, err)
		}
		return a
	}
	if read().SSOFirstExchange {
		t.Error("an upgraded row reads its fact set")
	}
	for _, c := range []struct {
		seen, changed bool
	}{{true, true}, {true, false}, {false, true}} {
		changed, err := store.SetSSOFirstExchange(ctx, appA, c.seen)
		if err != nil || changed != c.changed {
			t.Errorf("set %t: changed %t %v, want %t", c.seen, changed, err, c.changed)
		}
		if read().SSOFirstExchange != c.seen {
			t.Errorf("set %t: reads %t", c.seen, !c.seen)
		}
	}
	if changed, err := store.SetSSOFirstExchange(ctx, appB, true); err != nil || changed {
		t.Errorf("an unknown id: changed %t %v", changed, err)
	}
	_, _ = store.SetSSOFirstExchange(ctx, appA, true)
	b, err := json.Marshal(read())
	if err != nil {
		t.Fatal(err)
	}
	if s := strings.ToLower(string(b)); strings.Contains(s, "firstexchange") || strings.Contains(s, "first_exchange") {
		t.Errorf("the fact is in the app's JSON: %s", b)
	}
}

// TC-1028-06: recording the fact changes SweepKey, so the sweep re-arms,
// and the desired client then renders the app-client flow.
func TestCloseRearmsTheSweep_TC1028_06(t *testing.T) {
	r := newSSORig(t, false)
	r.add(appA, firstAdmin(), func(a *App) { a.SSOClient = aHash })
	before, err := r.svc.SweepKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := flows.RenderAppClient(r.svc.appClient(r.get(appA))).Binding; got != flows.AdminsFirst {
		t.Fatalf("open: renders %v", got)
	}
	if err := r.svc.FirstExchange(t.Context(), "app-"+appA); err != nil {
		t.Fatal(err)
	}
	after, err := r.svc.SweepKey(t.Context())
	if err != nil || after == before {
		t.Errorf("SweepKey %v: unchanged by the close", err)
	}
	app := r.get(appA)
	if got := flows.RenderAppClient(r.svc.appClient(app)).Binding; got != flows.AppClients {
		t.Errorf("closed: renders %v, want AppClients", got)
	}
	if r.svc.desiredHash(app) != flows.RenderAppClient(r.svc.appClient(app)).Hash() {
		t.Error("desiredHash is not the closed render's")
	}
}

// reopenRun runs app.sso_reopen_window's steps in order for spec, stopping
// at the first error, and returns the error and the step logs.
func (r *ssoRig) reopenRun(spec string) ([]string, error) {
	var logs []string
	for _, st := range r.svc.ReopenWindowWorkflow().Steps {
		sc := &jobs.StepCtx{Ctx: r.t.Context(), JobID: "job-reopen", Spec: json.RawMessage(spec),
			Log: func(level, msg string) { logs = append(logs, level+": "+msg) }}
		if _, err := st.Do(sc); err != nil {
			return logs, err
		}
	}
	return logs, nil
}

func reopenSpec(id string) string { return `{"appId":"` + id + `"}` }

func hasErrorLog(logs []string) bool {
	for _, l := range logs {
		if strings.HasPrefix(l, "error: ") {
			return true
		}
	}
	return false
}

// TC-1028-07: app.sso_reopen_window, in reopen order (F-1028-03).
func TestReopenWindow_TC1028_07(t *testing.T) {
	if wf := r0(t).svc.ReopenWindowWorkflow(); wf.Kind != SSOReopenWindowKind || len(wf.Steps) != 2 ||
		wf.Steps[0].Name != "reopen" || wf.Steps[1].Name != "sso_client" {
		t.Fatalf("workflow %s %v", wf.Kind, wf.Steps)
	}
	closedApp := func(r *ssoRig, id string, sso *tileschema.SSO) {
		r.add(id, sso, func(a *App) { a.SSOClient = aHash })
		r.setFact(id, true)
	}

	t.Run("(1) an unknown field or no appId is refused at decode", func(t *testing.T) {
		r := r0(t)
		for _, spec := range []string{`{"appId":"` + appA + `","on":true}`, `{}`} {
			if _, err := r.reopenRun(spec); err == nil {
				t.Errorf("%s: accepted", spec)
			}
		}
		if len(r.clients.ensured) != 0 {
			t.Error("a refused spec reached the manager")
		}
	})

	t.Run("(2) an unknown app", func(t *testing.T) {
		if _, err := r0(t).reopenRun(reopenSpec(appB)); err == nil || !strings.Contains(err.Error(), "not found") {
			t.Errorf("%v, want app not found", err)
		}
	})

	t.Run("(3) no window to reopen", func(t *testing.T) {
		r := r0(t)
		closedApp(r, appA, nil)
		closedApp(r, appC, confidential())
		closedApp(r, appD, firstAdmin())
		if _, err := r.store.db.Exec(`UPDATE apps SET sso_off = 1 WHERE id = ?`, appD); err != nil {
			t.Fatal(err)
		}
		for id, want := range map[string]error{appA: errReopenNoSSO, appC: errReopenNotFirst, appD: errReopenOff} {
			if _, err := r.reopenRun(reopenSpec(id)); !errors.Is(err, want) {
				t.Errorf("%s: %v, want %q", id, err, want)
			}
		}
		if len(r.clients.ensured) != 0 {
			t.Errorf("the manager was called %d times", len(r.clients.ensured))
		}
		for _, id := range []string{appC, appD} {
			if !r.get(id).SSOFirstExchange {
				t.Errorf("%s: the fact changed", id)
			}
		}
	})

	t.Run("(4) the sign-in service not ready, or no client manager", func(t *testing.T) {
		notReady := r0(t)
		notReady.ready.err = errors.New("starting")
		off := newSSORig(t, true)
		for name, r := range map[string]*ssoRig{"not ready": notReady, "no manager": off} {
			closedApp(r, appA, firstAdmin())
			_, err := r.reopenRun(reopenSpec(appA))
			if err == nil || err.Error() != "The cluster's sign-in service isn't ready, so the window was not reopened. Try again once it is." {
				t.Errorf("%s: %v", name, err)
			}
			if len(r.clients.ensured) != 0 || !r.get(appA).SSOFirstExchange || r.get(appA).SSOClient != aHash {
				t.Errorf("%s: %d calls, fact %t, record %q: something changed", name, len(r.clients.ensured), r.get(appA).SSOFirstExchange, r.get(appA).SSOClient)
			}
		}
	})

	t.Run("(5) a closed window: the binding first, then the fact, then sso_client", func(t *testing.T) {
		r := r0(t)
		closedApp(r, appA, firstAdmin())
		if logs, err := r.reopenRun(reopenSpec(appA)); err != nil {
			t.Fatalf("%v %v", err, logs)
		}
		c := r.clients
		if len(c.ensured) != 2 || !c.ensured[0].AdminsFirst || !c.ensured[1].AdminsFirst {
			t.Fatalf("calls %+v, want two with AdminsFirst", c.ensured)
		}
		if !c.factSeen[0] || c.factSeen[1] {
			t.Errorf("the fact seen at each call: %v, want recorded then cleared", c.factSeen)
		}
		app := r.get(appA)
		if app.SSOFirstExchange || app.SSOClient != flows.RenderAppClient(c.ensured[1]).Hash() {
			t.Errorf("fact %t, record %q: not the open window's render", app.SSOFirstExchange, app.SSOClient)
		}
		if st, _ := SSOStateOf(app, ""); st.AdminsFirst != AdminsFirstOpen {
			t.Errorf("state %q, want open", st.AdminsFirst)
		}
	})

	t.Run("(6) an already-open window still writes the binding", func(t *testing.T) {
		r := r0(t)
		r.add(appA, firstAdmin(), func(a *App) { a.SSOClient = aHash })
		if _, err := r.reopenRun(reopenSpec(appA)); err != nil {
			t.Fatal(err)
		}
		if c := r.clients; len(c.ensured) != 2 || !c.ensured[0].AdminsFirst || !c.ensured[1].AdminsFirst {
			t.Errorf("calls %+v", c.ensured)
		}
	})

	t.Run("(7) the binding write fails", func(t *testing.T) {
		r := r0(t)
		closedApp(r, appA, firstAdmin())
		r.clients.ensureErr = errors.New("admin api: 500")
		logs, err := r.reopenRun(reopenSpec(appA))
		if err == nil || err.Error() != "The window could not be reopened, so nothing changed. Try again." {
			t.Errorf("%v", err)
		}
		if !hasErrorLog(logs) || len(r.clients.ensured) != 1 || !r.get(appA).SSOFirstExchange {
			t.Errorf("logs %v, %d calls, fact %t", logs, len(r.clients.ensured), r.get(appA).SSOFirstExchange)
		}
		if strings.Contains(strings.Join(logs, "\n"), "500") {
			t.Error("the step log a person reads carries the error's text")
		}
	})

	t.Run("(8) the fact write fails after the binding", func(t *testing.T) {
		r := r0(t)
		closedApp(r, appA, firstAdmin())
		r.failFact = true
		logs, err := r.reopenRun(reopenSpec(appA))
		if err == nil || err.Error() != "The window could not be reopened. Try again." {
			t.Errorf("%v", err)
		}
		c := r.clients
		if !hasErrorLog(logs) || len(c.ensured) != 1 || !c.ensured[0].AdminsFirst || !r.get(appA).SSOFirstExchange {
			t.Errorf("logs %v, calls %+v, fact %t", logs, c.ensured, r.get(appA).SSOFirstExchange)
		}
	})
}

// r0 is the rig with the identity service up.
func r0(t *testing.T) *ssoRig { return newSSORig(t, false) }

// TC-1028-08: the drawer's window state: open, closed, or absent for an app
// whose tile has no window, in SSOStateOf and in the JSON GET
// /api/apps/{id}/sso writes (apps_sso_handlers.go serializes SSOState).
func TestSSOState_AdminsFirst_TC1028_08(t *testing.T) {
	r := r0(t)
	r.add(appA, firstAdmin(), nil)
	r.add(appC, firstAdmin(), nil)
	r.setFact(appC, true)
	r.add(appD, confidential(), nil)
	for id, want := range map[string]string{appA: `"adminsFirst":"open"`, appC: `"adminsFirst":"closed"`, appD: ""} {
		st, ok := SSOStateOf(r.get(id), "https://issuer")
		if !ok {
			t.Fatalf("%s: no state", id)
		}
		b, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case want == "" && strings.Contains(string(b), "adminsFirst"):
			t.Errorf("%s: %s, want no adminsFirst", id, b)
		case want != "" && !strings.Contains(string(b), want):
			t.Errorf("%s: %s, want %s", id, b, want)
		}
	}
}
