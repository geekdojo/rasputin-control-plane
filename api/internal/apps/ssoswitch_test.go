package apps

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
	"github.com/nats-io/nats.go"
)

// The app drawer's sign-in switch (geekdojo/geekdojo-brain#1027 part B).

const (
	staleSwitch = "This app changed since its sign-in warning was shown, so sign-in was not turned on. Turn it on again to see the warning."
	noSSOSwitch = "This app doesn't sign people in with a Rasputin account, so there is no sign-in to switch."
)

// switchRig is the ssoRig with the switch saga over its store, a node at
// the platform floor and a bus that answers every deploy.
type switchRig struct {
	*ssoRig
	inv  *inventory.Store
	nc   *nats.Conn
	seen func() []busMessage
	w    jobs.Workflow
}

func newSwitchRig(t *testing.T) *switchRig {
	t.Helper()
	r := &switchRig{ssoRig: newSSORig(t, false), inv: newInventory(t), nc: startNATS(t)}
	now := time.Now().UTC()
	if err := r.inv.Insert(context.Background(), &proto.Node{ID: "n1", Role: proto.RoleCompute, Hostname: "n1.test",
		FirstSeen: now, LastSeen: now, AgentVersion: platformFloor(t)}); err != nil {
		t.Fatal(err)
	}
	r.seen = busCapture(t, r.nc, proto.AppDeploySubject("n1"), proto.AppDeploySecretsSubject("n1"), proto.AppDeployPlatformSubject("n1"))
	var err error
	r.w, err = SSOSwitchWorkflow(r.store, r.inv, r.nc, nil, testSource(t), AppIdentity{}, testPlatform(t), r.svc)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func switchSpec(id string, on bool, token string) string {
	b, _ := json.Marshal(SSOSwitchSpec{AppID: id, On: &on, StateToken: token})
	return string(b)
}

// runAll runs the saga's steps in order, as the runner does, stopping at
// the first failure, and returns the failing step's name and error.
func (r *switchRig) runAll(spec string) (string, error) {
	sc := newStepCtxNATS(spec, r.nc)
	sc.Ctx = r.t.Context()
	for _, s := range r.w.Steps {
		if _, err := s.Do(sc); err != nil {
			return s.Name, err
		}
	}
	return "", nil
}

// platformEnvs are the SSO_ENABLED and LOCAL_LOGIN values of each deploy
// command the bus carried.
func (r *switchRig) platformEnvs() []string {
	r.t.Helper()
	var out []string
	for _, m := range r.seen() {
		var cmd proto.AppDeployCmd
		if err := json.Unmarshal(m.data, &cmd); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, cmd.PlatformEnv[tileschema.PlatformSSOEnabledKey]+"/"+cmd.PlatformEnv[tileschema.PlatformLocalLoginKey])
	}
	return out
}

// The saga's steps, and its refusal of a nil collaborator.
func TestSSOSwitchWorkflow_Steps(t *testing.T) {
	src, plat := testSource(t), testPlatform(t)
	w, err := SSOSwitchWorkflow(nil, nil, nil, nil, src, AppIdentity{}, plat, ssoFor(nil))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range w.Steps {
		names = append(names, s.Name)
	}
	if w.Kind != "app.sso" || strings.Join(names, ",") != "load,switch,sso_client,push,leaf" {
		t.Errorf("%s: steps %v", w.Kind, names)
	}
	for name, build := range map[string]func() (jobs.Workflow, error){
		"sso": func() (jobs.Workflow, error) {
			return SSOSwitchWorkflow(nil, nil, nil, nil, src, AppIdentity{}, plat, nil)
		},
		"secrets": func() (jobs.Workflow, error) {
			return SSOSwitchWorkflow(nil, nil, nil, nil, nil, AppIdentity{}, plat, ssoFor(nil))
		},
		"platform": func() (jobs.Workflow, error) {
			return SSOSwitchWorkflow(nil, nil, nil, nil, src, AppIdentity{}, nil, ssoFor(nil))
		},
	} {
		if _, err := build(); err == nil {
			t.Errorf("a nil %s was accepted", name)
		}
	}
}

// TC-1027-31's token: it changes when the compose, the sso block or the
// switch does, and only then; turning off never needs it.
func TestSSOSwitchToken(t *testing.T) {
	r := newSSORig(t, false)
	app := r.add(appA, confidential(), func(a *App) { a.SSOOff = true })
	tok := SSOSwitchToken(app)
	if SSOSwitchToken(r.get(appA)) != tok || len(tok) != 64 {
		t.Fatalf("the token is not stable: %q", tok)
	}
	if SSOSwitchNeedsConfirm(app, true, tok) || !SSOSwitchNeedsConfirm(app, true, "") || !SSOSwitchNeedsConfirm(app, true, "stale") {
		t.Error("turning on: the current token must pass and no other")
	}
	if SSOSwitchNeedsConfirm(app, false, "") {
		t.Error("turning off asked for a confirmation")
	}
	for what, mut := range map[string]func(a *App){
		"compose": func(a *App) { a.ComposeSHA256 = "other" },
		"sso":     func(a *App) { a.SSO = ownerSecret() },
		"switch":  func(a *App) { a.SSOOff = false },
	} {
		c := *app
		mut(&c)
		if SSOSwitchToken(&c) == tok {
			t.Errorf("a %s change kept the token", what)
		}
	}
}

// TC-1027-32: an app.sso job that turns sign-in on with a missing or stale
// token, or for an app without sign-in, is refused by the switch step:
// sso_off, the record and the client are unchanged and nothing is pushed.
func TestSSOSwitch_TC1027_32_TokenRecheckedInTheJob(t *testing.T) {
	r := newSwitchRig(t)
	older := r.add(appA, confidential(), func(a *App) { a.SSOOff = true })
	stale := SSOSwitchToken(older)
	// The compose changes after the token was issued.
	if _, err := r.store.db.Exec(`UPDATE apps SET compose_sha256 = 'changed' WHERE id = ?`, appA); err != nil {
		t.Fatal(err)
	}
	r.add(appB, nil, nil)
	for _, c := range []struct{ name, spec, want string }{
		{"no token", switchSpec(appA, true, ""), staleSwitch},
		{"stale token", switchSpec(appA, true, stale), staleSwitch},
		{"no sso block", switchSpec(appB, true, ""), noSSOSwitch},
	} {
		step, err := r.runAll(c.spec)
		if step != "switch" || err == nil || err.Error() != c.want {
			t.Errorf("%s: step %q err %v, want the switch to refuse with %q", c.name, step, err, c.want)
		}
	}
	if a := r.get(appA); !a.SSOOff || a.SSOClient != "" {
		t.Errorf("after the refusals: sso_off %t record %q", a.SSOOff, a.SSOClient)
	}
	if calls := r.callLog(); len(calls) != 0 {
		t.Errorf("identity calls %v, want none", calls)
	}
	if msgs := r.seen(); len(msgs) != 0 {
		t.Errorf("%d deploy(s) pushed, want none", len(msgs))
	}
	if _, err := parseSSOSwitchSpec(json.RawMessage(`{"appId":"` + appA + `"}`)); err == nil {
		t.Error("a spec with no on was accepted")
	}
}

// TC-1027-33: on clears sso_off, writes the client (pending, then its hash)
// and pushes SSO_ENABLED true and LOCAL_LOGIN false; off sets sso_off,
// removes the client and its file (removing, then ”) and pushes false and
// true.
func TestSSOSwitch_TC1027_33_OnAndOff(t *testing.T) {
	r := newSwitchRig(t)
	app := r.add(appA, confidential(), func(a *App) { a.SSOOff = true })
	if step, err := r.runAll(switchSpec(appA, true, SSOSwitchToken(app))); err != nil {
		t.Fatalf("on: step %s: %v", step, err)
	}
	on := r.get(appA)
	if on.SSOOff || !clientHash(on.SSOClient) {
		t.Errorf("on: sso_off %t record %q", on.SSOOff, on.SSOClient)
	}
	if !slices.Equal(r.records, []string{SSOClientPending, "hash"}) {
		t.Errorf("on: records %v, want pending then the hash", r.records)
	}
	if got := r.platformEnvs(); !slices.Equal(got, []string{"true/false"}) {
		t.Errorf("on: pushed %v, want SSO_ENABLED true, LOCAL_LOGIN false", got)
	}

	r.records = nil
	if step, err := r.runAll(switchSpec(appA, false, "")); err != nil {
		t.Fatalf("off: step %s: %v", step, err)
	}
	off := r.get(appA)
	if !off.SSOOff || off.SSOClient != "" || r.vault.Materialized(appA) {
		t.Errorf("off: sso_off %t record %q file %t", off.SSOOff, off.SSOClient, r.vault.Materialized(appA))
	}
	if !slices.Equal(r.records, []string{SSOClientRemoving, ""}) {
		t.Errorf("off: records %v, want removing then empty", r.records)
	}
	if !slices.Contains(r.callLog(), "delete app-"+appA) {
		t.Errorf("off: calls %v, want the client deleted", r.callLog())
	}
	if got := r.platformEnvs(); !slices.Equal(got, []string{"true/false", "false/true"}) {
		t.Errorf("off: pushed %v, want SSO_ENABLED false, LOCAL_LOGIN true last", got)
	}
	r.noLeak()
}

// The switch's write is held to the compose it checked: a compose that
// changed under it refuses with its own sentence, and an unknown id is
// sql.ErrNoRows.
func TestSetSSOOff(t *testing.T) {
	r := newSSORig(t, false)
	app := r.add(appA, confidential(), nil)
	if err := r.store.SetSSOOff(t.Context(), appA, "other", true); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("a changed compose: %v", err)
	}
	if err := r.store.SetSSOOff(t.Context(), appB, app.ComposeSHA256, true); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("an unknown id: %v", err)
	}
	if err := r.store.SetSSOOff(t.Context(), appA, app.ComposeSHA256, true); err != nil || !r.get(appA).SSOOff {
		t.Errorf("the write: %v", err)
	}

	step := ssoSwitchStep(r.store)
	sc := &jobs.StepCtx{Ctx: t.Context(), Spec: json.RawMessage(switchSpec(appA, false, "")), Log: func(string, string) {}}
	if _, err := r.store.db.Exec(`DROP TABLE apps`); err != nil {
		t.Fatal(err)
	}
	if _, err := step(sc); err == nil || err.Error() != "This app's record could not be read, so its sign-in settings were not changed." {
		t.Errorf("a failed read: %v", err)
	}
}

// TC-1027-34's state: GET's view holds only the five fields and, since
// geekdojo/geekdojo-brain#1029, the declared sign-out, and nothing for an app
// without sign-in.
func TestSSOStateOf(t *testing.T) {
	app := &App{ID: appA, SSO: ownerSecret()}
	got, ok := SSOStateOf(app, testIssuer)
	want := SSOState{On: true, Delivery: "env", Client: "owner-secret", Issuer: testIssuer, ClientID: "app-" + appA,
		SignOut: SignOutOf(app.SSO)}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("state %+v %t, want %+v", got, ok, want)
	}
	app.SSOOff = true
	if got, _ := SSOStateOf(app, ""); got.On || got.Issuer != "" {
		t.Errorf("off, doors off: %+v", got)
	}
	if _, ok := SSOStateOf(&App{ID: appA}, testIssuer); ok {
		t.Error("an app without sign-in has a state")
	}
	if p := testPlatform(t); p.Issuer() != testIssuer {
		t.Errorf("PlatformValues.Issuer() = %q", p.Issuer())
	}
}
