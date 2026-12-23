package identitytest

// AS-6 (TC-1029-24 to TC-1029-27, TC-1029-02) and TC-1029-11: signing a
// person out reaches the apps that can be told, through the node that runs
// each, against the real pinned Keycloak (geekdojo/geekdojo-brain#1029,
// Identity 7.5). The revoke rig (the console rig: the realm baseline in door
// mode, both doors, the api's auth service on ci.local and its back-channel
// route on the rig's loopback TLS listener) runs identity.revoke with the
// logout relay's register around its session ender and its apps step, as
// main wires them. The relay's handler is mounted through auth.Service, its
// job runs on the rig's real runner and store, and its bus request goes over
// real NATS to an in-process stand-in for each node's agent, which delivers
// with proto.DeliverLogout to a relying party on 127.0.0.1 that verifies the
// token with go-oidc against the app door's keys. Nodes are the real
// inventory store's rows; the job-failed alerts are the real alerts
// service's.
//
// What stands in: the agent is the stand-in above (agent/internal/applogout
// is TC-1029-19's), and the apps' targets are a fixed table (the real
// BackchannelTarget is TC-1029-14's). The back-channel URLs name this rig's
// port, where the appliance's name 443.
//
// It starts an Env of its own, closed with proof in its cleanup. It skips
// without RASPUTIN_IDENTITY_HOME or RASPUTIN_IDENTITY_THEME and fails instead
// under RASPUTIN_IDENTITY_FUNCTIONAL=required, as CI's backend job sets it.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/alerts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth/idtoken"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/logoutrelay"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
	natsserver "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"
)

const (
	// as6AppA and as6AppB declare back-channel logout; as6AppN does not.
	as6AppA = "01JQ3K7Z9V2M8X4N6R5T0B1E2A"
	as6AppB = "01JQ3K7Z9V2M8X4N6R5T0B1E2B"
	as6AppN = "01JQ3K7Z9V2M8X4N6R5T0B1E2N"
	// as6NodeA and as6NodeB have a stand-in agent; as6NodeOff is offline
	// and nothing answers for it.
	as6NodeA, as6NodeB, as6NodeOff = "as6-node-a", "as6-node-b", "as6-node-off"
	as6Path                        = "/api/oauth/backchannel-logout"
	// as6AgentVersion is the floor for app.backchannel_logout.
	as6AgentVersion = "2026.12.1-dev.251"
)

// as6Clients are the app clients the console rig's app door admits beside
// its test app.
var as6Clients = []string{flows.AppClientID(as6AppA), flows.AppClientID(as6AppB), flows.AppClientID(as6AppN)}

// as6RP is one app: a relying party on 127.0.0.1 that verifies each logout
// token against the app door's keys and answers status.
type as6RP struct {
	name     string
	clientID string
	srv      *httptest.Server
	verifier *idtoken.Verifier
	status   atomic.Int32

	mu       sync.Mutex
	tokens   []string
	verified []idtoken.LogoutClaims
	claims   []map[string]any
	errs     []string
}

func (p *as6RP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tok := ""
	if r.URL.Path == as6Path && r.ParseForm() == nil {
		tok = r.PostForm.Get("logout_token")
	}
	raw := secret.New([]byte(tok))
	c, err := p.verifier.Logout(r.Context(), raw)
	raw.Destroy()
	p.mu.Lock()
	p.tokens = append(p.tokens, tok)
	if err != nil {
		p.errs = append(p.errs, err.Error())
	} else {
		p.verified = append(p.verified, c)
	}
	if parts := strings.Split(tok, "."); len(parts) == 3 {
		var c map[string]any
		if b, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil && json.Unmarshal(b, &c) == nil {
			p.claims = append(p.claims, c)
		}
	}
	p.mu.Unlock()
	w.WriteHeader(int(p.status.Load()))
}

func (p *as6RP) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.tokens)
}

func (p *as6RP) port() int {
	_, port, _ := net.SplitHostPort(p.srv.Listener.Addr().String())
	n, _ := strconv.Atoi(port)
	return n
}

// as6Targets is the apps' delivery targets, by client id.
type as6Targets struct {
	mu sync.Mutex
	m  map[string]apps.Target
}

func (f *as6Targets) BackchannelTarget(_ context.Context, clientID string) (apps.Target, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.m[clientID]
	return t, ok, nil
}

func (f *as6Targets) setNode(clientID, node string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.m[clientID]
	t.Node = node
	f.m[clientID] = t
}

type as6Rig struct {
	*revokeRig
	reg      *logoutrelay.Register
	targets  *as6Targets
	rpA, rpB *as6RP
	relayRec *logkittest.Recorder
	agentRec *logkittest.Recorder
	alerts   *alerts.Service
	// base is the back-channel URL's prefix on this rig's listener.
	base string
}

func newAS6Rig(t *testing.T, c *consoleRig) *as6Rig {
	t.Helper()
	reg := logoutrelay.NewRegister()
	r := &as6Rig{reg: reg}
	r.revokeRig = revokeHooked(t, c, revokeHooks{apps: logoutrelay.AppsHook{Reg: reg},
		wrap: func(inner accounts.RevokeSessions) accounts.RevokeSessions {
			return logoutrelay.Recording{Inner: inner, Reg: reg}
		}})
	ctx := t.Context()
	app := r.sites.Table.App

	// The relying parties.
	for _, p := range []**as6RP{&r.rpA, &r.rpB} {
		*p = &as6RP{}
	}
	r.rpA.name, r.rpA.clientID = "Photos", flows.AppClientID(as6AppA)
	r.rpB.name, r.rpB.clientID = "Recipes", flows.AppClientID(as6AppB)
	for _, p := range []*as6RP{r.rpA, r.rpB} {
		v, err := idtoken.New(ctx, app.Issuer, p.clientID, r.idClient.Forwarding(app.SetForwarded), time.Now)
		if err != nil {
			t.Fatal(err)
		}
		p.verifier = v
		p.status.Store(http.StatusOK)
		p.srv = httptest.NewServer(p)
		t.Cleanup(p.srv.Close)
	}
	r.targets = &as6Targets{m: map[string]apps.Target{
		r.rpA.clientID: {AppID: as6AppA, Name: r.rpA.name, Node: as6NodeA, Port: r.rpA.port(), Path: as6Path},
		r.rpB.clientID: {AppID: as6AppB, Name: r.rpB.name, Node: as6NodeB, Port: r.rpB.port(), Path: as6Path},
	}}

	// The nodes, in the real inventory store.
	dir := t.TempDir()
	inv, err := inventory.OpenStore(ctx, filepath.Join(dir, "inv.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inv.Close() })
	now := time.Now().UTC()
	for id, seen := range map[string]time.Time{as6NodeA: now, as6NodeB: now, as6NodeOff: now.Add(-time.Hour)} {
		if err := inv.Insert(ctx, &proto.Node{ID: id, Role: proto.RoleCompute, Hostname: id + ".test", AgentVersion: as6AgentVersion,
			FirstSeen: now.Add(-2 * time.Hour), LastSeen: seen}); err != nil {
			t.Fatal(err)
		}
	}

	// The bus, and a stand-in agent on each online node.
	srv := natsserver.RunRandClientPortServer()
	t.Cleanup(srv.Shutdown)
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	agentLog, agentRec := logkittest.New()
	r.agentRec = agentRec
	post := proto.NewLogoutClient(10 * time.Second)
	for _, node := range []string{as6NodeA, as6NodeB} {
		if _, err := nc.Subscribe(proto.AppLogoutSubject(node), func(m *nats.Msg) {
			var cmd proto.AppLogoutCmd
			ack := proto.AppLogoutAck{Outcome: proto.LogoutUnreachable, Error: "bad command"}
			if json.Unmarshal(m.Data, &cmd) == nil && cmd.Validate() == nil {
				ack = proto.DeliverLogout(context.Background(), post, cmd)
			}
			agentLog.Info("app logout posted", "event", "applogout.posted", "app_id", cmd.AppID, "outcome", ack.Outcome, "status", ack.Status)
			b, _ := json.Marshal(ack)
			_ = m.Respond(b)
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}

	// The relay, as logoutRelayWiring builds it.
	relayLog, relayRec := logkittest.New()
	r.relayRec = relayRec
	relay, err := logoutrelay.NewRelay(logoutrelay.RelayDeps{
		Targets: r.targets,
		Verifiers: func(clientID string) (*idtoken.Verifier, error) {
			return idtoken.New(ctx, app.Issuer, clientID, r.idClient.Forwarding(app.SetForwarded), time.Now)
		},
		Runner: r.runner, Held: accounts.NewHeld(), Reg: reg, Bus: nc, Silence: inv, Log: relayLog,
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := logoutrelay.NewHandler(relay, relayLog)
	if err != nil {
		t.Fatal(err)
	}
	r.runner.Register(relay.Workflow())
	r.authSvc.SetAppBackchannel(h)

	as, err := apps.OpenStore(ctx, filepath.Join(dir, "apps.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = as.Close() })
	ss, err := setup.OpenStore(ctx, filepath.Join(dir, "setup.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	no := func(context.Context) (bool, error) { return false, nil }
	r.alerts = alerts.New(inv, r.ledger, as, setup.NewService(ss, setup.Probes{HasUsers: no, ConsoleRootSet: no}, "", "", ""), nil, nil, true)

	r.mu.Lock()
	r.base = strings.TrimSuffix(r.backchannel, baselineConsole)
	if r.appBindings == nil {
		r.appBindings = map[string]flows.Variant{}
	}
	for _, id := range as6Clients {
		r.appBindings[id] = flows.AppClients
	}
	r.mu.Unlock()
	return r
}

// appClient is appID's rendered client: public with PKCE at the app door,
// with a back-channel URL when declaring.
func (r *as6Rig) appClient(appID string, declaring bool) flows.AppClient {
	a := flows.AppClient{ClientID: flows.AppClientID(appID), AppID: appID, Kind: flows.KindPublic, PKCE: true,
		RedirectURIs: []string{callbackOn(r.sites.Table.App.Host)}, Scopes: []string{"openid"}}
	if declaring {
		a.BackchannelURL = r.base + a.ClientID
	}
	return a
}

// person is a synthetic account with app access.
func (r *as6Rig) person(t *testing.T, name string) (string, secret.Value) {
	t.Helper()
	id, pw := r.fixture(t, name, "viewer")
	if err := r.access.Grant(t.Context(), id, accounts.AppUser); err != nil {
		t.Fatal(err)
	}
	r.settle(t)
	return id, pw
}

// signInTo signs name in to clientID at the app door with a fresh client of
// its own and returns the ID token's sid.
func (r *as6Rig) signInTo(t *testing.T, clientID, name string, pw secret.Value) string {
	t.Helper()
	g := r.fresh(t)
	r.settle(t)
	a := g.signIn(r.appAuth(clientID, nil), name, pw)
	tok := g.exchange(t, r.appURL("/realms/rasputin/protocol/openid-connect/token"), url.Values{
		"code": {a.code(t)}, "client_id": {clientID}, "redirect_uri": {callbackOn(r.sites.Table.App.Host)}}, nil)
	sid, _ := jwtClaims(t, tok.IDToken)["sid"].(string)
	if sid == "" {
		t.Fatal("the ID token names no session")
	}
	return sid
}

// relayJobs are the relay's jobs not in before.
func (r *as6Rig) relayJobs(t *testing.T, before []string) []*jobs.Job {
	t.Helper()
	all, err := r.ledger.ListAllJobsByKind(t.Context(), logoutrelay.KindBackchannelLogout)
	if err != nil {
		t.Fatal(err)
	}
	var out []*jobs.Job
	for _, j := range all {
		if !slices.Contains(before, j.ID) {
			out = append(out, j)
		}
	}
	return out
}

func (r *as6Rig) relayIDs(t *testing.T) []string {
	t.Helper()
	var ids []string
	for _, j := range r.relayJobs(t, nil) {
		ids = append(ids, j.ID)
	}
	return ids
}

// appsOutcome is the revoke job's apps step outcome.
func appsOutcome(t *testing.T, steps []*jobs.JobStep) accounts.Outcome {
	t.Helper()
	for _, s := range steps {
		if s.Name == accounts.StepApps {
			var o accounts.Outcome
			if err := json.Unmarshal(s.Result, &o); err != nil {
				t.Fatalf("the apps step result %s: %v", s.Result, err)
			}
			return o
		}
	}
	t.Fatal("the revoke job has no apps step")
	return accounts.Outcome{}
}

// wantRelayed checks the apps step recorded relayed with exactly want.
func wantRelayed(t *testing.T, steps []*jobs.JobStep, want ...accounts.TargetResult) {
	t.Helper()
	o := appsOutcome(t, steps)
	if o.Outcome != logoutrelay.OutcomeRelayed || !slices.Equal(o.Targets, want) {
		t.Errorf("the apps step recorded %+v, want relayed %+v", o, want)
	}
}

// wantFailedAlert checks the relay job failed with sentence and the alerts
// list holds its job-failed alert with that sentence.
func (r *as6Rig) wantFailedAlert(t *testing.T, j *jobs.Job, sentence string) {
	t.Helper()
	if j.Status != jobs.StatusFailed || !strings.Contains(j.Error, sentence) {
		t.Errorf("the relay job %s %q, want failed with %q", j.Status, j.Error, sentence)
	}
	list, err := r.alerts.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(a proto.Alert) bool { return a.ID == "job-failed:"+j.ID })
	if i < 0 {
		t.Fatalf("no job-failed:%s alert", j.ID)
	}
	if a := list[i]; a.Title != logoutrelay.KindBackchannelLogout+" failed" || !strings.Contains(a.Detail, sentence) {
		t.Errorf("the alert %q %q, want %q with %q", a.Title, a.Detail, logoutrelay.KindBackchannelLogout+" failed", sentence)
	}
}

func TestAppBackchannel_AgainstPinnedKeycloak(t *testing.T) {
	p := NewPackage(func() (Config, error) {
		c, err := ConfigFromEnv()
		c.DoorMode = true
		return c, err
	})
	if !p.RequireTheme(t) {
		return
	}
	env := p.Env(t)
	if env == nil {
		return
	}
	t.Cleanup(func() {
		if err := env.Close(context.Background()); err != nil {
			t.Errorf("identitytest: teardown proof failed: %v", err)
		}
	})
	importBaseline(t, env)
	r := newAS6Rig(t, newConsoleRig(t, env))
	t.Run("TC-1029-11 converging declaring clients is clean", func(t *testing.T) { r.tc11(t) })
	t.Run("TC-1029-24 AS-6 an administrator's sign-out is delivered and attributed", func(t *testing.T) { r.tc24(t) })
	t.Run("TC-1029-25 AS-6 the person's own sign out everywhere else", func(t *testing.T) { r.tc25(t) })
	t.Run("TC-1029-26 AS-6 an app refuses", func(t *testing.T) { r.tc26(t) })
	t.Run("TC-1029-02 one app's node offline is recorded and alerted", func(t *testing.T) { r.tc02(t) })
	t.Run("TC-1029-27 AS-6 the token never reaches a log or a row", func(t *testing.T) { r.tc27(t) })
}

// TC-1029-11: the declaring clients A and B and the non-declaring N, written
// by EnsureAppClient; a second write reports no drifted field, converge ends
// intact, and Keycloak shows the URL and the session flag on the declaring
// clients only.
func (r *as6Rig) tc11(t *testing.T) {
	for _, run := range []string{"first", "second"} {
		for _, c := range []flows.AppClient{r.appClient(as6AppA, true), r.appClient(as6AppB, true), r.appClient(as6AppN, false)} {
			out, err := r.conv.EnsureAppClient(t.Context(), c)
			if err != nil {
				t.Fatalf("%s EnsureAppClient %s: %v", run, c.ClientID, err)
			}
			if run == "second" && out.Created {
				t.Errorf("the second write created %s again", c.ClientID)
			}
		}
	}
	if _, err := r.conv.Run(t.Context()); err != nil {
		t.Fatalf("converge with the app clients: %v%s", err, r.convergeFailure())
	}
	r.settle(t)
	api := r.admin(t)
	for _, c := range []struct {
		app       string
		url, flag string
	}{
		{as6AppA, r.base + flows.AppClientID(as6AppA), "true"},
		{as6AppB, r.base + flows.AppClientID(as6AppB), "true"},
		{as6AppN, "", ""},
	} {
		_, rep := api.clientRep(flows.AppClientID(c.app))
		attrs, _ := rep["attributes"].(map[string]any)
		got, _ := attrs[flows.AttrBackchannelURL].(string)
		flag, _ := attrs[flows.AttrBackchannelSession].(string)
		if got != c.url || flag != c.flag {
			t.Errorf("%s: back-channel url %q session %q, want %q %q", flows.AppClientID(c.app), got, flag, c.url, c.flag)
		}
	}
}

// TC-1029-24: a person signed in to A; an administrator's sign_out
// (Keycloak's POST /users/{id}/logout). A's relying party verifies a token
// from the app door's issuer for A's client; the relay job succeeds; the
// apps step records A delivered.
func (r *as6Rig) tc24(t *testing.T) {
	id, pw := r.person(t, "as6-24")
	r.signInTo(t, r.rpA.clientID, "as6-24", pw)
	before, fromA, fromB := r.relayIDs(t), r.rpA.count(), r.rpB.count()
	job, steps := r.revoke(t, id, accounts.SignOut, r.adminID)
	if job.Status != jobs.StatusSucceeded {
		t.Fatalf("the revoke job %s: %s", job.Status, job.Error)
	}
	r.rpA.mu.Lock()
	got, verified, claims, errs := r.rpA.tokens[fromA:], r.rpA.verified, r.rpA.claims, r.rpA.errs
	r.rpA.mu.Unlock()
	if len(got) != 1 || len(errs) != 0 || len(verified) == 0 {
		t.Fatalf("A's relying party received %d tokens, verification errors %v", len(got), errs)
	}
	last := claims[len(claims)-1]
	if last["iss"] != r.sites.Table.App.Issuer || !audIs(last["aud"], r.rpA.clientID) {
		t.Errorf("the token's iss %v aud %v, want %s and %s", last["iss"], last["aud"], r.sites.Table.App.Issuer, r.rpA.clientID)
	}
	if v := verified[len(verified)-1]; v.Subject != id {
		t.Errorf("the verified sub %q is not the person's", v.Subject)
	}
	if r.rpB.count() != fromB {
		t.Error("B's relying party was told, and the person never signed in to B")
	}
	rj := r.relayJobs(t, before)
	if len(rj) != 1 || rj[0].Status != jobs.StatusSucceeded {
		t.Fatalf("relay jobs %v, want one succeeded", jobSummary(rj))
	}
	wantRelayed(t, steps, accounts.TargetResult{Target: r.rpA.name, Result: accounts.Delivered})
}

// TC-1029-25: two app-door sessions, the request's at A and the other at B;
// the person's own sign out everywhere else (EndAllExcept, Keycloak's DELETE
// /sessions/{id}). B is told and recorded delivered; A receives nothing.
func (r *as6Rig) tc25(t *testing.T) {
	id, pw := r.person(t, "as6-25")
	keep := r.signInTo(t, r.rpA.clientID, "as6-25", pw)
	r.signInTo(t, r.rpB.clientID, "as6-25", pw)
	before, fromA, fromB := r.relayIDs(t), r.rpA.count(), r.rpB.count()
	j, err := r.runner.Submit(t.Context(), accounts.Kind, accounts.Spec{AccountID: id, Kind: accounts.SignOut, KeepSID: keep}, id)
	if err != nil {
		t.Fatal(err)
	}
	r.runner.Wait()
	job, err := r.ledger.GetJob(t.Context(), j.ID)
	if err != nil || job.Status != jobs.StatusSucceeded {
		t.Fatalf("the revoke job: %v %+v", err, job)
	}
	steps, err := r.ledger.ListSteps(t.Context(), j.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n := r.rpB.count() - fromB; n != 1 {
		t.Errorf("B's relying party received %d tokens, want 1", n)
	}
	r.rpB.mu.Lock()
	errs := slices.Clone(r.rpB.errs)
	r.rpB.mu.Unlock()
	if len(errs) != 0 {
		t.Errorf("B's relying party refused a token: %v", errs)
	}
	if r.rpA.count() != fromA {
		t.Error("A's relying party was told, and the request's own session is A's")
	}
	if rj := r.relayJobs(t, before); len(rj) != 1 || rj[0].Status != jobs.StatusSucceeded {
		t.Errorf("relay jobs %v, want one succeeded", jobSummary(rj))
	}
	wantRelayed(t, steps, accounts.TargetResult{Target: r.rpB.name, Result: accounts.Delivered})
}

// TC-1029-26: A's relying party answers 400; the relay job fails with the
// refused sentence, the apps step records A refused, and the job-failed
// alert carries the sentence.
func (r *as6Rig) tc26(t *testing.T) {
	r.rpA.status.Store(http.StatusBadRequest)
	t.Cleanup(func() { r.rpA.status.Store(http.StatusOK) })
	id, pw := r.person(t, "as6-26")
	r.signInTo(t, r.rpA.clientID, "as6-26", pw)
	before := r.relayIDs(t)
	job, steps := r.revoke(t, id, accounts.SignOut, r.adminID)
	if job.Status != jobs.StatusSucceeded {
		t.Fatalf("the revoke job %s: %s", job.Status, job.Error)
	}
	rj := r.relayJobs(t, before)
	if len(rj) != 1 {
		t.Fatalf("relay jobs %v, want one", jobSummary(rj))
	}
	r.wantFailedAlert(t, rj[0], r.rpA.name+" on node "+as6NodeA+" refused the sign-out (HTTP 400).")
	wantRelayed(t, steps, accounts.TargetResult{Target: r.rpA.name, Result: accounts.Refused})
}

// TC-1029-02: A's node is offline and nothing answers on its subject; the
// relay job fails with the offline sentence, the apps step records A
// offline, and the alerts list holds its job-failed alert.
func (r *as6Rig) tc02(t *testing.T) {
	r.targets.setNode(r.rpA.clientID, as6NodeOff)
	t.Cleanup(func() { r.targets.setNode(r.rpA.clientID, as6NodeA) })
	id, pw := r.person(t, "as6-02")
	r.signInTo(t, r.rpA.clientID, "as6-02", pw)
	before, fromA := r.relayIDs(t), r.rpA.count()
	job, steps := r.revoke(t, id, accounts.SignOut, r.adminID)
	if job.Status != jobs.StatusSucceeded {
		t.Fatalf("the revoke job %s: %s", job.Status, job.Error)
	}
	rj := r.relayJobs(t, before)
	if len(rj) != 1 {
		t.Fatalf("relay jobs %v, want one", jobSummary(rj))
	}
	r.wantFailedAlert(t, rj[0], r.rpA.name+"'s sign-out could not be delivered because its node, "+as6NodeOff+", is offline.")
	wantRelayed(t, steps, accounts.TargetResult{Target: r.rpA.name, Result: accounts.Offline})
	if r.rpA.count() != fromA {
		t.Error("A's relying party was told through an offline node")
	}
}

// TC-1029-27: over TC-1029-24 to TC-1029-26 and TC-1029-02, no log line the
// api, the relay or the stand-in agent wrote, no alert, and no row of any
// job holds a token the relying parties recorded or any part of one. No
// relay job's rows, no relay or agent log line, and no alert holds a sub or
// a sid the relying parties verified. The revoke job's own spec names the
// account it revokes and the session it keeps, as it did before this change
// (accounts.Spec), so the sub and sid scan is of the relay's records.
func (r *as6Rig) tc27(t *testing.T) {
	var toks, ids []string
	for _, p := range []*as6RP{r.rpA, r.rpB} {
		p.mu.Lock()
		toks = append(toks, p.tokens...)
		for _, v := range p.verified {
			ids = append(ids, v.Subject, v.SID)
		}
		p.mu.Unlock()
	}
	if len(toks) == 0 {
		t.Fatal("no relying party recorded a token")
	}
	all, err := r.ledger.ListJobs(t.Context(), 500)
	if err != nil {
		t.Fatal(err)
	}
	var everything, relayOnly strings.Builder
	for _, j := range all {
		b := r.jobText(t, j)
		everything.WriteString(b)
		if j.Kind == logoutrelay.KindBackchannelLogout {
			relayOnly.WriteString(b)
		}
	}
	list, err := r.alerts.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	alertText, _ := json.Marshal(list)
	for _, rec := range []*logkittest.Recorder{r.apiRec, r.revRec, r.relayRec, r.agentRec} {
		everything.WriteString(rec.Text())
	}
	relayOnly.WriteString(r.relayRec.Text())
	relayOnly.WriteString(r.agentRec.Text())
	relayOnly.Write(alertText)
	everything.Write(alertText)
	for _, tok := range toks {
		for _, part := range strings.Split(tok, ".") {
			if len(part) >= 16 && strings.Contains(everything.String(), part) {
				t.Errorf("a log line, alert or job row holds part of a logout token (%d bytes)", len(part))
			}
		}
	}
	for _, v := range ids {
		if v != "" && strings.Contains(relayOnly.String(), v) {
			t.Errorf("a relay job row, relay or agent log line, or alert holds a verified sub or sid")
		}
	}
	if n := len(r.relayRec.Matching(slog.LevelInfo, "")); n == 0 {
		t.Error("the relay wrote no record, so the scan proves nothing")
	}
}

// jobText is j's row, steps and events as JSON.
func (r *as6Rig) jobText(t *testing.T, j *jobs.Job) string {
	t.Helper()
	steps, err := r.ledger.ListSteps(t.Context(), j.ID)
	if err != nil {
		t.Fatal(err)
	}
	events, err := r.ledger.ListEvents(t.Context(), j.ID)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"job": j, "steps": steps, "events": events})
	return string(b) + "\n"
}

// audIs reports whether a JWT's aud claim is, or holds, client.
func audIs(aud any, client string) bool {
	switch v := aud.(type) {
	case string:
		return v == client
	case []any:
		return len(v) == 1 && v[0] == client
	}
	return false
}

func jobSummary(js []*jobs.Job) []string {
	var out []string
	for _, j := range js {
		out = append(out, string(j.Status)+":"+j.Error)
	}
	return out
}
