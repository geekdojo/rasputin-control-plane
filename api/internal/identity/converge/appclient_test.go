package converge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

const testApp = "01JQ3K7Z9V2M8X4N6R5T0B1C2D"

// appKC is the Admin API over the app clients of one realm: the clients'
// representations, their default and optional scopes and their mappers, as
// Keycloak applies a PUT (each field it carries) and a scope binding.
type appKC struct {
	mu       sync.Mutex
	clients  map[string]map[string]any // by internal id
	defaults map[string][]string       // internal id -> scope names
	optional map[string][]string
	mappers  map[string][]map[string]any
	writes   []string
	n        int
	// dropScope, when set, is a default scope the fake never binds, so the
	// read-back lacks it.
	dropScope string
	failOn    string
	// goneOnDelete answers the client DELETE 404, as for a client removed
	// in between.
	goneOnDelete bool
}

var appRealmScopes = []string{"basic", "email", "profile", "offline_access", "roles", "web-origins", "acr", "address", "claim-team"}

func newAppKC() *appKC {
	return &appKC{clients: map[string]map[string]any{}, defaults: map[string][]string{}, optional: map[string][]string{}, mappers: map[string][]map[string]any{}}
}

func scopeID(name string) string { return "sc-" + name }

func (f *appKC) Admin(_ context.Context, method, path string, in, out any) (idclient.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rt := func(v any) error { b, _ := json.Marshal(v); return json.Unmarshal(b, out) }
	key := method + " " + path
	if method != http.MethodGet {
		f.writes = append(f.writes, key)
	}
	if f.failOn != "" && strings.HasPrefix(key, f.failOn) {
		return idclient.Response{}, &idclient.Error{Op: "admin", Path: path, Status: 500, Kind: idclient.ErrUnreachable}
	}
	rest := strings.TrimPrefix(path, realmPath)
	switch {
	case method == http.MethodGet && rest == "/authentication/flows":
		var fl []map[string]string
		for _, v := range flows.Variants {
			fl = append(fl, map[string]string{"id": "flow-" + v.Alias(), "alias": v.Alias()})
		}
		return idclient.Response{Status: 200}, rt(fl)
	case method == http.MethodGet && rest == "/client-scopes":
		var sc []scopeRef
		for _, s := range appRealmScopes {
			sc = append(sc, scopeRef{ID: scopeID(s), Name: s})
		}
		return idclient.Response{Status: 200}, rt(sc)
	case method == http.MethodGet && strings.HasPrefix(rest, "/clients?clientId="):
		cid := strings.TrimPrefix(rest, "/clients?clientId=")
		var list []map[string]any
		for _, c := range f.clients {
			if c["clientId"] == cid {
				list = append(list, c)
			}
		}
		return idclient.Response{Status: 200}, rt(list)
	case method == http.MethodPost && rest == "/clients":
		f.n++
		id := fmt.Sprintf("cl-%d", f.n)
		var c map[string]any
		b, _ := json.Marshal(in)
		_ = json.Unmarshal(b, &c)
		c["id"] = id
		f.clients[id] = c
		// Keycloak binds the realm's defaults to a new client.
		f.defaults[id] = []string{"acr", "basic", "email", "profile", "roles", "web-origins"}
		f.optional[id] = []string{"address", "offline_access"}
		return idclient.Response{Status: 201}, nil
	}
	parts := strings.Split(strings.TrimPrefix(rest, "/clients/"), "/")
	id := parts[0]
	c, ok := f.clients[id]
	if !ok {
		return idclient.Response{}, &idclient.Error{Op: "admin", Path: path, Status: 404, Kind: idclient.ErrNotFound}
	}
	switch {
	case len(parts) == 1 && method == http.MethodPut:
		var body map[string]any
		b, _ := json.Marshal(in)
		_ = json.Unmarshal(b, &body)
		for k, v := range body {
			c[k] = v
		}
		return idclient.Response{Status: 204}, nil
	case len(parts) == 1 && method == http.MethodDelete:
		delete(f.clients, id)
		if f.goneOnDelete {
			return idclient.Response{}, &idclient.Error{Op: "admin", Path: path, Status: 404, Kind: idclient.ErrNotFound}
		}
		return idclient.Response{Status: 204}, nil
	case len(parts) >= 2 && (parts[1] == "default-client-scopes" || parts[1] == "optional-client-scopes"):
		set := f.defaults
		if parts[1] == "optional-client-scopes" {
			set = f.optional
		}
		switch method {
		case http.MethodGet:
			var sc []scopeRef
			for _, s := range set[id] {
				sc = append(sc, scopeRef{ID: scopeID(s), Name: s})
			}
			return idclient.Response{Status: 200}, rt(sc)
		case http.MethodPut:
			name := strings.TrimPrefix(parts[2], "sc-")
			if name != f.dropScope {
				set[id] = append(set[id], name)
			}
		case http.MethodDelete:
			name := strings.TrimPrefix(parts[2], "sc-")
			set[id] = slices.DeleteFunc(set[id], func(s string) bool { return s == name })
		}
		return idclient.Response{Status: 204}, nil
	case len(parts) >= 3 && parts[1] == "protocol-mappers":
		switch method {
		case http.MethodGet:
			return idclient.Response{Status: 200}, rt(f.mappers[id])
		case http.MethodPost:
			var m map[string]any
			b, _ := json.Marshal(in)
			_ = json.Unmarshal(b, &m)
			f.n++
			m["id"] = fmt.Sprintf("m-%d", f.n)
			f.mappers[id] = append(f.mappers[id], m)
		case http.MethodDelete:
			f.mappers[id] = slices.DeleteFunc(f.mappers[id], func(m map[string]any) bool { return m["id"] == parts[3] })
		}
		return idclient.Response{Status: 204}, nil
	}
	return idclient.Response{}, fmt.Errorf("unexpected %s", key)
}

func appConverger(t *testing.T, kc *appKC, in func(context.Context) (Inputs, error)) *Converger {
	t.Helper()
	log, _ := logkittest.New()
	if in == nil {
		in = func(context.Context) (Inputs, error) { return Inputs{}, nil }
	}
	c, err := New(Deps{Admin: kc, Settings: &memSettings{m: map[string]string{}}, Realm: testRealm, Lock: &sync.Mutex{}, Inputs: in,
		Now: func() time.Time { return testNow }, Ready: func(context.Context) error { return nil }, SigningKey: &fakeSigning{}, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func testAppClient() flows.AppClient {
	return flows.AppClient{ClientID: flows.AppClientID(testApp), AppID: testApp, Kind: flows.KindConfidential,
		RedirectURIs: []string{"https://vw.c1.internal/cb"}, Scopes: []string{"openid", "email", "profile"},
		RoleClaim: "role", RoleShape: "string"}
}

func (f *appKC) only(t *testing.T) string {
	t.Helper()
	if len(f.clients) != 1 {
		t.Fatalf("%d clients, want 1", len(f.clients))
	}
	for id := range f.clients {
		return id
	}
	return ""
}

// TC-1027-21 (unit half): a new client is created as rendered and reads back
// equal; a second Ensure finds it and changes nothing it owns.
func TestEnsureAppClient_CreatesAndReadsBack(t *testing.T) {
	kc := newAppKC()
	c := appConverger(t, kc, nil)
	out, err := c.EnsureAppClient(t.Context(), testAppClient())
	if err != nil || !out.Created {
		t.Fatalf("Ensure = %+v, %v", out, err)
	}
	id := kc.only(t)
	cl := kc.clients[id]
	if cl["secret"] != flows.SecretRef(testApp) || cl["publicClient"] != false {
		t.Errorf("client %v", cl)
	}
	if b := cl["authenticationFlowBindingOverrides"].(map[string]any)["browser"]; b != "flow-"+flows.AppClients.Alias() {
		t.Errorf("binding %v", b)
	}
	if !slices.Equal(slices.Sorted(slices.Values(kc.defaults[id])), []string{"basic", "email", "profile"}) || len(kc.optional[id]) != 0 {
		t.Errorf("scopes %v %v", kc.defaults[id], kc.optional[id])
	}
	if len(kc.mappers[id]) != 1 {
		t.Errorf("mappers %v", kc.mappers[id])
	}
	if out, err := c.EnsureAppClient(t.Context(), testAppClient()); err != nil || out.Created {
		t.Fatalf("second Ensure = %+v, %v", out, err)
	}
}

// TC-1027-44 (F-1027-16): Ensure adds a missing rendered scope, removes an
// unrendered owned scope, and neither removes nor compares a claim- scope.
func TestEnsureAppClient_TC1027_44_OwnsOnlyItsScopes(t *testing.T) {
	kc := newAppKC()
	c := appConverger(t, kc, nil)
	if _, err := c.EnsureAppClient(t.Context(), testAppClient()); err != nil {
		t.Fatal(err)
	}
	id := kc.only(t)
	// The client now holds a claim- default scope (accounts' write), an
	// unrendered owned one, and lacks a rendered one.
	kc.defaults[id] = []string{"basic", "email", "claim-team", "web-origins"}
	kc.writes = nil
	if _, err := c.EnsureAppClient(t.Context(), testAppClient()); err != nil {
		t.Fatalf("Ensure: %v (a claim- scope must not read back as a difference)", err)
	}
	got := slices.Sorted(slices.Values(kc.defaults[id]))
	if !slices.Equal(got, []string{"basic", "claim-team", "email", "profile"}) {
		t.Errorf("default scopes %v, want basic claim-team email profile", got)
	}
	for _, w := range kc.writes {
		if strings.Contains(w, "claim-team") {
			t.Errorf("wrote the claim- scope: %s", w)
		}
	}
	if !slices.Contains(kc.writes, "DELETE "+realmPath+"/clients/"+id+"/default-client-scopes/sc-web-origins") ||
		!slices.Contains(kc.writes, "PUT "+realmPath+"/clients/"+id+"/default-client-scopes/sc-profile") {
		t.Errorf("writes %v, want web-origins removed and profile added", kc.writes)
	}

	// A read-back missing a rendered scope is an error.
	kc.dropScope = "profile"
	kc.defaults[id] = []string{"basic", "email"}
	if _, err := c.EnsureAppClient(t.Context(), testAppClient()); !errors.Is(err, errAppClientDiffers) {
		t.Errorf("Ensure with profile never bound = %v, want errAppClientDiffers", err)
	}
}

// TC-1027-11 (converge half): an Admin write failure is returned.
func TestEnsureAppClient_WriteFails(t *testing.T) {
	kc := newAppKC()
	kc.failOn = "POST " + realmPath + "/clients"
	if _, err := appConverger(t, kc, nil).EnsureAppClient(t.Context(), testAppClient()); !errors.Is(err, idclient.ErrUnreachable) {
		t.Errorf("err = %v", err)
	}
}

// TC-1027-01 (converge half): Remove deletes the client; an absent one, and a
// 404 on the DELETE, count as done.
func TestRemoveAppClient(t *testing.T) {
	kc := newAppKC()
	c := appConverger(t, kc, nil)
	if _, err := c.EnsureAppClient(t.Context(), testAppClient()); err != nil {
		t.Fatal(err)
	}
	if err := c.RemoveAppClient(t.Context(), flows.AppClientID(testApp)); err != nil || len(kc.clients) != 0 {
		t.Fatalf("Remove = %v, %d clients left", err, len(kc.clients))
	}
	if err := c.RemoveAppClient(t.Context(), flows.AppClientID(testApp)); err != nil {
		t.Errorf("Remove of an absent client = %v", err)
	}
	if _, err := c.EnsureAppClient(t.Context(), testAppClient()); err != nil {
		t.Fatal(err)
	}
	kc.goneOnDelete = true
	if err := c.RemoveAppClient(t.Context(), flows.AppClientID(testApp)); err != nil {
		t.Errorf("Remove answered 404 = %v, want done", err)
	}
	kc.goneOnDelete = false
	if _, err := c.EnsureAppClient(t.Context(), testAppClient()); err != nil {
		t.Fatal(err)
	}
	kc.failOn = "DELETE " + realmPath + "/clients/" + kc.only(t)
	if err := c.RemoveAppClient(t.Context(), flows.AppClientID(testApp)); !errors.Is(err, idclient.ErrUnreachable) {
		t.Errorf("a failed DELETE = %v, want the error", err)
	}
}

// TC-1027-22 (F-987-28, F-1027-04): before seeding every client outside the
// own clients is paused; seeded bindings decide in the Unknown state; a
// failing inputs read fails the seed.
func TestSeedBindings_TC1027_22(t *testing.T) {
	app := map[string]flows.Variant{"app-stricter": flows.AdminsFirst, flows.AppClientID(testApp): flows.AppClients}
	var inErr error
	c := appConverger(t, newAppKC(), func(context.Context) (Inputs, error) { return Inputs{AppBindings: app}, inErr })
	for _, id := range []string{flows.AppClientID(testApp), "app-stricter", "app-unknown"} {
		if !c.ClientPaused(id) {
			t.Errorf("unseeded: %s is not paused", id)
		}
	}
	for _, own := range flows.OwnClients() {
		if c.ClientPaused(own.ClientID) {
			t.Errorf("unseeded: own client %s is paused", own.ClientID)
		}
	}
	inErr = errors.New("db gone")
	if err := c.SeedBindings(t.Context()); err == nil || !strings.Contains(err.Error(), "db gone") {
		t.Fatalf("SeedBindings with a failing read = %v", err)
	}
	inErr = nil
	if err := c.SeedBindings(t.Context()); err != nil {
		t.Fatal(err)
	}
	if c.State() != Unknown {
		t.Fatalf("state %v", c.State())
	}
	if !c.ClientPaused("app-stricter") {
		t.Error("seeded: a client recorded as stricter is not paused while Unknown")
	}
	if c.ClientPaused(flows.AppClientID(testApp)) {
		t.Error("seeded: a realm-default app client is paused while Unknown")
	}
	for _, own := range []string{"rasputin-console", "rasputin-account", "rasputin-reset-app"} {
		if c.ClientPaused(own) {
			t.Errorf("seeded: %s paused", own)
		}
	}
}

// F-1027-19: an app whose record is a hash while its client is gone from the
// realm (deleted out of band, or an identity database restored apart from
// rasputin.db) is not integrity drift: Recheck and converge end intact, raise
// no alert and leave administrator tools open. Recheck logs WARN
// identity.app_client_absent and bumps the generation the app sweep's key
// folds in, so the sweep writes the client back. Once the client exists
// again without its binding, the binding is integrity drift as before.
func TestAbsentAppClient_F1027_19_DoesNotLock(t *testing.T) {
	r := newRig(t)
	id := flows.AppClientID(testApp)
	r.inputs.AppBindings = map[string]flows.Variant{id: flows.AppClients}
	r.storeHash() // the api's own records: nothing Rasputin is applying
	gen := r.c.Generation()
	r.c.Recheck(t.Context())
	if s := r.c.State(); s != Intact {
		t.Fatalf("Recheck with the app client gone: state %s, want intact", s)
	}
	if err := r.c.ControlGate(t.Context()); err != nil {
		t.Errorf("Recheck with the app client gone: control gate = %v, want open", err)
	}
	if a := r.rulesAlert(); a != nil {
		t.Errorf("Recheck with the app client gone raised %+v", a)
	}
	if r.c.Generation() == gen {
		t.Error("Recheck with the app client gone did not bump the generation, so the app sweep is not re-armed")
	}
	recs := r.rec.Matching(slog.LevelWarn, "An app's sign-in client is missing from the sign-in service; the apps' sweep writes it again.")
	if len(recs) != 1 {
		t.Fatalf("%d absent-client WARNs, want 1:\n%s", len(recs), r.rec.Text())
	}
	if ev, _ := logkittest.Attr(recs[0], "event"); ev != "identity.app_client_absent" {
		t.Errorf("event %q", ev)
	}
	if _, err := r.c.Run(t.Context()); err != nil {
		t.Fatalf("converge with the app client gone: %v", err)
	}
	if s := r.c.State(); s != Intact || r.c.ControlGate(t.Context()) != nil {
		t.Errorf("after converge: state %s, gate %v; want intact and open", s, r.c.ControlGate(t.Context()))
	}
	if len(r.rec.Matching(slog.LevelError, "")) != 0 {
		t.Errorf("ERROR records:\n%s", r.rec.Text())
	}

	// The client back without its binding override: integrity drift.
	r.kc.mu.Lock()
	r.kc.clients = append(r.kc.clients, map[string]any{"id": "c-app", "clientId": id})
	r.kc.mu.Unlock()
	r.c.Recheck(t.Context())
	if s := r.c.State(); s != Drifted {
		t.Fatalf("an app client present without its binding: state %s, want drifted", s)
	}
	if !errors.Is(r.c.ControlGate(t.Context()), ErrSignInRulesDiffer) {
		t.Error("an app client present without its binding does not lock control")
	}
}
