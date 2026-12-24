package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/outside"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// writeLog records every write the outside Service makes to its
// collaborators.
type writeLog struct {
	mu   sync.Mutex
	list []string
}

func (l *writeLog) add(s string) { l.mu.Lock(); l.list = append(l.list, s); l.mu.Unlock() }
func (l *writeLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.list...)
}

// recStore is the real outside Store, recording each write.
type recStore struct {
	*outside.Store
	log *writeLog
}

func (s recStore) Insert(ctx context.Context, r outside.Row) (outside.Row, error) {
	s.log.add("store.insert")
	return s.Store.Insert(ctx, r)
}
func (s recStore) Update(ctx context.Context, r outside.Row) error {
	s.log.add("store.update")
	return s.Store.Update(ctx, r)
}
func (s recStore) SetState(ctx context.Context, seq int64, state string) error {
	s.log.add("store.set_state")
	return s.Store.SetState(ctx, seq, state)
}

type recClients struct{ log *writeLog }

func (c recClients) EnsureClientRules(context.Context, flows.AppClientRules) (converge.AppClientOutcome, error) {
	c.log.add("client.ensure")
	return converge.AppClientOutcome{}, nil
}
func (c recClients) RemoveAppClient(context.Context, string) error {
	c.log.add("client.remove")
	return nil
}

type recSecrets struct{ log *writeLog }

func (recSecrets) Read(context.Context, secrets.Actor, secrets.Ref) (secrets.Secret, error) {
	return secrets.Secret{}, nil
}
func (s recSecrets) Create(context.Context, secrets.Actor, secrets.Ref, secret.Value) (int, error) {
	s.log.add("secret.create")
	return 1, nil
}
func (s recSecrets) Replace(context.Context, secrets.Actor, secrets.Ref, secret.Value) (int, error) {
	s.log.add("secret.replace")
	return 1, nil
}
func (s recSecrets) Delete(context.Context, secrets.Actor, secrets.Ref) error {
	s.log.add("secret.delete")
	return nil
}

type recVault struct{ log *writeLog }

func (v recVault) PutClient(string, secret.Value) error { v.log.add("vault.put"); return nil }
func (v recVault) RemoveClient(string) error            { v.log.add("vault.remove"); return nil }
func (recVault) MaterializedClient(string) bool         { return false }

type recGroupApps struct{ log *writeLog }

func (g recGroupApps) RemoveClient(context.Context, string) error {
	g.log.add("groups.remove")
	return nil
}
func (g recGroupApps) GroupsClientCreated(context.Context, string) { g.log.add("groups.created") }

// TC-1032-44: the generic jobs route can't skip the outside-app checks. Each
// add and edit spec the APPS routes refuse is refused through POST
// /api/jobs too: the job fails with the check's own sentence, nothing is
// written to the identity service or the store, and the ready row is
// unchanged. The dedicated routes still answer 400 with those sentences.
func TestOutsideApps_TC1032_44_JobsRouteCannotSkipTheChecks(t *testing.T) {
	f := newAPIFixture(t)
	wireOutside(f)
	st, err := outside.OpenStore(t.Context(), filepath.Join(t.TempDir(), "outside.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	wl := &writeLog{}
	svc, err := outside.New(outside.Deps{Store: recStore{st, wl}, Clients: recClients{wl}, Secrets: recSecrets{wl},
		Vault: recVault{wl}, GroupApps: recGroupApps{wl}, Held: accounts.NewHeld(), Runner: f.runner,
		StoreReady: func(context.Context) error { return nil }, Now: time.Now, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range svc.Workflows(time.Minute) {
		f.runner.Register(w)
	}
	f.srv.SetOutsideApps(svc)
	admin := f.authenticateAs(t, "sub-admin", "admin", "admin")

	// The ready row the edit names.
	readySpec := `{"name":"Proxmox","client":"public","redirectUris":["https://pve.example/cb"]}`
	ready, err := st.Insert(t.Context(), outside.Row{Name: "Proxmox", Kind: outside.KindServer, Protocol: outside.ProtocolOIDC,
		Shape: outside.ShapeRole, State: outside.StateReady, Spec: readySpec, JobID: "seed"})
	if err != nil {
		t.Fatal(err)
	}
	wl.list = nil

	// The sentences, from the checks themselves.
	none := outside.Declared{}
	wildcardRedirect := outside.CheckAddress(outside.FieldRedirect, "https://a/*", none).Sentence
	httpRedirect := outside.CheckAddress(outside.FieldRedirect, "http://192.168.1.5/cb", none).Sentence
	wildcardACS := outside.CheckAddress(outside.FieldACS, "https://a/*", none).Sentence
	const nameSentence = "A name is 1 to 64 characters."
	for _, s := range []string{wildcardRedirect, httpRedirect, wildcardACS} {
		if s == "" {
			t.Fatal("a check accepted an address it must refuse")
		}
	}
	long := strings.Repeat("n", 65)

	oidc := func(name, addr string) string {
		return `{"kind":"server","protocol":"oidc","shape":"role","spec":{"name":"` + name +
			`","client":"public","redirectUris":["` + addr + `"]}}`
	}
	cases := []struct {
		name, kind, spec, want string
		// route, path and body are the same settings through the APPS route.
		method, path, body string
	}{
		{"wildcard return address", outside.KindAdd, oidc("P", "https://a/*"), wildcardRedirect,
			http.MethodPost, "/api/identity/clients", `{"kind":"server","protocol":"oidc","name":"P","client":"public","redirectUris":["https://a/*"]}`},
		{"http return address", outside.KindAdd, oidc("P", "http://192.168.1.5/cb"), httpRedirect,
			http.MethodPost, "/api/identity/clients", `{"kind":"server","protocol":"oidc","name":"P","client":"public","redirectUris":["http://192.168.1.5/cb"]}`},
		{"wildcard ACS", outside.KindAdd,
			`{"kind":"device","protocol":"saml","shape":"role","spec":{"name":"F","entityId":"https://fw.example/saml","acs":["https://a/*"]}}`,
			wildcardACS, http.MethodPost, "/api/identity/clients",
			`{"kind":"device","protocol":"saml","name":"F","entityId":"https://fw.example/saml","acs":["https://a/*"]}`},
		{"65-character name", outside.KindAdd, oidc(long, "https://p/cb"), nameSentence,
			http.MethodPost, "/api/identity/clients", `{"kind":"server","protocol":"oidc","name":"` + long + `","client":"public","redirectUris":["https://p/cb"]}`},
		{"edit to a wildcard", outside.KindEdit,
			`{"id":"` + ready.ID() + `","kind":"server","protocol":"oidc","shape":"role","spec":{"name":"Proxmox","client":"public","redirectUris":["https://a/*"]}}`,
			wildcardRedirect, http.MethodPatch, "/api/identity/clients/" + ready.ID(),
			`{"kind":"server","protocol":"oidc","name":"Proxmox","client":"public","redirectUris":["https://a/*"]}`},
	}
	for _, c := range cases {
		w := f.do(t, http.MethodPost, "/api/jobs", `{"kind":"`+c.kind+`","spec":`+c.spec+`}`, admin)
		if w.Code != http.StatusCreated {
			t.Fatalf("%s: POST /api/jobs %d %s", c.name, w.Code, w.Body.String())
		}
		var created jobs.Job
		if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
			t.Fatal(err)
		}
		if j := f.job(t, created.ID); j.Status != jobs.StatusFailed || j.Error != c.want {
			t.Errorf("%s: job %s %q, want failed with %q", c.name, j.Status, j.Error, c.want)
		}

		w = f.do(t, c.method, c.path, c.body, admin)
		var ref map[string]string
		_ = json.Unmarshal(w.Body.Bytes(), &ref)
		if w.Code != http.StatusBadRequest || ref["error"] != c.want {
			t.Errorf("%s: %s %s %d %v, want 400 with %q", c.name, c.method, c.path, w.Code, ref, c.want)
		}
	}
	waitForJobs(t, f.runner)

	if got := wl.all(); len(got) != 0 {
		t.Errorf("writes %v, want none", got)
	}
	rows, err := st.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0] != ready {
		t.Errorf("rows %+v, want only the ready row %+v unchanged", rows, ready)
	}
}
