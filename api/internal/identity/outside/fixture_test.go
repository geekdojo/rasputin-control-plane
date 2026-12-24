package outside

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// calls records every collaborator call in order.
type calls struct {
	mu   sync.Mutex
	list []string
	// fail names a call ("secret.create", "vault.put", "client.ensure", …)
	// that fails once.
	fail map[string]error
}

func (c *calls) do(name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.list = append(c.list, name)
	if err, ok := c.fail[name]; ok {
		delete(c.fail, name)
		return err
	}
	return nil
}

func (c *calls) take() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.list
	c.list = nil
	return out
}

type fakeClients struct {
	c       *calls
	ensured map[string]flows.AppClientRules
}

func (f *fakeClients) EnsureClientRules(_ context.Context, want flows.AppClientRules) (converge.AppClientOutcome, error) {
	if err := f.c.do("client.ensure"); err != nil {
		return converge.AppClientOutcome{}, err
	}
	f.ensured[want.ClientID] = want
	return converge.AppClientOutcome{}, nil
}

func (f *fakeClients) RemoveAppClient(_ context.Context, id string) error {
	if err := f.c.do("client.remove:" + id); err != nil {
		return err
	}
	delete(f.ensured, id)
	return nil
}

type fakeSecrets struct {
	c *calls
	m map[string]string
}

func (f *fakeSecrets) Read(_ context.Context, _ secrets.Actor, r secrets.Ref) (secrets.Secret, error) {
	if err := f.c.do("secret.read"); err != nil {
		return secrets.Secret{}, err
	}
	v, ok := f.m[r.String()]
	if !ok {
		return secrets.Secret{}, secretstore.ErrNotFound
	}
	return secrets.Secret{Value: secret.New([]byte(v))}, nil
}

func (f *fakeSecrets) Create(_ context.Context, _ secrets.Actor, r secrets.Ref, v secret.Value) (int, error) {
	if err := f.c.do("secret.create:" + r.String()); err != nil {
		return 0, err
	}
	if _, ok := f.m[r.String()]; ok {
		return 0, secretstore.ErrCASMismatch
	}
	f.m[r.String()] = string(v.Reveal())
	return 1, nil
}

func (f *fakeSecrets) Replace(_ context.Context, _ secrets.Actor, r secrets.Ref, v secret.Value) (int, error) {
	if err := f.c.do("secret.replace:" + r.String()); err != nil {
		return 0, err
	}
	if _, ok := f.m[r.String()]; !ok {
		return 0, secretstore.ErrNotFound
	}
	f.m[r.String()] = string(v.Reveal())
	return 2, nil
}

func (f *fakeSecrets) Delete(_ context.Context, _ secrets.Actor, r secrets.Ref) error {
	if err := f.c.do("secret.delete:" + r.String()); err != nil {
		return err
	}
	delete(f.m, r.String())
	return nil
}

type fakeVault struct {
	c *calls
	m map[string]string
}

func (f *fakeVault) PutClient(id string, v secret.Value) error {
	if err := f.c.do("vault.put:" + id); err != nil {
		return err
	}
	f.m[id] = string(v.Reveal())
	return nil
}

func (f *fakeVault) RemoveClient(id string) error {
	if err := f.c.do("vault.remove:" + id); err != nil {
		return err
	}
	delete(f.m, id)
	return nil
}

func (f *fakeVault) MaterializedClient(id string) bool { _, ok := f.m[id]; return ok }

type fakeGroupApps struct{ c *calls }

func (f fakeGroupApps) RemoveClient(_ context.Context, id string) error {
	return f.c.do("groups.remove:" + id)
}
func (f fakeGroupApps) GroupsClientCreated(_ context.Context, id string) {
	_ = f.c.do("groups.created:" + id)
}

type memHeld struct {
	mu sync.Mutex
	m  map[string]secret.Value
}

func (h *memHeld) Put(id string, v secret.Value) { h.mu.Lock(); h.m[id] = v; h.mu.Unlock() }
func (h *memHeld) Take(id string) (secret.Value, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	v, ok := h.m[id]
	delete(h.m, id)
	return v, ok
}
func (h *memHeld) Drop(id string) {
	if v, ok := h.Take(id); ok {
		v.Destroy()
	}
}

// fakeRunner records each submission and runs its prepare.
type fakeRunner struct {
	n     int
	specs []json.RawMessage
	kinds []string
	err   error
}

func (r *fakeRunner) SubmitFor(_ context.Context, _ authz.Submitter, kind string, spec any, prepare func(string) error) (*jobs.Job, error) {
	r.n++
	id := "job-" + string(rune('0'+r.n))
	if prepare != nil {
		if err := prepare(id); err != nil {
			return nil, err
		}
	}
	if r.err != nil {
		return nil, r.err
	}
	b, _ := json.Marshal(spec)
	r.specs, r.kinds = append(r.specs, b), append(r.kinds, kind)
	return &jobs.Job{ID: id}, nil
}

// rig is a Service over the real Store and recording fakes.
type rig struct {
	svc     *Service
	store   *Store
	c       *calls
	clients *fakeClients
	secrets *fakeSecrets
	vault   *fakeVault
	held    *memHeld
	runner  *fakeRunner
	rec     *logkittest.Recorder
	ready   error
}

func newRig(t *testing.T) *rig {
	t.Helper()
	st, err := OpenStore(t.Context(), filepath.Join(t.TempDir(), "rasputin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	c := &calls{fail: map[string]error{}}
	r := &rig{store: st, c: c, clients: &fakeClients{c: c, ensured: map[string]flows.AppClientRules{}},
		secrets: &fakeSecrets{c: c, m: map[string]string{}}, vault: &fakeVault{c: c, m: map[string]string{}},
		held: &memHeld{m: map[string]secret.Value{}}, runner: &fakeRunner{}}
	log, rec := logkittest.New()
	r.rec = rec
	svc, err := New(Deps{Store: st, Clients: r.clients, Secrets: r.secrets, Vault: r.vault, GroupApps: fakeGroupApps{c},
		Held: r.held, Runner: r.runner, StoreReady: func(context.Context) error { return r.ready },
		Now: func() time.Time { return time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC) }, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	r.svc = svc
	return r
}

// step runs kind's one step for jobID over spec.
func (r *rig) step(t *testing.T, kind, jobID string, spec any) (json.RawMessage, error) {
	t.Helper()
	b, _ := json.Marshal(spec)
	for _, w := range r.svc.Workflows(time.Minute) {
		if w.Kind == kind {
			return w.Steps[0].Do(&jobs.StepCtx{Ctx: t.Context(), JobID: jobID, Spec: b})
		}
	}
	t.Fatalf("no workflow %s", kind)
	return nil, nil
}

// submit checks in, submits it, and returns the job id and spec it holds.
func (r *rig) submit(t *testing.T, kind string, pl *Payload) (string, JobSpec) {
	t.Helper()
	j, err := r.svc.Submit(t.Context(), authz.Person(authz.Subject{Sub: "u1", Roles: []string{"admin"}}), kind, pl)
	if err != nil {
		t.Fatal(err)
	}
	return j.ID, pl.Spec
}

// rawRow writes a row straight to the table, as a newer release could.
func (r *rig) rawRow(t *testing.T, clientID, kind, protocol, shape, state, spec string) Row {
	t.Helper()
	row, err := r.store.Insert(t.Context(), Row{ClientID: clientID, Name: "raw", Kind: kind, Protocol: protocol, Shape: shape,
		State: state, Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func oidcInput(client string, sec string) Input {
	in := Input{Kind: KindServer, Protocol: ProtocolOIDC, Shape: ShapeRole, Spec: Spec{Name: "Proxmox", Client: client,
		RedirectURIs: []string{"https://pve.example/cb"}, PostLogoutURIs: []string{"https://pve.example/"}}}
	if sec != "" {
		in.Secret = secret.New([]byte(sec))
	}
	return in
}

func samlInput(device bool) Input {
	kind := KindServer
	if device {
		kind = KindDevice
	}
	return Input{Kind: kind, Protocol: ProtocolSAML, Shape: ShapeRole, Spec: Spec{Name: "Firebox", EntityID: "https://fw.example/saml",
		ACS: []string{"https://fw.example/acs"}, RoleAttribute: "role"}}
}

const goodSecret = "s3cret-Value-0123456789"

var errBoom = errors.New("boom")

func has(list []string, prefix string) bool {
	for _, s := range list {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}
