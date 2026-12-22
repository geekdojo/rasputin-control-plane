package radius

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/pwpolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// fakeSecrets is the secrets service as the registry calls it: an in-memory
// store by reference, a log of every call ("create devices/radius/<id>")
// shared with the store's own order log, and an injectable error per
// operation and device id. A nil error map entry answers normally.
type fakeSecrets struct {
	mu      sync.Mutex
	vals    map[string][]byte
	calls   []string
	writes  [][]byte
	errs    map[string]error // "<op> <id>" or "<op>" → error
	actors  []secrets.Actor
	destroy []secret.Value // every value Read returned, to check Destroy
}

func newFakeSecrets() *fakeSecrets {
	return &fakeSecrets{vals: map[string][]byte{}, errs: map[string]error{}}
}

func (f *fakeSecrets) failWith(op, id string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := op
	if id != "" {
		key += " " + id
	}
	f.errs[key] = err
}

func (f *fakeSecrets) note(op string, a secrets.Actor, r secrets.Ref) error {
	f.calls = append(f.calls, op+" "+r.String())
	f.actors = append(f.actors, a)
	id := r.String()[len("devices/radius/"):]
	if err := f.errs[op+" "+id]; err != nil {
		return err
	}
	return f.errs[op]
}

func (f *fakeSecrets) Read(_ context.Context, a secrets.Actor, r secrets.Ref) (secrets.Secret, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note("read", a, r); err != nil {
		return secrets.Secret{}, err
	}
	b, ok := f.vals[r.String()]
	if !ok {
		return secrets.Secret{}, secretstore.ErrNotFound
	}
	v := secret.New(b)
	f.destroy = append(f.destroy, v)
	return secrets.Secret{Value: v, Version: 1}, nil
}

func (f *fakeSecrets) Create(_ context.Context, a secrets.Actor, r secrets.Ref, v secret.Value) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note("create", a, r); err != nil {
		return 0, err
	}
	if _, ok := f.vals[r.String()]; ok {
		return 0, secrets.ErrExists
	}
	f.vals[r.String()] = slices.Clone(v.Reveal())
	f.writes = append(f.writes, slices.Clone(v.Reveal()))
	return 1, nil
}

func (f *fakeSecrets) Replace(_ context.Context, a secrets.Actor, r secrets.Ref, v secret.Value) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note("replace", a, r); err != nil {
		return 0, err
	}
	if _, ok := f.vals[r.String()]; !ok {
		return 0, secretstore.ErrNotFound
	}
	f.vals[r.String()] = slices.Clone(v.Reveal())
	f.writes = append(f.writes, slices.Clone(v.Reveal()))
	return 2, nil
}

func (f *fakeSecrets) Delete(_ context.Context, a secrets.Actor, r secrets.Ref) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note("delete", a, r); err != nil {
		return err
	}
	delete(f.vals, r.String())
	return nil
}

func (f *fakeSecrets) has(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.vals["devices/radius/"+id]
	return ok
}

func (f *fakeSecrets) value(id string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return string(f.vals["devices/radius/"+id])
}

func (f *fakeSecrets) callLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// childRec is a ChildSubmitter that records each converge child.
type childRec struct {
	mu   sync.Mutex
	kids []string // "<kind> <parent>"
	err  error
}

func (c *childRec) SubmitChild(_ context.Context, kind string, _ any, _ string, parent string) (*jobs.Job, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return nil, c.err
	}
	c.kids = append(c.kids, kind+" "+parent)
	return &jobs.Job{ID: "child-" + parent}, nil
}

func (c *childRec) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.kids)
}

// orderedStore is the real store with its writes noted in the fake
// secrets' call log, so a test sees the order of row and entry writes, and
// an injectable insert failure.
type orderedStore struct {
	*Store
	sec       *fakeSecrets
	insertErr error
	listErr   error
}

func (o *orderedStore) note(op string) {
	o.sec.mu.Lock()
	o.sec.calls = append(o.sec.calls, op)
	o.sec.mu.Unlock()
}

func (o *orderedStore) InsertDevice(ctx context.Context, r DeviceRow) error {
	o.note("insert " + r.ID)
	if o.insertErr != nil {
		return o.insertErr
	}
	return o.Store.InsertDevice(ctx, r)
}

func (o *orderedStore) UpdateDevice(ctx context.Context, r DeviceRow) error {
	o.note("update " + r.ID)
	return o.Store.UpdateDevice(ctx, r)
}

func (o *orderedStore) DeleteDevice(ctx context.Context, id string) error {
	o.note("deleterow " + id)
	return o.Store.DeleteDevice(ctx, id)
}

func (o *orderedStore) ListDevices(ctx context.Context) (int64, []DeviceRow, error) {
	if o.listErr != nil {
		return 0, nil, o.listErr
	}
	return o.Store.ListDevices(ctx)
}

// regRig is the registry on the api's real runner and kind table, over a
// real RADIUS store, a real deny list, a real controlplane CA, the fake
// secrets service and a recording converge submitter.
type regRig struct {
	t        *testing.T
	db       string
	store    *orderedStore
	sec      *fakeSecrets
	jstore   *jobs.Store
	runner   *jobs.Runner
	kids     *childRec
	dl       *Downloads
	cp       *tlsca.CA
	trustDir string
	listDir  string
	lan      lanaddr.Snapshot
	log      *recLog
	reg      *Registry
}

// regAdmin is the rig's administrator.
var regAdmin = person(credAdmin, "admin")

func newRegRig(t *testing.T) *regRig {
	t.Helper()
	base := t.TempDir()
	js, err := jobs.OpenStore(t.Context(), filepath.Join(base, "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = js.Close() })
	policy, err := authz.NewKindPolicy(noApps{})
	if err != nil {
		t.Fatal(err)
	}
	runner, err := jobs.NewAuthorizedRunner(js, nil, policy)
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(base, "rasputin.db")
	st, err := OpenStore(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	sec := newFakeSecrets()
	r := &regRig{t: t, db: dbPath, store: &orderedStore{Store: st, sec: sec}, sec: sec, jstore: js, runner: runner,
		kids: &childRec{}, dl: NewDownloads(), cp: tlscatest.Controlplane(t, filepath.Join(base, "cp")),
		trustDir: filepath.Join(base, "trust"), listDir: filepath.Join(base, "lists"), lan: lanSnap("192.168.1.10"), log: &recLog{}}
	if err := os.MkdirAll(r.listDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.listDir, flows.DenylistFile), []byte(regDenied+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.build()
	return r
}

// build (re)makes the registry over the rig's fields, with the deny list
// read from listDir.
func (r *regRig) build() {
	r.t.Helper()
	deny, err := pwpolicy.New(r.listDir, "passwordBlacklist("+flows.DenylistFile+")")
	if err != nil {
		r.t.Fatal(err)
	}
	r.reg, err = NewRegistry(RegistryDeps{
		Store: r.store, Secrets: r.sec, Deny: deny, Runner: r.runner, Jobs: r.kids, Downloads: r.dl,
		NetworkCA: func() (*tlsca.CA, error) {
			return tlsca.Load(tlsca.NetworkAccessConfig(), r.trustDir, tlscatest.Deps())
		},
		ControlplaneCA: r.cp, LAN: func() lanaddr.Snapshot { return r.lan }, Rand: rand.Reader, Now: time.Now,
		Log: r.log.logger(),
	})
	if err != nil {
		r.t.Fatal(err)
	}
	for _, wf := range r.reg.Workflows() {
		r.runner.Register(wf)
	}
}

// The rig's synthetic shared secrets: 18 readable bytes, and the deny
// list's one entry.
const (
	regSecret  = "fixture-shared-one"
	regSecret2 = "fixture-shared-two"
	regDenied  = "correcthorsebattery"
)

// udpInput is a valid UDP add at addr with s.
func udpInput(name, addr, s string) DeviceInput {
	return DeviceInput{Name: name, Address: addr, Uses: Uses{Gear: true}, Transport: string(TransportUDP),
		Secret: secret.New([]byte(s))}
}

// add checks and submits an add for in and waits for its job.
func (r *regRig) add(in DeviceInput) *jobs.Job {
	r.t.Helper()
	pl, err := r.reg.CheckAdd(r.t.Context(), regAdmin, in)
	if err != nil {
		r.t.Fatalf("CheckAdd: %v", err)
	}
	j, err := r.reg.Submit(r.t.Context(), regAdmin, KindDeviceAdd, pl)
	if err != nil {
		r.t.Fatalf("Submit: %v", err)
	}
	return r.wait(j.ID)
}

// edit checks and submits an edit of id and waits for its job.
func (r *regRig) edit(id string, in DeviceInput) *jobs.Job {
	r.t.Helper()
	pl, err := r.reg.CheckEdit(r.t.Context(), regAdmin, id, in)
	if err != nil {
		r.t.Fatalf("CheckEdit: %v", err)
	}
	j, err := r.reg.Submit(r.t.Context(), regAdmin, KindDeviceEdit, pl)
	if err != nil {
		r.t.Fatalf("Submit: %v", err)
	}
	return r.wait(j.ID)
}

// remove submits a remove of id through the runner, as POST /api/jobs does.
func (r *regRig) remove(id string) *jobs.Job {
	r.t.Helper()
	return r.generic(KindDeviceRemove, DeviceRemoveSpec{DeviceID: id})
}

// generic submits kind with spec and nothing held, as POST /api/jobs does.
func (r *regRig) generic(kind string, spec any) *jobs.Job {
	r.t.Helper()
	j, err := r.runner.SubmitFor(r.t.Context(), regAdmin.Submitter(), kind, spec, nil)
	if err != nil {
		r.t.Fatalf("submit %s: %v", kind, err)
	}
	return r.wait(j.ID)
}

func (r *regRig) wait(id string) *jobs.Job {
	r.t.Helper()
	r.runner.Wait()
	got, err := r.jstore.GetJob(r.t.Context(), id)
	if err != nil {
		r.t.Fatal(err)
	}
	return got
}

// deviceID is an add job's deviceId output.
func (r *regRig) deviceID(j *jobs.Job) string {
	r.t.Helper()
	if j.Status != jobs.StatusSucceeded {
		r.t.Fatalf("job %s %s: %s", j.Kind, j.Status, j.Error)
	}
	cr := &credRig{t: r.t, jstore: r.jstore}
	return cr.result(j)["deviceId"]
}

// generation is the registry's generation.
func (r *regRig) generation() int64 {
	r.t.Helper()
	gen, _, err := r.store.ListDevices(r.t.Context())
	if err != nil {
		r.t.Fatal(err)
	}
	return gen
}

// rows are the registry's rows by id.
func (r *regRig) rows() map[string]DeviceRow {
	r.t.Helper()
	_, rows, err := r.store.ListDevices(r.t.Context())
	if err != nil {
		r.t.Fatal(err)
	}
	out := map[string]DeviceRow{}
	for _, row := range rows {
		out[row.ID] = row
	}
	return out
}

// recordJSON is everything the job ledger holds for id.
func (r *regRig) recordJSON(id string) string {
	r.t.Helper()
	cr := &credRig{t: r.t, jstore: r.jstore}
	return cr.recordJSON(id)
}

// alertIDs are the registry's alerts' ids.
func (r *regRig) alertIDs() []string {
	var ids []string
	for _, a := range r.reg.Alerts(r.t.Context(), time.Now()) {
		ids = append(ids, a.ID)
	}
	return ids
}

var errSealed = errors.New("secretstore: the store is sealed")
