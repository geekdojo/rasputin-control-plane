package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/outside"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storestate"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// ledgerRunner runs a submitted job's steps at once, in the caller's
// goroutine, with its row in the real jobs table as the runner keeps it:
// running until its last step returns. Every other submission is dropped.
type ledgerRunner struct {
	radiusFakeRunner
	store *jobs.Store
	n     int
	err   error
}

func (r *ledgerRunner) SubmitFor(ctx context.Context, _ authz.Submitter, kind string, spec any, prepare func(string) error) (*jobs.Job, error) {
	b, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	r.n++
	j := &jobs.Job{ID: fmt.Sprintf("job-%d", r.n), Kind: kind, Spec: b, Status: jobs.StatusQueued, CreatedAt: time.Now()}
	if err := r.store.CreateJob(ctx, j); err != nil {
		return nil, err
	}
	if prepare != nil {
		if err := prepare(j.ID); err != nil {
			return nil, err
		}
	}
	if err := r.store.MarkJobStarted(ctx, j.ID, time.Now()); err != nil {
		return nil, err
	}
	i := slices.IndexFunc(r.workflows, func(w jobs.Workflow) bool { return w.Kind == kind })
	if i < 0 {
		return nil, fmt.Errorf("%s is not registered", kind)
	}
	r.err = nil
	for _, st := range r.workflows[i].Steps {
		if _, r.err = st.Do(&jobs.StepCtx{Ctx: ctx, JobID: j.ID, Spec: b, Log: func(string, string) {}}); r.err != nil {
			return j, r.store.MarkJobFailed(ctx, j.ID, r.err.Error(), time.Now())
		}
	}
	return j, r.store.MarkJobSucceeded(ctx, j.ID, time.Now())
}

// writtenRefs records the reference of every secret created. onCreate runs
// once the entry is written, before the package goes on.
type writtenRefs struct {
	radiusFakeSecrets
	refs     []secrets.Ref
	onCreate func(secrets.Ref)
}

func (w *writtenRefs) Create(_ context.Context, _ secrets.Actor, r secrets.Ref, _ secret.Value) (int, error) {
	w.refs = append(w.refs, r)
	if w.onCreate != nil {
		w.onCreate(r)
	}
	return 1, nil
}

type readyStoreState struct{}

func (readyStoreState) Configured() bool { return true }
func (readyStoreState) State(context.Context) (storestate.State, error) {
	return storestate.Ready, nil
}

// deviceRig is the two device packages' own services over one real database
// file, and the inventory main builds over the same stores.
type deviceRig struct {
	db      string
	written *writtenRefs
	runner  *ledgerRunner
	gear    *radius.Store
	apps    *outside.Store
	reg     *radius.Registry
	svc     *outside.Service
	inv     deviceSecretInventory
}

// openDeviceInventory opens the three stores on db and builds the inventory
// over them.
func openDeviceInventory(t *testing.T, db string) deviceSecretInventory {
	t.Helper()
	gear, err := radius.OpenStore(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gear.Close() })
	apps, err := outside.OpenStore(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = apps.Close() })
	js, err := jobs.OpenStore(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = js.Close() })
	return deviceSecretInventory{radius: gear, outside: apps, jobs: js}
}

func newDeviceRig(t *testing.T) *deviceRig {
	t.Helper()
	r := &deviceRig{written: &writtenRefs{}}
	srv := &radiusFakeSrv{}
	w, _ := radiusTestWiring(t, identityModeOff, srv, nil)
	r.db = w.dbPath
	r.inv = openDeviceInventory(t, r.db)
	r.gear, r.apps = r.inv.radius.(*radius.Store), r.inv.outside.(*outside.Store)
	r.runner = &ledgerRunner{store: r.inv.jobs.(*jobs.Store)}
	if err := os.MkdirAll(w.listDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.listDir, flows.DenylistFile), []byte("listedpassword15\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.store, w.secrets, w.runner = r.gear, r.written, r.runner
	if err := wireRadius(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	r.reg = srv.devices.(*radius.Registry)
	o, err := buildOutside(t.Context(), outsideDeps{mode: identityModeKeycloak, store: r.apps, late: &ssoIdentityLate{},
		vault: &memVault{m: map[string]bool{}}, secrets: r.written, storeState: readyStoreState{}, runner: r.runner,
		now: time.Now, log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	r.svc = o.svc
	return r
}

// addGear adds a UDP device through the registry's check and its job.
func (r *deviceRig) addGear(t *testing.T, name, addr string) {
	t.Helper()
	pl, err := r.reg.CheckAdd(t.Context(), auth.Principal{}, radius.DeviceInput{Name: name, Address: addr, Uses: radius.Uses{Gear: true},
		Transport: string(radius.TransportUDP), Secret: secret.New([]byte("kX7pQ2vN9sLw4TzB"))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.reg.Submit(t.Context(), auth.Principal{}, radius.KindDeviceAdd, pl); err != nil || r.runner.err != nil {
		t.Fatalf("add %s: %v, %v", name, err, r.runner.err)
	}
}

// addApp adds an outside app through the service's check and its job. The
// sign-in service is not bound here, so the job ends after its secret and
// row are written and the row stays "adding".
func (r *deviceRig) addApp(t *testing.T, in outside.Input) {
	t.Helper()
	pl, err := r.svc.CheckAdd(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Submit(t.Context(), authz.Submitter{}, outside.KindAdd, pl); err != nil {
		t.Fatal(err)
	}
}

// addAll adds a UDP device, a confidential outside app, and a SAML device
// whose client id is a URL and makes no reference.
func (r *deviceRig) addAll(t *testing.T) {
	t.Helper()
	r.addGear(t, "switch", "192.168.1.5")
	r.addApp(t, outside.Input{Kind: outside.KindServer, Protocol: outside.ProtocolOIDC, Shape: outside.ShapeRole,
		Spec: outside.Spec{Name: "nas", Client: outside.ClientSecret, RedirectURIs: []string{"https://nas.example/cb"}}, Secret: secret.New([]byte("s3cret-value-0123"))})
	r.addApp(t, outside.Input{Kind: outside.KindDevice, Protocol: outside.ProtocolSAML, Shape: outside.ShapeRole,
		Spec: outside.Spec{Name: "Firebox", EntityID: deviceID, ACS: []string{"https://fw.example/acs"}}})
	if rows, err := r.apps.List(t.Context()); err != nil || len(rows) != 2 {
		t.Fatalf("outside rows %d, %v; want the server and the SAML device", len(rows), err)
	}
	if len(r.written.refs) != 2 {
		t.Fatalf("the packages wrote %v, want one secret each", r.written.refs)
	}
}

func listDevices(t *testing.T, inv deviceSecretInventory) []secrets.Ref {
	t.Helper()
	got, err := inv.DeviceSecrets(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// TC-1189-49: the inventory lists exactly the references the RADIUS registry
// and the outside apps' service wrote through their own add jobs, once each.
// An identity mode other than keycloak builds no outside service, and the
// same rows are still listed. An empty database lists none.
func TestDeviceSecretInventory_ListsWhatIsWritten_TC1189_49(t *testing.T) {
	if got := listDevices(t, openDeviceInventory(t, filepath.Join(t.TempDir(), "rasputin.db"))); len(got) != 0 {
		t.Fatalf("an empty database lists %v", got)
	}
	r := newDeviceRig(t)
	r.addAll(t)
	if got := listDevices(t, r.inv); !slices.Equal(got, r.written.refs) {
		t.Fatalf("keycloak: listed %v, the packages wrote %v", got, r.written.refs)
	}
	for _, mode := range []string{identityModeOff, identityModeMock} {
		again := openDeviceInventory(t, r.db)
		w, err := buildOutside(t.Context(), outsideDeps{mode: mode, store: again.outside.(*outside.Store)})
		if err != nil || w.svc != nil {
			t.Fatalf("%s: %+v, %v; want no outside service", mode, w, err)
		}
		if got := listDevices(t, again); !slices.Equal(got, r.written.refs) {
			t.Errorf("%s: listed %v, the packages wrote %v", mode, got, r.written.refs)
		}
	}
}

// TC-1189-49: every device kind the secrets service admits
// (secrets.deviceRegistryKinds, read from its source because the package
// exports no list) is one the inventory lists. A kind added there fails here
// until the inventory covers it.
func TestDeviceSecretInventory_CoversEveryKind_TC1189_49(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "..", "internal", "secrets", "service.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var admitted []string
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "deviceRegistryKinds" || len(vs.Values) != 1 {
			return true
		}
		lit, ok := vs.Values[0].(*ast.CompositeLit)
		if !ok {
			t.Fatal("secrets.deviceRegistryKinds is not a literal list")
		}
		for _, e := range lit.Elts {
			b, ok := e.(*ast.BasicLit)
			if !ok {
				t.Fatal("secrets.deviceRegistryKinds holds something other than a string literal")
			}
			s, err := strconv.Unquote(b.Value)
			if err != nil {
				t.Fatal(err)
			}
			admitted = append(admitted, s)
		}
		return false
	})
	if len(admitted) == 0 {
		t.Fatal("secrets.deviceRegistryKinds was not found in the secrets service")
	}
	r := newDeviceRig(t)
	r.addAll(t)
	var listed []string
	for _, ref := range listDevices(t, r.inv) {
		listed = append(listed, strings.Split(ref.String(), "/")[1])
	}
	slices.Sort(admitted)
	slices.Sort(listed)
	if !slices.Equal(admitted, listed) {
		t.Errorf("the secrets service admits device kinds %v; the roll-forward carries %v, and would destroy the rest", admitted, listed)
	}
}

// TC-1189-47 (an add in flight): between a RADIUS add's secret and its row,
// the inventory already lists the device, from the add job's spec; once the
// row is there it is listed once.
func TestDeviceSecretInventory_AddInFlight_TC1189_47(t *testing.T) {
	r := newDeviceRig(t)
	var during []secrets.Ref
	rows := -1
	r.written.onCreate = func(secrets.Ref) {
		_, have, err := r.gear.ListDevices(t.Context())
		if err != nil {
			t.Error(err)
		}
		rows = len(have)
		during = listDevices(t, r.inv)
	}
	r.addGear(t, "switch", "192.168.1.5")
	if rows != 0 {
		t.Fatalf("%d rows when the secret was written; the add no longer writes its secret first", rows)
	}
	if !slices.Equal(during, r.written.refs) {
		t.Errorf("in flight: listed %v, the add wrote %v", during, r.written.refs)
	}
	// The row and a running job name the same device.
	spec, err := json.Marshal(radius.DeviceSpec{DeviceID: strings.TrimPrefix(r.written.refs[0].String(), "devices/radius/")})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.runner.store.CreateJob(t.Context(), &jobs.Job{ID: "again", Kind: radius.KindDeviceAdd, Spec: spec,
		Status: jobs.StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if got := listDevices(t, r.inv); !slices.Equal(got, r.written.refs) {
		t.Errorf("row and job: listed %v, want %v once", got, r.written.refs)
	}
}

type failingLists struct{}

var errList = errors.New("the list failed")

func (failingLists) ListDevices(context.Context) (int64, []radius.DeviceRow, error) {
	return 0, nil, errList
}
func (failingLists) List(context.Context) ([]outside.Row, error) { return nil, errList }
func (failingLists) ListJobsByStatus(context.Context, []jobs.Status) ([]*jobs.Job, error) {
	return nil, errList
}

// TC-1189-48 (the sources): an error listing the RADIUS devices, the outside
// apps or the jobs in flight, or an add's spec that cannot be read, is the
// inventory's error, with no partial list.
func TestDeviceSecretInventory_ListFailures_TC1189_48(t *testing.T) {
	for name, set := range map[string]func(*deviceSecretInventory){
		"radius":  func(d *deviceSecretInventory) { d.radius = failingLists{} },
		"outside": func(d *deviceSecretInventory) { d.outside = failingLists{} },
		"jobs":    func(d *deviceSecretInventory) { d.jobs = failingLists{} },
	} {
		inv := openDeviceInventory(t, filepath.Join(t.TempDir(), "rasputin.db"))
		set(&inv)
		if got, err := inv.DeviceSecrets(t.Context()); !errors.Is(err, errList) || got != nil {
			t.Errorf("%s: %v, %v; want the list's error alone", name, got, err)
		}
	}
	r := newDeviceRig(t)
	if err := r.runner.store.CreateJob(t.Context(), &jobs.Job{ID: "bad", Kind: radius.KindDeviceAdd, Spec: []byte(`{"deviceId":7}`),
		Status: jobs.StatusRunning, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if got, err := r.inv.DeviceSecrets(t.Context()); err == nil || got != nil {
		t.Errorf("an unreadable spec: %v, %v; want an error", got, err)
	}
}

// TC-1189-49 (the composition root): main opens the outside apps' store
// itself, outside any mode's branch, and gives the migration that store, the
// one RADIUS store and the job ledger.
func TestDeviceSecretInventory_Main_TC1189_49(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\n\toutsideStore, err := outside.OpenStore(ctx, dbPath)\n",
		"store: outsideStore,",
		"deviceSecretInventory{radius: radiusStore, outside: outsideStore, jobs: jobStore}",
	} {
		if strings.Count(string(src), want) != 1 {
			t.Errorf("main.go does not hold %q exactly once", want)
		}
	}
}
