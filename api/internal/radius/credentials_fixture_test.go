package radius

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/pwpolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// credAccount is one account the fake identity service holds, in the
// attribute form the Admin API stores: the verifier's PHC bytes and the raw
// device records.
type credAccount struct {
	grants   []Level
	verifier []byte
	devices  []string
}

// credFake is the identity service for the credentials: the account reads
// (ByID) and the three network-attribute writes, over the same accounts.
// readErr fails every read, writeErr every write; writes counts the writes
// made, kept or not.
type credFake struct {
	mu       sync.Mutex
	accounts map[string]*credAccount
	readErr  error
	writeErr error
	writes   int
}

func newCredFake() *credFake { return &credFake{accounts: map[string]*credAccount{}} }

func (f *credFake) add(id string, grants ...Level) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accounts[id] = &credAccount{grants: grants}
}

func (f *credFake) setGrants(id string, grants ...Level) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accounts[id].grants = grants
}

func (f *credFake) get(id string) credAccount {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := *f.accounts[id]
	a.devices = slices.Clone(a.devices)
	a.verifier = slices.Clone(a.verifier)
	return a
}

func (f *credFake) writeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.writes
}

func (f *credFake) ByID(_ context.Context, id string) (NetworkAccount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readErr != nil {
		return NetworkAccount{}, f.readErr
	}
	a, ok := f.accounts[id]
	if !ok {
		return NetworkAccount{}, ErrAccountNotFound
	}
	n := NetworkAccount{ID: id, Enabled: true, Grants: slices.Clone(a.grants)}
	if a.verifier != nil {
		n.Verifier = secret.New(a.verifier)
	}
	for _, r := range a.devices {
		if d, ok := parseDeviceRecord(r); ok {
			n.Devices = append(n.Devices, d)
		}
	}
	return n, nil
}

func (f *credFake) SetNetworkVerifier(_ context.Context, sub string, v secret.Value) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	if f.writeErr != nil {
		return f.writeErr
	}
	f.accounts[sub].verifier = slices.Clone(v.Reveal())
	return nil
}

func (f *credFake) EditNetworkDevices(_ context.Context, sub string, edit func([]string) []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	if f.writeErr != nil {
		return f.writeErr
	}
	f.accounts[sub].devices = edit(slices.Clone(f.accounts[sub].devices))
	return nil
}

func (f *credFake) ClearNetworkVerifier(_ context.Context, sub string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	if f.writeErr != nil {
		return f.writeErr
	}
	f.accounts[sub].verifier = nil
	return nil
}

// credRig is the four credential workflows on the api's real runner and
// kind table, over the fake identity service, a real RADIUS store, a real
// network-access CA and a real deny list.
type credRig struct {
	t        *testing.T
	ids      *credFake
	store    *Store
	jstore   *jobs.Store
	runner   *jobs.Runner
	fresh    *accounts.Fresh
	dl       *Downloads
	cp       *tlsca.CA
	trustDir string
	listDir  string
	log      *recLog
	c        *Credentials
	// secrets holds the devices' shared secrets the Disconnector reads
	// (geekdojo/geekdojo-brain#1046).
	secrets *fakeSecrets
}

// The rig's people and cluster.
const (
	credAlice = "a11ce000-0000-4000-8000-000000000001"
	credBob   = "b0b00000-0000-4000-8000-000000000002"
	credAdmin = "ad000000-0000-4000-8000-000000000003"
	credCID   = "home1"
)

// credDenied is the deny list's one entry, 15 bytes.
const credDenied = "correcthorse15x"

func newCredRig(t *testing.T) *credRig {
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
	r := &credRig{t: t, ids: newCredFake(), store: newStoreForTest(t), jstore: js, runner: runner, fresh: accounts.NewFresh(),
		dl: NewDownloads(), cp: tlscatest.Controlplane(t, filepath.Join(base, "cp")), trustDir: filepath.Join(base, "trust"),
		listDir: filepath.Join(base, "lists"), log: &recLog{}}
	if err := os.MkdirAll(r.listDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.listDir, flows.DenylistFile), []byte(credDenied+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deny, err := pwpolicy.New(r.listDir, "passwordBlacklist("+flows.DenylistFile+")")
	if err != nil {
		t.Fatal(err)
	}
	deps := tlscatest.Deps()
	deps.Log = r.log.logger()
	r.secrets = newFakeSecrets()
	signOff, err := NewDisconnector(DisconnectorDeps{State: r.store, Sessions: r.store, Devices: r.store, Accounts: r.ids,
		Secrets: r.secrets, LAN: loopbackLAN("127.0.0.1"), Now: time.Now, Rand: rand.Reader, Log: r.log.logger(),
		Reply: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	r.c, err = NewCredentials(CredentialDeps{Accounts: r.ids, Users: r.ids, Lock: &sync.Mutex{}, State: r.store, Deny: deny,
		TrustDir: r.trustDir, CADeps: deps, ControlplaneCA: r.cp, ClusterID: credCID, Runner: runner, Fresh: r.fresh,
		Downloads: r.dl, SignOff: signOff, Rand: rand.Reader, Now: time.Now, Log: r.log.logger()})
	if err != nil {
		t.Fatal(err)
	}
	for _, wf := range r.c.Workflows() {
		runner.Register(wf)
	}
	r.ids.add(credAlice, LevelJoin)
	r.ids.add(credBob, LevelJoin)
	r.ids.add(credAdmin)
	return r
}

// enable turns RADIUS on and mints the network-access CA, as radius.enable
// does.
func (r *credRig) enable() *tlsca.CA {
	r.t.Helper()
	if err := r.store.SetEnabled(testCtx(r.t), true); err != nil {
		r.t.Fatal(err)
	}
	ca, err := tlsca.Ensure(tlsca.NetworkAccessConfig(), r.trustDir, credCID, tlscatest.Deps())
	if err != nil {
		r.t.Fatal(err)
	}
	return ca
}

func person(sub string, roles ...string) auth.Principal {
	return auth.Principal{Sub: sub, Roles: roles, Session: auth.SessionRef{Kind: auth.SessionConsole, SID: "sid-" + sub,
		CreatedAt: time.Unix(1_800_000_000, 0)}}
}

// submit submits kind for p with spec, holding v and marking the job fresh
// when fresh is set, exactly as the actions do but under the test's
// control, and waits for it.
func (r *credRig) submit(p auth.Principal, kind string, spec any, v *held, fresh bool) *jobs.Job {
	r.t.Helper()
	j, err := r.runner.SubmitFor(testCtx(r.t), p.Submitter(), kind, spec, func(id string) error {
		if v != nil {
			r.c.holds.put(id, *v)
		}
		if fresh {
			r.fresh.Mark(id)
		}
		return nil
	})
	if err != nil {
		r.t.Fatalf("submit %s: %v", kind, err)
	}
	return r.wait(j.ID)
}

func (r *credRig) wait(id string) *jobs.Job {
	r.t.Helper()
	r.runner.Wait()
	got, err := r.jstore.GetJob(testCtx(r.t), id)
	if err != nil {
		r.t.Fatal(err)
	}
	return got
}

// issue runs an issue job for p through the real action, the path a fresh
// sign-in's callback takes.
func (r *credRig) issue(p auth.Principal, platform Platform, name, importPw string) *jobs.Job {
	r.t.Helper()
	pl, err := r.c.CheckIssue(testCtx(r.t), p, IssueRequest{Platform: platform, Name: name,
		ImportPassword: secret.New([]byte(importPw))})
	if err != nil {
		r.t.Fatalf("CheckIssue: %v", err)
	}
	defer pl.Destroy()
	before := r.jobIDs(accounts.KindIssueDeviceCertificate)
	if _, err := r.c.Actions()[accounts.KindIssueDeviceCertificate].Run(testCtx(r.t), p, pl); err != nil {
		r.t.Fatalf("Run: %v", err)
	}
	return r.wait(r.newJob(accounts.KindIssueDeviceCertificate, before))
}

// jobIDs is the ids of every kind job submitted so far.
func (r *credRig) jobIDs(kind string) map[string]bool {
	r.t.Helper()
	list, err := r.jstore.ListAllJobsByKind(testCtx(r.t), kind)
	if err != nil {
		r.t.Fatal(err)
	}
	out := map[string]bool{}
	for _, j := range list {
		out[j.ID] = true
	}
	return out
}

// newJob is the one kind job submitted since before was read: the action
// lands on the NETWORK section, which names no job (geekdojo/geekdojo-brain#1047).
func (r *credRig) newJob(kind string, before map[string]bool) string {
	r.t.Helper()
	var fresh []string
	for id := range r.jobIDs(kind) {
		if !before[id] {
			fresh = append(fresh, id)
		}
	}
	if len(fresh) != 1 {
		r.t.Fatalf("%d new %s jobs, want 1", len(fresh), kind)
	}
	return fresh[0]
}

func ownSpec(sub string) accounts.AccountSpec { return accounts.AccountSpec{AccountID: sub} }

// result decodes the result of the job's change step: its last step
// before the sign-off (disconnect, geekdojo/geekdojo-brain#1046).
func (r *credRig) result(j *jobs.Job) map[string]string {
	r.t.Helper()
	steps, err := r.jstore.ListSteps(testCtx(r.t), j.ID)
	if err != nil || len(steps) == 0 {
		r.t.Fatalf("steps of %s: %v", j.ID, err)
	}
	last := steps[len(steps)-1]
	if last.Name == "disconnect" && len(steps) > 1 {
		last = steps[len(steps)-2]
	}
	var m map[string]string
	if err := json.Unmarshal(last.Result, &m); err != nil {
		r.t.Fatalf("result %s: %v", last.Result, err)
	}
	return m
}

// recordJSON is everything the job ledger holds for id, marshalled: the
// job, its steps and its events.
func (r *credRig) recordJSON(id string) string {
	r.t.Helper()
	j, err := r.jstore.GetJob(testCtx(r.t), id)
	if err != nil {
		r.t.Fatal(err)
	}
	steps, err := r.jstore.ListSteps(testCtx(r.t), id)
	if err != nil {
		r.t.Fatal(err)
	}
	events, err := r.jstore.ListEvents(testCtx(r.t), id)
	if err != nil {
		r.t.Fatal(err)
	}
	b, err := json.Marshal([]any{j, steps, events})
	if err != nil {
		r.t.Fatal(err)
	}
	return string(b)
}

var errFake = errors.New("fake: the identity service is down")
