package apprelay_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apprelay"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/bus"
	"github.com/geekdojo/rasputin-control-plane/api/internal/busauth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/bustls/bustlstest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerpools"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
	"github.com/nats-io/nats.go"
	"github.com/oklog/ulid/v2"
)

// The pool rig's fixtures (geekdojo/geekdojo-brain#1228).
const (
	poolTileID = "runner-pool"
	poolBoard  = "boarda"
	poolAppA   = "01J9ZK3Q0M8X7Y6W5V4T3S2P1A" // T's coordinator on N
	poolAppB   = "01J9ZK3Q0M8X7Y6W5V4T3S2P1B" // T's coordinator on M
	poolAppC   = "01J9ZK3Q0M8X7Y6W5V4T3S2P1C" // a custom app on N
)

func poolDigest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// poolBundleTile is an Available runner-pool tile whose compose carries
// marker; block false makes it the same tile with no RunnerPool block.
func poolBundleTile(marker string, block bool) tileschema.BundleTile {
	coord := "ghcr.io/geekdojo/runner-coordinator:1@" + poolDigest("e")
	bt := tileschema.BundleTile{
		Tile: tileschema.Tile{ID: poolTileID, Name: "Runner pool", Tagline: "t", Description: "d",
			Collection: tileschema.CollectionEssentials, Arch: "both", ExposureDefault: "lan-only", RAMFloorMB: 256,
			Status: tileschema.StatusAvailable},
		Compose: "services:\n  coordinator:\n    image: " + coord + "\n    environment:\n      MARK: " + marker + "\n",
		Safety:  tileschema.SafetyFacts{Images: []string{coord}},
	}
	if block {
		bt.Tile.Requires = []string{tileschema.CapabilityRunnerPool}
		bt.Tile.RunnerPool = &tileschema.RunnerPool{
			Coordinator: tileschema.ImageBinding{Image: coord, Platforms: []tileschema.PlatformDigest{{Arch: "arm64", Digest: poolDigest("a")}, {Arch: "amd64", Digest: poolDigest("b")}}},
			Worker:      tileschema.ImageBinding{Image: "ghcr.io/geekdojo/runner-worker:1@" + poolDigest("f"), Platforms: []tileschema.PlatformDigest{{Arch: "arm64", Digest: poolDigest("c")}, {Arch: "amd64", Digest: poolDigest("d")}}},
		}
	}
	return bt
}

func poolCatalog(v int, tiles ...tileschema.BundleTile) tileschema.Bundle {
	return tileschema.Bundle{SchemaVersion: tileschema.ContractMajor, Version: v, PublishedAt: "2026-12-31T00:00:00Z", Tiles: tiles}
}

type acceptCatalog struct{}

func (acceptCatalog) VerifyForPurpose(string, string) error { return nil }

// memCredentials is an in-memory GitHub App binding store.
type memCredentials struct {
	mu sync.Mutex
	m  map[string][]byte
	v  map[string]int
}

func (c *memCredentials) Read(_ context.Context, _ secrets.Actor, r secrets.Ref) (secrets.Secret, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, ok := c.m[r.String()]
	if !ok {
		return secrets.Secret{}, secretstore.ErrNotFound
	}
	return secrets.Secret{Value: secret.New(slices.Clone(b)), Version: c.v[r.String()]}, nil
}
func (c *memCredentials) Create(_ context.Context, _ secrets.Actor, r secrets.Ref, v secret.Value) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[r.String()], c.v[r.String()] = slices.Clone(v.Reveal()), c.v[r.String()]+1
	return c.v[r.String()], nil
}
func (c *memCredentials) Replace(ctx context.Context, a secrets.Actor, r secrets.Ref, v secret.Value) (int, error) {
	return c.Create(ctx, a, r, v)
}
func (c *memCredentials) Delete(_ context.Context, _ secrets.Actor, r secrets.Ref) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, r.String())
	return nil
}

// noRuntimeSecrets is the secret relay's store for a rig that reads none.
type noRuntimeSecrets struct{}

var errNoStore = errors.New("test: no secret store")

func (noRuntimeSecrets) Read(context.Context, secrets.Actor, secrets.Ref) (secrets.Secret, error) {
	return secrets.Secret{}, errNoStore
}
func (noRuntimeSecrets) Create(context.Context, secrets.Actor, secrets.Ref, secret.Value) (int, error) {
	return 0, errNoStore
}
func (noRuntimeSecrets) Replace(context.Context, secrets.Actor, secrets.Ref, secret.Value) (int, error) {
	return 0, errNoStore
}
func (noRuntimeSecrets) Delete(context.Context, secrets.Actor, secrets.Ref) error { return errNoStore }
func (noRuntimeSecrets) CreateKey(context.Context, secrets.Actor, secrets.Ref) error {
	return errNoStore
}
func (noRuntimeSecrets) Encrypt(context.Context, secrets.Actor, secrets.Ref, secret.Value) (secret.Value, error) {
	return secret.Value{}, errNoStore
}
func (noRuntimeSecrets) Decrypt(context.Context, secrets.Actor, secrets.Ref, secret.Value) (secret.Value, error) {
	return secret.Value{}, errNoStore
}
func (noRuntimeSecrets) DestroyKey(context.Context, secrets.Actor, secrets.Ref) error {
	return errNoStore
}

// memLedger is an in-memory reservation ledger standing in for #1229's: it
// reserves, begins and finishes, and records what it was told.
type memLedger struct {
	mu   sync.Mutex
	rows map[string]runnerpools.StartRecord
	seq  uint64
}

func (l *memLedger) next() uint64 { l.seq++; return l.seq }

func (l *memLedger) Eligible(context.Context, string, []string) (int, []runnerpools.Exclusion, error) {
	return 1, nil, nil
}
func (l *memLedger) Reserve(_ context.Context, r runnerpools.ReserveRequest) (proto.RunnerPoolReservation, uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	id := ulid.Make().String()
	node := ""
	if len(r.Settings.Members) > 0 {
		node = r.Settings.Members[0]
	}
	l.rows[id] = runnerpools.StartRecord{PoolID: r.Settings.PoolID, NodeID: node, TargetKey: r.TargetKey, Phase: proto.RunnerPoolPhaseAdmitted,
		ComposeSHA256: r.Settings.Binding.ComposeSHA256, Generation: r.Settings.Generation}
	return proto.RunnerPoolReservation{AttemptID: id, Phase: proto.RunnerPoolPhaseAdmitted}, l.next(), nil
}
func (l *memLedger) StartRecord(_ context.Context, id string) (runnerpools.StartRecord, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.rows[id]
	if !ok {
		return runnerpools.StartRecord{}, runnerpools.ErrNoReservation
	}
	return r, nil
}
func (l *memLedger) BeginStart(_ context.Context, _, id, job string) (uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.rows[id]
	if r.Phase != proto.RunnerPoolPhaseAdmitted {
		return 0, runnerpools.ErrAlreadyStarting
	}
	r.Phase, r.JobID = proto.RunnerPoolPhaseStarting, job
	l.rows[id] = r
	return l.next(), nil
}
func (l *memLedger) FinishStart(_ context.Context, id string, res *runnerstart.Result, _ *runnerstart.Refusal) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.rows[id]
	r.Phase = proto.RunnerPoolPhaseStartRefused
	if res != nil {
		r.Phase = proto.RunnerPoolPhaseStarted
	}
	l.rows[id] = r
	return nil
}
func (l *memLedger) FinishStartByJob(context.Context, string, string) error { return nil }
func (l *memLedger) Starting(context.Context) ([]runnerpools.StartRecord, error) {
	return nil, nil
}
func (l *memLedger) Release(context.Context, string, string) (uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.next(), nil
}
func (l *memLedger) Retire(context.Context, string, string) (uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.next(), nil
}
func (l *memLedger) List(context.Context, string, uint64) (uint64, []proto.RunnerPoolReservation, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq, []proto.RunnerPoolReservation{}, nil
}

// noBMCHost is a cluster with no BMC host configured, as the setup store
// answers one where bmc.host_node_id was never set
// (geekdojo/geekdojo-brain#1233).
type noBMCHost struct{}

func (noBMCHost) Host(context.Context) (string, error) { return "", nil }

func (noBMCHost) FormerHosts(context.Context) ([]string, error) { return nil, nil }

// readyWorkers is a WorkerPath on which every board is ready
// (geekdojo/geekdojo-brain#1229); the rig's ledger decides nothing from it.
type readyWorkers struct{}

func (readyWorkers) Ready(_ context.Context, _ proto.RunnerWorkerImage, nodes []string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, n := range nodes {
		out[n] = true
	}
	return out, nil
}

func (readyWorkers) Forget(string) {}

func (readyWorkers) Fail(context.Context, string, string, string) {}

type okStarter struct{}

func (okStarter) Admit(_ context.Context, _ string, cmd proto.RunnerWorkerAdmitCmd) (proto.RunnerWorkerAdmitAck, error) {
	return proto.RunnerWorkerAdmitAck{OK: true, ContainerID: "w-" + cmd.Scope.AttemptID}, nil
}

func (okStarter) Start(_ context.Context, req runnerstart.Request) (runnerstart.Result, error) {
	return runnerstart.Result{TargetKey: req.TargetKey, RunnerName: "r-1"}, nil
}

// poolRig is the runner pool as main wires it, on a bus enforcing the auth
// callout with credentials for nodes N and M: the real runnerpools.Store,
// jobs.Runner and audit.Recorder over one temporary rasputin.db, a real
// catalog store over an accepting verifier, the secret relay's github.token
// over the real grant, and an in-memory ledger and a starter standing in for
// #1229 and runnerstart.
type poolRig struct {
	ctx      context.Context
	log      *slog.Logger
	rec      *logkittest.Recorder
	cat      *catalogsync.Store
	appStore *apps.Store
	svc      *runnerpools.Service
	runner   *jobs.Runner
	jobStore *jobs.Store
	audit    *audit.Store
	srv      *bus.Server
	ncN, ncM *nats.Conn
	permErrs map[string]chan error
	gh       *fnGitHub
	ghsvc    *ghapp.Service
	inv      *inventory.Store
	identity apps.AppIdentity
	spy      *spyCalls // the relay's secrets and index, the ledger and the starter
}

func newPoolRig(t *testing.T) *poolRig {
	t.Helper()
	r := &poolRig{ctx: context.Background(), permErrs: map[string]chan error{}, spy: &spyCalls{}}
	ctx, dir := r.ctx, t.TempDir()
	r.log, r.rec = logkittest.New()
	db := filepath.Join(dir, "rasputin.db")

	// The stores, opened in main's order: the runner-pool store first, as the
	// catalog's recorder.
	pools, err := runnerpools.OpenStore(ctx, db, time.Now, r.log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pools.Close() })
	if r.cat, err = catalogsync.New(filepath.Join(dir, "state"), acceptCatalog{}, poolCatalog(5, poolBundleTile("v5", true)), pools); err != nil {
		t.Fatal(err)
	}
	if r.appStore, err = apps.OpenStore(ctx, db); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.appStore.Close() })
	inv, err := inventory.OpenStore(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inv.Close() })
	r.inv = inv
	now := time.Now().UTC()
	for _, n := range []string{fnNodeN, fnNodeM, poolBoard} {
		if err := inv.Insert(ctx, &proto.Node{ID: n, Role: proto.RoleCompute, Architecture: "arm64", Hostname: n + ".test", FirstSeen: now, LastSeen: now}); err != nil {
			t.Fatal(err)
		}
	}
	t5 := poolBundleTile("v5", true)
	for id, a := range map[string]struct{ node, tile, compose string }{
		poolAppA: {fnNodeN, poolTileID, t5.Compose}, poolAppB: {fnNodeM, poolTileID, t5.Compose}, poolAppC: {fnNodeN, "", t5.Compose},
	} {
		v := 5
		if a.tile == "" {
			v = 0
		}
		if err := r.appStore.Create(ctx, &apps.App{ID: id, Name: "app-" + id[len(id)-1:], ComposeYAML: a.compose, TargetNode: a.node,
			SourceTile: a.tile, ComposeCatalogVersion: v, LastStatus: proto.AppStatusRunning, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	auditLog := slog.New(slog.DiscardHandler)
	if r.audit, err = audit.OpenStore(ctx, db, time.Now, auditLog); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.audit.Close() })
	auditRec, err := audit.NewRecorder(audit.RecorderDeps{Store: r.audit, Now: time.Now, Log: auditLog, Tailnet: mesh.TailnetPrefixes, Caps: audit.DefaultCaps})
	if err != nil {
		t.Fatal(err)
	}

	// The bus, enforcing the callout, with tokens bound to N and M.
	issuer, err := busauth.EnsureIssuer(filepath.Join(dir, "bus"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "nats"), 0o755); err != nil {
		t.Fatal(err)
	}
	tokens, err := busauth.OpenStore(ctx, filepath.Join(dir, "bus.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tokens.Close() })
	kit := bustlstest.Bus(t)
	if r.srv, err = bus.Start(ctx, bus.Config{Host: busHost(), Port: -1, StoreDir: filepath.Join(dir, "nats"), AuthEnforce: true,
		IssuerPublicKey: issuer.PublicKey(), APIUser: "rasputin-api", APIPass: "test-secret", TLS: kit.Server}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.srv.Stop)
	if err := tokens.SetNodeRegistry(ctx, inv.Registry()); err != nil {
		t.Fatal(err)
	}
	resp := busauth.NewResponder(r.srv.Conn(), issuer, tokens)
	if err := resp.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(resp.Stop)
	clientURL, _ := r.srv.ClientURL()
	connect := func(node string) *nats.Conn {
		t.Helper()
		tok, _, err := tokens.MintBound(ctx, node, node, "compute")
		if err != nil {
			t.Fatal(err)
		}
		errs := make(chan error, 8)
		r.permErrs[node] = errs
		nc, err := nats.Connect(clientURL, kit.Option, nats.UserInfo(node, tok), nats.MaxReconnects(0),
			nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, e error) { errs <- e }))
		if err != nil {
			t.Fatalf("connect as %s: %v", node, err)
		}
		t.Cleanup(nc.Close)
		return nc
	}
	r.ncN, r.ncM = connect(fnNodeN), connect(fnNodeM)

	// The api side, as main wires it.
	grant, err := runnerpools.NewGrant(runnerpools.GrantDeps{Bindings: pools, Pending: r.cat.PendingVersions, Log: r.log})
	if err != nil {
		t.Fatal(err)
	}
	tiers, err := apps.NewTierReader(r.appStore, r.cat.GetVersioned)
	if err != nil {
		t.Fatal(err)
	}
	kinds, err := authz.NewKindPolicy(tiers)
	if err != nil {
		t.Fatal(err)
	}
	if r.jobStore, err = jobs.OpenStore(ctx, filepath.Join(dir, "jobs.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.jobStore.Close() })
	if r.runner, err = jobs.NewRecordedRunner(r.jobStore, r.srv.Conn(), kinds, auditRec, r.log); err != nil {
		t.Fatal(err)
	}
	mem := &memLedger{rows: map[string]runnerpools.StartRecord{}}
	if r.svc, err = runnerpools.New(runnerpools.Deps{Store: pools, Apps: r.appStore, Nodes: inv, BMC: noBMCHost{}, Workers: readyWorkers{},
		Grant: grant, Jobs: r.runner, JobStatus: r.jobStore,
		Ledger: spyLedger{mem, r.spy}, Cleanup: spyCleaner{spyLedger{mem, r.spy}}, Starter: spyStarter{okStarter{}, r.spy}, NewID: func() string { return ulid.Make().String() },
		Now: time.Now, Log: r.log}); err != nil {
		t.Fatal(err)
	}
	for _, w := range runnerpools.Workflows(r.svc) {
		r.runner.Register(w)
	}
	ca := tlscatest.Controlplane(t, filepath.Join(dir, "trust"))
	relayIssuer, err := apprelay.NewIssuer(apprelay.IssuerDeps{Bus: r.srv.Conn(), Signer: ca, CACert: ca.Cert, CAPEM: ca.CertPEM, Silence: inv})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := apps.NewAppIdentity(nil, relayIssuer)
	if err != nil {
		t.Fatal(err)
	}
	if identity, err = identity.WithGrant(grant.Granted, grant.Held, r.cat.RetryPending); err != nil {
		t.Fatal(err)
	}
	r.identity = identity
	r.gh = newFnGitHub(t)
	ghURL, _ := url.Parse(r.gh.srv.URL)
	ghClient, err := ghapp.NewGitHub(r.gh.srv.Client(), ghURL)
	if err != nil {
		t.Fatal(err)
	}
	if r.ghsvc, err = ghapp.NewService(ghapp.Deps{Secrets: &memCredentials{m: map[string][]byte{}, v: map[string]int{}}, Apps: r.appStore,
		Grants: grant, GitHub: ghClient, Now: time.Now, Log: r.log}); err != nil {
		t.Fatal(err)
	}
	relaySvc, err := apprelay.NewService(apprelay.ServiceDeps{Apps: r.appStore, Grants: identity, Index: spyIndex{r.appStore, r.spy}, Secrets: spySecrets{noRuntimeSecrets{}, r.spy}, GitHub: r.ghsvc})
	if err != nil {
		t.Fatal(err)
	}
	secretH, err := apprelay.NewHandler(apprelay.HandlerDeps{Service: relaySvc, Log: r.log, IDs: rand.Text})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secretH.Subscribe(r.srv.Conn()); err != nil {
		t.Fatal(err)
	}
	poolH, err := apprelay.NewPoolHandler(apprelay.PoolHandlerDeps{Service: r.svc, Log: r.log, IDs: rand.Text})
	if err != nil {
		t.Fatal(err)
	}
	psub, err := poolH.Subscribe(r.srv.Conn())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = psub.Unsubscribe(); poolH.Close() })
	if err := r.srv.Conn().Flush(); err != nil {
		t.Fatal(err)
	}
	return r
}

// pool publishes c on subject's node lane as that node's agent does, and
// waits for the api's reply.
func (r *poolRig) pool(t *testing.T, nc *nats.Conn, node string, c proto.RunnerPoolCall) proto.RunnerPoolReply {
	t.Helper()
	c.Version = proto.RunnerPoolOpVersion
	reply := proto.AppSecretReplyPrefix(node) + rand.Text()
	sub, err := nc.SubscribeSync(reply)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sub.Unsubscribe() }()
	b, _ := json.Marshal(c)
	if err := nc.PublishRequest(proto.RunnerPoolCallSubject(node), reply, b); err != nil {
		t.Fatal(err)
	}
	m, err := sub.NextMsg(10 * time.Second)
	if err != nil {
		t.Fatalf("no reply: %v", err)
	}
	var rep proto.RunnerPoolReply
	if err := json.Unmarshal(m.Data, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.CorrelationID == "" || (rep.Code != proto.RunnerPoolOK && rep.Code != proto.RunnerPoolAccepted && rep.Message == "") {
		t.Errorf("reply %+v has no correlation ID or no sentence", rep)
	}
	return rep
}

// token is github.token from node's agent for app.
func (r *poolRig) token(t *testing.T, nc *nats.Conn, node, app string) proto.AppSecretReply {
	t.Helper()
	reply := proto.AppSecretReplyPrefix(node) + rand.Text()
	sub, err := nc.SubscribeSync(reply)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sub.Unsubscribe() }()
	b, _ := json.Marshal(proto.AppSecretCall{AppID: app, Op: proto.AppGitHubTokenOp})
	if err := nc.PublishRequest(proto.AppSecretCallSubject(node), reply, b); err != nil {
		t.Fatal(err)
	}
	m, err := sub.NextMsg(10 * time.Second)
	if err != nil {
		t.Fatalf("no reply: %v", err)
	}
	var rep proto.AppSecretReply
	if err := json.Unmarshal(m.Data, &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

// owner submits kind as a person holding role, as POST /api/jobs does, and
// waits for it to end.
func (r *poolRig) owner(t *testing.T, role, kind string, spec any) (*jobs.Job, error) {
	t.Helper()
	raw, _ := json.Marshal(spec)
	j, err := r.runner.SubmitOperatorSpec(r.ctx, kind, raw, authz.Person(authz.Subject{Sub: "s-" + role, Roles: []string{role}}))
	r.runner.Wait()
	if err != nil {
		return nil, err
	}
	return r.jobStore.GetJob(r.ctx, j.ID)
}

func (r *poolRig) apply(t *testing.T, b tileschema.Bundle) {
	t.Helper()
	tileschema.SortTiles(b.Tiles)
	raw, _ := json.MarshalIndent(b, "", "  ")
	d := t.TempDir()
	bp := filepath.Join(d, "in.json")
	if err := os.WriteFile(bp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bp+".sig", []byte("sig"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.cat.Apply(bp, bp+".sig"); err != nil {
		t.Fatalf("Apply v%d: %v", b.Version, err)
	}
}

// auditRows is every job audit row of a job targeting app, as "<outcome>
// <kind>": the refused and started rows carry the app as their target, and
// an outcome row the started row's job (its Ref).
func (r *poolRig) auditRows(t *testing.T, app string) []string {
	t.Helper()
	rows, err := r.audit.Query(r.ctx, audit.Filter{All: true}, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	kindOf := map[string]string{}
	var out []string
	for _, row := range rows {
		if row.TargetKind == "app" && row.TargetID == app {
			out = append(out, row.Outcome+" "+row.Action)
			if row.Ref != "" {
				kindOf[row.Ref] = row.Action
			}
		}
	}
	for _, row := range rows {
		if k, ok := kindOf[row.Ref]; ok && row.TargetKind == "" && (row.Outcome == "succeeded" || row.Outcome == "failed") {
			out = append(out, row.Outcome+" "+k)
		}
	}
	slices.Sort(out)
	return out
}

// TC-1228-29: the pool operations end to end. Documented in
// docs/testing-app-relay.md.
func TestAppRelay_PoolOps(t *testing.T) {
	r := newPoolRig(t)
	k, keyPEM := fnKey(t)
	r.gh.set(func(f *fnGitHub) { f.keys = []*rsa.PublicKey{&k.PublicKey} })
	if _, err := r.ghsvc.Bind(r.ctx, "alice", poolAppA, ghapp.BindRequest{ClientID: fnClientID, InstallationID: fnInstall,
		Scope: ghapp.ScopeRepository, RepositoryIDs: []int64{11}, ScaleSetName: "rp", PrivateKey: secret.New(keyPEM),
		AcknowledgeResidualPrivilege: true}); err != nil {
		t.Fatalf("bind A: %v", err)
	}
	capOf := func(nc *nats.Conn, node, app string) proto.RunnerPoolReply {
		return r.pool(t, nc, node, proto.RunnerPoolCall{AppID: app, Op: proto.RunnerPoolCapacityOp})
	}

	// Owner jobs: an Operator is refused; an Administrator creates the pool.
	if _, err := r.owner(t, "operator", runnerpools.SetMembersKind, map[string]any{"appId": poolAppA, "arch": "arm64", "nodeIds": []string{poolBoard}}); err == nil {
		t.Error("an Operator's set_members was accepted")
	}
	if got := capOf(r.ncN, fnNodeN, poolAppA); got.Code != proto.RunnerPoolUnbound {
		t.Errorf("capacity before any pool: %s, want unbound", got.Code)
	}
	for _, c := range []struct {
		kind string
		spec any
	}{
		{runnerpools.SetMembersKind, map[string]any{"appId": poolAppA, "arch": "arm64", "nodeIds": []string{poolBoard}}},
		{runnerpools.SetLimitKind, map[string]any{"appId": poolAppA, "maxRunning": 2}},
	} {
		j, err := r.owner(t, "admin", c.kind, c.spec)
		if err != nil || j.Status != jobs.StatusSucceeded {
			t.Fatalf("%s: %+v, %v", c.kind, j, err)
		}
	}
	got := capOf(r.ncN, fnNodeN, poolAppA)
	if got.Code != proto.RunnerPoolOK || got.Capacity == nil || got.Capacity.Limit != 2 || got.Capacity.Eligible != 1 {
		t.Fatalf("capacity after the owner jobs: %+v", got)
	}
	if j, err := r.owner(t, "admin", runnerpools.SetLimitKind, map[string]any{"appId": poolAppA, "maxRunning": 3}); err != nil || j.Status != jobs.StatusSucceeded {
		t.Fatalf("set_limit 3: %+v, %v", j, err)
	}
	got = capOf(r.ncN, fnNodeN, poolAppA)
	if got.Capacity == nil || got.Capacity.Limit != 3 {
		t.Errorf("the owner's limit change did not reach Capacity: %+v", got)
	}
	gen := got.Generation

	t.Run("node B cannot publish on A's subject, and B's call naming A is refused", func(t *testing.T) {
		b, _ := json.Marshal(proto.RunnerPoolCall{Version: 1, AppID: poolAppA, Op: proto.RunnerPoolCapacityOp})
		if err := r.ncM.PublishRequest(proto.RunnerPoolCallSubject(fnNodeN), proto.AppSecretReplyPrefix(fnNodeM)+"x", b); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-r.permErrs[fnNodeM]:
			if !strings.Contains(strings.ToLower(err.Error()), "permission") {
				t.Errorf("the broker error is %v, want a permissions violation", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("the broker let node M publish on node N's pool subject")
		}
		if got := capOf(r.ncM, fnNodeM, poolAppA); got.Code != proto.RunnerPoolForbidden {
			t.Errorf("M naming A: %s, want forbidden", got.Code)
		}
	})
	t.Run("a custom app is refused", func(t *testing.T) {
		if got := capOf(r.ncN, fnNodeN, poolAppC); got.Code != proto.RunnerPoolUnbound && got.Code != proto.RunnerPoolForbidden {
			t.Errorf("custom app: %s, want refused", got.Code)
		}
		if _, err := r.owner(t, "admin", runnerpools.SetMembersKind, map[string]any{"appId": poolAppC, "arch": "arm64", "nodeIds": []string{}}); err != nil {
			t.Fatal(err)
		}
		if got := capOf(r.ncN, fnNodeN, poolAppC); got.Code != proto.RunnerPoolUnbound {
			t.Errorf("custom app after a refused set_members: %s, want still unbound", got.Code)
		}
	})
	t.Run("Start submits one job whose ID is the reply's jobId", func(t *testing.T) {
		res := r.pool(t, r.ncN, fnNodeN, proto.RunnerPoolCall{AppID: poolAppA, Op: proto.RunnerPoolReserveOp, PoolID: got.Capacity.PoolID, Generation: gen, TargetKey: "repo:11"})
		if res.Code != proto.RunnerPoolOK || res.Reservation == nil || res.Seq == 0 {
			t.Fatalf("reserve: %+v", res)
		}
		st := r.pool(t, r.ncN, fnNodeN, proto.RunnerPoolCall{AppID: poolAppA, Op: proto.RunnerPoolStartOp, PoolID: got.Capacity.PoolID, Generation: gen, AttemptID: res.Reservation.AttemptID})
		if st.Code != proto.RunnerPoolAccepted || st.JobID == "" {
			t.Fatalf("start: %+v", st)
		}
		r.runner.Wait()
		starts, err := r.jobStore.ListJobsByKind(r.ctx, runnerpools.StartKind, 10)
		if err != nil || len(starts) != 1 || starts[0].ID != st.JobID || starts[0].Status != jobs.StatusSucceeded {
			t.Errorf("start jobs %+v, %v; want one, %s, succeeded", starts, err, st.JobID)
		}
		again := r.pool(t, r.ncN, fnNodeN, proto.RunnerPoolCall{AppID: poolAppA, Op: proto.RunnerPoolStartOp, PoolID: got.Capacity.PoolID, Generation: gen, AttemptID: res.Reservation.AttemptID})
		if again.Code != proto.RunnerPoolStarting {
			t.Errorf("a second start: %s, want starting", again.Code)
		}
	})
	t.Run("a newer catalog: capacity stays ok and github.token still mints", func(t *testing.T) {
		r.apply(t, poolCatalog(6, poolBundleTile("v6", true)))
		if got := capOf(r.ncN, fnNodeN, poolAppA); got.Code != proto.RunnerPoolOK {
			t.Errorf("capacity after v6: %s", got.Code)
		}
		if tok := r.token(t, r.ncN, fnNodeN, poolAppA); tok.Code != proto.AppSecretOK || !strings.Contains(tok.Value, fnToken) {
			t.Errorf("github.token after v6: %s %s", tok.Code, tok.Message)
		}
	})
	t.Run("an upgrade to a version without the block: capacity forbidden, reservations still answer", func(t *testing.T) {
		plain := poolBundleTile("v7", false)
		r.apply(t, poolCatalog(7, plain))
		a, _ := r.appStore.Get(r.ctx, poolAppA)
		if err := r.appStore.UpgradeCompose(r.ctx, poolAppA, a.ComposeSHA256, apps.ComposeUpgrade{ComposeYAML: plain.Compose, CatalogVersion: 7}, time.Now()); err != nil {
			t.Fatal(err)
		}
		if got := capOf(r.ncN, fnNodeN, poolAppA); got.Code != proto.RunnerPoolForbidden {
			t.Errorf("capacity after the upgrade: %s, want forbidden", got.Code)
		}
		if got := r.pool(t, r.ncN, fnNodeN, proto.RunnerPoolCall{AppID: poolAppA, Op: proto.RunnerPoolReservationsOp, PoolID: got.Capacity.PoolID}); got.Code != proto.RunnerPoolOK {
			t.Errorf("reservations after the upgrade: %s, want ok", got.Code)
		}
		if tok := r.token(t, r.ncN, fnNodeN, poolAppA); tok.Code != proto.AppSecretForbidden {
			t.Errorf("github.token after the upgrade: %s, want forbidden", tok.Code)
		}
	})
	t.Run("audit rows for the owner jobs", func(t *testing.T) {
		rows := r.auditRows(t, poolAppA)
		for _, want := range []string{
			"refused " + runnerpools.SetMembersKind, "started " + runnerpools.SetMembersKind, "succeeded " + runnerpools.SetMembersKind,
			"started " + runnerpools.SetLimitKind, "succeeded " + runnerpools.SetLimitKind,
		} {
			if !slices.Contains(rows, want) {
				t.Errorf("no %q audit row for app A; rows %v", want, rows)
			}
		}
	})
}

// TC-1228-18 (the audit half): runner_pool.start is refused to an
// Administrator; an Operator's set_network is refused with a refused record;
// an Administrator's passes, with started and outcome records whose target
// is the app.
func TestAppRelay_PoolKindsAudit_TC1228_18(t *testing.T) {
	r := newPoolRig(t)
	if _, err := r.owner(t, "admin", runnerpools.StartKind, map[string]string{"appId": poolAppA, "poolId": "p", "attemptId": ulid.Make().String()}); !errors.Is(err, jobs.ErrSystemKind) {
		t.Errorf("TC-1228-18 an Administrator's runner_pool.start: %v, want ErrSystemKind", err)
	}
	if j, err := r.owner(t, "admin", runnerpools.SetMembersKind, map[string]any{"appId": poolAppA, "arch": "arm64", "nodeIds": []string{}}); err != nil || j.Status != jobs.StatusSucceeded {
		t.Fatalf("set_members: %+v, %v", j, err)
	}
	net := map[string]any{"appId": poolAppA, "reach": runnerpools.DefaultReach(), "acknowledgeHomeNetworkWarnings": false}
	if _, err := r.owner(t, "operator", runnerpools.SetNetworkKind, net); err == nil {
		t.Error("TC-1228-18 an Operator's set_network was accepted")
	}
	if j, err := r.owner(t, "admin", runnerpools.SetNetworkKind, net); err != nil || j.Status != jobs.StatusSucceeded {
		t.Errorf("TC-1228-18 an Administrator's set_network: %+v, %v", j, err)
	}
	rows := r.auditRows(t, poolAppA)
	for _, want := range []string{"refused " + runnerpools.SetNetworkKind, "started " + runnerpools.SetNetworkKind, "succeeded " + runnerpools.SetNetworkKind} {
		if !slices.Contains(rows, want) {
			t.Errorf("TC-1228-18 no %q row targeting the app; rows %v", want, rows)
		}
	}
}

// TC-1228-31 (RPT-12 S14): through the owner jobs alone, an Administrator
// sets one member of the pool's architecture and limit 1; the owner's read
// shows exactly that, and Capacity over the relay reports limit 1.
func TestAppRelay_PoolMembershipAndLimit_TC1228_31(t *testing.T) {
	r := newPoolRig(t)
	for _, c := range []struct {
		kind string
		spec any
	}{
		{runnerpools.SetMembersKind, map[string]any{"appId": poolAppA, "arch": "arm64", "nodeIds": []string{poolBoard}}},
		{runnerpools.SetLimitKind, map[string]any{"appId": poolAppA, "maxRunning": 1}},
	} {
		if j, err := r.owner(t, "admin", c.kind, c.spec); err != nil || j.Status != jobs.StatusSucceeded {
			t.Fatalf("TC-1228-31 %s: %+v, %v", c.kind, j, err)
		}
	}
	v, err := r.svc.View(r.ctx, poolAppA)
	if err != nil {
		t.Fatal(err)
	}
	if v.Arch != "arm64" || v.MaxRunning != 1 || len(v.Members) != 1 || v.Members[0].NodeID != poolBoard || !v.Grant.Granted {
		raw, _ := json.Marshal(v)
		t.Errorf("TC-1228-31 the view: %s", raw)
	}
	if got := r.pool(t, r.ncN, fnNodeN, proto.RunnerPoolCall{AppID: poolAppA, Op: proto.RunnerPoolCapacityOp}); got.Capacity == nil || got.Capacity.Limit != 1 {
		t.Errorf("TC-1228-31 capacity: %+v", got)
	}
}

// spyCalls counts the calls that reach the relay's secrets and index, the
// ledger and the starter, by name.
type spyCalls struct {
	mu sync.Mutex
	n  map[string]int
}

func (s *spyCalls) note(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n == nil {
		s.n = map[string]int{}
	}
	s.n[name]++
}

func (s *spyCalls) snapshot() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	for k, v := range s.n {
		out[k] = v
	}
	return out
}

type spySecrets struct {
	apprelay.RuntimeSecrets
	c *spyCalls
}

func (s spySecrets) Read(ctx context.Context, a secrets.Actor, r secrets.Ref) (secrets.Secret, error) {
	s.c.note("secrets.Read")
	return s.RuntimeSecrets.Read(ctx, a, r)
}
func (s spySecrets) Create(ctx context.Context, a secrets.Actor, r secrets.Ref, v secret.Value) (int, error) {
	s.c.note("secrets.Create")
	return s.RuntimeSecrets.Create(ctx, a, r, v)
}
func (s spySecrets) Replace(ctx context.Context, a secrets.Actor, r secrets.Ref, v secret.Value) (int, error) {
	s.c.note("secrets.Replace")
	return s.RuntimeSecrets.Replace(ctx, a, r, v)
}
func (s spySecrets) Delete(ctx context.Context, a secrets.Actor, r secrets.Ref) error {
	s.c.note("secrets.Delete")
	return s.RuntimeSecrets.Delete(ctx, a, r)
}
func (s spySecrets) CreateKey(ctx context.Context, a secrets.Actor, r secrets.Ref) error {
	s.c.note("secrets.CreateKey")
	return s.RuntimeSecrets.CreateKey(ctx, a, r)
}
func (s spySecrets) Encrypt(ctx context.Context, a secrets.Actor, r secrets.Ref, v secret.Value) (secret.Value, error) {
	s.c.note("secrets.Encrypt")
	return s.RuntimeSecrets.Encrypt(ctx, a, r, v)
}
func (s spySecrets) Decrypt(ctx context.Context, a secrets.Actor, r secrets.Ref, v secret.Value) (secret.Value, error) {
	s.c.note("secrets.Decrypt")
	return s.RuntimeSecrets.Decrypt(ctx, a, r, v)
}
func (s spySecrets) DestroyKey(ctx context.Context, a secrets.Actor, r secrets.Ref) error {
	s.c.note("secrets.DestroyKey")
	return s.RuntimeSecrets.DestroyKey(ctx, a, r)
}

type spyIndex struct {
	apprelay.RuntimeIndex
	c *spyCalls
}

func (s spyIndex) RecordRuntimeSecret(ctx context.Context, app, name string) error {
	s.c.note("index.RecordRuntimeSecret")
	return s.RuntimeIndex.RecordRuntimeSecret(ctx, app, name)
}
func (s spyIndex) ForgetRuntimeSecret(ctx context.Context, app, name string) error {
	s.c.note("index.ForgetRuntimeSecret")
	return s.RuntimeIndex.ForgetRuntimeSecret(ctx, app, name)
}
func (s spyIndex) RecordTransitKey(ctx context.Context, app, name string) error {
	s.c.note("index.RecordTransitKey")
	return s.RuntimeIndex.RecordTransitKey(ctx, app, name)
}
func (s spyIndex) ForgetTransitKey(ctx context.Context, app, name string) error {
	s.c.note("index.ForgetTransitKey")
	return s.RuntimeIndex.ForgetTransitKey(ctx, app, name)
}
func (s spyIndex) HasTransitKey(ctx context.Context, app, name string) (bool, error) {
	s.c.note("index.HasTransitKey")
	return s.RuntimeIndex.HasTransitKey(ctx, app, name)
}

type spyLedger struct {
	l *memLedger
	c *spyCalls
}

func (s spyLedger) Eligible(ctx context.Context, pool string, candidates []string) (int, []runnerpools.Exclusion, error) {
	s.c.note("ledger.Eligible")
	return s.l.Eligible(ctx, pool, candidates)
}
func (s spyLedger) Reserve(ctx context.Context, r runnerpools.ReserveRequest) (proto.RunnerPoolReservation, uint64, error) {
	s.c.note("ledger.Reserve")
	return s.l.Reserve(ctx, r)
}
func (s spyLedger) StartRecord(ctx context.Context, id string) (runnerpools.StartRecord, error) {
	s.c.note("ledger.StartRecord")
	return s.l.StartRecord(ctx, id)
}
func (s spyLedger) BeginStart(ctx context.Context, pool, id, job string) (uint64, error) {
	s.c.note("ledger.BeginStart")
	return s.l.BeginStart(ctx, pool, id, job)
}
func (s spyLedger) Admitted(context.Context, string, string, string) error {
	s.c.note("ledger.Admitted")
	return nil
}
func (s spyLedger) FinishStart(ctx context.Context, id string, res *runnerstart.Result, ref *runnerstart.Refusal) error {
	s.c.note("ledger.FinishStart")
	return s.l.FinishStart(ctx, id, res, ref)
}
func (s spyLedger) FinishStartByJob(ctx context.Context, job, code string) error {
	s.c.note("ledger.FinishStartByJob")
	return s.l.FinishStartByJob(ctx, job, code)
}
func (s spyLedger) Starting(ctx context.Context) ([]runnerpools.StartRecord, error) {
	s.c.note("ledger.Starting")
	return s.l.Starting(ctx)
}
func (s spyLedger) Release(ctx context.Context, pool, id string) (uint64, error) {
	s.c.note("ledger.Release")
	return s.l.Release(ctx, pool, id)
}
func (s spyLedger) Retire(ctx context.Context, pool, id string) (uint64, error) {
	s.c.note("ledger.Retire")
	return s.l.Retire(ctx, pool, id)
}
func (s spyLedger) List(ctx context.Context, pool string, after uint64) (uint64, []proto.RunnerPoolReservation, error) {
	s.c.note("ledger.List")
	return s.l.List(ctx, pool, after)
}

// spyCleaner is the rig's Cleaner: release and retire through the spied
// in-memory ledger, with nothing kept to resubmit.
type spyCleaner struct{ l spyLedger }

func (s spyCleaner) Release(ctx context.Context, pool, id string) (uint64, error) {
	return s.l.Release(ctx, pool, id)
}
func (s spyCleaner) Retire(ctx context.Context, pool, id string) (uint64, error) {
	return s.l.Retire(ctx, pool, id)
}
func (s spyCleaner) ResubmitKept(context.Context, string) error {
	s.l.c.note("cleanup.ResubmitKept")
	return nil
}

type spyStarter struct {
	s okStarter
	c *spyCalls
}

func (s spyStarter) Admit(ctx context.Context, node string, cmd proto.RunnerWorkerAdmitCmd) (proto.RunnerWorkerAdmitAck, error) {
	s.c.note("starter.Admit")
	return s.s.Admit(ctx, node, cmd)
}

func (s spyStarter) Start(ctx context.Context, req runnerstart.Request) (runnerstart.Result, error) {
	s.c.note("starter.Start")
	return s.s.Start(ctx, req)
}

// secretCall is c from node's agent, on the secret relay's subject.
func (r *poolRig) secretCall(t *testing.T, nc *nats.Conn, node string, c proto.AppSecretCall) proto.AppSecretReply {
	t.Helper()
	reply := proto.AppSecretReplyPrefix(node) + rand.Text()
	sub, err := nc.SubscribeSync(reply)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sub.Unsubscribe() }()
	b, _ := json.Marshal(c)
	if err := nc.PublishRequest(proto.AppSecretCallSubject(node), reply, b); err != nil {
		t.Fatal(err)
	}
	m, err := sub.NextMsg(10 * time.Second)
	if err != nil {
		t.Fatalf("no reply: %v", err)
	}
	var rep proto.AppSecretReply
	if err := json.Unmarshal(m.Data, &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

// TC-1228-54 (geekdojo/geekdojo-brain#1228, fix thread): once a granted
// coordinator with a pool is deleted through the real delete saga, every
// call its node's leftover relay socket can make naming it is refused
// forbidden: the 8 secret and key ops, github.token and the 6 pool ops. No
// call reaches the secrets, the index, the ledger, the starter or GitHub.
func TestAppRelay_TC1228_54_DeletedAppIsRefusedEverything(t *testing.T) {
	r := newPoolRig(t)
	for _, c := range []struct {
		kind string
		spec any
	}{
		{runnerpools.SetMembersKind, map[string]any{"appId": poolAppA, "arch": "arm64", "nodeIds": []string{poolBoard}}},
		{runnerpools.SetLimitKind, map[string]any{"appId": poolAppA, "maxRunning": 1}},
	} {
		if j, err := r.owner(t, "admin", c.kind, c.spec); err != nil || j.Status != jobs.StatusSucceeded {
			t.Fatalf("%s: %+v, %v", c.kind, j, err)
		}
	}
	capReply := r.pool(t, r.ncN, fnNodeN, proto.RunnerPoolCall{AppID: poolAppA, Op: proto.RunnerPoolCapacityOp})
	if capReply.Code != proto.RunnerPoolOK || capReply.Capacity == nil {
		t.Fatalf("capacity before the delete: %+v", capReply)
	}
	poolID, gen := capReply.Capacity.PoolID, capReply.Generation

	// N's agent, for the delete saga; it records the relay commands.
	var mu sync.Mutex
	var relayCmds []proto.AppRelayCmd
	for subj, ack := range map[string]any{
		proto.AppStopSubject(fnNodeN):  proto.AppStopAck{OK: true, Status: proto.AppStatusStopped},
		proto.AppLeafSubject(fnNodeN):  proto.AppLeafAck{OK: true},
		proto.AppRelaySubject(fnNodeN): proto.AppRelayAck{OK: true},
	} {
		b, _ := json.Marshal(ack)
		if _, err := r.ncN.Subscribe(subj, func(m *nats.Msg) {
			if subj == proto.AppRelaySubject(fnNodeN) {
				var cmd proto.AppRelayCmd
				_ = json.Unmarshal(m.Data, &cmd)
				mu.Lock()
				relayCmds = append(relayCmds, cmd)
				mu.Unlock()
			}
			_ = m.Respond(b)
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.ncN.Flush(); err != nil {
		t.Fatal(err)
	}
	jst, err := jobs.OpenStore(r.ctx, filepath.Join(t.TempDir(), "delete-jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = jst.Close() })
	w, err := apps.DeleteWorkflow(r.appStore, r.inv, r.srv.Conn(), nil, apps.DeleteSecretsDeps{Secrets: noRuntimeSecrets{}, Store: readyStore{}, Log: r.log},
		r.identity, testSSOClients(t, r.appStore))
	if err != nil {
		t.Fatal(err)
	}
	runner := jobs.NewRunner(jst, r.srv.Conn())
	runner.Register(w)
	j, err := runner.Submit(r.ctx, "app.delete", apps.DeleteSpec{AppID: poolAppA}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	runner.Wait()
	if got, _ := jst.GetJob(r.ctx, j.ID); got == nil || got.Status != jobs.StatusSucceeded {
		t.Fatalf("app.delete = %+v; want succeeded", got)
	}
	mu.Lock()
	if len(relayCmds) != 1 || relayCmds[0].Op != proto.AppRelayRemove || relayCmds[0].AppID != poolAppA {
		t.Errorf("TC-1228-54 relay commands %+v, want one remove for A", relayCmds)
	}
	mu.Unlock()

	before := r.spy.snapshot()
	r.gh.mu.Lock()
	ghBefore := len(r.gh.calls)
	r.gh.mu.Unlock()
	for _, c := range []proto.AppSecretCall{
		{Op: proto.AppSecretRead, Name: "k"}, {Op: proto.AppSecretCreate, Name: "k", Value: "v"},
		{Op: proto.AppSecretReplace, Name: "k", Value: "v"}, {Op: proto.AppSecretDelete, Name: "k"},
		{Op: proto.AppKeyCreate, Name: "w"}, {Op: proto.AppKeyEncrypt, Name: "w", Value: "dg=="},
		{Op: proto.AppKeyDecrypt, Name: "w", Value: "vault:v1:dg=="}, {Op: proto.AppKeyDestroy, Name: "w"},
		{Op: proto.AppGitHubTokenOp},
	} {
		c.AppID = poolAppA
		if rep := r.secretCall(t, r.ncN, fnNodeN, c); rep.Code != proto.AppSecretForbidden {
			t.Errorf("TC-1228-54 %s after the delete: %s, want forbidden", c.Op, rep.Code)
		}
	}
	attempt := ulid.Make().String()
	for _, c := range []proto.RunnerPoolCall{
		{Op: proto.RunnerPoolCapacityOp},
		{Op: proto.RunnerPoolReserveOp, PoolID: poolID, Generation: gen, TargetKey: "repo:11"},
		{Op: proto.RunnerPoolStartOp, PoolID: poolID, Generation: gen, AttemptID: attempt},
		{Op: proto.RunnerPoolReleaseOp, PoolID: poolID, AttemptID: attempt},
		{Op: proto.RunnerPoolRetireOp, PoolID: poolID, AttemptID: attempt},
		{Op: proto.RunnerPoolReservationsOp, PoolID: poolID},
	} {
		c.AppID = poolAppA
		if rep := r.pool(t, r.ncN, fnNodeN, c); rep.Code != proto.RunnerPoolForbidden {
			t.Errorf("TC-1228-54 %s after the delete: %s, want forbidden", c.Op, rep.Code)
		}
	}
	if after := r.spy.snapshot(); !maps.Equal(before, after) {
		t.Errorf("TC-1228-54 calls reached a store or fake after the delete: %v -> %v", before, after)
	}
	r.gh.mu.Lock()
	if n := len(r.gh.calls) - ghBefore; n != 0 {
		t.Errorf("TC-1228-54 %d GitHub calls after the delete", n)
	}
	r.gh.mu.Unlock()
}
