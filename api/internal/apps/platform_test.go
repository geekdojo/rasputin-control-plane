package apps

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/proto/tlstest"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
	"github.com/nats-io/nats.go"
)

// The api half of geekdojo/geekdojo-brain#1026: the platform values an app
// with an sso block is deployed with, the floor they are sent under, the
// store columns that carry the block and the CA, and the reconcile that
// redeploys on a changed CA.

const testIssuer = "https://signin.c1.internal/realms/rasputin"

// testPlatformWith is a PlatformValues over issuer, an AppHost giving the
// tailnet name in cluster c1, and a fresh CA, which it also returns.
func testPlatformWith(t *testing.T, issuer string) (*PlatformValues, []byte) {
	t.Helper()
	pem := tlstest.NewCA(t, "cp").PEM
	p, err := NewPlatformValues(PlatformDeps{
		Issuer:  issuer,
		AppHost: func(name string) string { return name + ".c1.internal" },
		CAPEM:   pem,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p, pem
}

// testPlatform is the platform source the push-family tests wire.
func testPlatform(t *testing.T) *PlatformValues {
	t.Helper()
	p, _ := testPlatformWith(t, testIssuer)
	return p
}

// testSSO is a minimal sign-in block.
func testSSO() *tileschema.SSO {
	return &tileschema.SSO{Delivery: "env", Client: "confidential", URLs: "single", RedirectPaths: []string{"/oidc/callback"}, AccountKey: "sub"}
}

func platformFloor(t *testing.T) string {
	t.Helper()
	v, ok := proto.VerbMinAgentVersion(proto.AppDeployPlatformVerb)
	if !ok {
		t.Fatal("docker.deploy_platform has no floor")
	}
	return v
}

// fakeSubmitter records Submit calls, failing them when err is set.
type fakeSubmitter struct {
	mu    sync.Mutex
	err   error
	calls []submitCall
}

type submitCall struct {
	kind      string
	spec      any
	createdBy string
}

func (f *fakeSubmitter) Submit(_ context.Context, kind string, spec any, createdBy string) (*jobs.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, submitCall{kind, spec, createdBy})
	if f.err != nil {
		return nil, f.err
	}
	return &jobs.Job{ID: "job-" + kind}, nil
}

// TC-1026-14: an app without sign-in has no platform values.
func TestPlatformValues_NoSSO(t *testing.T) {
	env, err := testPlatform(t).For(&App{ID: testAppID, Name: "plain"})
	if env != nil || err != nil {
		t.Fatalf("For = %v, %v; want nil, nil", env, err)
	}
}

// TC-1026-15: the seven values, exactly, with the tailnet name even when the
// app is exposed on the LAN.
func TestPlatformValues_ExactValues(t *testing.T) {
	p, pem := testPlatformWith(t, testIssuer)
	env, err := p.For(&App{ID: testAppID, Name: "vault", SSO: testSSO(), ExposeLAN: true})
	if err != nil {
		t.Fatal(err)
	}
	want := proto.AppPlatformEnv{
		tileschema.PlatformIssuerKey:       testIssuer,
		tileschema.PlatformDiscoveryURLKey: testIssuer + "/.well-known/openid-configuration",
		tileschema.PlatformClientIDKey:     "app-" + testAppID,
		tileschema.PlatformAppURLKey:       "https://vault.c1.internal",
		tileschema.PlatformSSOEnabledKey:   "true",
		tileschema.PlatformLocalLoginKey:   "false",
		tileschema.PlatformCAPEMKey:        string(pem),
	}
	if !reflect.DeepEqual(env, want) {
		t.Fatalf("For = %v\nwant %v", env, want)
	}
	if p.CAFingerprint() != proto.TrustFingerprint(pem) {
		t.Error("CAFingerprint is not the CA's fingerprint")
	}
}

// TC-1026-16: the refusals: doors off, a bad issuer from wiring, and the
// constructor's two.
func TestPlatformValues_Refusals(t *testing.T) {
	app := &App{ID: testAppID, Name: "vault", SSO: testSSO()}
	off, _ := testPlatformWith(t, "")
	if _, err := off.For(app); err == nil || err.Error() != "This app signs people in with their Rasputin account, but this cluster has no sign-in address because no cluster id is set, so it was not deployed." {
		t.Errorf("doors off: %v", err)
	}
	bad, _ := testPlatformWith(t, "http://signin.c1.internal/realms/rasputin")
	if _, err := bad.For(app); err == nil || !strings.Contains(err.Error(), tileschema.PlatformIssuerKey) || !strings.HasSuffix(err.Error(), ".") {
		t.Errorf("http issuer: %v; want the validator's sentence naming the issuer key", err)
	}
	pem := tlstest.NewCA(t, "cp").PEM
	if p, err := NewPlatformValues(PlatformDeps{Issuer: testIssuer, CAPEM: pem}); err == nil || p != nil {
		t.Error("a nil AppHost was accepted")
	}
	if p, err := NewPlatformValues(PlatformDeps{Issuer: testIssuer, AppHost: func(string) string { return "x" }}); err == nil || p != nil {
		t.Error("an empty CA was accepted")
	}
}

// seedSSOApp puts a sign-in app named vault on node n, whose agent reports
// version, with compose.
func seedSSOApp(t *testing.T, version, compose string) (*Store, *inventory.Store) {
	t.Helper()
	store, inv := newStore(t), newInventory(t)
	now := time.Now().UTC()
	if err := inv.Insert(context.Background(), &proto.Node{
		ID: "n", Role: proto.RoleCompute, Hostname: "n.test", FirstSeen: now, LastSeen: now, AgentVersion: version,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(context.Background(), &App{
		ID: testAppID, Name: "vault", ComposeYAML: compose, TargetNode: "n", SSO: testSSO(),
		LastStatus: proto.AppStatusRunning, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	return store, inv
}

var allDeploySubjects = []string{proto.AppDeploySubject("n"), proto.AppDeploySecretsSubject("n"), proto.AppDeployPlatformSubject("n"), proto.AllAppsFilter}

// TC-1026-17: a sign-in app is refused before DEPLOYING on a node below the
// floor, or one that reports no version or an unreadable one.
func TestPushStep_SignInAppRefusedBelowTheFloor(t *testing.T) {
	floor := platformFloor(t)
	for _, tc := range []struct{ version, reported string }{
		{"2026.12.0", "runs agent v2026.12.0"},
		{"", "has not reported its agent version"},
		{"garbage", "runs agent vgarbage"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			nc := startNATS(t)
			store, inv := seedSSOApp(t, tc.version, "services: {}\n")
			seen := busCapture(t, nc, allDeploySubjects...)
			_, err := deployPush(store, inv, nc, testSource(t), AppIdentity{}, testPlatform(t))(newStepCtxNATS(`{"appId":"`+testAppID+`"}`, nc))
			want := "node n " + tc.reported + ", and an app that signs people in with their Rasputin account needs agent v" + floor + ` or later, so "vault" was not sent to it. Update the node.`
			if err == nil || err.Error() != want {
				t.Fatalf("err = %v\nwant %s", err, want)
			}
			if msgs := seen(); len(msgs) != 0 {
				t.Errorf("published %d message(s), first on %s", len(msgs), msgs[0].subject)
			}
			if got, _ := store.Get(context.Background(), testAppID); got.LastStatus != proto.AppStatusRunning {
				t.Errorf("status = %s, want it left as it was", got.LastStatus)
			}
		})
	}
}

// TC-1026-18: at the floor, a sign-in app with secrets goes out on the
// platform verb with both maps, and its CA fingerprint is recorded.
func TestPushStep_SignInAppAtTheFloor(t *testing.T) {
	nc := startNATS(t)
	store, inv := seedSSOApp(t, platformFloor(t), secretComposeV1)
	p, pem := testPlatformWith(t, testIssuer)
	seen := busCapture(t, nc, proto.AppDeploySubject("n"), proto.AppDeploySecretsSubject("n"), proto.AppDeployPlatformSubject("n"))
	if _, err := deployPush(store, inv, nc, testSource(t), AppIdentity{}, p)(newStepCtxNATS(`{"appId":"`+testAppID+`"}`, nc)); err != nil {
		t.Fatalf("deployPush: %v", err)
	}
	msgs := seen()
	if len(msgs) != 1 || msgs[0].subject != proto.AppDeployPlatformSubject("n") {
		t.Fatalf("messages %v; want exactly one, on %s", msgs, proto.AppDeployPlatformSubject("n"))
	}
	var cmd proto.AppDeployCmd
	if err := json.Unmarshal(msgs[0].data, &cmd); err != nil {
		t.Fatal(err)
	}
	if cmd.SecretEnv["RASPUTIN_SECRET_DB_PASSWORD"] == "" {
		t.Error("the command carries no secret value")
	}
	want, _ := p.For(&App{ID: testAppID, Name: "vault", SSO: testSSO()})
	if !reflect.DeepEqual(cmd.PlatformEnv, want) || len(cmd.PlatformEnv) != 7 {
		t.Errorf("platformEnv = %v, want the seven values", cmd.PlatformEnv)
	}
	if got, _ := store.Get(context.Background(), testAppID); got.PlatformCAFingerprint != proto.TrustFingerprint(pem) {
		t.Errorf("recorded fingerprint %q, want the CA's", got.PlatformCAFingerprint)
	}
}

// preChangeDeployCmd is AppDeployCmd as it was before PlatformEnv existed.
type preChangeDeployCmd struct {
	AppID             string            `json:"appId"`
	Name              string            `json:"name"`
	ComposeYAML       string            `json:"composeYaml"`
	WorkBudgetSeconds int               `json:"workBudgetSeconds,omitempty"`
	SecretEnv         map[string]string `json:"secretEnv,omitempty"`
	Relay             bool              `json:"relay,omitempty"`
}

// TC-1026-19: an app without sign-in keeps its subject and its bytes, and
// records no fingerprint.
func TestPushStep_NoSignInUnchanged(t *testing.T) {
	for _, tc := range []struct {
		name, compose, subject string
	}{
		{"no secrets", "services: {}\n", proto.AppDeploySubject("n")},
		{"secrets", secretComposeV1, proto.AppDeploySecretsSubject("n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nc := startNATS(t)
			store, inv := seedComposeApp(t, testAppID, tc.compose)
			seen := busCapture(t, nc, proto.AppDeploySubject("n"), proto.AppDeploySecretsSubject("n"), proto.AppDeployPlatformSubject("n"))
			if _, err := deployPush(store, inv, nc, testSource(t), AppIdentity{}, testPlatform(t))(newStepCtxNATS(`{"appId":"`+testAppID+`"}`, nc)); err != nil {
				t.Fatal(err)
			}
			msgs := seen()
			if len(msgs) != 1 || msgs[0].subject != tc.subject {
				t.Fatalf("messages %v; want one on %s", msgs, tc.subject)
			}
			var old preChangeDeployCmd
			if err := json.Unmarshal(msgs[0].data, &old); err != nil {
				t.Fatal(err)
			}
			golden, _ := json.Marshal(old)
			if string(golden) != string(msgs[0].data) {
				t.Errorf("bytes differ from the pre-change encoding:\n%s\nwant\n%s", msgs[0].data, golden)
			}
			if got, _ := store.Get(context.Background(), testAppID); got.PlatformCAFingerprint != "" {
				t.Errorf("fingerprint %q recorded for an app without sign-in", got.PlatformCAFingerprint)
			}
		})
	}
	// The plain case against a literal, too.
	nc := startNATS(t)
	store, inv := seedComposeApp(t, testAppID, "services: {}\n")
	seen := busCapture(t, nc, proto.AppDeploySubject("n"))
	if _, err := deployPush(store, inv, nc, testSource(t), AppIdentity{}, testPlatform(t))(newStepCtxNATS(`{"appId":"`+testAppID+`"}`, nc)); err != nil {
		t.Fatal(err)
	}
	const golden = `{"appId":"` + testAppID + `","name":"mine","composeYaml":"services: {}\n","workBudgetSeconds":300}`
	if msgs := seen(); len(msgs) != 1 || string(msgs[0].data) != golden {
		t.Fatalf("bytes %v, want %s", msgs, golden)
	}
}

// TC-1026-20: a failed ack leaves the recorded fingerprint as it was.
func TestPushStep_FailedAckKeepsTheFingerprint(t *testing.T) {
	nc := startNATS(t)
	store, inv := seedSSOApp(t, platformFloor(t), "services: {}\n")
	if err := store.RecordPlatformCA(context.Background(), testAppID, "previous"); err != nil {
		t.Fatal(err)
	}
	sub, err := nc.Subscribe(proto.AppDeployPlatformSubject("n"), func(m *nats.Msg) {
		ack, _ := json.Marshal(proto.AppDeployAck{OK: false, Status: proto.AppStatusFailed, Detail: "docker compose up: exit status 1"})
		_ = m.Respond(ack)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	if _, err := deployPush(store, inv, nc, testSource(t), AppIdentity{}, testPlatform(t))(newStepCtxNATS(`{"appId":"`+testAppID+`"}`, nc)); err == nil {
		t.Fatal("a failed ack passed the push step")
	}
	if got, _ := store.Get(context.Background(), testAppID); got.PlatformCAFingerprint != "previous" {
		t.Errorf("fingerprint %q, want it kept", got.PlatformCAFingerprint)
	}
}

// TC-1026-21: the secrets refusal reads, byte for byte, as it did before
// refuseAgentBelow took the verb and the need.
func TestSecretsRefusalUnchanged(t *testing.T) {
	_, inv := seedComposeApp(t, testAppID, secretComposeV1)
	setAgentVersion(t, inv, "2026.10.3")
	err := refuseAgentWithoutSecrets(context.Background(), inv, &App{ID: testAppID, Name: "mine", TargetNode: "n"})
	want := `node n runs agent v2026.10.3, and an app with ${secret:} values needs agent v` + secretsFloor(t) + ` or later, so "mine" was not sent to it. Update the node.`
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v\nwant %s", err, want)
	}
}

// TC-1026-22: the reconcile's platform_ca step.
func TestReconcilePlatformCA(t *testing.T) {
	ctx := context.Background()
	p, pem := testPlatformWith(t, testIssuer)
	current := proto.TrustFingerprint(pem)
	store := newStore(t)
	now := time.Now().UTC()
	for _, r := range []struct {
		id, name string
		sso      bool
		status   proto.AppStatus
		fp       string
	}{
		{"01J8Z3K5QW6X7Y8Z9A0B1C2D3A", "a", true, proto.AppStatusRunning, "old"},
		{"01J8Z3K5QW6X7Y8Z9A0B1C2D3B", "b", true, proto.AppStatusRunning, current},
		{"01J8Z3K5QW6X7Y8Z9A0B1C2D3C", "c", false, proto.AppStatusRunning, ""},
		{"01J8Z3K5QW6X7Y8Z9A0B1C2D3D", "d", true, proto.AppStatusFailed, "old"},
		{"01J8Z3K5QW6X7Y8Z9A0B1C2D3E", "e", true, proto.AppStatusDeploying, "old"},
	} {
		a := &App{ID: r.id, Name: r.name, ComposeYAML: "services: {}", TargetNode: "n", LastStatus: r.status, CreatedAt: now, UpdatedAt: now}
		if r.sso {
			a.SSO = testSSO()
		}
		if err := store.Create(ctx, a); err != nil {
			t.Fatal(err)
		}
		if err := store.RecordPlatformCA(ctx, r.id, r.fp); err != nil {
			t.Fatal(err)
		}
	}
	run := func(sub *fakeSubmitter) ([]string, error) {
		var logs []string
		sc := newStepCtxNATS(`{}`, nil)
		sc.Log = func(level, msg string) { logs = append(logs, level+": "+msg) }
		_, err := reconcilePlatformCA(store, p, sub)(sc)
		return logs, err
	}

	sub := &fakeSubmitter{}
	logs, err := run(sub)
	if err != nil {
		t.Fatal(err)
	}
	if len(sub.calls) != 1 || sub.calls[0].kind != "app.deploy" || sub.calls[0].spec != (DeploySpec{AppID: "01J8Z3K5QW6X7Y8Z9A0B1C2D3A"}) {
		t.Fatalf("submitted %+v; want one app.deploy for A", sub.calls)
	}
	wantInfo := "info: a: carries cluster CA old, current is " + proto.ShortFingerprint(current) + "; submitted app.deploy job-app.deploy"
	if len(logs) != 1 || logs[0] != wantInfo {
		t.Errorf("logs %q, want %q", logs, wantInfo)
	}

	failing := &fakeSubmitter{err: errors.New("runner closed")}
	out, err := reconcilePlatformCA(store, p, failing)(newStepCtxNATS(`{}`, nil))
	if err != nil {
		t.Fatalf("a submit failure failed the step: %v", err)
	}
	var counts map[string]int
	_ = json.Unmarshal(out, &counts)
	if counts["submitFailed"] != 1 {
		t.Errorf("counts %v, want the failure counted", counts)
	}
	logs, _ = run(failing)
	if len(logs) != 1 || !strings.HasPrefix(logs[0], "warn: a: ") || !strings.Contains(logs[0], "runner closed") {
		t.Errorf("logs %q, want one warn line naming A and the error", logs)
	}

	_ = store.Close()
	if _, err := run(&fakeSubmitter{}); err == nil {
		t.Error("a store that cannot be listed did not fail the step")
	}
}

// TC-1026-23: the sso columns' life cycle, and the migration.
func TestStore_SSOLifeCycle(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	v1, v2 := testSSO(), testSSO()
	v2.URLs = "request"

	// (a) write and read.
	store, _ := seedUpgradeApp(t, testAppID)
	if err := store.UpgradeCompose(ctx, testAppID, ComposeHash(composeV1), ComposeUpgrade{ComposeYAML: composeV2, SSO: v1}, now); err != nil {
		t.Fatal(err)
	}
	got, _ := store.Get(ctx, testAppID)
	if !reflect.DeepEqual(got.SSO, v1) || got.PreviousSSO != nil {
		t.Fatalf("after an upgrade into v1: sso %+v previous %+v", got.SSO, got.PreviousSSO)
	}
	// (b) an upgrade copies the tile's block and keeps the old one.
	if err := store.UpgradeCompose(ctx, testAppID, ComposeHash(composeV2), UpgradeTarget{Tile: func() tileschema.Tile { t := upgradeTile(composeV3); t.SSO = v2; return t }()}.ComposeUpgrade(), now); err != nil {
		t.Fatal(err)
	}
	got, _ = store.Get(ctx, testAppID)
	if !reflect.DeepEqual(got.SSO, v2) || !reflect.DeepEqual(got.PreviousSSO, v1) {
		t.Fatalf("(b) sso %+v previous %+v", got.SSO, got.PreviousSSO)
	}
	// (c) a revert swaps them.
	if err := store.RevertCompose(ctx, testAppID, ComposeHash(composeV3), composeV2, now); err != nil {
		t.Fatal(err)
	}
	got, _ = store.Get(ctx, testAppID)
	if !reflect.DeepEqual(got.SSO, v1) || !reflect.DeepEqual(got.PreviousSSO, v2) {
		t.Fatalf("(c) sso %+v previous %+v", got.SSO, got.PreviousSSO)
	}
	// (d) a custom edit clears it.
	custom := &App{ID: otherAppID, Name: "custom", ComposeYAML: "services: {}", TargetNode: "n", SSO: v1, LastStatus: proto.AppStatusStopped, CreatedAt: now, UpdatedAt: now}
	if err := store.Create(ctx, custom); err != nil {
		t.Fatal(err)
	}
	if err := store.EditCompose(ctx, otherAppID, ComposeHash("services: {}"), "services: {x: {}}", 0, nil, now); err != nil {
		t.Fatal(err)
	}
	got, _ = store.Get(ctx, otherAppID)
	if got.SSO != nil || !reflect.DeepEqual(got.PreviousSSO, v1) {
		t.Fatalf("(d) sso %+v previous %+v", got.SSO, got.PreviousSSO)
	}
	// (f) RecordPlatformCA writes and reads back; an unknown id is refused.
	if err := store.RecordPlatformCA(ctx, testAppID, "fp"); err != nil {
		t.Fatal(err)
	}
	if got, _ = store.Get(ctx, testAppID); got.PlatformCAFingerprint != "fp" {
		t.Errorf("(f) fingerprint %q", got.PlatformCAFingerprint)
	}
	if err := store.RecordPlatformCA(ctx, "nope", "fp"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("(f) unknown id: %v", err)
	}

	// (e) a database from the previous release's schema gains the columns,
	// and its rows read no block and no fingerprint.
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	old := schema
	for _, col := range []string{"sso", "previous_sso", "platform_ca_sha256", "sso_off", "sso_client_hash", "sso_first_exchange"} {
		i := strings.Index(old, "    "+col+" ")
		j := strings.Index(old[i:], "\n")
		old = old[:i] + old[i+j+1:]
	}
	old = strings.Replace(old, "previous_operator_secrets TEXT NOT NULL DEFAULT '', --", "previous_operator_secrets TEXT NOT NULL DEFAULT '' --", 1)
	if strings.Contains(old, "previous_sso") {
		t.Fatal("the old-schema fixture still has the new columns")
	}
	if _, err := db.Exec(old); err != nil {
		t.Fatalf("old schema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO apps (id, name, compose_yaml, target_node, created_at, updated_at) VALUES (?, 'old', 'services: {}', 'n', 0, 0)`, testAppID); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	migrated, err := OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = migrated.Close() })
	got, err = migrated.Get(ctx, testAppID)
	if err != nil || got == nil {
		t.Fatalf("Get after migration: %v %v", got, err)
	}
	if got.SSO != nil || got.PreviousSSO != nil || got.PlatformCAFingerprint != "" {
		t.Errorf("(e) migrated row reads sso %+v previous %+v fingerprint %q", got.SSO, got.PreviousSSO, got.PlatformCAFingerprint)
	}
	// TC-1027-26: the previous release's rows gain sso_off 0 and an empty
	// client record, so they never depend on the identity service.
	if got.SSOOff || got.SSOClient != "" {
		t.Errorf("(e) migrated row reads sso_off %t record %q", got.SSOOff, got.SSOClient)
	}
}

// ssoTile is tileV3 carrying a sign-in block.
func ssoTile() tileschema.Tile {
	t := tileV3()
	t.SSO = testSSO()
	return t
}

// TC-1026-31: the pull step refuses an upgrade or a re-apply into a sign-in
// compose before anything is marked, asked or persisted.
func TestPullStep_SignInTargetRefused(t *testing.T) {
	ctx := context.Background()
	floor := platformFloor(t)
	refusal := "node n runs agent v2026.12.0, and an app that signs people in with their Rasputin account needs agent v" + floor + ` or later, so "kuma" was not sent to it. Update the node.`

	check := func(t *testing.T, store *Store, before *App, build func(nc *nats.Conn) jobs.Workflow, spec, wantErr string) {
		t.Helper()
		nc := startNATS(t)
		w := build(nc)
		seen := busCapture(t, nc, append(allDeploySubjects, proto.AppPullSubject("n"), proto.AppVolumesCheckSubject("n"))...)
		r := runWorkflow(t, w, nc, spec, "job-test")
		if r.failedAt != "pull" || r.err == nil || r.err.Error() != wantErr {
			t.Fatalf("failed at %q with %v\nwant pull with %s", r.failedAt, r.err, wantErr)
		}
		if msgs := seen(); len(msgs) != 0 {
			t.Errorf("published %d message(s), first on %s", len(msgs), msgs[0].subject)
		}
		after, _ := store.Get(ctx, testAppID)
		if f := sameRecord(before, after); f != "" {
			t.Errorf("the row's %s changed", f)
		}
		if after.LastStatus != before.LastStatus || !reflect.DeepEqual(after.SSO, before.SSO) || !reflect.DeepEqual(after.PreviousSSO, before.PreviousSSO) {
			t.Errorf("status %s→%s, sso %+v→%+v, previous %+v→%+v; want all unchanged",
				before.LastStatus, after.LastStatus, before.SSO, after.SSO, before.PreviousSSO, after.PreviousSSO)
		}
	}

	t.Run("a: upgrade below the floor", func(t *testing.T) {
		store, inv, before, _ := upgradedToV2(t)
		setAgentVersion(t, inv, "2026.12.0")
		w := func(nc *nats.Conn) jobs.Workflow {
			return wf(t)(UpgradeWorkflow(store, inv, nc, nil, lookupOf(ssoTile(), 3), testSource(t), testSecretDeps(), AppIdentity{}, testPlatform(t), ssoFor(store)))
		}
		check(t, store, before, w, `{"appId":"`+testAppID+`"}`, "upgrade not applied, and nothing was changed: "+refusal)
	})

	t.Run("b: re-apply of a previous sign-in compose below the floor", func(t *testing.T) {
		store, inv := newStore(t), newInventory(t)
		now := time.Now().UTC()
		if err := inv.Insert(ctx, &proto.Node{ID: "n", Role: proto.RoleCompute, Hostname: "n.test", FirstSeen: now, LastSeen: now, AgentVersion: "2026.12.0"}); err != nil {
			t.Fatal(err)
		}
		a := installedApp(testAppID)
		a.SSO = testSSO()
		if err := store.Create(ctx, a); err != nil {
			t.Fatal(err)
		}
		if err := store.UpgradeCompose(ctx, testAppID, ComposeHash(composeV1), UpgradeTarget{Tile: upgradeTile(composeV2), CatalogVersion: 2}.ComposeUpgrade(), now); err != nil {
			t.Fatal(err)
		}
		before, _ := store.Get(ctx, testAppID)
		if before.SSO != nil || before.PreviousSSO == nil {
			t.Fatalf("fixture: sso %+v previous %+v", before.SSO, before.PreviousSSO)
		}
		w := func(nc *nats.Conn) jobs.Workflow {
			return wf(t)(RevertWorkflow(store, inv, nc, nil, testSource(t), AppIdentity{}, testPlatform(t), ssoFor(store)))
		}
		check(t, store, before, w, revertSpec(testAppID, composeV1), "re-apply of the previous compose not applied, and nothing was changed: "+refusal)
	})

	t.Run("c: doors off, at the floor", func(t *testing.T) {
		store, inv, before, _ := upgradedToV2(t)
		setAgentVersion(t, inv, floor)
		off, _ := testPlatformWith(t, "")
		w := func(nc *nats.Conn) jobs.Workflow {
			return wf(t)(UpgradeWorkflow(store, inv, nc, nil, lookupOf(ssoTile(), 3), testSource(t), testSecretDeps(), AppIdentity{}, off, ssoFor(store)))
		}
		check(t, store, before, w, `{"appId":"`+testAppID+`"}`, "upgrade not applied, and nothing was changed: "+string(errNoSignInAddress))
	})

	t.Run("d: a tile without sign-in passes on the old node", func(t *testing.T) {
		store, inv, _, _ := upgradedToV2(t)
		setAgentVersion(t, inv, "2026.12.0")
		nc := startNATS(t)
		fakeVolumeCheckAgent(t, nc)
		fakePullAgent(t, nc, proto.AppPullAck{OK: true}, nil)
		sc := newStepCtxNATS(`{"appId":"`+testAppID+`"}`, nc)
		if _, err := pullStep(store, inv, nc, "upgrade", composeChangeSpecAppID, composeChangeSpecDeleteVolumes, upgradePullSource(lookupOf(tileV3(), 3)), testPlatform(t))(sc); err != nil {
			t.Fatalf("pull step: %v", err)
		}
	})
}
