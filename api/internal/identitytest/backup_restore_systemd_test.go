package identitytest

// CI TC-1006-05, TC-1006-17 and TC-1006-18 (geekdojo/geekdojo-brain#1006,
// Identity 5.3): the sign-in data's backup and restore over the
// real-systemd pair, in one run, because all three need the same captured,
// sealed and prepared restore.
//
//   - TC-1006-05: the account deleted after the capture gets a password
//     grant again after the restore, and the restore's warning, recorded
//     and read back through LatestRestore, carries the SR-6 sentence.
//   - TC-1006-18 (TS-30, capability row T289): an account, a confidential
//     app client, the realm's JWKS key ids and a client-credentials token
//     are taken; storage.CaptureIdentity copies the data over the
//     production coldcopy.Control; storage.Assemble and backupxfer.Seal
//     write the generation to a stand-in disk; the account is deleted;
//     storage.PrepareRestore stages it, with an in-process bus answering the
//     mount; the database's data is wiped, and the restore is applied
//     through a stand-in for Identity 5.4's apply step. The account and the
//     client are back, the key ids are the same, and the token taken before
//     the capture verifies with go-oidc.
//   - TC-1006-17: storage.ApplyPendingRestore runs with a StartIdentity in
//     the production command shape, one blocking `systemctl start` of the
//     database unit, while the stand-in is held on a FIFO the test controls.
//     It has not returned while the stand-in is held, and the unit reads
//     start-pre; once released it returns, `applied` exists and the unit is
//     active, and the restored Keycloak serves the backed-up realm id. A
//     second run whose stand-in exits 1 returns the refusal, restore-pending
//     is untouched and the unit is not active.
//
// The stand-in is not Identity 5.4's hook: it is the contract's shape (copy
// beside the live data with its owner, swap by renames, write applied), so
// the api's half is proven against systemd's real ordering. The hook itself
// is 5.4's to prove.

import (
	"archive/tar"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	natsserver "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"

	"github.com/geekdojo/rasputin-control-plane/api/internal/execrun"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/coldcopy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/proctest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/backupxfer"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The restore's names: the stand-in disk, its key and this node.
const (
	brNodeID    = "n-restore-1006"
	brPartUUID  = "0f3c9a52-06"
	brKeyID     = "ak-restore-1006"
	brClusterID = "home1"
	brCPVersion = "2026.12.1006"
	// brMaxRestoreEntries is storage's maxRestoreEntries, which the entry
	// count is logged against.
	brMaxRestoreEntries = 10000
	// The account and the app client taken before the capture.
	brUser   = "restore-proof"
	brClient = "restore-proof-app"
)

// applyStandIn is the stand-in for Identity 5.4's apply step, the database
// unit's ExecStartPre=: with sign-in data staged and not applied, it says it
// was reached, waits for the test's verdict on the FIFO, and on "go" copies
// the staged data beside the live data with the live data's owner, swaps it
// in by renames and writes applied; on anything else it exits 1.
const applyStandIn = `#!/bin/sh
set -eu
pending=$1 live=$2 reached=$3 fifo=$4
[ -d "$pending/identity/data" ] || exit 0
[ -e "$pending/identity/applied" ] && exit 0
: > "$reached"
read -r verdict < "$fifo"
[ "$verdict" = go ] || exit 1
owner=$(stat -c %u:%g "$live")
rm -rf "$live.new" "$live.old"
cp -a "$pending/identity/data" "$live.new"
chown -R "$owner" "$live.new"
mv "$live" "$live.old"
mv "$live.new" "$live"
rm -rf "$live.old"
: > "$pending/identity/applied"
`

func TestIdentitySystemd_BackupRestore(t *testing.T) {
	cfg, ok := systemdPreflight(t)
	if !ok {
		return
	}
	ctx := waitCtx(t)
	pair := newPair(t, cfg)
	work := t.TempDir()
	apiData := filepath.Join(work, "rasputin")
	if err := os.Mkdir(apiData, 0o700); err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(apiData, "restore-pending")
	// The official image's PGDATA under the pair's mount.
	dataDir := filepath.Join(pair.PGData, "18", "docker")
	reached := filepath.Join(work, "apply-reached")
	fifo := filepath.Join(work, "apply-verdict")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	standIn := filepath.Join(work, "apply-standin.sh")
	if err := os.WriteFile(standIn, []byte(applyStandIn), 0o700); err != nil {
		t.Fatal(err)
	}
	pair.DBPreStart = strings.Join([]string{standIn, pending, dataDir, reached, fifo}, " ")

	if err := pair.StartDB(ctx, 512, 0); err != nil {
		t.Fatal(err)
	}
	if err := pair.StartKeycloak(ctx, KeycloakOptions{}); err != nil {
		t.Fatal(err)
	}
	leaf, err := pair.KC.CA().MintLeafToDisk(t.TempDir(), tlsca.LeafSpec{Usage: tlsca.UsageClient, CommonName: "rasputin-api"})
	if err != nil {
		t.Fatal(err)
	}
	client := productionClient(t, pair.KC, leaf)
	run := identitystate.RunFunc(cfg.Run)
	mon := newStateMonitor(t, cfg, stateDeps{
		units: identitystate.SystemctlUnits(run, pair.KCUnit, pair.DBUnit), exits: pair.Exits, health: client, ledger: openJobs(t),
	})
	awaitState(t, ctx, cfg.Logger, mon, identitystate.Ready, pair.KCOutput)
	// The baseline goes in with the Keycloak unit stopped, as the console
	// stack imports it: the pair's keycloak.conf names fixed ports, so a
	// second kc.sh beside the running server cannot bind the management
	// port. The harness's Env names port 0 and never meets this.
	if out, err := cfg.Run(ctx, "systemctl", "stop", pair.KCUnit); err != nil {
		t.Fatalf("stop %s: %v: %s", pair.KCUnit, err, out)
	}
	importBaseline(t, pair.KC)
	if out, err := cfg.Run(ctx, "systemctl", "start", pair.KCUnit); err != nil {
		t.Fatalf("start %s: %v: %s", pair.KCUnit, err, out)
	}
	awaitState(t, ctx, cfg.Logger, mon, identitystate.Ready, pair.KCOutput)

	// Before the capture: the account, the app client, the realm's id and
	// key ids, and a client-credentials token.
	api, leafTLS := baselineAdmin(t, pair.KC)
	issuer := pair.KC.KeycloakURL() + "/realms/" + baselineRealm
	// TC-1006-05: the account has a full profile, so no profile step stands
	// between it and a token, and a password; the app client takes its
	// password grant.
	password, err := randomSecret(cfg.Rand)
	if err != nil {
		t.Fatal(err)
	}
	defer password.Destroy()
	api.must(http.StatusCreated, http.MethodPost, "/users", map[string]any{
		"username": brUser, "enabled": true, "email": brUser + "@identitytest.invalid", "emailVerified": true,
		"firstName": "Restore", "lastName": "Proof", "requiredActions": []string{},
		"credentials": []map[string]any{{"type": "password", "value": string(password.Reveal()), "temporary": false}},
	})
	api.must(http.StatusCreated, http.MethodPost, "/clients", map[string]any{
		"clientId": brClient, "enabled": true, "protocol": "openid-connect", "publicClient": false,
		"clientAuthenticatorType": "client-secret", "serviceAccountsEnabled": true,
		"standardFlowEnabled": false, "directAccessGrantsEnabled": true,
	})
	clientSecret := brClientSecret(api)
	if status, e := brPasswordGrant(t, leafTLS, issuer, clientSecret, password); status != http.StatusOK {
		t.Fatalf("TC-1006-05: %s's password grant before the capture: status %d, error %q", brUser, status, e)
	}
	realmID := brRealmID(api)
	kids := brKeyIDs(t, leafTLS, issuer)
	token := brClientToken(t, leafTLS, issuer, clientSecret)
	t.Logf("before the capture: realm %s id %s, %d signing key id(s), a %s token", baselineRealm, realmID, len(kids), brClient)

	// The capture, through the production control.
	marker := filepath.Join(work, "keycloak-version")
	kcVersion := strings.TrimPrefix(KeycloakRelease, "keycloak/keycloak:")
	if err := os.WriteFile(marker, []byte(kcVersion+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	log, rec := logkittest.New()
	control, err := coldcopy.New(coldcopy.Deps{
		DBUnit: pair.DBUnit, KCUnit: pair.KCUnit, Run: coldcopy.RunFunc(cfg.Run),
		Readiness: mon.ServiceOnly(), Quiesce: mon.Quiesce, Health: client,
		Marker: identitystate.MarkerFile(os.DirFS("/"), strings.TrimPrefix(marker, "/")), Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	capture := filepath.Join(work, "identity-capture.tar")
	sc := &jobs.StepCtx{Ctx: ctx, JobID: "backup-1006", Log: func(level, msg string) { t.Logf("job %s: %s", level, msg) }}
	res, err := storage.CaptureIdentity(sc, control, dataDir, capture)
	if err != nil {
		t.Fatalf("CaptureIdentity: %v\n%s\n%s", err, rec.Text(), pair.KCOutput())
	}
	t.Logf("TC-1006-18 capture: %d file(s), %d dir(s), %d byte(s), version %s", res.Files, res.Dirs, res.SizeBytes, res.Version)
	captured := tarListing(t, capture)

	// Assembled with the identity CA present in the trust dir, which the
	// archive must leave out; sealed onto a stand-in disk.
	mount := filepath.Join(work, "disk")
	pub, priv := brKeypair(t)
	plain := filepath.Join(work, "identity.tar")
	m := brAssemble(t, work, plain, dataDir, capture)
	brWriteDisk(t, mount, plain, m, pub)
	for name := range brTarNames(t, plain) {
		if strings.Contains(name, "identity-ca") {
			t.Errorf("TC-1006-18: the archive carries %s, an identity-CA member", name)
		}
	}

	// The account deleted after the capture.
	api = brAdmin(t, pair)
	api.must(http.StatusNoContent, http.MethodDelete, "/users/"+brUserID(api), nil)
	if status, _ := brPasswordGrant(t, leafTLS, issuer, clientSecret, password); status == http.StatusOK {
		t.Fatalf("TC-1006-05: %s still gets a token after it was deleted", brUser)
	}

	// The prepare, on this board: its versions read the way the api reads
	// them, the marker and the live PG_VERSION.
	nc := brBus(t, mount)
	rcfg := storage.RestoreConfig{
		NC: nc, SelfNodeID: brNodeID, DataDir: apiData, ClusterID: brClusterID, ControlPlaneVersion: brCPVersion,
		IdentityVersions: func(ctx context.Context) (*storage.IdentityVersions, error) {
			kc, err := identitystate.MarkerFile(os.DirFS("/"), strings.TrimPrefix(marker, "/"))(ctx)
			if err != nil {
				return nil, err
			}
			pg, err := os.ReadFile(filepath.Join(dataDir, "PG_VERSION"))
			if err != nil {
				return nil, err
			}
			return &storage.IdentityVersions{Keycloak: kc, PostgresMajor: strings.TrimSpace(string(pg))}, nil
		},
	}
	if _, err := storage.PrepareRestore(ctx, rcfg, storage.RestoreRequest{
		PartUUID: brPartUUID, GenerationID: m.GenerationID, KeyID: brKeyID, PrivateKey: priv,
	}); err != nil {
		t.Fatalf("PrepareRestore: %v", err)
	}

	// The restart hook's stop, then the reflash's loss of the data.
	if out, err := cfg.Run(ctx, "systemctl", "stop", pair.DBUnit); err != nil {
		t.Fatalf("stop %s: %v: %s", pair.DBUnit, err, out)
	}
	brAwaitNoContainer(t, ctx, pair)
	brEmpty(t, dataDir)
	// The staged restore kept for the second run.
	kept := filepath.Join(work, "restore-pending-kept")
	if out, err := cfg.Run(ctx, "cp", "-a", pending, kept); err != nil {
		t.Fatalf("keep the staged restore: %v: %s", err, out)
	}

	// TC-1006-17: the apply, with the stand-in held.
	startIdentity := func() error {
		out, err := execrun.CombinedOutput(context.Background(), "systemctl", "start", pair.DBUnit)
		if err != nil {
			return fmt.Errorf("systemctl start %s: %w: %s", pair.DBUnit, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	layout := storage.RestoreLayout{DataDir: apiData, StartIdentity: startIdentity}
	done := brApply(layout)
	brAwaitFile(t, ctx, reached)
	brHeld(t, ctx, cfg, pair, done)
	brVerdict(t, ctx, fifo, "go")
	var got brApplied
	select {
	case got = <-done:
	case <-ctx.Done():
		t.Fatal(errNamed("ApplyPendingRestore returned after the stand-in was released", ctx.Err()))
	}
	if got.err != nil || !got.restored {
		t.Fatalf("TC-1006-17: ApplyPendingRestore after the release: restored %t, %v", got.restored, got.err)
	}
	if _, err := os.Stat(filepath.Join(apiData, "restore-applied", "identity", "applied")); err != nil {
		t.Errorf("TC-1006-17: applied after the release: %v", err)
	}
	// TC-1006-05: the report as the restore page reads it, recorded the way
	// the api's start records it.
	brSignInWarning(t, ctx, work, apiData)
	if err := pair.AwaitDBReady(ctx); err != nil {
		t.Fatal(err)
	}
	t.Log("TC-1006-17: ApplyPendingRestore returned once the stand-in was released, applied exists and the database unit is active")

	// TC-1006-18: the report lists every captured file and the version.
	var want []string
	for rel, e := range captured {
		if !e.dir {
			want = append(want, "identity/data/"+rel)
		}
	}
	want = append(want, "identity/keycloak-version")
	var listed []string
	for _, e := range got.rep.Restored {
		if strings.HasPrefix(e.Path, "identity/") {
			listed = append(listed, e.Path)
		}
	}
	slices.Sort(want)
	slices.Sort(listed)
	if !slices.Equal(listed, want) {
		t.Errorf("TC-1006-18: the report lists %d identity entries, want the %d captured", len(listed), len(want))
	}
	if !got.rep.RestoredIdentity() {
		t.Error("TC-1006-18: the report says no sign-in data was restored")
	}
	t.Logf("TC-1006-18: the restore lists %d entries, %d of them the sign-in data, against maxRestoreEntries %d",
		len(got.rep.Restored), len(listed), brMaxRestoreEntries)
	if len(got.rep.Restored) >= brMaxRestoreEntries {
		t.Errorf("TC-1006-18: %d entries reach maxRestoreEntries", len(got.rep.Restored))
	}

	// The restored Keycloak.
	if out, err := cfg.Run(ctx, "systemctl", "start", pair.KCUnit); err != nil {
		t.Fatalf("start %s: %v: %s", pair.KCUnit, err, out)
	}
	awaitState(t, ctx, cfg.Logger, mon, identitystate.Ready, pair.KCOutput)
	api = brAdmin(t, pair)
	if id := brRealmID(api); id != realmID {
		t.Errorf("TC-1006-17: the restored realm id is %s, want the backed-up %s", id, realmID)
	}
	brUserID(api)
	if status, e := brPasswordGrant(t, leafTLS, issuer, clientSecret, password); status != http.StatusOK {
		t.Errorf("TC-1006-05: %s, deleted after the capture, gets no token after the restore: status %d, error %q", brUser, status, e)
	}
	t.Logf("TC-1006-05: %s, deleted after the capture, is back and gets a token", brUser)
	if s := brClientSecret(api); s != clientSecret {
		t.Errorf("TC-1006-18: %s's secret differs after the restore", brClient)
	}
	if k := brKeyIDs(t, leafTLS, issuer); !slices.Equal(k, kids) {
		t.Errorf("TC-1006-18: signing key ids %v after the restore, want %v", k, kids)
	}
	brVerify(t, ctx, leafTLS, issuer, token)
	t.Log("TC-1006-18: the account and the client are back, the key ids are the same and the pre-capture token verifies")

	// TC-1006-17, second run: the stand-in fails.
	if out, err := cfg.Run(ctx, "systemctl", "stop", pair.DBUnit); err != nil {
		t.Fatalf("stop %s: %v: %s", pair.DBUnit, err, out)
	}
	brAwaitNoContainer(t, ctx, pair)
	if err := os.Remove(reached); err != nil {
		t.Fatal(err)
	}
	if out, err := cfg.Run(ctx, "cp", "-a", kept, pending); err != nil {
		t.Fatalf("stage the restore again: %v: %s", err, out)
	}
	before := brTree(t, pending)
	done = brApply(layout)
	brAwaitFile(t, ctx, reached)
	brVerdict(t, ctx, fifo, "fail")
	select {
	case got = <-done:
	case <-ctx.Done():
		t.Fatal(errNamed("ApplyPendingRestore returned after the stand-in failed", ctx.Err()))
	}
	if !errors.Is(got.err, storage.ErrRestoreApplyFailed) || got.restored {
		t.Fatalf("TC-1006-17: with the stand-in failing ApplyPendingRestore = restored %t, %v; want the refusal", got.restored, got.err)
	}
	if after := brTree(t, pending); !slices.Equal(after, before) {
		t.Errorf("TC-1006-17: restore-pending changed under a failed apply:\nbefore %v\nafter  %v", before, after)
	}
	props, err := unitProps(ctx, cfg.Run, pair.DBUnit, "ActiveState", "SubState")
	if err != nil {
		t.Fatal(err)
	}
	if props["ActiveState"] == "active" {
		t.Errorf("TC-1006-17: the database unit is %s/%s after a failed apply, want not active", props["ActiveState"], props["SubState"])
	}
	t.Logf("TC-1006-17: a failed apply step is refused (%v); restore-pending is untouched and the database unit is %s/%s",
		got.err, props["ActiveState"], props["SubState"])
}

// brApplied is one ApplyPendingRestore's result.
type brApplied struct {
	rep      *storage.RestoreReport
	restored bool
	err      error
}

// brApply runs ApplyPendingRestore in a goroutine and hands back its
// result.
func brApply(layout storage.RestoreLayout) <-chan brApplied {
	done := make(chan brApplied, 1)
	go func() {
		rep, restored, err := storage.ApplyPendingRestore(layout)
		done <- brApplied{rep: rep, restored: restored, err: err}
	}()
	return done
}

// brHeld checks, while the stand-in is held, that the apply has not
// returned and the database unit is in start-pre.
func brHeld(t *testing.T, ctx context.Context, cfg Config, pair *systemdPair, done <-chan brApplied) {
	t.Helper()
	props, err := unitProps(ctx, cfg.Run, pair.DBUnit, "ActiveState", "SubState")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		t.Fatalf("TC-1006-17: ApplyPendingRestore returned while the apply step was held: restored %t, %v", got.restored, got.err)
	default:
	}
	if props["SubState"] != "start-pre" {
		t.Fatalf("TC-1006-17: the database unit is %s/%s while the apply step is held, want start-pre", props["ActiveState"], props["SubState"])
	}
	t.Logf("TC-1006-17: while held, ApplyPendingRestore has not returned and the database unit is %s/%s", props["ActiveState"], props["SubState"])
}

// brAwaitFile waits for the stand-in's "reached" file.
func brAwaitFile(t *testing.T, ctx context.Context, p string) {
	t.Helper()
	err := proctest.Await(ctx, nil, func(context.Context) (bool, string, error) {
		_, err := os.Stat(p)
		return err == nil, fmt.Sprint(err), nil
	}, func(string) {})
	if err != nil {
		t.Fatal(errNamed("the apply step stand-in was reached", err))
	}
}

// brVerdict writes the stand-in's verdict, once a reader holds the FIFO.
func brVerdict(t *testing.T, ctx context.Context, fifo, verdict string) {
	t.Helper()
	var f *os.File
	err := proctest.Await(ctx, nil, func(context.Context) (bool, string, error) {
		var err error
		f, err = os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if errors.Is(err, syscall.ENXIO) {
			return false, "no reader yet", nil
		}
		return err == nil, "", err
	}, func(string) {})
	if err != nil {
		t.Fatal(errNamed("the apply step stand-in holds the FIFO", err))
	}
	if _, err := f.WriteString(verdict + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// brAwaitNoContainer waits for the stopped database unit's container to go.
func brAwaitNoContainer(t *testing.T, ctx context.Context, pair *systemdPair) {
	t.Helper()
	err := proctest.Await(ctx, nil, func(ctx context.Context) (bool, string, error) {
		ids, err := pair.DBContainer(ctx)
		return err == nil && ids == "", "containers: " + ids, err
	}, func(string) {})
	if err != nil {
		t.Fatal(errNamed("the stopped database unit's container is gone", err))
	}
}

// brEmpty empties dir and keeps it, with its owner.
func brEmpty(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
}

// brTree lists a tree's paths with their sizes.
func brTree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		out = append(out, fmt.Sprintf("%s %d %t", rel, info.Size(), info.IsDir()))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// brKeypair is the disk's X25519 key: the marker's public half and the
// private half a restore presents.
func brKeypair(t *testing.T) (string, []byte) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()), priv.Bytes()
}

// brAssemble assembles the identity archive into plain: stand-in api files,
// the identity CA beside the controlplane CA, and the captured sign-in data.
func brAssemble(t *testing.T, work, plain, dataDir, capture string) *storage.Manifest {
	t.Helper()
	src := filepath.Join(work, "old-controlplane")
	files := map[string]string{
		"snapshot.db":                 "SQLite format 3\x00 stand-in for rasputin.db",
		"trust/mesh-ca.key":           "the controlplane CA key stand-in",
		"trust/mesh-ca.pem":           "the controlplane CA certificate stand-in",
		"trust/identity-ca.key":       "the identity CA key stand-in, never archived",
		"trust/identity-ca.pem":       "the identity CA certificate stand-in, never archived",
		"bus/bus.key":                 "the bus key stand-in",
		"mesh/headscale/config.yaml":  "server_url: https://cp.test\n",
		"mesh/headscale/db/hs.sqlite": "the headscale state stand-in",
	}
	for rel, body := range files {
		p := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.OpenFile(plain, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	m, err := storage.Assemble(f, storage.AssembleOptions{
		Sources: storage.IdentitySources{
			TrustDir: filepath.Join(src, "trust"), MeshStateDir: filepath.Join(src, "mesh"), BusDir: filepath.Join(src, "bus"),
			IdentityDataDir: dataDir,
		},
		SnapshotPath: filepath.Join(src, "snapshot.db"),
		GenerationID: proto.BackupGenerationID(time.Now(), "backup-1006", proto.BackupScopeFull),
		JobID:        "backup-1006", ClusterID: brClusterID, KeyID: brKeyID, Now: time.Now().UTC(),
		AppVolumes: storage.NewAppVolumeReport(storage.AppEnumeration{Catalog: "identitytest"}, nil, 1),
		Scope:      proto.BackupScopeFull, ControlPlaneVersion: brCPVersion, IdentityCapture: capture,
	})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return m
}

// brWriteDisk writes the stand-in disk: the claim's marker, and the
// generation sealed to pub.
func brWriteDisk(t *testing.T, mount, plain string, m *storage.Manifest, pub string) {
	t.Helper()
	gen := filepath.Join(mount, proto.BackupGenerationsDir, m.GenerationID)
	if err := os.MkdirAll(gen, 0o700); err != nil {
		t.Fatal(err)
	}
	marker, err := json.Marshal(proto.StorageBackupSet{
		MarkerVersion: proto.StorageMarkerVersion, ClusterID: brClusterID, PartUUID: brPartUUID,
		KeyID: brKeyID, KeyAlg: "X25519;wrap=AES-256-GCM", PublicKey: pub,
		WrappedByPassphrase: "WRAPPED-BY-PASSPHRASE", WrappedByRecoveryCode: "WRAPPED-BY-RECOVERY-CODE",
		Label: "the archive disk", CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mount, proto.StorageMarkerFile), marker, 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(plain)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(filepath.Join(gen, proto.BackupArchiveFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backupxfer.Seal(out, in, pub, brKeyID, proto.BackupScopeFull); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	mj, err := m.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gen, proto.BackupManifestFile), mj, 0o600); err != nil {
		t.Fatal(err)
	}
}

// brTarNames is the plain archive's member names.
func brTarNames(t *testing.T, p string) map[string]bool {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	out := map[string]bool{}
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = true
	}
}

// brBus is an in-process bus with this node's agent answering the mount of
// the stand-in disk.
func brBus(t *testing.T, mount string) *nats.Conn {
	t.Helper()
	srv := natsserver.RunRandClientPortServer()
	t.Cleanup(srv.Shutdown)
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	sub, err := nc.Subscribe(proto.StorageMountSubject(brNodeID), func(m *nats.Msg) {
		var cmd proto.StorageMountCmd
		_ = json.Unmarshal(m.Data, &cmd)
		ack := proto.StorageMountAck{OK: true, PartUUID: cmd.PartUUID, MountPath: mount}
		if cmd.PartUUID != brPartUUID {
			ack = proto.StorageMountAck{OK: false, Refusal: proto.StorageRefusalNotFound, Detail: "no such target"}
		}
		b, _ := json.Marshal(ack)
		_ = m.Respond(b)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	return nc
}

// brAdmin is a fresh rasputin-admin Admin API session on the pair.
func brAdmin(t *testing.T, pair *systemdPair) adminAPI {
	t.Helper()
	api, _ := baselineAdmin(t, pair.KC)
	return api
}

// brRealmID is the realm's id.
func brRealmID(api adminAPI) string {
	api.t.Helper()
	_, out := api.must(http.StatusOK, http.MethodGet, "", nil)
	var r struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(out, &r); err != nil || r.ID == "" {
		api.t.Fatalf("the realm's id: %v", err)
	}
	return r.ID
}

// brUserID is the account's id, failing unless exactly one exists.
func brUserID(api adminAPI) string {
	api.t.Helper()
	_, out := api.must(http.StatusOK, http.MethodGet, "/users?exact=true&username="+url.QueryEscape(brUser), nil)
	var us []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(out, &us); err != nil || len(us) != 1 || us[0].ID == "" {
		api.t.Fatalf("account %s: %d found (%v), want 1", brUser, len(us), err)
	}
	return us[0].ID
}

// brClientSecret is the app client's secret.
func brClientSecret(api adminAPI) string {
	api.t.Helper()
	id, _ := api.clientRep(brClient)
	_, out := api.must(http.StatusOK, http.MethodGet, "/clients/"+id+"/client-secret", nil)
	var cred struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(out, &cred); err != nil || cred.Value == "" {
		api.t.Fatalf("%s's secret: no value (%v)", brClient, err)
	}
	clear(out)
	return cred.Value
}

// brHTTP is a client on Keycloak's own port that presents the api leaf.
func brHTTP(t *testing.T, leafTLS *tls.Config) *http.Client {
	t.Helper()
	tr := &http.Transport{TLSClientConfig: leafTLS}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

// brKeyIDs is the realm's JWKS key ids, sorted.
func brKeyIDs(t *testing.T, leafTLS *tls.Config, issuer string) []string {
	t.Helper()
	resp, err := brHTTP(t, leafTLS).Get(issuer + "/protocol/openid-connect/certs")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil || resp.StatusCode != http.StatusOK || len(jwks.Keys) == 0 {
		t.Fatalf("the realm's JWKS: status %d, %d keys (%v)", resp.StatusCode, len(jwks.Keys), err)
	}
	var kids []string
	for _, k := range jwks.Keys {
		kids = append(kids, k.Kid)
	}
	slices.Sort(kids)
	return kids
}

// brClientToken is the app client's client-credentials access token.
func brClientToken(t *testing.T, leafTLS *tls.Config, issuer, secret string) string {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {brClient}, "client_secret": {secret}}
	resp, err := brHTTP(t, leafTLS).PostForm(issuer+"/protocol/openid-connect/token", form)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil || resp.StatusCode != http.StatusOK || tok.AccessToken == "" {
		t.Fatalf("%s's client-credentials token: status %d, error %q (%v)", brClient, resp.StatusCode, tok.Error, err)
	}
	return tok.AccessToken
}

// brPasswordGrant asks for brUser's password grant through the app client,
// and returns the status and the OAuth error code.
func brPasswordGrant(t *testing.T, leafTLS *tls.Config, issuer, clientSecret string, password secret.Value) (int, string) {
	t.Helper()
	form := url.Values{"grant_type": {"password"}, "client_id": {brClient}, "client_secret": {clientSecret},
		"username": {brUser}, "password": {string(password.Reveal())}}
	resp, err := brHTTP(t, leafTLS).PostForm(issuer+"/protocol/openid-connect/token", form)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		t.Fatalf("%s's password grant: status %d, body unreadable: %v", brUser, resp.StatusCode, err)
	}
	if resp.StatusCode == http.StatusOK && tok.AccessToken == "" {
		t.Fatalf("%s's password grant answered 200 with no access token", brUser)
	}
	return resp.StatusCode, tok.Error
}

// brSignInRestored is the SR-6 sentence's opening, which the restore's
// warning carries when it put the sign-in data back.
const brSignInRestored = "SIGN-IN IS BACK AS IT WAS WHEN THIS BACKUP WAS TAKEN: a person removed since then can sign in again"

// brSignInWarning records the applied restore into a ledger, as the api's
// start does, and reads its warning back through LatestRestore.
func brSignInWarning(t *testing.T, ctx context.Context, work, apiData string) {
	t.Helper()
	st, err := storage.OpenStore(ctx, filepath.Join(work, "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if _, err := storage.RecordAppliedRestore(ctx, st, apiData); err != nil {
		t.Fatalf("RecordAppliedRestore: %v", err)
	}
	latest, err := st.LatestRestore(ctx)
	if err != nil || latest == nil {
		t.Fatalf("LatestRestore = %v, %v", latest, err)
	}
	if !strings.Contains(latest.Warning, brSignInRestored) {
		t.Errorf("TC-1006-05: the recorded restore's warning is %q, want the SR-6 sentence", latest.Warning)
	}
	t.Log("TC-1006-05: the recorded restore's warning carries the SR-6 sentence")
}

// brVerify verifies the pre-capture token with go-oidc against the restored
// realm's discovery and JWKS. Its expiry is not checked: the token outlives
// no restore, and the proof is that the restored keys still sign for it.
func brVerify(t *testing.T, ctx context.Context, leafTLS *tls.Config, issuer, token string) {
	t.Helper()
	octx := oidc.ClientContext(ctx, brHTTP(t, leafTLS))
	provider, err := oidc.NewProvider(octx, issuer)
	if err != nil {
		t.Fatalf("the restored realm's discovery: %v", err)
	}
	v := provider.Verifier(&oidc.Config{SkipClientIDCheck: true, SkipExpiryCheck: true})
	if _, err := v.Verify(octx, token); err != nil {
		t.Errorf("TC-1006-18: the pre-capture token does not verify against the restored realm: %v", err)
	}
}
