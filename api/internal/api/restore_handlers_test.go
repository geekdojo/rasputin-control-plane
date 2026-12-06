package api

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
	"github.com/geekdojo/rasputin-control-plane/backupxfer"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// The restore routes: open only while no operator exists, custody-gated,
// and leak-free. The generation is built with the real assembler and the
// real seal onto a temp mount; a fake agent answers the mount and enumerate
// verbs; the fixture's setup probe decides whether first-run is over.

const (
	rtNodeID   = "self-node"
	rtPartUUID = "abcd-0001"
	rtKeyID    = "ak-test"
	// rtCPVersion is the control-plane version the fixture's generation is
	// taken on and its restore config runs (#872).
	rtCPVersion = "2026.10.2"
)

type restoreFixture struct {
	*apiFixture
	mount    string
	dataDir  string
	priv     *ecdh.PrivateKey
	pubB64   string
	genID    string
	restarts atomic.Int32
}

func newRestoreFixture(t *testing.T) *restoreFixture {
	t.Helper()
	return newRestoreFixtureTakenOn(t, rtCPVersion)
}

// newRestoreFixtureTakenOn builds the fixture's generation on control-plane
// version taken; the restore config still runs rtCPVersion.
func newRestoreFixtureTakenOn(t *testing.T, taken string) *restoreFixture {
	t.Helper()
	f := newAPIFixture(t)
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rf := &restoreFixture{apiFixture: f, priv: priv, pubB64: base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())}
	rf.mount = filepath.Join(f.dir, "mnt")
	rf.dataDir = filepath.Join(f.dir, "fresh-data")
	if err := os.MkdirAll(rf.dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rf.genID = buildRestoreGeneration(t, rf.mount, rf.pubB64, taken)
	marker := readTestMarker(t, rf.mount)
	startFakeRestoreAgent(t, f.nc, rf.mount, marker)
	f.srv.SetRestore(&storage.RestoreConfig{NC: f.nc, SelfNodeID: rtNodeID, DataDir: rf.dataDir, ClusterID: "home1", ControlPlaneVersion: rtCPVersion}, func() {
		rf.restarts.Add(1)
	})
	f.srv.SetBackupStore(newTestBackupStore(t, f.dir))
	return rf
}

func newTestBackupStore(t *testing.T, dir string) *storage.Store {
	t.Helper()
	st, err := storage.OpenStore(context.Background(), filepath.Join(dir, "backup.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// buildRestoreGeneration writes a marker and one sealed generation under
// mount and returns the generation id.
func buildRestoreGeneration(t *testing.T, mount, pubB64, cpVersion string) string {
	t.Helper()
	marker := proto.StorageBackupSet{
		MarkerVersion: proto.StorageMarkerVersion, ClusterID: "home1", PartUUID: rtPartUUID,
		KeyID: rtKeyID, PublicKey: pubB64,
		WrappedByPassphrase: "WRAPPED-PP", WrappedByRecoveryCode: "WRAPPED-RC", CreatedAt: time.Now().UTC(),
	}
	mb, _ := json.Marshal(marker)
	if err := os.MkdirAll(mount, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mount, proto.StorageMarkerFile), mb, 0o600); err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "snapshot.db"), []byte("DB-BYTES"), 0o600); err != nil {
		t.Fatal(err)
	}
	genID := proto.BackupGenerationID(time.Now(), "job-1", proto.BackupScopeFull)
	report := storage.NewAppVolumeReport(storage.AppEnumeration{AppsInstalled: 1, AppsResolved: 1}, []storage.VolumeRecord{{
		App: "vaultwarden", Volume: "data", Class: "critical", Node: "n-compute", Captured: true,
		Member: proto.BackupMemberPath("vaultwarden", "data"), SealedSHA256: strings.Repeat("cd", 32), SizeBytes: 10, AppRestored: true,
	}}, 1)
	var tarBuf bytes.Buffer
	m, err := storage.Assemble(&tarBuf, storage.AssembleOptions{
		Sources: storage.IdentitySources{}, SnapshotPath: filepath.Join(src, "snapshot.db"),
		GenerationID: genID, JobID: "job-1", ClusterID: "home1", KeyID: rtKeyID,
		AppVolumes: report, Scope: proto.BackupScopeFull, ControlPlaneVersion: cpVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	var sealed bytes.Buffer
	if _, err := backupxfer.Seal(&sealed, bytes.NewReader(tarBuf.Bytes()), pubB64, rtKeyID, proto.BackupScopeFull); err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(mount, proto.BackupGenerationsDir, genID)
	if err := os.MkdirAll(gen, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gen, proto.BackupArchiveFile), sealed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	mj, _ := m.JSON()
	if err := os.WriteFile(filepath.Join(gen, proto.BackupManifestFile), mj, 0o600); err != nil {
		t.Fatal(err)
	}
	return genID
}

func readTestMarker(t *testing.T, mount string) *proto.StorageBackupSet {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(mount, proto.StorageMarkerFile))
	if err != nil {
		t.Fatal(err)
	}
	var set proto.StorageBackupSet
	if err := json.Unmarshal(b, &set); err != nil {
		t.Fatal(err)
	}
	return &set
}

func startFakeRestoreAgent(t *testing.T, nc *nats.Conn, mount string, marker *proto.StorageBackupSet) {
	t.Helper()
	respond := func(m *nats.Msg, v any) {
		b, _ := json.Marshal(v)
		_ = m.Respond(b)
	}
	s1, err := nc.Subscribe(proto.StorageMountSubject(rtNodeID), func(m *nats.Msg) {
		respond(m, proto.StorageMountAck{OK: true, PartUUID: rtPartUUID, MountPath: mount})
	})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := nc.Subscribe(proto.StorageEnumerateSubject(rtNodeID), func(m *nats.Msg) {
		respond(m, proto.StorageEnumerateAck{OK: true, Backend: "mock", Ts: time.Now().UTC(), Candidates: []proto.StorageCandidate{{
			DevicePath: "/dev/sdb", Model: "Archive", SizeBytes: 1 << 40, Transport: proto.StorageTransportUSB,
			HasBackupSet: true, BackupSet: marker, Fingerprint: "fp",
		}}})
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s1.Unsubscribe(); _ = s2.Unsubscribe() })
}

func (rf *restoreFixture) do(t *testing.T, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body != nil {
		b, _ := json.Marshal(body)
		r = httptest.NewRequest(method, path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	w := httptest.NewRecorder()
	rf.handler.ServeHTTP(w, r)
	return w
}

func (rf *restoreFixture) privB64() string {
	return base64.RawURLEncoding.EncodeToString(rf.priv.Bytes())
}
func (rf *restoreFixture) privHex() string { return hex.EncodeToString(rf.priv.Bytes()) }

func TestRestoreRoutesAreOpenOnlyBeforeTheFirstOperator(t *testing.T) {
	rf := newRestoreFixture(t)
	if w := rf.do(t, http.MethodGet, "/api/restore/candidates", nil); w.Code != http.StatusOK {
		t.Fatalf("candidates on a fresh box: %d %s", w.Code, w.Body.String())
	}
	// A registered operator closes the surface: the real users table,
	// read through auth's FirstRun.
	if err := rf.authStore.CreateUser(rf.ctx, &auth.User{
		ID: []byte("0123456789abcdef"), Name: "op", DisplayName: "Op", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if w := rf.do(t, http.MethodGet, "/api/restore/candidates", nil); w.Code != http.StatusConflict {
		t.Fatalf("candidates with an operator: %d %s", w.Code, w.Body.String())
	}
	w := rf.do(t, http.MethodPost, "/api/restore", map[string]string{
		"partUuid": rtPartUUID, "generationId": rf.genID, "keyId": rtKeyID, "privateKey": rf.privB64(),
	})
	if w.Code != http.StatusConflict {
		t.Fatalf("restore with an operator: %d %s", w.Code, w.Body.String())
	}
	if rf.restarts.Load() != 0 {
		t.Fatal("a refused restore asked for a restart")
	}
	if ents, _ := os.ReadDir(rf.dataDir); len(ents) != 0 {
		t.Fatalf("data dir written: %v", ents)
	}
}

// An unreadable users table closes the restore surface: FirstRun's error is
// "not first run", never "first run".
func TestRestoreRoutesFailClosedWhenFirstRunCannotBeRead(t *testing.T) {
	rf := newRestoreFixture(t)
	_ = rf.authStore.Close()
	if w := rf.do(t, http.MethodGet, "/api/restore/candidates", nil); w.Code != http.StatusInternalServerError {
		t.Fatalf("candidates on a DB error: want 500, got %d %s", w.Code, w.Body.String())
	}
	w := rf.do(t, http.MethodPost, "/api/restore", map[string]string{
		"partUuid": rtPartUUID, "generationId": rf.genID, "keyId": rtKeyID, "privateKey": rf.privB64(),
	})
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("restore on a DB error: want 500, got %d %s", w.Code, w.Body.String())
	}
	if rf.restarts.Load() != 0 {
		t.Fatal("a refused restore asked for a restart")
	}
	if ents, _ := os.ReadDir(rf.dataDir); len(ents) != 0 {
		t.Fatalf("data dir written: %v", ents)
	}
}

func TestRestoreRoutesAnswer503Unconfigured(t *testing.T) {
	f := newAPIFixture(t)
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/restore/candidates", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("%d", w.Code)
	}
	w = httptest.NewRecorder()
	f.handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/restore", strings.NewReader("{}")))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("%d", w.Code)
	}
}

func TestRestoreCandidatesDescribeTheDisk(t *testing.T) {
	rf := newRestoreFixture(t)
	w := rf.do(t, http.MethodGet, "/api/restore/candidates", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var resp storage.RestoreCandidatesResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.ClusterID != "home1" || len(resp.Candidates) != 1 || !resp.Candidates[0].Restorable || len(resp.Candidates[0].Generations) != 1 {
		t.Fatalf("resp = %+v", resp)
	}
	if g := resp.Candidates[0].Generations[0]; g.ID != rf.genID || !g.Restorable || len(g.AppVolumesPresent) != 1 {
		t.Fatalf("generation = %+v", g)
	}
	if strings.Contains(w.Body.String(), rf.privB64()) || strings.Contains(w.Body.String(), rf.privHex()) {
		t.Fatal("private key in the candidates response")
	}
}

func TestRestoreRefusesTheWrongKeyAndBadBodies(t *testing.T) {
	rf := newRestoreFixture(t)
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	cases := []struct {
		name string
		body any
		want int
	}{
		{"wrong key", map[string]string{"partUuid": rtPartUUID, "generationId": rf.genID, "keyId": rtKeyID,
			"privateKey": base64.RawURLEncoding.EncodeToString(other.Bytes())}, http.StatusForbidden},
		{"unknown field", map[string]string{"partUuid": rtPartUUID, "generationId": rf.genID, "keyId": rtKeyID,
			"privateKey": rf.privB64(), "passphrase": "hunter2"}, http.StatusBadRequest},
		{"not base64url", map[string]string{"partUuid": rtPartUUID, "generationId": rf.genID, "keyId": rtKeyID,
			"privateKey": "not+base64/url=="}, http.StatusBadRequest},
		{"short key", map[string]string{"partUuid": rtPartUUID, "generationId": rf.genID, "keyId": rtKeyID,
			"privateKey": base64.RawURLEncoding.EncodeToString([]byte("short"))}, http.StatusBadRequest},
		{"unknown generation", map[string]string{"partUuid": rtPartUUID, "generationId": "20200101T000000Z-x-full", "keyId": rtKeyID,
			"privateKey": rf.privB64()}, http.StatusUnprocessableEntity},
		{"wrong key id", map[string]string{"partUuid": rtPartUUID, "generationId": rf.genID, "keyId": "ak-other",
			"privateKey": rf.privB64()}, http.StatusUnprocessableEntity},
	}
	for _, c := range cases {
		w := rf.do(t, http.MethodPost, "/api/restore", c.body)
		if w.Code != c.want {
			t.Fatalf("%s: %d %s (want %d)", c.name, w.Code, w.Body.String(), c.want)
		}
		if strings.Contains(w.Body.String(), rf.privB64()) || strings.Contains(w.Body.String(), rf.privHex()) {
			t.Fatalf("%s: key in the response", c.name)
		}
	}
	if rf.restarts.Load() != 0 {
		t.Fatal("a refused restore asked for a restart")
	}
	if ents, _ := os.ReadDir(rf.dataDir); len(ents) != 0 {
		t.Fatalf("data dir written: %v", ents)
	}
}

func TestRestorePreparesAndAsksForARestart(t *testing.T) {
	rf := newRestoreFixture(t)
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	w := rf.do(t, http.MethodPost, "/api/restore", map[string]string{
		"partUuid": rtPartUUID, "generationId": rf.genID, "keyId": rtKeyID, "privateKey": rf.privB64(),
	})
	if w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var resp restoreResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Report == nil || !resp.Restarting || resp.Report.GenerationID != rf.genID || len(resp.Report.Restored) != 1 || resp.Report.Restored[0].Path != "rasputin.db" {
		t.Fatalf("resp = %+v", resp)
	}
	if len(resp.Report.AppVolumesPresent) != 1 || resp.Report.AppVolumesPresent[0].Name != "vaultwarden/data" {
		t.Fatalf("the app volume gap is not named: %+v", resp.Report.AppVolumesPresent)
	}
	if b, err := os.ReadFile(filepath.Join(rf.dataDir, "restore-pending", "rasputin.db")); err != nil || string(b) != "DB-BYTES" {
		t.Fatalf("staged db: %v %q", err, b)
	}
	deadline := time.Now().Add(5 * time.Second)
	for rf.restarts.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if rf.restarts.Load() != 1 {
		t.Fatal("the restart hook was not called")
	}
	for name, text := range map[string]string{"response": w.Body.String(), "log": logs.String()} {
		if strings.Contains(text, rf.privB64()) || strings.Contains(text, rf.privHex()) {
			t.Fatalf("the private key reached the %s", name)
		}
	}
	// A second restore while one is pending is refused.
	w = rf.do(t, http.MethodPost, "/api/restore", map[string]string{
		"partUuid": rtPartUUID, "generationId": rf.genID, "keyId": rtKeyID, "privateKey": rf.privB64(),
	})
	if w.Code != http.StatusConflict {
		t.Fatalf("second restore: %d %s", w.Code, w.Body.String())
	}
}

func TestListRestoresIsAuthenticatedAndReadsTheLedger(t *testing.T) {
	rf := newRestoreFixture(t)
	if w := rf.do(t, http.MethodGet, "/api/backup/restores", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: %d", w.Code)
	}
	cookie := rf.authenticate(t)
	st := rf.srv.backup
	if err := st.RecordRestore(context.Background(), &storage.RestoreReport{
		ID: "rs-1", Phase: storage.RestorePhase, GenerationID: rf.genID, KeyID: rtKeyID, PartUUID: rtPartUUID,
		PreparedAt: time.Now().UTC(), Restored: []storage.RestoredEntry{}, NotRestored: []storage.NotRestoredItem{},
		AppVolumesPresent: []storage.AppVolumeMention{{Name: "vaultwarden/data"}}, AppVolumesAbsent: []storage.AppVolumeMention{},
	}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/api/backup/restores", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	rf.handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var rows []storage.RestoreReport
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != 1 || rows[0].ID != "rs-1" {
		t.Fatalf("rows = %+v (%v)", rows, err)
	}
}

// sealBusyGuard refuses every restore with a seal-rotation sentence.
type sealBusyGuard struct{ sentence string }

func (g sealBusyGuard) CheckRestore() error { return errors.New(g.sentence) }

// TC-765-14 (F-765-02): while the seal guard refuses — a rotation holds the
// gate, the seal tree is not Clean, it cannot be read — POST /api/restore
// answers 409 with the stable code restore_seal_busy, a correlation id and
// the guard's sentence, which names no path; the WARN under that id carries
// the cause; and the data dir holds no staging and no restore-pending/.
func TestRestoreRefusedWhileTheSealIsBusy(t *testing.T) {
	for _, sentence := range []string{
		"A seal-key rotation is running, so this restore did not start. Nothing was changed; start the restore again once the rotation finishes.",
		"A seal-key rotation has not finished, so this restore did not start. Nothing was changed; start the seal-key rotation again to finish it, then start the restore.",
		"The seal key files could not be checked, so this restore did not start. Nothing was changed; the api log names the defect.",
	} {
		rf := newRestoreFixture(t)
		logger, rec := logkittest.New()
		rf.srv.log = logger
		rf.srv.SetRestore(&storage.RestoreConfig{NC: rf.nc, SelfNodeID: rtNodeID, DataDir: rf.dataDir, ClusterID: "home1",
			SealGuard: sealBusyGuard{sentence: sentence}}, func() { rf.restarts.Add(1) })
		w := rf.do(t, http.MethodPost, "/api/restore", map[string]string{
			"partUuid": rtPartUUID, "generationId": rf.genID, "keyId": rtKeyID, "privateKey": rf.privB64(),
		})
		if w.Code != http.StatusConflict {
			t.Fatalf("%d %s, want 409", w.Code, w.Body.String())
		}
		var body codedError
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Code != "restore_seal_busy" || body.CorrelationID == "" || body.Error != sentence || strings.Contains(body.Error, "/") {
			t.Fatalf("body = %+v, want restore_seal_busy, a correlation id and the guard's sentence", body)
		}
		warns := rec.Matching(slog.LevelWarn, "request refused")
		if len(warns) != 1 {
			t.Fatalf("WARN records:\n%s", rec.Text())
		}
		if id, _ := logkittest.Attr(warns[0], "correlation_id"); id != body.CorrelationID {
			t.Errorf("the WARN's correlation id %q is not the response's %q", id, body.CorrelationID)
		}
		if cause, _ := logkittest.Attr(warns[0], "err"); cause == "" {
			t.Error("the WARN carries no cause")
		}
		if ents, _ := os.ReadDir(rf.dataDir); len(ents) != 0 {
			t.Fatalf("data dir written: %v", ents)
		}
		if rf.restarts.Load() != 0 {
			t.Fatal("a refused restore asked for a restart")
		}
	}
}

// postVersionRefusal posts a restore of rf's generation and asserts the
// coded 409, that the response carries want, that the one WARN record
// carries its fields, and that nothing was staged or restarted (#872).
func (rf *restoreFixture) postVersionRefusal(t *testing.T, want string) {
	t.Helper()
	rf.postCodedRefusal(t, "restore_version_mismatch", want)
}

// postCodedRefusal is postVersionRefusal for any 409 code.
func (rf *restoreFixture) postCodedRefusal(t *testing.T, code, want string) {
	t.Helper()
	logger, rec := logkittest.New()
	rf.srv.log = logger
	w := rf.do(t, http.MethodPost, "/api/restore", map[string]string{
		"partUuid": rtPartUUID, "generationId": rf.genID, "keyId": rtKeyID, "privateKey": rf.privB64(),
	})
	if w.Code != http.StatusConflict {
		t.Fatalf("%d %s, want 409", w.Code, w.Body.String())
	}
	var body codedError
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != code || body.CorrelationID == "" || body.Error != want {
		t.Fatalf("body = %+v\nwant error %q", body, want)
	}
	warns := rec.Matching(slog.LevelWarn, "request refused")
	if len(warns) != 1 {
		t.Fatalf("WARN records:\n%s", rec.Text())
	}
	for _, k := range []string{"correlation_id", "route", "code", "err"} {
		if v, _ := logkittest.Attr(warns[0], k); v == "" {
			t.Errorf("the WARN carries no %s", k)
		}
	}
	if id, _ := logkittest.Attr(warns[0], "correlation_id"); id != body.CorrelationID {
		t.Errorf("the WARN's correlation id %q is not the response's %q", id, body.CorrelationID)
	}
	if ents, _ := os.ReadDir(rf.dataDir); len(ents) != 0 {
		t.Fatalf("data dir written: %v", ents)
	}
	if rf.restarts.Load() != 0 {
		t.Fatal("a refused restore asked for a restart, which is what stops the store")
	}
}

// TC-872-14 (F-872-01): a backup taken on another version answers 409
// restore_version_mismatch with the operator's sentence, and nothing is
// stopped.
func TestRestoreRefusedOnAnotherControlPlaneVersion(t *testing.T) {
	rf := newRestoreFixtureTakenOn(t, "2026.10.1")
	rf.postVersionRefusal(t, "This backup was taken on control plane version 2026.10.1, and this control plane runs version 2026.10.2. Flash release 2026.10.1 onto this board and restore again.")
}

// TC-872-15: the no-version and unstamped-build refusals use the same code,
// each with its own sentence.
func TestRestoreRefusedWithNoVersionOrAnUnstampedBuild(t *testing.T) {
	t.Run("backup records no version", func(t *testing.T) {
		rf := newRestoreFixtureTakenOn(t, "")
		rf.postVersionRefusal(t, "This backup records no control plane version, so this control plane cannot tell which release took it. Restore it on the release it was taken on.")
	})
	t.Run("unstamped build", func(t *testing.T) {
		rf := newRestoreFixture(t)
		rf.srv.SetRestore(&storage.RestoreConfig{NC: rf.nc, SelfNodeID: rtNodeID, DataDir: rf.dataDir, ClusterID: "home1"}, func() { rf.restarts.Add(1) })
		rf.postVersionRefusal(t, "This control plane build carries no version stamp, so it cannot tell whether a backup belongs to it. Restore from a released image.")
	})
}

// TC-1006-20: a backup from another cluster answers 409
// restore_cluster_mismatch, and one whose sign-in versions are not the
// board's answers 409 restore_identity_version_mismatch, each with the
// operator's sentence and a correlation id; the Go error goes to the WARN
// record, nothing is staged and nothing restarts.
func TestRestoreRefusedOnAnotherClusterOrSignInVersions(t *testing.T) {
	t.Run("cluster", func(t *testing.T) {
		rf := newRestoreFixture(t)
		rf.srv.SetRestore(&storage.RestoreConfig{NC: rf.nc, SelfNodeID: rtNodeID, DataDir: rf.dataDir, ClusterID: "away1",
			ControlPlaneVersion: rtCPVersion}, func() { rf.restarts.Add(1) })
		rf.postCodedRefusal(t, "restore_cluster_mismatch",
			"This backup was taken on cluster home1, and this control plane was flashed as cluster away1. Flash this board with cluster id home1 and restore again.")
	})
	t.Run("sign-in versions", func(t *testing.T) {
		rf := newRestoreFixture(t)
		rf.srv.SetRestore(&storage.RestoreConfig{NC: rf.nc, SelfNodeID: rtNodeID, DataDir: rf.dataDir, ClusterID: "home1",
			ControlPlaneVersion: rtCPVersion, IdentityVersions: func(context.Context) (*storage.IdentityVersions, error) {
				return &storage.IdentityVersions{Keycloak: "26.8.2", PostgresMajor: "18"}, nil
			}}, func() { rf.restarts.Add(1) })
		rf.postCodedRefusal(t, "restore_identity_version_mismatch",
			"This backup carries no sign-in data, and this control plane runs sign-in service 26.8.2 on database version 18, so restoring it would leave sign-in empty. Restore a backup taken with sign-in running.")
	})
}
