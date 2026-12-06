package storage

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The sign-in data in the identity archive (geekdojo/geekdojo-brain#1006):
// step 3c, assemble's identity members and the staging guard.

const (
	fixtureKCVersion = "26.8.2"
	fixturePGMajor   = "18"
)

// identityDataFixture is the sign-in data tree writeIdentityDataFixture
// writes: each file by its path under the data directory. pg_tblspc is an
// empty directory beside them.
func identityDataFixture() map[string][]byte {
	return map[string][]byte{
		"PG_VERSION":        []byte(fixturePGMajor + "\n"),
		"base/1/1259":       []byte("pg-heap-bytes " + strings.Repeat("h", 300)),
		"global/pg_control": []byte("pg-control-bytes"),
	}
}

// writeIdentityDataFixture writes a PostgreSQL-shaped data directory: the
// fixture's files at 0600 and an empty pg_tblspc at 0700.
func writeIdentityDataFixture(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files := identityDataFixture()
	for rel, b := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "pg_tblspc"), 0o700); err != nil {
		t.Fatal(err)
	}
	return files
}

// stageIdentityFixture writes the cold copy of dataDir to a temp file, as
// snapshot_identity stages it, and returns its path.
func stageIdentityFixture(t *testing.T, dataDir, version string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "gen.identity")
	if _, err := stageColdCopy(p, dataDir, identityCopyLayout(version)); err != nil {
		t.Fatalf("stageColdCopy: %v", err)
	}
	return p
}

// captureFake is an IdentitySource recording every call in order. Start
// records "copy" first when the staged file is at dst: the copy was written
// while the service was down.
type captureFake struct {
	mu                                         sync.Mutex
	calls                                      []string
	dst                                        string
	notReady, version                          string
	readyErr, verErr, stopErr, startErr, waitE error
	starts                                     int
}

func newCaptureFake() *captureFake { return &captureFake{version: fixtureKCVersion} }

func (f *captureFake) record(c string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c)
}

func (f *captureFake) got() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *captureFake) Readiness(context.Context) (string, error) {
	f.record("readiness")
	return f.notReady, f.readyErr
}

func (f *captureFake) Version(context.Context) (string, error) {
	f.record("version")
	return f.version, f.verErr
}

func (f *captureFake) Stop(context.Context) error {
	f.record("stop")
	return f.stopErr
}

func (f *captureFake) Start(context.Context) error {
	if f.dst != "" {
		if _, err := os.Stat(f.dst); err == nil {
			f.record("copy")
		}
	}
	f.record("start")
	f.mu.Lock()
	f.starts++
	f.mu.Unlock()
	return f.startErr
}

func (f *captureFake) WaitReady(context.Context) error {
	f.record("ready")
	return f.waitE
}

func (f *captureFake) Quiesce(string) func() {
	f.record("quiesce")
	return func() { f.record("release") }
}

// captureStep is a StepCtx for a direct CaptureIdentity call, its job feed
// collected.
func captureStep(lines *[]string) *jobs.StepCtx {
	return &jobs.StepCtx{Ctx: context.Background(), JobID: "run-1006", Log: func(level, msg string) {
		*lines = append(*lines, level+": "+msg)
	}}
}

// TC-1006-07: a ready source runs readiness, version, quiesce, stop, copy,
// start, ready, release in that order, and the staged copy holds the data.
func TestCaptureIdentityCallOrder(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	writeIdentityDataFixture(t, data)
	f := newCaptureFake()
	f.dst = filepath.Join(t.TempDir(), "gen.identity")
	var lines []string
	res, err := CaptureIdentity(captureStep(&lines), f, data, f.dst)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"readiness", "version", "quiesce", "stop", "copy", "start", "ready", "release"}
	if got := f.got(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls %v, want %v", got, want)
	}
	// Directories: data, base, base/1, global, pg_tblspc.
	if res.Files != 3 || res.Dirs != 5 || res.Version != fixtureKCVersion || res.SizeBytes == 0 {
		t.Errorf("result %+v", res)
	}
	if _, err := os.Stat(f.dst); err != nil {
		t.Errorf("no staged copy: %v", err)
	}
}

// TC-1006-06: each failure refuses with its own sentence, which says the run
// wrote nothing; every failure after the stop starts the service again
// exactly once; the staged file is gone and the quiesce released; and the
// marker refusals come before any stop.
func TestCaptureIdentityFailsClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		setup     func(f *captureFake, data string)
		want      error
		afterStop bool
	}{
		"marker absent":     {setup: func(f *captureFake, _ string) { f.version = "" }, want: errIdentityVersionUnknown},
		"marker empty":      {setup: func(f *captureFake, _ string) { f.version = " \n" }, want: errIdentityVersionUnknown},
		"marker unreadable": {setup: func(f *captureFake, _ string) { f.verErr = errors.New("permission denied") }, want: errIdentityVersionUnknown},
		"marker too long": {setup: func(f *captureFake, _ string) { f.version = strings.Repeat("9", storeCaptureVersionLimit+1) },
			want: errIdentityVersionUnknown},
		"stop fails": {setup: func(f *captureFake, _ string) { f.stopErr = errors.New("exit status 1") }, want: errIdentityStopFailed, afterStop: true},
		"copy fails": {setup: func(_ *captureFake, data string) {
			if err := os.Symlink("/etc/passwd", filepath.Join(data, "link")); err != nil {
				panic(err)
			}
		}, want: errIdentityCopyFailed, afterStop: true},
		"start fails": {setup: func(f *captureFake, _ string) { f.startErr = errors.New("exit status 1") }, want: errIdentityStartFailed, afterStop: true},
		"ready fails": {setup: func(f *captureFake, _ string) { f.waitE = errors.New("unit inactive") }, want: errIdentityReadyFailed, afterStop: true},
	} {
		t.Run(name, func(t *testing.T) {
			data := filepath.Join(t.TempDir(), "data")
			writeIdentityDataFixture(t, data)
			f := newCaptureFake()
			tc.setup(f, data)
			dst := filepath.Join(t.TempDir(), "gen.identity")
			var lines []string
			_, err := CaptureIdentity(captureStep(&lines), f, data, dst)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			assertJobSentence(t, err.Error())
			if !strings.Contains(err.Error(), "captured nothing and wrote nothing") {
				t.Errorf("%q does not say the run wrote nothing", err)
			}
			if _, serr := os.Stat(dst); !errors.Is(serr, os.ErrNotExist) {
				t.Errorf("the staged file is left: %v", serr)
			}
			calls := f.got()
			if !tc.afterStop {
				if slices.Contains(calls, "stop") || slices.Contains(calls, "quiesce") || f.starts != 0 {
					t.Errorf("a marker refusal reached %v", calls)
				}
				return
			}
			if f.starts != 1 {
				t.Errorf("%d start(s), want exactly 1: %v", f.starts, calls)
			}
			if calls[len(calls)-1] != "release" {
				t.Errorf("calls %v, want the quiesce released last", calls)
			}
			if len(lines) == 0 {
				t.Error("the cause is not in the job feed")
			}
		})
	}
}

// TC-1006-01: a sign-in service that is not ready, or whose readiness cannot
// be read, fails the run at snapshot_identity with that state's sentence, or
// the "could not be read" one, before any stop, copy or start; nothing is
// staged, nothing written, and the job-failed alert carries the sentence.
func TestSnapshotIdentityRefusesASignInThatIsNotReady(t *testing.T) {
	const stateSentence = "Sign-in is starting."
	for name, setup := range map[string]func(*captureFake){
		"not ready":  func(f *captureFake) { f.notReady = stateSentence },
		"unreadable": func(f *captureFake) { f.readyErr = errors.New("ctx ended") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newCaptureFake()
			setup(f)
			h := newRunHarness(t, nil, runHarnessOpts{identity: f})
			jobID := h.submit(t, RunSpec{Reason: ReasonManual})
			j := h.waitTerminal(t, jobID)
			if j.Status != jobs.StatusFailed {
				t.Fatalf("job %s, want failed", j.Status)
			}
			if st := stepOf(t, h, jobID, identityCaptureStepName); st == nil || st.Status != jobs.StepFailed {
				t.Fatalf("%s = %+v, want failed", identityCaptureStepName, st)
			}
			want := errIdentityReadinessUnknown.Error()
			if f.notReady != "" {
				want = identityCaptureNotReady(stateSentence).Error()
				if !strings.Contains(j.Error, " "+stateSentence+" ") {
					t.Errorf("error %q does not carry the state's sentence", j.Error)
				}
			}
			if j.Error != want {
				t.Errorf("job error %q, want %q", j.Error, want)
			}
			assertJobSentence(t, j.Error)
			if got := f.got(); !reflect.DeepEqual(got, []string{"readiness"}) {
				t.Errorf("calls %v, want readiness only", got)
			}
			if e := h.stagingEntries(t); len(e) != 0 {
				t.Errorf("staging holds %v", e)
			}
			if n := h.agent.writeCount(); n != 0 {
				t.Errorf("%d generation write(s), want none", n)
			}
			list, err := newFunctionalAlerts(t, h).List(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, a := range list {
				found = found || (a.ID == "job-failed:"+jobID && a.Detail == j.Error)
			}
			if !found {
				t.Errorf("no job-failed:%s alert with the sentence in %+v", jobID, list)
			}
		})
	}
}

// TC-1006-07 (the workflow half): snapshot_identity follows snapshot_store,
// or snapshot_db with no store, with Retries 0, and only when Identity is
// set.
func TestRunWorkflowPlacesSnapshotIdentity(t *testing.T) {
	for _, tc := range []struct {
		store, identity bool
		want            []string
	}{
		{false, false, []string{"validate", "preflight", "snapshot_db", "fan_out"}},
		{true, false, []string{"validate", "preflight", "snapshot_db", storeCaptureStepName, "fan_out"}},
		{false, true, []string{"validate", "preflight", "snapshot_db", identityCaptureStepName, "fan_out"}},
		{true, true, []string{"validate", "preflight", "snapshot_db", storeCaptureStepName, identityCaptureStepName, "fan_out"}},
	} {
		cfg := RunConfig{}
		if tc.store {
			cfg.SecretStore = newFakeSecretStore()
		}
		if tc.identity {
			cfg.Identity = newCaptureFake()
		}
		wf := RunWorkflow(nil, cfg)
		var names []string
		for _, st := range wf.Steps {
			names = append(names, st.Name)
			if st.Name == identityCaptureStepName && st.Retries != 0 {
				t.Errorf("%s retries %d, want 0", st.Name, st.Retries)
			}
		}
		if !reflect.DeepEqual(names[:len(tc.want)], tc.want) {
			t.Errorf("store %v identity %v: steps %v, want prefix %v", tc.store, tc.identity, names, tc.want)
		}
	}
}

// A run with a sign-in service writes the sign-in data into its archive and
// its manifest the versions that wrote it; with none, it writes neither.
func TestBackupRunCarriesTheSignInData(t *testing.T) {
	f := newCaptureFake()
	h := newRunHarness(t, nil, runHarnessOpts{identity: f})
	jobID := h.submit(t, RunSpec{Reason: ReasonManual})
	if j := h.waitTerminal(t, jobID); j.Status != jobs.StatusSucceeded {
		t.Fatalf("job %s: %s", j.Status, j.Error)
	}
	m := writtenManifest(t, h, jobID)
	if m.IdentityVersions == nil || *m.IdentityVersions != (IdentityVersions{Keycloak: fixtureKCVersion, PostgresMajor: fixturePGMajor}) {
		t.Errorf("identityVersions = %+v", m.IdentityVersions)
	}
	var data, version bool
	for _, e := range m.Entries {
		data = data || e.Path == identityPGVersionArchivePath
		version = version || e.Path == identityVersionArchivePath
	}
	if !data || !version {
		t.Errorf("manifest entries lack the sign-in members: %+v", m.Entries)
	}
	if e := h.stagingEntries(t); len(e) != 0 {
		t.Errorf("staging holds %v after the run", e)
	}

	plain := newRunHarness(t, nil, runHarnessOpts{})
	jobID = plain.submit(t, RunSpec{Reason: ReasonManual})
	if j := plain.waitTerminal(t, jobID); j.Status != jobs.StatusSucceeded {
		t.Fatalf("job %s: %s", j.Status, j.Error)
	}
	m = writtenManifest(t, plain, jobID)
	if m.IdentityVersions != nil || slices.Contains(stepNames(t, plain, jobID), identityCaptureStepName) {
		t.Errorf("a run with no sign-in service captured it: %+v", m.IdentityVersions)
	}
	for _, e := range m.Entries {
		if strings.HasPrefix(e.Path, "identity/") {
			t.Errorf("a run with no sign-in service holds %s", e.Path)
		}
	}
}

// assembleWithIdentity assembles a minimal archive with the capture at p,
// and a trust dir holding an identity CA pair that must stay out.
func assembleWithIdentity(t *testing.T, p string) (*Manifest, []byte, error) {
	t.Helper()
	dir := t.TempDir()
	trust := filepath.Join(dir, "trust")
	if err := os.MkdirAll(trust, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(trust, "mesh-ca.key"), "K")
	writeTestFile(t, filepath.Join(trust, "mesh-ca.pem"), "P")
	writeTestFile(t, filepath.Join(trust, "identity-ca.key"), "IDENTITY-CA-KEY")
	writeTestFile(t, filepath.Join(trust, "identity-ca.pem"), "IDENTITY-CA-PEM")
	snap := filepath.Join(dir, "snapshot.db")
	writeTestFile(t, snap, "SNAP")
	var buf bytes.Buffer
	m, err := Assemble(&buf, AssembleOptions{
		Sources: IdentitySources{TrustDir: trust}, SnapshotPath: snap, GenerationID: "20261206T000000Z-j-full",
		ClusterID: "home1", KeyID: "k", Scope: proto.BackupScopeFull, ControlPlaneVersion: "2026.12.1", IdentityCapture: p,
	})
	return m, buf.Bytes(), err
}

// TC-1006-02: the archive holds identity/data and everything under it,
// directories (the empty one included) TypeDir 0700 and files 0600 with no
// owner, then identity/keycloak-version; the inner manifest carries the
// versions and a dir type for each directory; no identity-CA member is in
// it, and the manifest version is unchanged.
func TestAssembleWritesTheSignInMembers(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	files := writeIdentityDataFixture(t, data)
	m, tarBytes, err := assembleWithIdentity(t, stageIdentityFixture(t, data, fixtureKCVersion))
	if err != nil {
		t.Fatal(err)
	}
	if m.ManifestVersion != manifestVersionPreStore {
		t.Errorf("manifest version %d, want %d", m.ManifestVersion, manifestVersionPreStore)
	}
	inner := firstTarMember(t, tarBytes)
	want := IdentityVersions{Keycloak: fixtureKCVersion, PostgresMajor: fixturePGMajor}
	if inner.IdentityVersions == nil || *inner.IdentityVersions != want {
		t.Errorf("inner identityVersions = %+v, want %+v", inner.IdentityVersions, want)
	}
	dirs := map[string]bool{"identity/data": true, "identity/data/base": true, "identity/data/base/1": true,
		"identity/data/global": true, "identity/data/pg_tblspc": true}
	seen := map[string]bool{}
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(h.Name, "trust/identity-ca") {
			t.Errorf("the archive holds %s", h.Name)
		}
		if !strings.HasPrefix(h.Name, "identity/") {
			continue
		}
		seen[h.Name] = true
		if h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" {
			t.Errorf("%s carries an owner: %d/%d %q/%q", h.Name, h.Uid, h.Gid, h.Uname, h.Gname)
		}
		switch {
		case dirs[h.Name]:
			if h.Typeflag != tar.TypeDir || h.Mode != 0o700 {
				t.Errorf("%s: type %c mode %o, want a 0700 directory", h.Name, h.Typeflag, h.Mode)
			}
		case h.Name == identityVersionArchivePath:
			b, _ := io.ReadAll(tr)
			if string(b) != fixtureKCVersion {
				t.Errorf("version member %q", b)
			}
		default:
			b, _ := io.ReadAll(tr)
			rel := strings.TrimPrefix(h.Name, "identity/data/")
			if h.Typeflag != tar.TypeReg || h.Mode != 0o600 || !bytes.Equal(b, files[rel]) {
				t.Errorf("%s: type %c mode %o, want the fixture's bytes at 0600", h.Name, h.Typeflag, h.Mode)
			}
		}
	}
	for d := range dirs {
		if !seen[d] {
			t.Errorf("no %s directory member", d)
		}
	}
	for rel := range files {
		if !seen["identity/data/"+rel] {
			t.Errorf("no member for %s", rel)
		}
	}
	if !seen[identityVersionArchivePath] {
		t.Error("no version member")
	}
	for _, e := range inner.Entries {
		if dirs[e.Path] != (e.Type == manifestEntryDir) || (e.Type == manifestEntryDir && (e.SizeBytes != 0 || e.SHA256 != "")) {
			t.Errorf("manifest entry %+v", e)
		}
	}
}

// identityTar writes a staged identity copy holding exactly hdrs.
func identityTar(t *testing.T, hdrs []*tar.Header) string {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range hdrs {
		h.ModTime = time.Now()
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := tw.Write(bytes.Repeat([]byte("1"), int(h.Size))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "gen.identity")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TC-1006-08: assemble refuses a capture with no data file, no PG_VERSION,
// no version member, an entry outside identity/ or one that is neither a
// directory nor a regular file, with errIdentityCaptureMissing.
func TestAssembleRefusesAnIncompleteSignInCapture(t *testing.T) {
	dir := func(n string) *tar.Header { return &tar.Header{Name: n, Typeflag: tar.TypeDir, Mode: 0o700} }
	reg := func(n string) *tar.Header { return &tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o600, Size: 2} }
	good := func() []*tar.Header {
		return []*tar.Header{dir("identity/data"), reg(identityPGVersionArchivePath), reg("identity/data/base"), reg(identityVersionArchivePath)}
	}
	for name, hdrs := range map[string][]*tar.Header{
		"no data file":     {dir("identity/data"), reg(identityVersionArchivePath)},
		"no PG_VERSION":    {dir("identity/data"), reg("identity/data/base"), reg(identityVersionArchivePath)},
		"no version":       {dir("identity/data"), reg(identityPGVersionArchivePath), reg("identity/data/base")},
		"outside":          append(good(), reg("trust/identity-ca.key")),
		"symlink":          append(good(), &tar.Header{Name: "identity/data/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}),
		"dir outside data": append(good(), dir("identity/other")),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := assembleWithIdentity(t, identityTar(t, hdrs))
			if !errors.Is(err, errIdentityCaptureMissing) {
				t.Fatalf("err = %v, want errIdentityCaptureMissing", err)
			}
		})
	}
	if _, _, err := assembleWithIdentity(t, identityTar(t, good())); err != nil {
		t.Fatalf("the complete capture: %v", err)
	}
}

// TC-1006-08 (the run half): a run whose sign-in data has no PG_VERSION
// fails at assemble with errIdentityCaptureMissing, leaves no staged file
// and writes nothing; and assemble with a sign-in service and no step-3c
// result refuses before reading anything.
func TestBackupRunNeverWritesAnArchiveWithoutTheSignInData(t *testing.T) {
	h := newRunHarness(t, nil, runHarnessOpts{identity: newCaptureFake()})
	if err := os.Remove(filepath.Join(h.sources.IdentityDataDir, "PG_VERSION")); err != nil {
		t.Fatal(err)
	}
	jobID := h.submit(t, RunSpec{Reason: ReasonManual})
	j := h.waitTerminal(t, jobID)
	if j.Status != jobs.StatusFailed || j.Error != string(errIdentityCaptureMissing) {
		t.Fatalf("job %s %q, want failed with %q", j.Status, j.Error, errIdentityCaptureMissing)
	}
	if st := stepOf(t, h, jobID, "assemble"); st == nil || st.Status != jobs.StepFailed {
		t.Fatalf("assemble step = %+v, want failed", st)
	}
	if n := h.agent.writeCount(); n != 0 {
		t.Errorf("%d write(s), want none", n)
	}
	if e := h.stagingEntries(t); len(e) != 0 {
		t.Errorf("staging holds %v after the failure", e)
	}

	sc := &jobs.StepCtx{Ctx: context.Background(), JobID: "j", PriorResults: map[string]json.RawMessage{}}
	tgt, _ := json.Marshal(runTarget{PartUUID: "p", NodeID: "n", GenerationID: "20261206T000000Z-j-full", Scope: proto.BackupScopeFull})
	pre, _ := json.Marshal(runPreflightResult{StagingRoot: t.TempDir()})
	snap, _ := json.Marshal(runSnapshotResult{StagingName: "20261206T000000Z-j-full.db"})
	fan, _ := json.Marshal(runFanOutResult{})
	sc.PriorResults["validate"], sc.PriorResults["preflight"], sc.PriorResults["snapshot_db"], sc.PriorResults["fan_out"] = tgt, pre, snap, fan
	if _, err := runAssemble(RunConfig{Identity: newCaptureFake()})(sc); !errors.Is(err, errIdentityCaptureMissing) {
		t.Fatalf("assemble with no step-3c result = %v, want %v", err, errIdentityCaptureMissing)
	}
}

// TC-1006-09: the staging guard counts the sign-in data's staged copy once,
// as IdentityCopyBytes, and its data tree inside the identity set, which the
// tar and the sealed archive each carry (F-1006-05, F-1006-11).
func TestStagingGuardCountsTheSignInDataCopies(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	files := writeIdentityDataFixture(t, data)
	var n uint64
	for _, b := range files {
		n += uint64(len(b))
	}
	const db = 1000
	src := IdentitySources{IdentityDataDir: data}
	set := MeasureIdentitySet(src, db)
	if want := uint64(db) + n; set != want {
		t.Fatalf("MeasureIdentitySet = %d, want %d (database + the sign-in data tree)", set, want)
	}
	cfg := RunConfig{Sources: src, Identity: newCaptureFake()}
	if got := cfg.identityStagingBytes(); got != n {
		t.Fatalf("identityStagingBytes = %d, want %d", got, n)
	}
	if got := (RunConfig{Sources: src}).identityStagingBytes(); got != 0 {
		t.Errorf("with no sign-in service identityStagingBytes = %d, want 0", got)
	}
	peak := uint64(db) + n + 2*set
	for name, tc := range map[string]struct {
		free uint64
		ok   bool
	}{
		// (a) short by less than the staged copy: without the copy term it
		// would pass.
		"short by less than the copy": {StagingReserveBytes + peak - 1, false},
		// (b) covers the staged copy and one archive copy of the data, but
		// not the second: without the data in the identity set it would pass.
		"short of the archive term": {StagingReserveBytes + db + n + 2*(set-n) + n, false},
		// (c) enough.
		"enough": {StagingReserveBytes + peak, true},
	} {
		b, err := planStagingFor("/staging", tc.free, db, set, 0, cfg.identityStagingBytes(), 0, 0)
		if b.PeakBytes != peak || b.IdentityCopyBytes != n || b.StoreBytes != 0 {
			t.Errorf("%s: budget %+v, want peak %d with the copy's %d", name, b, peak, n)
		}
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, tc.ok)
		}
		if err != nil && (!errors.Is(err, ErrStagingFull) || !strings.Contains(err.Error(), "staged copy of the sign-in data")) {
			t.Errorf("%s: %v does not name the sign-in data's copy", name, err)
		}
	}
}

// TC-1006-09 (the run half): a run measures the sign-in data copy at
// snapshot_db, and a partition too small for it is refused there, before
// any stop.
func TestStagingGuardRefusesTheSignInCopyBeforeAnyStop(t *testing.T) {
	f := newCaptureFake()
	h := newRunHarness(t, nil, runHarnessOpts{identity: f})
	jobID := h.submit(t, RunSpec{Reason: ReasonManual})
	if j := h.waitTerminal(t, jobID); j.Status != jobs.StatusSucceeded {
		t.Fatalf("job %s: %s", j.Status, j.Error)
	}
	var snap runSnapshotResult
	if err := json.Unmarshal(stepOf(t, h, jobID, "snapshot_db").Result, &snap); err != nil {
		t.Fatal(err)
	}
	if want := treeBytes(h.sources.IdentityDataDir); snap.Budget.IdentityCopyBytes != want || want == 0 {
		t.Errorf("snapshot_db budget identityCopyBytes = %d, want %d", snap.Budget.IdentityCopyBytes, want)
	}

	// A sparse file no disk holds three times over.
	short := newCaptureFake()
	h2 := newRunHarness(t, nil, runHarnessOpts{identity: short})
	big, err := os.Create(filepath.Join(h2.sources.IdentityDataDir, "base", "huge"))
	if err != nil {
		t.Fatal(err)
	}
	if err := big.Truncate(8 << 40); err != nil {
		_ = big.Close()
		t.Skipf("this filesystem holds no 8 TiB sparse file: %v", err)
	}
	_ = big.Close()
	jobID = h2.submit(t, RunSpec{Reason: ReasonManual})
	j := h2.waitTerminal(t, jobID)
	if j.Status != jobs.StatusFailed {
		t.Fatalf("job %s, want failed", j.Status)
	}
	if st := stepOf(t, h2, jobID, "snapshot_db"); st == nil || st.Status != jobs.StepFailed || !strings.Contains(j.Error, "staged copy of the sign-in data") {
		t.Fatalf("snapshot_db = %+v, error %q; want the staging refusal there", st, j.Error)
	}
	if slices.Contains(short.got(), "stop") || len(short.got()) != 0 {
		t.Errorf("the source was called before the refusal: %v", short.got())
	}
}

// TC-1006-05 (the unit half): the report's warning carries the SR-6
// sentence when the sign-in data was staged, and not otherwise.
func TestRestoreWarningStatesSR6(t *testing.T) {
	if w := identityRestoreWarning(ManifestVersion, nil, true); !strings.Contains(w, restoreSignInWarning) ||
		!strings.Contains(w, "a person removed since then can sign in again") {
		t.Errorf("with sign-in data: %q", w)
	}
	if w := identityRestoreWarning(ManifestVersion, nil, false); strings.Contains(w, "SIGN-IN IS BACK") {
		t.Errorf("without sign-in data: %q", w)
	}
}
