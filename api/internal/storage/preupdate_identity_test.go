//go:build unix

package storage

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/sealrotate"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The identity data's pre-update copy (geekdojo/geekdojo-brain#1008).

// fakeIdentity is an IdentitySource that records every call into a shared
// order, with the rig's lock and free reading, so one slice shows the whole
// sequence.
type fakeIdentity struct {
	rig        *identityRig
	notReady   string
	readyErr   error
	version    string
	verErr     error
	stopErr    error
	startErr   error
	waitErr    error
	startCalls int
}

func (f *fakeIdentity) Readiness(context.Context) (string, error) {
	f.rig.record("readiness")
	return f.notReady, f.readyErr
}

func (f *fakeIdentity) Version(context.Context) (string, error) {
	f.rig.record("marker")
	return f.version, f.verErr
}

func (f *fakeIdentity) Stop(context.Context) error {
	f.rig.record("stop-db")
	return f.stopErr
}

// Start records "write" first when the staged copy is on disk: the copy is
// written while the service is down, and Start is the first call after it.
func (f *fakeIdentity) Start(context.Context) error {
	f.startCalls++
	if _, err := os.Stat(f.rig.copyPath + ".partial"); err == nil {
		f.rig.record("write")
	}
	f.rig.record("start-kc")
	return f.startErr
}

func (f *fakeIdentity) WaitReady(context.Context) error {
	f.rig.record("wait-ready")
	return f.waitErr
}

// Quiesce's release records "publish" first when the published copy is no
// longer the previous one: it was published while the quiesce was held.
func (f *fakeIdentity) Quiesce(jobID string) func() {
	f.rig.record("quiesce")
	return func() {
		if b, err := os.ReadFile(f.rig.copyPath); err == nil && !bytes.Equal(b, f.rig.previous) {
			f.rig.record("publish")
		}
		f.rig.record("quiesce-release")
	}
}

// orderLock is an UpdateLock recording into the shared order.
type orderLock struct {
	rig *identityRig
	err error
}

func (l *orderLock) AcquireForUpdate(ctx context.Context, jobID string) error {
	if l.err != nil {
		l.rig.record("lock-refused")
		return l.err
	}
	l.rig.record("lock")
	return nil
}

func (l *orderLock) Release(string) { l.rig.record("lock-release") }

type identityRig struct {
	mu        sync.Mutex
	order     []string
	src       *fakeIdentity
	lock      *orderLock
	free      uint64
	freeErr   error
	c         *PreUpdateCopier
	rec       *logkittest.Recorder
	dataDir   string
	copyPath  string
	asidePath string
	previous  []byte
	lines     []string
}

func (r *identityRig) record(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.order = append(r.order, s)
}

func (r *identityRig) freeSpace(string) (uint64, error) {
	r.record("space")
	return r.free, r.freeErr
}

const (
	pgFileA = "pg-control-bytes-91a"
	pgFileB = "pg-heap-bytes-91b"
)

// newIdentityRig builds a PostgreSQL-shaped data directory: nested files at
// 0600 and 0640, an empty pg_tblspc at 0700, and a published previous copy.
func newIdentityRig(t *testing.T) *identityRig {
	t.Helper()
	root := t.TempDir()
	data := filepath.Join(root, "identity-db", "data")
	mustMkdirAll(t, filepath.Join(data, "base", "1"))
	mustMkdirAll(t, filepath.Join(data, "pg_tblspc"))
	if err := os.Chmod(filepath.Join(data, "pg_tblspc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "PG_VERSION"), []byte(pgFileA), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "base", "1", "1259"), []byte(pgFileB), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(data, "base", "1", "1259"), 0o640); err != nil {
		t.Fatal(err)
	}
	copyPath := filepath.Join(root, "identity-preupdate.tar")
	previous := []byte("the previous identity copy")
	if err := os.WriteFile(copyPath, previous, 0o600); err != nil {
		t.Fatal(err)
	}
	log, rec := logkittest.New()
	asidePath := filepath.Join(root, "identity-rolled-back.tar")
	r := &identityRig{rec: rec, dataDir: data, copyPath: copyPath, asidePath: asidePath, previous: previous, free: 1 << 50}
	r.src = &fakeIdentity{rig: r, version: "26.8.2"}
	r.lock = &orderLock{rig: r}
	c, err := NewIdentityPreUpdateCopier(IdentityPreUpdateDeps{Source: r.src, Lock: r.lock, DataDir: data, CopyPath: copyPath,
		AsidePath: asidePath, Free: r.freeSpace, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	r.c = c
	return r
}

func (r *identityRig) run(ctx context.Context) (json.RawMessage, error) {
	sc := &jobs.StepCtx{Ctx: ctx, JobID: "upd-9", Log: func(level, msg string) {
		r.lines = append(r.lines, level+": "+msg)
	}}
	return r.c.CopyBeforeUpdate(sc)
}

// TC-1008-06: a successful copy runs in exactly this order, returns the
// counts and the version, and logs one INFO record with no data bytes.
func TestIdentityPreUpdateCopier_CallOrder(t *testing.T) {
	r := newIdentityRig(t)
	got, err := r.run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"lock", "readiness", "marker", "space", "quiesce", "stop-db", "write", "start-kc", "wait-ready", "publish", "quiesce-release", "lock-release"}
	if !reflect.DeepEqual(r.order, want) {
		t.Fatalf("order\n got %v\nwant %v", r.order, want)
	}
	var res preUpdateCopyResult
	if err := json.Unmarshal(got, &res); err != nil {
		t.Fatal(err)
	}
	// Directories: data, base, base/1, pg_tblspc.
	wantRes := preUpdateCopyResult{Copied: true, Version: "26.8.2", Files: 2, Dirs: 4, SizeBytes: uint64(len(pgFileA) + len(pgFileB))}
	if res != wantRes {
		t.Errorf("result %+v, want %+v", res, wantRes)
	}
	recs := r.rec.Matching(slog.LevelInfo, "sign-in data copied before an OS update")
	if len(recs) != 1 {
		t.Fatalf("%d INFO record(s), want 1: %s", len(recs), r.rec.Text())
	}
	for k, w := range map[string]string{"component": "identity", "event": "identity.preupdate_copy", "outcome": "copied",
		"version": "26.8.2", "files": "2", "dirs": "4", "job_id": "upd-9"} {
		if v, _ := logkittest.Attr(recs[0], k); v != w {
			t.Errorf("%s = %q, want %q", k, v, w)
		}
	}
	text := r.rec.Text() + strings.Join(r.lines, "\n")
	if strings.Contains(text, pgFileA) || strings.Contains(text, pgFileB) {
		t.Error("identity data bytes reached a log record or job line")
	}
	if strings.Contains(strings.ToLower(strings.Join(r.lines, "\n")), "keycloak") {
		t.Errorf("a job line names the vendor: %v", r.lines)
	}

	// With no marker the version is "" and no version member is written.
	r2 := newIdentityRig(t)
	r2.src.version = ""
	got, err = r2.run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(got, &res); err != nil || res.Version != "" || !res.Copied {
		t.Fatalf("no marker: result %s (%v)", got, err)
	}
}

// TC-1008-07: every refusal opens with the identity prefix, names no path,
// vendor or engine text, leaves the previous copy byte-identical and no
// .partial, releases the lock and the quiesce, starts the service again
// after a failure that follows the stop, and logs one ERROR record.
func TestIdentityPreUpdateCopier_FailsClosed(t *testing.T) {
	engine := errors.New("FATAL: keycloak /var/lib/rasputin/identity-db/data: pq: oh no")
	for name, tc := range map[string]struct {
		set       func(r *identityRig)
		ctx       func() (context.Context, context.CancelFunc)
		stage     string
		afterStop bool
		// starts is how many times Start must have run.
		starts int
		lock   bool // the lock was taken
		quiet  bool // the quiesce was taken
	}{
		"lock wait runs out": {set: func(r *identityRig) { r.lock.err = context.DeadlineExceeded }, stage: "lock",
			ctx: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx, func() {}
			}},
		"not ready":         {set: func(r *identityRig) { r.src.notReady = "Sign-in is starting." }, stage: "readiness", lock: true},
		"readiness unknown": {set: func(r *identityRig) { r.src.readyErr = engine }, stage: "readiness", lock: true},
		"marker unreadable": {set: func(r *identityRig) { r.src.verErr = engine }, stage: "version", lock: true},
		"space short":       {set: func(r *identityRig) { r.free = StagingReserveBytes }, stage: "space", lock: true},
		"space unreadable":  {set: func(r *identityRig) { r.freeErr = engine }, stage: "space", lock: true},
		"stop fails":        {set: func(r *identityRig) { r.src.stopErr = engine }, stage: "stop", starts: 1, lock: true, quiet: true, afterStop: true},
		"write fails":       {set: func(r *identityRig) { symlinkInto(t, r.dataDir) }, stage: "copy", starts: 1, lock: true, quiet: true, afterStop: true},
		"start fails":       {set: func(r *identityRig) { r.src.startErr = engine }, stage: "start", starts: 1, lock: true, quiet: true, afterStop: true},
		"wait ready fails":  {set: func(r *identityRig) { r.src.waitErr = engine }, stage: "ready", starts: 1, lock: true, quiet: true, afterStop: true},
		"publish fails": {set: func(r *identityRig) {
			if err := os.Remove(r.copyPath); err != nil {
				t.Fatal(err)
			}
			mustMkdirAll(t, filepath.Join(r.copyPath, "x"))
		}, stage: "publish", starts: 1, lock: true, quiet: true, afterStop: true},
	} {
		t.Run(name, func(t *testing.T) {
			r := newIdentityRig(t)
			tc.set(r)
			ctx, cancel := context.Background(), context.CancelFunc(func() {})
			if tc.ctx != nil {
				ctx, cancel = tc.ctx()
			}
			defer cancel()
			before, _ := os.ReadFile(r.copyPath)
			_, err := r.run(ctx)
			if err == nil {
				t.Fatal("CopyBeforeUpdate succeeded")
			}
			s := err.Error()
			if !strings.HasPrefix(s, IdentityUpdateCopyRefused) || !strings.HasSuffix(s, ".") {
				t.Errorf("sentence %q does not open with the identity refusal or end with a full stop", s)
			}
			if strings.Contains(strings.ToLower(s), "keycloak") || strings.Contains(s, "/") || strings.Contains(s, "FATAL") || strings.Contains(s, "pq:") {
				t.Errorf("sentence %q carries a path, the vendor or engine text", s)
			}
			if name == "not ready" && !strings.Contains(s, "Sign-in is starting.") {
				t.Errorf("sentence %q does not carry the state's own sentence", s)
			}
			if name == "space short" && !strings.Contains(s, "2.0 GiB") {
				t.Errorf("sentence %q does not name the reserve", s)
			}
			if name != "publish fails" {
				after, _ := os.ReadFile(r.copyPath)
				if sha256.Sum256(before) != sha256.Sum256(after) {
					t.Error("the previous copy changed")
				}
			}
			if _, err := os.Stat(r.copyPath + ".partial"); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a .partial remains: %v", err)
			}
			count := func(s string) int {
				n := 0
				for _, o := range r.order {
					if o == s {
						n++
					}
				}
				return n
			}
			if tc.lock && (count("lock") != 1 || count("lock-release") != 1) {
				t.Errorf("lock taken %d, released %d; want 1 and 1: %v", count("lock"), count("lock-release"), r.order)
			}
			if !tc.lock && count("lock-release") != 0 {
				t.Errorf("a lock never taken was released: %v", r.order)
			}
			if tc.quiet && (count("quiesce") != 1 || count("quiesce-release") != 1) {
				t.Errorf("quiesce taken %d, released %d; want 1 and 1: %v", count("quiesce"), count("quiesce-release"), r.order)
			}
			if !tc.quiet && (count("quiesce") != 0 || count("stop-db") != 0) {
				t.Errorf("a refusal before the stop quiesced or stopped: %v", r.order)
			}
			if r.src.startCalls != tc.starts {
				t.Errorf("Start ran %d time(s), want %d", r.src.startCalls, tc.starts)
			}
			recs := r.rec.AtLevel(slog.LevelError)
			if len(recs) != 1 {
				t.Fatalf("%d ERROR record(s), want 1: %s", len(recs), r.rec.Text())
			}
			for k, w := range map[string]string{"component": "identity", "event": "identity.preupdate_copy", "outcome": "refused", "stage": tc.stage, "job_id": "upd-9"} {
				if v, _ := logkittest.Attr(recs[0], k); v != w {
					t.Errorf("%s = %q, want %q", k, v, w)
				}
			}
			if e, _ := logkittest.Attr(recs[0], "err"); e == "" {
				t.Error("the ERROR record has no err")
			}
		})
	}
}

// tarHeaders reads every header and member of the tar at p.
func tarHeaders(t *testing.T, p string) (map[string]*tar.Header, map[string]string) {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	hdrs, bodies := map[string]*tar.Header{}, map[string]string{}
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return hdrs, bodies
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		hdrs[hdr.Name], bodies[hdr.Name] = hdr, string(b)
	}
}

// TC-1008-08: the published copy is 0600 and holds identity/data and every
// directory and regular file below it with its own mode bits and numeric
// owner, then identity/keycloak-version (0600) holding exactly the marker
// when one exists. A symlink or a FIFO refuses the copy.
func TestIdentityPreUpdateCopier_Layout(t *testing.T) {
	for _, marker := range []string{"26.8.2", ""} {
		r := newIdentityRig(t)
		r.src.version = marker
		if _, err := r.run(context.Background()); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(r.copyPath)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("copy mode %v, %v; want 0600", info, err)
		}
		hdrs, bodies := tarHeaders(t, r.copyPath)
		// The walk the tar must match.
		want := map[string]fs.FileInfo{}
		err = filepath.WalkDir(r.dataDir, func(p string, _ fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(r.dataDir, p)
			fi, err := os.Lstat(p)
			want[filepath.ToSlash(filepath.Join("identity/data", rel))] = fi
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		for name, fi := range want {
			h, ok := hdrs[name]
			if !ok {
				t.Errorf("marker %q: no member %s", marker, name)
				continue
			}
			st := fi.Sys().(*syscall.Stat_t)
			wantType := byte(tar.TypeReg)
			if fi.IsDir() {
				wantType = tar.TypeDir
			}
			if h.Typeflag != wantType || h.Mode != int64(fi.Mode().Perm()) || h.Uid != int(st.Uid) || h.Gid != int(st.Gid) {
				t.Errorf("%s: type %c mode %o uid %d gid %d; want %c %o %d %d", name, h.Typeflag, h.Mode, h.Uid, h.Gid,
					wantType, fi.Mode().Perm(), st.Uid, st.Gid)
			}
		}
		if h := hdrs["identity/data/pg_tblspc"]; h == nil || h.Typeflag != tar.TypeDir || h.Mode != 0o700 {
			t.Errorf("the empty pg_tblspc is %+v, want a 0700 directory", h)
		}
		if h := hdrs["identity/data/base/1/1259"]; h == nil || h.Mode != 0o640 || bodies["identity/data/base/1/1259"] != pgFileB {
			t.Errorf("base/1/1259 is %+v, want 0640 with its bytes", h)
		}
		v, ok := hdrs[identityVersionArchivePath]
		switch {
		case marker != "" && (!ok || v.Mode != 0o600 || bodies[identityVersionArchivePath] != marker):
			t.Errorf("version member %+v %q, want 0600 holding %q", v, bodies[identityVersionArchivePath], marker)
		case marker == "" && ok:
			t.Error("a version member was written with no marker")
		}
		extra := len(hdrs) - len(want)
		if marker != "" {
			extra--
		}
		if extra != 0 {
			t.Errorf("marker %q: %d member(s) beyond the data and the marker", marker, extra)
		}
	}

	for name, plant := range map[string]func(dir string) error{
		"symlink": func(dir string) error { return os.Symlink("/etc/passwd", filepath.Join(dir, "link")) },
		"fifo":    func(dir string) error { return syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600) },
	} {
		r := newIdentityRig(t)
		if err := plant(r.dataDir); err != nil {
			t.Fatal(err)
		}
		if _, err := r.run(context.Background()); err == nil || err.Error() != identityRefusals.copy.Error() {
			t.Errorf("%s: err = %v, want the copy refusal", name, err)
		}
	}
}

// TC-1008-09: the store instance refuses a disk below its data plus the
// 2 GiB reserve with the store's prefix and the sizes, and never stops the
// store.
func TestPreUpdateCopier_StoreRefusesShortSpace(t *testing.T) {
	r := newCopierRig(t)
	size, err := DirBytes(r.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	r.free = size + StagingReserveBytes - 1
	_, err = r.run(context.Background())
	if err == nil || !strings.HasPrefix(err.Error(), sealrotate.UpdateCopyRefused+" This control plane has ") ||
		!strings.Contains(err.Error(), "plus a reserve of 2.0 GiB") {
		t.Fatalf("err = %v, want the store's space refusal with the sizes", err)
	}
	if slices.ContainsFunc(r.store.got(), func(c string) bool { return strings.HasPrefix(c, "stop") }) {
		t.Error("the store was stopped")
	}
	r.free = size + StagingReserveBytes
	if _, err := r.run(context.Background()); err != nil {
		t.Fatalf("at the boundary: %v", err)
	}
}

// TC-1008-10: the identity copy's retirement: present is removed and
// logged retired; absent is nil and logged absent; a failed removal returns
// an error, leaves the path and logs retire_failed with its stage.
func TestIdentityPreUpdateCopier_Retire(t *testing.T) {
	attrs := func(t *testing.T, rc slog.Record, want map[string]string) {
		t.Helper()
		want["component"], want["event"] = "identity", "identity.preupdate_copy"
		for k, w := range want {
			if v, _ := logkittest.Attr(rc, k); v != w {
				t.Errorf("%s = %q, want %q", k, v, w)
			}
		}
	}

	r := newIdentityRig(t)
	if err := r.c.RetireCopy(context.Background(), "job-9"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(r.copyPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the copy is still there: %v", err)
	}
	if recs := copyRetireRecords(r, slog.LevelInfo); len(recs) != 1 {
		t.Fatalf("%d INFO record(s), want 1", len(recs))
	} else {
		attrs(t, recs[0], map[string]string{"outcome": "retired", "job_id": "job-9"})
	}

	r = newIdentityRig(t)
	if err := os.Remove(r.copyPath); err != nil {
		t.Fatal(err)
	}
	if err := r.c.RetireCopy(context.Background(), "job-9"); err != nil {
		t.Fatalf("absent: %v", err)
	}
	if recs := copyRetireRecords(r, slog.LevelInfo); len(recs) != 1 {
		t.Fatalf("absent: %d INFO record(s), want 1", len(recs))
	} else {
		attrs(t, recs[0], map[string]string{"outcome": "absent", "job_id": "job-9"})
	}

	r = newIdentityRig(t)
	if err := os.Remove(r.copyPath); err != nil {
		t.Fatal(err)
	}
	mustMkdirAll(t, filepath.Join(r.copyPath, "member"))
	if err := r.c.RetireCopy(context.Background(), "job-9"); err == nil {
		t.Fatal("RetireCopy = nil, want the removal's error")
	}
	if _, err := os.Stat(filepath.Join(r.copyPath, "member")); err != nil {
		t.Fatalf("the copy's path is gone: %v", err)
	}
	if recs := r.rec.AtLevel(slog.LevelError); len(recs) != 1 {
		t.Fatalf("%d ERROR record(s), want 1", len(recs))
	} else {
		attrs(t, recs[0], map[string]string{"outcome": "retire_failed", "stage": "remove", "job_id": "job-9"})
	}
}

// copyRetireRecords are the copy's own retirement records at level, without
// the set-aside copy's.
func copyRetireRecords(r *identityRig, level slog.Level) []slog.Record {
	var out []slog.Record
	for _, rc := range r.rec.AtLevel(level) {
		if e, _ := logkittest.Attr(rc, "event"); e == "identity.preupdate_copy" {
			out = append(out, rc)
		}
	}
	return out
}

// asideRetireRecords are the set-aside copy's retirement records.
func asideRetireRecords(rec *logkittest.Recorder) []slog.Record {
	var out []slog.Record
	for _, rc := range rec.Records() {
		if e, _ := logkittest.Attr(rc, "event"); e == "identity.aside_retire" {
			out = append(out, rc)
		}
	}
	return out
}

// assertAsideRecord checks one set-aside retirement record's level and
// fields.
func assertAsideRecord(t *testing.T, recs []slog.Record, level slog.Level, want map[string]string) {
	t.Helper()
	if len(recs) != 1 {
		t.Fatalf("%d identity.aside_retire record(s), want 1", len(recs))
	}
	if recs[0].Level != level {
		t.Errorf("level %v, want %v", recs[0].Level, level)
	}
	want["component"], want["cause"], want["job_id"] = "identity", "commit", "job-9"
	for k, w := range want {
		if v, _ := logkittest.Attr(recs[0], k); v != w {
			t.Errorf("%s = %q, want %q", k, v, w)
		}
	}
}

// TC-1009-23: the commit retires the copy, then the set-aside copy, and
// syncs the directory: both files are gone and the set-aside copy's line is
// INFO retired with cause=commit. An absent set-aside copy is retired and
// logged absent. A failed remove, or a failed directory sync, logs ERROR
// retire_failed with its stage and cause and returns the error, and the copy
// is still retired.
func TestIdentityPreUpdateCopier_RetireAside(t *testing.T) {
	r := newIdentityRig(t)
	if err := os.WriteFile(r.asidePath, []byte("the set-aside data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.c.RetireCopy(context.Background(), "job-9"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{r.copyPath, r.asidePath} {
		if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is still there: %v", p, err)
		}
	}
	assertAsideRecord(t, asideRetireRecords(r.rec), slog.LevelInfo, map[string]string{"outcome": "retired"})

	t.Run("absent", func(t *testing.T) {
		r := newIdentityRig(t)
		if err := r.c.RetireCopy(context.Background(), "job-9"); err != nil {
			t.Fatalf("RetireCopy = %v, want nil", err)
		}
		if _, err := os.Stat(r.copyPath); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the copy is still there: %v", err)
		}
		assertAsideRecord(t, asideRetireRecords(r.rec), slog.LevelInfo, map[string]string{"outcome": "absent"})
		if n := len(r.rec.AtLevel(slog.LevelError)); n != 0 {
			t.Errorf("%d ERROR record(s), want none", n)
		}
	})

	t.Run("remove fails", func(t *testing.T) {
		r := newIdentityRig(t)
		mustMkdirAll(t, filepath.Join(r.asidePath, "member"))
		err := r.c.RetireCopy(context.Background(), "job-9")
		if err == nil {
			t.Fatal("RetireCopy = nil, want the removal's error")
		}
		if _, serr := os.Stat(filepath.Join(r.asidePath, "member")); serr != nil {
			t.Errorf("the set-aside path lost its contents: %v", serr)
		}
		if _, serr := os.Stat(r.copyPath); !errors.Is(serr, fs.ErrNotExist) {
			t.Errorf("the copy is still there: %v", serr)
		}
		recs := asideRetireRecords(r.rec)
		assertAsideRecord(t, recs, slog.LevelError, map[string]string{"outcome": "retire_failed", "stage": "remove"})
		if e, _ := logkittest.Attr(recs[0], "err"); e == "" || !strings.Contains(err.Error(), e) {
			t.Errorf("err attr %q is not the returned error %q", e, err)
		}
	})

	// TC-1009-23, the opposite direction (F-1009-14): the copy's removal
	// fails and the set-aside copy is still retired; the returned error
	// carries the copy's failure, logged once at ERROR.
	t.Run("copy remove fails", func(t *testing.T) {
		r := newIdentityRig(t)
		if err := os.Remove(r.copyPath); err != nil {
			t.Fatal(err)
		}
		mustMkdirAll(t, filepath.Join(r.copyPath, "member"))
		if err := os.WriteFile(r.asidePath, []byte("the set-aside data"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := r.c.RetireCopy(context.Background(), "job-9")
		if err == nil {
			t.Fatal("RetireCopy = nil, want the copy's removal error")
		}
		if !strings.Contains(err.Error(), filepath.Base(r.copyPath)) {
			t.Errorf("RetireCopy = %q, does not name the copy", err)
		}
		if _, serr := os.Stat(filepath.Join(r.copyPath, "member")); serr != nil {
			t.Errorf("the copy's path lost its contents: %v", serr)
		}
		if _, serr := os.Stat(r.asidePath); !errors.Is(serr, fs.ErrNotExist) {
			t.Errorf("the set-aside copy is still there: %v", serr)
		}
		assertAsideRecord(t, asideRetireRecords(r.rec), slog.LevelInfo, map[string]string{"outcome": "retired"})
		recs := copyRetireRecords(r, slog.LevelError)
		if len(recs) != 1 {
			t.Fatalf("%d copy ERROR record(s), want 1", len(recs))
		}
		want := map[string]string{"component": "identity", "outcome": "retire_failed", "stage": "remove", "job_id": "job-9"}
		for k, w := range want {
			if v, _ := logkittest.Attr(recs[0], k); v != w {
				t.Errorf("%s = %q, want %q", k, v, w)
			}
		}
		if e, _ := logkittest.Attr(recs[0], "err"); e == "" || !strings.Contains(err.Error(), e) {
			t.Errorf("err attr %q is not in the returned error %q", e, err)
		}
		if n := len(r.rec.AtLevel(slog.LevelError)); n != 1 {
			t.Errorf("%d ERROR record(s), want 1", n)
		}
	})

	t.Run("sync fails", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root opens a directory without read permission")
		}
		r := newIdentityRig(t)
		// The set-aside copy in its own directory that can be written but
		// not opened: the removal succeeds and the directory's sync fails.
		dir := filepath.Join(t.TempDir(), "aside")
		mustMkdirAll(t, dir)
		aside := filepath.Join(dir, "identity-rolled-back.tar")
		if err := os.WriteFile(aside, []byte("the set-aside data"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o300); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		log, rec := logkittest.New()
		c, err := NewIdentityPreUpdateCopier(IdentityPreUpdateDeps{Source: r.src, Lock: r.lock, DataDir: r.dataDir,
			CopyPath: r.copyPath, AsidePath: aside, Free: r.freeSpace, Log: log})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.RetireCopy(context.Background(), "job-9"); err == nil {
			t.Fatal("RetireCopy = nil, want the sync's error")
		}
		if _, serr := os.Stat(r.copyPath); !errors.Is(serr, fs.ErrNotExist) {
			t.Errorf("the copy is still there: %v", serr)
		}
		recs := asideRetireRecords(rec)
		assertAsideRecord(t, recs, slog.LevelError, map[string]string{"outcome": "retire_failed", "stage": "sync"})
		if e, _ := logkittest.Attr(recs[0], "err"); e == "" {
			t.Error("the ERROR record has no err")
		}
	})
}

// NewIdentityPreUpdateCopier refuses each nil or empty collaborator.
func TestNewIdentityPreUpdateCopier_Refuses(t *testing.T) {
	log, _ := logkittest.New()
	r := &identityRig{}
	full := IdentityPreUpdateDeps{Source: &fakeIdentity{rig: r}, Lock: &orderLock{rig: r}, DataDir: "/d", CopyPath: "/c.tar", AsidePath: "/a.tar", Free: FreeBytes, Log: log}
	for name, clear := range map[string]func(*IdentityPreUpdateDeps){
		"Source":   func(d *IdentityPreUpdateDeps) { d.Source = nil },
		"Lock":     func(d *IdentityPreUpdateDeps) { d.Lock = nil },
		"DataDir":  func(d *IdentityPreUpdateDeps) { d.DataDir = "" },
		"CopyPath": func(d *IdentityPreUpdateDeps) { d.CopyPath = " " },
		"Free":     func(d *IdentityPreUpdateDeps) { d.Free = nil },
		// TC-1009-23: the identity copier needs its set-aside copy's path.
		"AsidePath": func(d *IdentityPreUpdateDeps) { d.AsidePath = " " },
		"Log":       func(d *IdentityPreUpdateDeps) { d.Log = nil },
	} {
		d := full
		clear(&d)
		if c, err := NewIdentityPreUpdateCopier(d); err == nil || c != nil {
			t.Errorf("%s: %v, %v; want an error and no copier", name, c, err)
		}
	}
}
