//go:build unix

package storage

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The private network coordinator data's pre-update copy
// (geekdojo/geekdojo-brain#1037).

type fakeMesh struct {
	calls                                []string
	notReady                             string
	readyErr, stopErr, startErr, waitErr error
}

func (f *fakeMesh) Readiness(context.Context) (string, error) {
	f.calls = append(f.calls, "readiness")
	return f.notReady, f.readyErr
}
func (f *fakeMesh) Stop(context.Context) error {
	f.calls = append(f.calls, "stop")
	return f.stopErr
}
func (f *fakeMesh) Start(context.Context) error {
	f.calls = append(f.calls, "start")
	return f.startErr
}
func (f *fakeMesh) WaitReady(context.Context) error {
	f.calls = append(f.calls, "wait-ready")
	return f.waitErr
}
func (f *fakeMesh) Quiesce(string) func() { return func() {} }

type meshCopyRig struct {
	c                                 *PreUpdateCopier
	src                               *fakeMesh
	lock                              *fakeUpdateLock
	rec                               *logkittest.Recorder
	data, marker, copyPath, asidePath string
	previous                          []byte
	free                              uint64
}

func newMeshCopyRig(t *testing.T) *meshCopyRig {
	t.Helper()
	root := t.TempDir()
	state := filepath.Join(root, "mesh", "headscale")
	r := &meshCopyRig{src: &fakeMesh{}, lock: &fakeUpdateLock{}, data: filepath.Join(state, "data"),
		marker: filepath.Join(state, "headscale-version"), copyPath: filepath.Join(root, "headscale-preupdate.tar"),
		asidePath: filepath.Join(root, "headscale-rolled-back.tar"), previous: []byte("the previous mesh copy"), free: 1 << 50}
	mustMkdirAll(t, filepath.Join(r.data, "cache"))
	writeFile(t, filepath.Join(r.data, "db.sqlite"), liveDB)
	writeFile(t, filepath.Join(r.data, "noise_private.key"), liveNoise)
	writeFile(t, filepath.Join(r.data, "cache", "c"), "cached")
	writeFile(t, r.marker, "0.29.9\n")
	if err := os.WriteFile(r.copyPath, r.previous, 0o600); err != nil {
		t.Fatal(err)
	}
	log, rec := logkittest.New()
	r.rec = rec
	c, err := NewMeshPreUpdateCopier(MeshPreUpdateDeps{Source: r.src, Lock: r.lock, DataDir: r.data, CopyPath: r.copyPath,
		AsidePath: r.asidePath, MarkerPath: r.marker, Free: func(string) (uint64, error) { return r.free, nil }, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	r.c = c
	return r
}

func (r *meshCopyRig) run() (json.RawMessage, error) {
	return r.c.CopyBeforeUpdate(&jobs.StepCtx{Ctx: context.Background(), JobID: "upd-m", Log: func(string, string) {}})
}

// TC-1037-10: the copy's members are mesh/data/<rel> for each regular file,
// then the mesh/headscale-version trailer holding the marker; the copy is
// 0600.
func TestMeshPreUpdateCopier_TC1037_10_Layout(t *testing.T) {
	r := newMeshCopyRig(t)
	got, err := r.run()
	if err != nil {
		t.Fatal(err)
	}
	var res preUpdateCopyResult
	if err := json.Unmarshal(got, &res); err != nil || !res.Copied || res.Version != "0.29.9" || res.Files != 3 {
		t.Fatalf("result %s (%v)", got, err)
	}
	info, err := os.Stat(r.copyPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("copy %v mode %v, want 0600", err, info)
	}
	f, err := os.Open(r.copyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var names []string
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		names = append(names, h.Name)
	}
	want := []string{"mesh/data/cache/c", "mesh/data/db.sqlite", "mesh/data/noise_private.key", "mesh/headscale-version"}
	if !slices.Equal(names, want) {
		t.Errorf("members %v, want %v", names, want)
	}
	if m := meshTarMembers(t, r.copyPath); m["mesh/headscale-version"] != "0.29.9" {
		t.Errorf("trailer %q", m["mesh/headscale-version"])
	}
	if want := []string{"readiness", "stop", "start", "wait-ready"}; !slices.Equal(r.src.calls, want) {
		t.Errorf("calls %v, want %v", r.src.calls, want)
	}
	recs := r.rec.Matching(slog.LevelInfo, "private network data copied before an OS update")
	if len(recs) != 1 {
		t.Fatalf("%d INFO records: %s", len(recs), r.rec.Text())
	}
	for k, w := range map[string]string{"component": "mesh", "event": "mesh.preupdate_copy", "outcome": "copied", "version": "0.29.9"} {
		if v, _ := logkittest.Attr(recs[0], k); v != w {
			t.Errorf("%s = %q, want %q", k, v, w)
		}
	}
	// The copy a put-back reads is the one this writes.
	if v, files, err := checkMeshCopy(r.copyPath); err != nil || v != "0.29.9" || files != 3 {
		t.Errorf("checkMeshCopy = %q, %d, %v", v, files, err)
	}
}

// TC-1037-10: each refusal opens with the shared sentence; the previous copy
// is byte-identical, no .partial remains, and a coordinator the copier
// stopped is started again.
func TestMeshPreUpdateCopier_TC1037_10_Refusals(t *testing.T) {
	boom := errors.New("engine trouble")
	for _, tc := range []struct {
		name      string
		prep      func(t *testing.T, r *meshCopyRig)
		restarted bool
	}{
		{"not ready", func(_ *testing.T, r *meshCopyRig) {
			r.src.notReady = "The private network's coordinator is not answering healthy."
		}, false},
		{"no marker", func(t *testing.T, r *meshCopyRig) {
			if err := os.Remove(r.marker); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"too little space", func(_ *testing.T, r *meshCopyRig) { r.free = 10 }, false},
		{"stop fails", func(_ *testing.T, r *meshCopyRig) { r.src.stopErr = boom }, true},
		{"copy fails", func(t *testing.T, r *meshCopyRig) { symlinkInto(t, r.data) }, true},
		{"start fails", func(_ *testing.T, r *meshCopyRig) { r.src.startErr = boom }, false},
		{"ready fails", func(_ *testing.T, r *meshCopyRig) { r.src.waitErr = boom }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newMeshCopyRig(t)
			tc.prep(t, r)
			_, err := r.run()
			if err == nil {
				t.Fatal("the copy was not refused")
			}
			if !strings.HasPrefix(err.Error(), MeshUpdateCopyRefused) {
				t.Errorf("refusal %q", err)
			}
			checkSentence(t, err.Error())
			if string(readFileBytes(t, r.copyPath)) != string(r.previous) {
				t.Error("the previous copy changed")
			}
			if _, err := os.Stat(r.copyPath + ".partial"); !errors.Is(err, fs.ErrNotExist) {
				t.Error("a .partial remains")
			}
			starts := 0
			for _, c := range r.src.calls {
				if c == "start" {
					starts++
				}
			}
			if tc.restarted && starts != 1 {
				t.Errorf("calls %v: the stopped coordinator was not started again", r.src.calls)
			}
			if r.lock.held() {
				t.Error("the lock is still held")
			}
		})
	}
}

func readFileBytes(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TC-1037-11: RetireCopy removes the copy and the aside with the mesh's own
// events; a missing file logs absent at INFO; a failed removal logs
// retire_failed at ERROR and the other file is still removed.
func TestMeshPreUpdateCopier_TC1037_11_Retire(t *testing.T) {
	events := func(r *meshCopyRig) map[string]string {
		out := map[string]string{}
		for _, rc := range r.rec.Records() {
			e, _ := logkittest.Attr(rc, "event")
			o, _ := logkittest.Attr(rc, "outcome")
			if strings.HasSuffix(e, "_retire") {
				out[e] = o + "@" + rc.Level.String()
			}
		}
		return out
	}
	t.Run("both present", func(t *testing.T) {
		r := newMeshCopyRig(t)
		writeFile(t, r.asidePath, "aside")
		if err := r.c.RetireCopy(context.Background(), "job-m"); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{r.copyPath, r.asidePath} {
			if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("%s remains", filepath.Base(p))
			}
		}
		want := map[string]string{"mesh.preupdate_retire": "retired@INFO", "mesh.aside_retire": "retired@INFO"}
		if got := events(r); !mapsEqual(got, want) {
			t.Errorf("events %v, want %v", got, want)
		}
	})
	t.Run("both absent", func(t *testing.T) {
		r := newMeshCopyRig(t)
		_ = os.Remove(r.copyPath)
		if err := r.c.RetireCopy(context.Background(), "job-m"); err != nil {
			t.Fatal(err)
		}
		want := map[string]string{"mesh.preupdate_retire": "absent@INFO", "mesh.aside_retire": "absent@INFO"}
		if got := events(r); !mapsEqual(got, want) {
			t.Errorf("events %v, want %v", got, want)
		}
	})
	t.Run("copy removal fails", func(t *testing.T) {
		r := newMeshCopyRig(t)
		_ = os.Remove(r.copyPath)
		mustMkdirAll(t, filepath.Join(r.copyPath, "inner"))
		writeFile(t, r.asidePath, "aside")
		if err := r.c.RetireCopy(context.Background(), "job-m"); err == nil {
			t.Fatal("RetireCopy = nil, want the removal's error")
		}
		if _, err := os.Stat(r.asidePath); !errors.Is(err, fs.ErrNotExist) {
			t.Error("the aside was not removed after the copy's failure")
		}
		want := map[string]string{"mesh.preupdate_retire": "retire_failed@ERROR", "mesh.aside_retire": "retired@INFO"}
		if got := events(r); !mapsEqual(got, want) {
			t.Errorf("events %v, want %v", got, want)
		}
	})
}

// NewMeshPreUpdateCopier refuses each missing collaborator.
func TestNewMeshPreUpdateCopier_Refuses(t *testing.T) {
	r := newMeshCopyRig(t)
	log, _ := logkittest.New()
	ok := MeshPreUpdateDeps{Source: r.src, Lock: r.lock, DataDir: r.data, CopyPath: r.copyPath, AsidePath: r.asidePath,
		MarkerPath: r.marker, Free: FreeBytes, Log: log}
	for name, mut := range map[string]func(d *MeshPreUpdateDeps){
		"Source": func(d *MeshPreUpdateDeps) { d.Source = nil }, "AsidePath": func(d *MeshPreUpdateDeps) { d.AsidePath = "" },
		"MarkerPath": func(d *MeshPreUpdateDeps) { d.MarkerPath = "" }, "Lock": func(d *MeshPreUpdateDeps) { d.Lock = nil },
		"Log": func(d *MeshPreUpdateDeps) { d.Log = nil },
	} {
		d := ok
		mut(&d)
		if _, err := NewMeshPreUpdateCopier(d); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: err %v", name, err)
		}
	}
	if _, err := NewMeshPreUpdateCopier(ok); err != nil {
		t.Error(err)
	}
}

// NewMeshDataGate refuses each missing collaborator.
func TestNewMeshDataGate_Refuses(t *testing.T) {
	log, _ := logkittest.New()
	ok := MeshDataGateDeps{DataDir: "d", MarkerPath: "m", CopyPath: "c", AsidePath: "a", RecordPath: "r",
		BootID: func() string { return "" }, Recorded: func(context.Context) error { return nil }, Log: log}
	for name, mut := range map[string]func(d *MeshDataGateDeps){
		"DataDir": func(d *MeshDataGateDeps) { d.DataDir = "" }, "MarkerPath": func(d *MeshDataGateDeps) { d.MarkerPath = "" },
		"CopyPath": func(d *MeshDataGateDeps) { d.CopyPath = "" }, "AsidePath": func(d *MeshDataGateDeps) { d.AsidePath = "" },
		"RecordPath": func(d *MeshDataGateDeps) { d.RecordPath = "" }, "BootID": func(d *MeshDataGateDeps) { d.BootID = nil },
		"Recorded": func(d *MeshDataGateDeps) { d.Recorded = nil }, "Log": func(d *MeshDataGateDeps) { d.Log = nil },
	} {
		d := ok
		mut(&d)
		if _, err := NewMeshDataGate(d); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: err %v", name, err)
		}
	}
}
