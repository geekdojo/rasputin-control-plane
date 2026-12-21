//go:build unix

package storage

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"unicode"

	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// The private network coordinator data's version check
// (geekdojo/geekdojo-brain#1037).

const (
	gateBoot  = "0b9a6c1e-5d1f-4c2a-9e8b-7f3a2d1c0b9a"
	gateSlot  = "0.29.7"
	liveDB    = "live-db-bytes-0297-newer"
	liveNoise = "live-noise-key-bytes"
	copyDB    = "copied-db-bytes-from-before"
)

type gateRig struct {
	g                               *MeshDataGate
	rec                             *logkittest.Recorder
	root, state, data, marker       string
	copyPath, asidePath, recordPath string
	recorded                        int
	boot                            string
}

// newGateRig lays out <root>/mesh/headscale/{data,headscale-version}, the
// copy and aside beside mesh/, and the record under <root>/run. The data
// holds two files, one in a subdirectory.
func newGateRig(t *testing.T) *gateRig {
	t.Helper()
	root := t.TempDir()
	state := filepath.Join(root, "mesh", "headscale")
	r := &gateRig{root: root, state: state, data: filepath.Join(state, "data"),
		marker: filepath.Join(state, "headscale-version"), copyPath: filepath.Join(root, "headscale-preupdate.tar"),
		asidePath:  filepath.Join(root, "headscale-rolled-back.tar"),
		recordPath: filepath.Join(root, "run", "rasputin-mesh-version", "outcome"), boot: gateBoot}
	mustMkdirAll(t, filepath.Join(r.data, "cache"))
	writeFile(t, filepath.Join(r.data, "db.sqlite"), liveDB)
	writeFile(t, filepath.Join(r.data, "cache", "noise_private.key"), liveNoise)
	log, rec := logkittest.New()
	r.rec = rec
	g, err := NewMeshDataGate(MeshDataGateDeps{DataDir: r.data, MarkerPath: r.marker, CopyPath: r.copyPath,
		AsidePath: r.asidePath, RecordPath: r.recordPath, BootID: func() string { return r.boot },
		Recorded: func(context.Context) error { r.recorded++; return nil }, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	r.g = g
	return r
}

func writeFile(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// treeHash maps each regular file under dir to its sha256.
func treeHash(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(dir, p)
			sum := sha256.Sum256(b)
			out[rel] = hex.EncodeToString(sum[:])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func fileHash(t *testing.T, p string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(readFile(t, p)))
	return hex.EncodeToString(sum[:])
}

// writeMeshCopy writes a copy of files, in the mesh copier's layout, with
// version as its trailer.
func writeMeshCopy(t *testing.T, p string, files map[string]string, version string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "copy-src")
	for rel, b := range files {
		mustMkdirAll(t, filepath.Dir(filepath.Join(dir, rel)))
		writeFile(t, filepath.Join(dir, rel), b)
	}
	_ = os.Remove(p)
	if _, err := stageColdCopy(p, dir, meshCopyLayout(version)); err != nil {
		t.Fatal(err)
	}
}

// outcome runs the gate and returns its outcome word, from the error.
func (r *gateRig) run(t *testing.T, slot string) (string, error) {
	t.Helper()
	err := r.g.BeforeStart(context.Background(), slot)
	if err == nil {
		rec := readFile(t, r.recordPath)
		for _, l := range strings.Split(rec, "\n") {
			if v, ok := strings.CutPrefix(l, "outcome="); ok {
				return v, nil
			}
		}
		return "", nil
	}
	var sr *mesh.StartRefused
	if !errors.As(err, &sr) {
		t.Fatalf("BeforeStart error %v is not a *mesh.StartRefused", err)
	}
	return sr.Outcome, err
}

func (r *gateRig) recordField(t *testing.T, k string) string {
	t.Helper()
	for _, l := range strings.Split(readFile(t, r.recordPath), "\n") {
		if v, ok := strings.CutPrefix(l, k+"="); ok {
			return v
		}
	}
	return ""
}

func (r *gateRig) markerIs(t *testing.T, want string) {
	t.Helper()
	got, err := readMeshMarker(r.marker)
	if err != nil || got != want {
		t.Errorf("marker = %q (%v), want %q", got, err, want)
	}
}

func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("permissions do not bind root")
	}
}

// TC-1037-05: rows 1, 3, 4, 5 and 6, and a failed marker write.
func TestMeshDataGate_TC1037_05_Rows(t *testing.T) {
	t.Run("slot not X.Y.Z", func(t *testing.T) {
		r := newGateRig(t)
		before := treeHash(t, r.data)
		if o, err := r.run(t, "0.29"); o != meshOutcomeFailed || err == nil {
			t.Fatalf("outcome %q, %v; want failed", o, err)
		}
		if _, err := os.Stat(r.marker); !errors.Is(err, fs.ErrNotExist) {
			t.Error("a failed gate wrote the marker")
		}
		if !mapsEqual(before, treeHash(t, r.data)) {
			t.Error("a failed gate changed the data")
		}
	})
	t.Run("absent data", func(t *testing.T) {
		r := newGateRig(t)
		if err := os.RemoveAll(r.data); err != nil {
			t.Fatal(err)
		}
		if o, err := r.run(t, gateSlot); o != meshOutcomeCurrent || err != nil {
			t.Fatalf("outcome %q, %v", o, err)
		}
		r.markerIs(t, gateSlot)
	})
	t.Run("empty data", func(t *testing.T) {
		r := newGateRig(t)
		if err := os.RemoveAll(r.data); err != nil {
			t.Fatal(err)
		}
		mustMkdirAll(t, r.data)
		writeFile(t, r.marker, "0.31.0")
		if o, err := r.run(t, gateSlot); o != meshOutcomeCurrent || err != nil {
			t.Fatalf("outcome %q, %v", o, err)
		}
		r.markerIs(t, gateSlot)
	})
	t.Run("data and no marker is adopted", func(t *testing.T) {
		r := newGateRig(t)
		before := treeHash(t, r.data)
		if o, err := r.run(t, gateSlot); o != meshOutcomeCurrent || err != nil {
			t.Fatalf("outcome %q, %v", o, err)
		}
		r.markerIs(t, gateSlot)
		if reason := r.recordField(t, "reason"); !strings.Contains(reason, "adopted") {
			t.Errorf("reason %q does not say adopted", reason)
		}
		if !mapsEqual(before, treeHash(t, r.data)) {
			t.Error("adoption changed the data")
		}
	})
	t.Run("unparseable marker", func(t *testing.T) {
		r := newGateRig(t)
		writeFile(t, r.marker, "not-a-version")
		before := treeHash(t, r.data)
		if o, err := r.run(t, gateSlot); o != meshOutcomeFailed || err == nil {
			t.Fatalf("outcome %q, %v", o, err)
		}
		if readFile(t, r.marker) != "not-a-version" || !mapsEqual(before, treeHash(t, r.data)) {
			t.Error("a failed gate changed the marker or the data")
		}
	})
	for name, marker := range map[string]string{"equal": gateSlot, "older": "0.28.0", "newer patch, same minor": "0.29.9"} {
		t.Run("marker "+name, func(t *testing.T) {
			r := newGateRig(t)
			writeFile(t, r.marker, marker+"\n")
			before := treeHash(t, r.data)
			if o, err := r.run(t, gateSlot); o != meshOutcomeCurrent || err != nil {
				t.Fatalf("outcome %q, %v", o, err)
			}
			r.markerIs(t, gateSlot)
			if !mapsEqual(before, treeHash(t, r.data)) {
				t.Error("a current gate changed the data")
			}
			if _, err := os.Stat(r.asidePath); err == nil {
				t.Error("a current gate wrote an aside")
			}
		})
	}
	t.Run("marker write fails", func(t *testing.T) {
		skipIfRoot(t)
		r := newGateRig(t)
		before := treeHash(t, r.data)
		if err := os.Chmod(r.state, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(r.state, 0o700) })
		o, err := r.run(t, gateSlot)
		if o != meshOutcomeFailed || err == nil {
			t.Fatalf("outcome %q, %v; want failed", o, err)
		}
		if !strings.HasPrefix(err.Error(), "Recording the private network data's version failed") {
			t.Errorf("sentence %q", err)
		}
		if !mapsEqual(before, treeHash(t, r.data)) {
			t.Error("the data changed")
		}
	})
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// copyFiles is the pre-update data the restore tests' copy holds.
var copyFiles = map[string]string{"db.sqlite": copyDB, "cache/noise_private.key": "copied-noise-key"}

// TC-1037-06: a marker newer at minor level and a copy at the slot's version
// are put back: the live data aside at 0600 and complete, the data equal to
// the copy, the marker the copy's, the copy byte-identical, no work
// directory left, restored recorded. A failed swap puts the original back
// and gives failed.
func TestMeshDataGate_TC1037_06_Restored(t *testing.T) {
	r := newGateRig(t)
	writeFile(t, r.marker, "0.30.1")
	writeMeshCopy(t, r.copyPath, copyFiles, gateSlot)
	copyBefore := fileHash(t, r.copyPath)
	if o, err := r.run(t, gateSlot); o != meshOutcomeRestored || err != nil {
		t.Fatalf("outcome %q, %v; want restored", o, err)
	}
	if got := readFile(t, filepath.Join(r.data, "db.sqlite")); got != copyDB {
		t.Errorf("data db = %q, want the copy's", got)
	}
	if got := readFile(t, filepath.Join(r.data, "cache", "noise_private.key")); got != "copied-noise-key" {
		t.Errorf("data noise key = %q", got)
	}
	if n := len(treeHash(t, r.data)); n != 2 {
		t.Errorf("data holds %d files, want the copy's 2", n)
	}
	r.markerIs(t, gateSlot)
	if fileHash(t, r.copyPath) != copyBefore {
		t.Error("the copy changed")
	}
	info, err := os.Stat(r.asidePath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("aside %v, mode %v; want 0600", err, info)
	}
	members := meshTarMembers(t, r.asidePath)
	want := map[string]string{"mesh/data/db.sqlite": liveDB, "mesh/data/cache/noise_private.key": liveNoise, "mesh/headscale-version": "0.30.1"}
	if !mapsEqual(members, want) {
		t.Errorf("aside members %v, want %v", members, want)
	}
	for _, w := range []string{".rollback-old", ".rollback-new"} {
		if _, err := os.Stat(r.data + w); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("data%s remains", w)
		}
	}
	if r.recordField(t, "outcome") != meshOutcomeRestored || r.recordField(t, "reason") != meshRestoredSentence {
		t.Errorf("record %q", readFile(t, r.recordPath))
	}
	recs := r.rec.Matching(slog.LevelWarn, "put back")
	if len(recs) != 1 {
		t.Fatalf("%d WARN records: %s", len(recs), r.rec.Text())
	}
	for k, w := range map[string]string{"event": "mesh.version_check", "outcome": "restored", "slot_version": gateSlot,
		"data_version": "0.30.1", "copy_version": gateSlot, "component": "mesh"} {
		if v, _ := logkittest.Attr(recs[0], k); v != w {
			t.Errorf("%s = %q, want %q", k, v, w)
		}
	}
	if strings.Contains(r.rec.Text(), liveDB) || strings.Contains(r.rec.Text(), copyDB) {
		t.Error("data bytes reached the log")
	}

	t.Run("swap fails", func(t *testing.T) {
		r := newGateRig(t)
		writeFile(t, r.marker, "0.30.1")
		writeMeshCopy(t, r.copyPath, copyFiles, gateSlot)
		before := treeHash(t, r.data)
		calls := 0
		r.g.rename = func(a, b string) error {
			calls++
			if calls == 2 {
				return errors.New("injected rename failure")
			}
			return os.Rename(a, b)
		}
		o, err := r.run(t, gateSlot)
		if o != meshOutcomeFailed || err == nil {
			t.Fatalf("outcome %q, %v; want failed", o, err)
		}
		if !mapsEqual(before, treeHash(t, r.data)) {
			t.Error("the original data was not put back byte-identical")
		}
		r.markerIs(t, "0.30.1")
		for _, w := range []string{".rollback-old", ".rollback-new"} {
			if _, err := os.Stat(r.data + w); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("data%s remains", w)
			}
		}
	})
}

// meshTarMembers is a tar's regular members and their contents.
func meshTarMembers(t *testing.T, p string) map[string]string {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]string{}
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		var b bytes.Buffer
		_, _ = b.ReadFrom(tr)
		out[h.Name] = b.String()
	}
	return out
}

// TC-1037-07: a newer marker with each unusable copy is refused, naming the
// cause; the data is byte-identical, no aside is written, and the start is
// refused.
func TestMeshDataGate_TC1037_07_Refused(t *testing.T) {
	for _, tc := range []struct {
		name, why string
		prep      func(t *testing.T, r *gateRig)
	}{
		{"missing", "there is no copy", func(*testing.T, *gateRig) {}},
		{"unreadable", "the copy could not be read", func(t *testing.T, r *gateRig) {
			skipIfRoot(t)
			writeMeshCopy(t, r.copyPath, copyFiles, gateSlot)
			if err := os.Chmod(r.copyPath, 0); err != nil {
				t.Fatal(err)
			}
		}},
		{"not a tar", "the copy is not a copy of this data", func(t *testing.T, r *gateRig) {
			writeFile(t, r.copyPath, "this is not a tar archive at all")
		}},
		{"no version member", "the copy does not say which version wrote it", func(t *testing.T, r *gateRig) {
			f, err := os.Create(r.copyPath)
			if err != nil {
				t.Fatal(err)
			}
			tw := tar.NewWriter(f)
			_ = tw.WriteHeader(&tar.Header{Name: "mesh/data/db.sqlite", Mode: 0o600, Size: 3, Typeflag: tar.TypeReg})
			_, _ = tw.Write([]byte("abc"))
			_ = tw.Close()
			_ = f.Close()
		}},
		{"version not the slot", "the copy is from version 0.28.0, not 0.29.7", func(t *testing.T, r *gateRig) {
			writeMeshCopy(t, r.copyPath, copyFiles, "0.28.0")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newGateRig(t)
			writeFile(t, r.marker, "0.30.0")
			tc.prep(t, r)
			before := treeHash(t, r.data)
			o, err := r.run(t, gateSlot)
			if o != meshOutcomeRefused || err == nil {
				t.Fatalf("outcome %q, %v; want refused", o, err)
			}
			if !strings.Contains(err.Error(), "("+tc.why+")") {
				t.Errorf("sentence %q does not name %q", err, tc.why)
			}
			if !strings.Contains(err.Error(), "(0.30.0) than this release's (0.29.7)") {
				t.Errorf("sentence %q does not carry both versions", err)
			}
			if !mapsEqual(before, treeHash(t, r.data)) {
				t.Error("a refusal changed the data")
			}
			r.markerIs(t, "0.30.0")
			if _, err := os.Stat(r.asidePath); !errors.Is(err, fs.ErrNotExist) {
				t.Error("a refusal wrote an aside")
			}
			if r.recordField(t, "outcome") != meshOutcomeRefused {
				t.Errorf("record %q", readFile(t, r.recordPath))
			}
			if len(r.rec.AtLevel(slog.LevelError)) != 1 {
				t.Errorf("want one ERROR record: %s", r.rec.Text())
			}
		})
	}
}

// TC-1037-29: leftover work directories, as Identity 5.6's step 1.
func TestMeshDataGate_TC1037_29_WorkDirectories(t *testing.T) {
	t.Run("rollback-old with a newer marker is failed", func(t *testing.T) {
		r := newGateRig(t)
		writeFile(t, r.marker, "0.30.0")
		mustMkdirAll(t, r.data+".rollback-old")
		writeFile(t, filepath.Join(r.data+".rollback-old", "db.sqlite"), "older")
		before := treeHash(t, r.data)
		o, err := r.run(t, gateSlot)
		if o != meshOutcomeFailed || err == nil || !strings.Contains(err.Error(), "interrupted") {
			t.Fatalf("outcome %q, %v; want failed naming the interrupted put-back", o, err)
		}
		r.markerIs(t, "0.30.0")
		if !mapsEqual(before, treeHash(t, r.data)) {
			t.Error("the data changed")
		}
		if _, err := os.Stat(r.data + ".rollback-old"); err != nil {
			t.Error("the leftover was removed")
		}
	})
	t.Run("rollback-old with a marker not newer is removed", func(t *testing.T) {
		r := newGateRig(t)
		writeFile(t, r.marker, gateSlot)
		mustMkdirAll(t, r.data+".rollback-old")
		if o, err := r.run(t, gateSlot); o != meshOutcomeCurrent || err != nil {
			t.Fatalf("outcome %q, %v", o, err)
		}
		if _, err := os.Stat(r.data + ".rollback-old"); !errors.Is(err, fs.ErrNotExist) {
			t.Error("the leftover remains")
		}
	})
	t.Run("rollback-new is removed", func(t *testing.T) {
		r := newGateRig(t)
		writeFile(t, r.marker, "0.30.0")
		mustMkdirAll(t, r.data+".rollback-new")
		writeFile(t, filepath.Join(r.data+".rollback-new", "half"), "x")
		writeMeshCopy(t, r.copyPath, copyFiles, gateSlot)
		if o, err := r.run(t, gateSlot); o != meshOutcomeRestored || err != nil {
			t.Fatalf("outcome %q, %v; want the gate to continue to restored", o, err)
		}
		if _, err := os.Stat(r.data + ".rollback-new"); !errors.Is(err, fs.ErrNotExist) {
			t.Error("the leftover remains")
		}
	})
	t.Run("a removal that fails is failed", func(t *testing.T) {
		skipIfRoot(t)
		r := newGateRig(t)
		writeFile(t, r.marker, gateSlot)
		left := r.data + ".rollback-new"
		mustMkdirAll(t, filepath.Join(left, "sub"))
		writeFile(t, filepath.Join(left, "sub", "f"), "x")
		if err := os.Chmod(filepath.Join(left, "sub"), 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(left, "sub"), 0o700) })
		o, err := r.run(t, gateSlot)
		if o != meshOutcomeFailed || err == nil || !strings.HasPrefix(err.Error(), "Removing a leftover working copy") {
			t.Fatalf("outcome %q, %v", o, err)
		}
	})
}

// TC-1037-08: the record's place, fields and the same-boot rule, Recorded
// after each write, and a failed write that changes nothing about the start.
func TestMeshDataGate_TC1037_08_Record(t *testing.T) {
	r := newGateRig(t)
	writeFile(t, r.marker, "0.30.0")
	if o, _ := r.run(t, gateSlot); o != meshOutcomeRefused {
		t.Fatalf("first run %q, want refused", o)
	}
	if r.recorded != 1 {
		t.Errorf("Recorded called %d times, want 1", r.recorded)
	}
	body := readFile(t, r.recordPath)
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	if len(lines) != 3 || lines[0] != "outcome=refused" || lines[1] != "boot_id="+gateBoot || !strings.HasPrefix(lines[2], "reason=The private network's data") {
		t.Errorf("record %q", body)
	}
	if _, err := os.Stat(r.recordPath + ".tmp"); !errors.Is(err, fs.ErrNotExist) {
		t.Error("the temp file remains")
	}
	// current replaces refused in the same boot.
	writeMeshCopy(t, r.copyPath, copyFiles, gateSlot)
	if o, _ := r.run(t, gateSlot); o != meshOutcomeRestored {
		t.Fatalf("second run %q, want restored", o)
	}
	// current never replaces restored in the same boot.
	if err := r.g.BeforeStart(context.Background(), gateSlot); err != nil {
		t.Fatal(err)
	}
	if r.recordField(t, "outcome") != meshOutcomeRestored || r.recorded != 2 {
		t.Errorf("record %q after a current, Recorded %d; want restored kept and no write", readFile(t, r.recordPath), r.recorded)
	}
	// A new boot's current replaces it.
	r.boot = "1c9a6c1e-5d1f-4c2a-9e8b-7f3a2d1c0b9b"
	if err := r.g.BeforeStart(context.Background(), gateSlot); err != nil {
		t.Fatal(err)
	}
	if r.recordField(t, "outcome") != meshOutcomeCurrent || r.recordField(t, "boot_id") != r.boot || r.recorded != 3 {
		t.Errorf("record %q, Recorded %d", readFile(t, r.recordPath), r.recorded)
	}
	// current replaces failed in the same boot.
	writeFile(t, r.marker, "junk")
	if o, _ := r.run(t, gateSlot); o != meshOutcomeFailed {
		t.Fatal("want failed")
	}
	writeFile(t, r.marker, gateSlot)
	if err := r.g.BeforeStart(context.Background(), gateSlot); err != nil || r.recordField(t, "outcome") != meshOutcomeCurrent {
		t.Errorf("current after failed: %v, record %q", err, readFile(t, r.recordPath))
	}

	t.Run("record write fails", func(t *testing.T) {
		skipIfRoot(t)
		r := newGateRig(t)
		mustMkdirAll(t, filepath.Dir(r.recordPath))
		if err := os.Chmod(filepath.Dir(r.recordPath), 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(filepath.Dir(r.recordPath), 0o700) })
		if err := r.g.BeforeStart(context.Background(), gateSlot); err != nil {
			t.Fatalf("a failed record write changed the start: %v", err)
		}
		r.markerIs(t, gateSlot)
		recs := r.rec.Matching(slog.LevelError, "not recorded")
		if len(recs) != 1 {
			t.Fatalf("%d ERROR records: %s", len(recs), r.rec.Text())
		}
		if v, _ := logkittest.Attr(recs[0], "event"); v != "mesh.version_check_record" {
			t.Errorf("event %q", v)
		}
		if r.recorded != 0 {
			t.Error("Recorded was told of a write that failed")
		}
	})
	t.Run("boot id unreadable", func(t *testing.T) {
		r := newGateRig(t)
		r.boot = ""
		if err := r.g.BeforeStart(context.Background(), gateSlot); err != nil {
			t.Fatal(err)
		}
		if len(r.rec.Matching(slog.LevelError, "not recorded")) != 1 {
			t.Errorf("no record-write ERROR: %s", r.rec.Text())
		}
	})
}

// checkSentence asserts ERR-MESSAGE's shape and that no vendor, tool or
// path is named.
func checkSentence(t *testing.T, s string) {
	t.Helper()
	if s == "" || !unicode.IsUpper([]rune(s)[0]) || !strings.HasSuffix(s, ".") {
		t.Errorf("%q does not start with a capital and end with a full stop", s)
	}
	low := strings.ToLower(s)
	for _, bad := range []string{"headscale", "docker", "tailscale", "sqlite", "/", ".tar", "rollback-"} {
		if strings.Contains(low, bad) {
			t.Errorf("%q names %q", s, bad)
		}
	}
}

// TC-1037-09: every gate and copier sentence.
func TestMeshSentences_TC1037_09(t *testing.T) {
	refused := meshRefusedSentence("0.30.0", "0.29.7", "there is no copy")
	if !strings.Contains(refused, "(0.30.0)") || !strings.Contains(refused, "(0.29.7)") {
		t.Errorf("refused sentence lacks the versions: %q", refused)
	}
	all := []string{refused, meshRestoredSentence}
	for _, what := range []string{"Reading this release's coordinator version", "Reading the private network data's version",
		"Finishing an earlier, interrupted put-back of the private network's data", "Removing a leftover working copy of the private network's data",
		"Reading the private network's data", "Recording the private network data's version",
		"Setting the private network's newer data aside", "Putting back the private network's copy"} {
		all = append(all, meshFailedSentence(what))
	}
	r := meshRefusals
	for _, e := range []error{r.lockWait, r.readinessUnknown, r.versionUnknown, r.spaceUnknown, r.prepare, r.stop, r.copy,
		r.start, r.ready, r.publish, r.notReady(mesh.NotHealthySentence), r.spaceShort(1, 2, 3)} {
		if !strings.HasPrefix(e.Error(), MeshUpdateCopyRefused) {
			t.Errorf("copier refusal %q does not open with the shared sentence", e)
		}
		all = append(all, e.Error())
	}
	sort.Strings(all)
	for _, s := range all {
		checkSentence(t, s)
	}
}
