package catalogsync

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// nopRecorder records nothing and never fails: the recorder every test that
// is not about recording passes to New.
type nopRecorder struct{}

func (nopRecorder) RecordRunnerPoolVersions(context.Context, []RunnerPoolVersion) error { return nil }

// fakeRecorder records each call's versions and answers err. gate, when set,
// blocks each call until it receives; entered is signalled as a call starts.
type fakeRecorder struct {
	mu       sync.Mutex
	calls    [][]RunnerPoolVersion
	err      error
	errs     []error // per call, before err
	gate     chan struct{}
	entered  chan struct{}
	inFlight atomic.Int32
	maxSeen  atomic.Int32
	// during, when set, runs inside each call.
	during func()
}

func (f *fakeRecorder) RecordRunnerPoolVersions(_ context.Context, vs []RunnerPoolVersion) error {
	n := f.inFlight.Add(1)
	defer f.inFlight.Add(-1)
	for {
		m := f.maxSeen.Load()
		if n <= m || f.maxSeen.CompareAndSwap(m, n) {
			break
		}
	}
	if f.entered != nil {
		f.entered <- struct{}{}
	}
	if f.gate != nil {
		<-f.gate
	}
	if f.during != nil {
		f.during()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]RunnerPoolVersion(nil), vs...))
	if len(f.errs) > 0 {
		e := f.errs[0]
		f.errs = f.errs[1:]
		return e
	}
	return f.err
}

func (f *fakeRecorder) setErr(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

func (f *fakeRecorder) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeRecorder) last() []RunnerPoolVersion {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return nil
	}
	return f.calls[len(f.calls)-1]
}

// versionsOf is the (tile, catalog version) pairs of vs, sorted.
func versionsOf(vs []RunnerPoolVersion) []string {
	var out []string
	for _, v := range vs {
		out = append(out, fmt.Sprintf("%s@v%d", v.TileID, v.CatalogVersion))
	}
	sort.Strings(out)
	return out
}

func digest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// poolTile is an Available runner-pool tile whose compose carries marker, so
// two versions of it differ.
func poolTile(id, marker string) tileschema.BundleTile {
	coordinator := "ghcr.io/geekdojo/runner-coordinator:1@" + digest("e")
	bt := okTileNamed(id)
	bt.Tile.Status = tileschema.StatusAvailable
	bt.Tile.Requires = []string{tileschema.CapabilityRunnerPool}
	bt.Tile.RunnerPool = &tileschema.RunnerPool{
		Coordinator: tileschema.ImageBinding{Image: coordinator, Platforms: []tileschema.PlatformDigest{
			{Arch: "arm64", Digest: digest("a")}, {Arch: "amd64", Digest: digest("b")},
		}},
		Worker: tileschema.ImageBinding{Image: "ghcr.io/geekdojo/runner-worker:1@" + digest("f"), Platforms: []tileschema.PlatformDigest{
			{Arch: "arm64", Digest: digest("c")}, {Arch: "amd64", Digest: digest("d")},
		}},
	}
	bt.Compose = "services:\n  coordinator:\n    image: " + coordinator + "\n    environment:\n      MARK: " + marker + "\n"
	bt.Safety = tileschema.SafetyFacts{Images: []string{coordinator}}
	return bt
}

// ordinaryTile is an Available tile without a runner-pool block.
func ordinaryTile(id string) tileschema.BundleTile {
	bt := okTileNamed(id)
	bt.Tile.Status = tileschema.StatusAvailable
	bt.Compose = "services:\n  x:\n    image: e/x:1@sha256:" + strings.Repeat("a", 64) + "\n"
	bt.Safety = tileschema.SafetyFacts{Images: []string{"e/x:1@sha256:" + strings.Repeat("a", 64)}}
	return bt
}

func newRecStore(t *testing.T, dir string, v Verifier, floor tileschema.Bundle, rec BindingRecorder) *Store {
	t.Helper()
	s, err := New(dir, v, floor, rec)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func readPendingFile(t *testing.T, dir string) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, dirName, pendingName))
	if errors.Is(err, os.ErrNotExist) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b), true
}

// persistBundle writes b as catalog-<v>.json with a signature, as persist
// would, without moving the pointer.
func persistBundle(t *testing.T, dir string, b tileschema.Bundle) {
	t.Helper()
	raw, err := marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(dir, dirName, fmt.Sprintf(bundleName, b.Version))
	if err := os.MkdirAll(filepath.Dir(base), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+sigSuffix, []byte("sig"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TC-1228-26 (catalogsync half): New refuses a nil recorder.
func TestNew_RefusesWithoutARecorder_TC1228_26(t *testing.T) {
	if _, err := New(t.TempDir(), &fakeVerifier{}, bundle(1, "a"), nil); err == nil || !strings.Contains(err.Error(), "recorder") {
		t.Fatalf("New with a nil recorder = %v, want a refusal", err)
	}
}

// TC-1228-35(a): New records exactly the floor's Available runner-pool tile,
// with the compose the bundle carries (never an empty one), and then a
// persisted bundle newer than the floor the same way.
func TestNew_RecordsTheFloorAndThePersistedBundle_TC1228_35(t *testing.T) {
	pool := poolTile("runner-pool", "floor")
	preview := poolTile("preview-pool", "p")
	preview.Tile.Status = tileschema.StatusPreview
	floor := withTiles(5, pool, ordinaryTile("ordinary"), preview)
	rec := &fakeRecorder{}
	dir := t.TempDir()
	newRecStore(t, dir, &fakeVerifier{}, floor, rec)
	got := rec.last()
	if rec.callCount() != 1 || len(got) != 1 {
		t.Fatalf("recorder calls %d, last %+v; want one call with one version", rec.callCount(), got)
	}
	want := RunnerPoolVersion{TileID: "runner-pool", Compose: pool.Compose, CatalogVersion: 5, RunnerPool: *pool.Tile.RunnerPool}
	if !reflect.DeepEqual(got[0], want) || got[0].Compose == "" {
		t.Errorf("recorded %+v, want %+v", got[0], want)
	}

	// A persisted, verified v6 newer than the floor is in effect at the next
	// start, and recorded with the floor.
	persistBundle(t, dir, withTiles(6, poolTile("runner-pool", "six")))
	if err := writeSyncRename(filepath.Join(dir, dirName, pointerName), []byte("6\n")); err != nil {
		t.Fatal(err)
	}
	rec2 := &fakeRecorder{}
	s := newRecStore(t, dir, &fakeVerifier{}, floor, rec2)
	if s.Current().Version != 6 || rec2.callCount() != 1 {
		t.Fatalf("v%d in effect, %d calls", s.Current().Version, rec2.callCount())
	}
	if got := versionsOf(rec2.last()); !reflect.DeepEqual(got, []string{"runner-pool@v5", "runner-pool@v6"}) {
		t.Errorf("recorded %v", got)
	}
}

// TC-1228-35(b): Apply records its Available runner-pool tiles before the
// bundle is in effect; a refused tile and a bundle that does not supersede
// record nothing.
func TestApply_RecordsBeforeTheCatalogIsInEffect_TC1228_35(t *testing.T) {
	rec := &fakeRecorder{}
	s, dir := newStore(t, &fakeVerifier{}, bundle(1, "floor"))
	s.rec = rec
	var duringVersion int
	rec.during = func() { duringVersion = s.Current().Version }

	reserved := poolTile("signin", "r") // a reserved label: refused by rejectReserved
	refused := poolTile("future", "f")
	refused.Tile.Requires = append(refused.Tile.Requires, "tile.capability-from-the-future")
	bp, sp := write(t, dir, withTiles(2, poolTile("runner-pool", "two"), reserved, refused))
	if err := s.Apply(bp, sp); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if duringVersion != 1 {
		t.Errorf("the catalog was v%d while it was recorded, want the old v1", duringVersion)
	}
	if got := versionsOf(rec.last()); !reflect.DeepEqual(got, []string{"runner-pool@v2"}) {
		t.Errorf("recorded %v, want only runner-pool@v2", got)
	}
	calls := rec.callCount()
	bp, sp = write(t, dir, withTiles(2, poolTile("runner-pool", "again")))
	if err := s.Apply(bp, sp); err == nil {
		t.Fatal("a same-version Apply was adopted")
	}
	if rec.callCount() != calls {
		t.Error("a bundle that does not supersede made a recorder call")
	}
}

// TC-1228-35(c): with nothing pending, a bundle with no Available runner-pool
// tile makes no recorder call at New or at Apply.
func TestNoRunnerPoolTile_NoRecorderCall_TC1228_35(t *testing.T) {
	rec := &fakeRecorder{}
	dir := t.TempDir()
	s := newRecStore(t, dir, &fakeVerifier{}, withTiles(1, ordinaryTile("a")), rec)
	bp, sp := write(t, t.TempDir(), withTiles(2, ordinaryTile("b")))
	if err := s.Apply(bp, sp); err != nil {
		t.Fatal(err)
	}
	if rec.callCount() != 0 {
		t.Errorf("%d recorder calls, want none", rec.callCount())
	}
	if _, ok := readPendingFile(t, dir); ok {
		t.Error("a pending file exists")
	}
}

// TC-1228-42 (the catalogsync half; the runnerpools half runs the real store
// and the grant): a failing recorder never stops New or Apply, keeps the
// versions pending in memory and on disk, makes no call on a same-version
// re-fetch, and each fact records the pending set again.
func TestRecordFailure_NeverStopsTheCatalog_TC1228_42(t *testing.T) {
	boom := errors.New("trigger aborted the insert")
	floor := withTiles(5, poolTile("runner-pool", "five"), ordinaryTile("ordinary"))
	v6 := withTiles(6, poolTile("runner-pool", "six"), ordinaryTile("ordinary"))

	setup := func(t *testing.T) (*Store, *fakeRecorder, string) {
		rec := &fakeRecorder{err: boom}
		dir := t.TempDir()
		s := newRecStore(t, dir, &fakeVerifier{}, floor, rec)
		if s.Current().Version != 5 {
			t.Fatalf("v%d in effect", s.Current().Version)
		}
		bp, sp := write(t, t.TempDir(), v6)
		if err := s.Apply(bp, sp); err != nil {
			t.Fatalf("Apply v6 with a failing recorder: %v", err)
		}
		if v, fetched, note := s.State(); v != 6 || !fetched || note != "" {
			t.Fatalf("State = v%d %v %q, want v6 fetched and no failure", v, fetched, note)
		}
		if got, _ := readPendingFile(t, dir); got != "5\n6\n" {
			t.Fatalf("pending file %q, want 5 and 6", got)
		}
		if got := versionsOf(s.PendingVersions("runner-pool")); !reflect.DeepEqual(got, []string{"runner-pool@v5", "runner-pool@v6"}) {
			t.Fatalf("pending %v", got)
		}
		// (e) no timer: the poller's re-fetch of v6 returns before the record point.
		calls := rec.callCount()
		for range 3 {
			bp, sp := write(t, t.TempDir(), v6)
			_ = s.Apply(bp, sp)
		}
		if rec.callCount() != calls {
			t.Fatalf("same-version re-fetches made %d recorder calls", rec.callCount()-calls)
		}
		rec.setErr(nil)
		return s, rec, dir
	}
	emptied := func(t *testing.T, s *Store, rec *fakeRecorder, dir string, want []string) {
		t.Helper()
		if got := versionsOf(rec.last()); !reflect.DeepEqual(got, want) {
			t.Errorf("recorded %v, want %v", got, want)
		}
		if len(s.PendingVersions("runner-pool")) != 0 {
			t.Error("the pending set is not empty")
		}
		if _, ok := readPendingFile(t, dir); ok {
			t.Error("the pending file was not removed")
		}
	}

	t.Run("a deploy of the tile", func(t *testing.T) {
		s, rec, dir := setup(t)
		s.RetryPending(context.Background(), "runner-pool")
		emptied(t, s, rec, dir, []string{"runner-pool@v5", "runner-pool@v6"})
	})
	t.Run("a newer catalog", func(t *testing.T) {
		s, rec, dir := setup(t)
		bp, sp := write(t, t.TempDir(), withTiles(7, poolTile("runner-pool", "seven")))
		if err := s.Apply(bp, sp); err != nil {
			t.Fatal(err)
		}
		emptied(t, s, rec, dir, []string{"runner-pool@v5", "runner-pool@v6", "runner-pool@v7"})
	})
	t.Run("an api restart", func(t *testing.T) {
		_, _, dir := setup(t)
		rec := &fakeRecorder{}
		s := newRecStore(t, dir, &fakeVerifier{}, floor, rec)
		emptied(t, s, rec, dir, []string{"runner-pool@v5", "runner-pool@v6"})
	})
}

// TC-1228-43: the pending file, absent, empty, malformed, unreadable or
// naming versions that no longer verify, never stops New; the file is never a
// source of grants, only of version numbers.
func TestPendingFile_NeverStopsNew_TC1228_43(t *testing.T) {
	floor := withTiles(5, poolTile("runner-pool", "five"))
	start := func(t *testing.T, prep func(dir string), v Verifier) (*Store, *fakeRecorder, string) {
		t.Helper()
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, dirName), 0o700); err != nil {
			t.Fatal(err)
		}
		prep(filepath.Join(dir, dirName))
		rec := &fakeRecorder{}
		s, err := New(dir, v, floor, rec)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if s.Current().Version != 5 {
			t.Errorf("v%d in effect, want the floor", s.Current().Version)
		}
		if got := versionsOf(rec.last()); !slices.Contains(got, "runner-pool@v5") {
			t.Errorf("the floor was not recorded: %v", got)
		}
		return s, rec, dir
	}
	pendingPath := func(cat string) string { return filepath.Join(cat, pendingName) }

	t.Run("(a) absent: no line", func(t *testing.T) {
		logs := captureLog(t)
		start(t, func(string) {}, &fakeVerifier{})
		if strings.Contains(logs.String(), pendingName) {
			t.Errorf("an absent file logged: %s", logs.String())
		}
	})
	for name, write := range map[string]func(cat string){
		"(b) empty":             func(cat string) { _ = os.WriteFile(pendingPath(cat), nil, 0o600) },
		"(c) malformed abc":     func(cat string) { _ = os.WriteFile(pendingPath(cat), []byte("abc\n"), 0o600) },
		"(c) malformed -1":      func(cat string) { _ = os.WriteFile(pendingPath(cat), []byte("-1\n"), 0o600) },
		"(c) partly numeric":    func(cat string) { _ = os.WriteFile(pendingPath(cat), []byte("6x\n"), 0o600) },
		"(d) mode 000":          func(cat string) { _ = os.WriteFile(pendingPath(cat), []byte("6\n"), 0o000) },
		"(d) a directory there": func(cat string) { _ = os.Mkdir(pendingPath(cat), 0o700) },
	} {
		t.Run(name, func(t *testing.T) {
			logs := captureLog(t)
			start(t, write, &fakeVerifier{})
			if n := linesNaming(logs.String(), pendingName); n != 1 {
				t.Errorf("%d lines name the file, want 1: %s", n, logs.String())
			}
		})
	}

	t.Run("(e)(h) unverifiable versions are dropped, a valid one is recorded", func(t *testing.T) {
		v := &pathVerifier{fail: map[string]bool{}}
		logs := captureLog(t)
		_, rec, _ := start(t, func(cat string) {
			// v6: missing. v7: its signature fails. v8: claims v9. v10: valid.
			// v11: replaced by unsigned bytes, so its signature fails.
			persistBundleIn(t, cat, withTiles(7, poolTile("runner-pool", "seven")))
			v.fail[filepath.Join(cat, "catalog-7.json")] = true
			b9 := withTiles(9, poolTile("runner-pool", "nine"))
			raw, _ := marshal(b9)
			_ = os.WriteFile(filepath.Join(cat, "catalog-8.json"), raw, 0o600)
			_ = os.WriteFile(filepath.Join(cat, "catalog-8.json.sig"), []byte("s"), 0o600)
			persistBundleIn(t, cat, withTiles(10, poolTile("runner-pool", "ten")))
			persistBundleIn(t, cat, withTiles(11, poolTile("runner-pool", "eleven")))
			_ = os.WriteFile(filepath.Join(cat, "catalog-11.json"), []byte(`{"unsigned":true}`), 0o600)
			v.fail[filepath.Join(cat, "catalog-11.json")] = true
			_ = os.WriteFile(pendingPath(cat), []byte("6\n7\n8\n10\n11\n"), 0o600)
		}, v)
		if got := versionsOf(rec.last()); !reflect.DeepEqual(got, []string{"runner-pool@v10", "runner-pool@v5"}) {
			t.Errorf("recorded %v, want the floor and v10 only", got)
		}
		for _, n := range []string{"v6", "v7", "v8", "v11"} {
			if c := strings.Count(logs.String(), "pending catalog "+n+" dropped"); c != 1 {
				t.Errorf("%d lines for %s, want 1: %s", c, n, logs.String())
			}
		}
	})

	t.Run("(f) the floor's own version is read from the floor", func(t *testing.T) {
		_, rec, _ := start(t, func(cat string) { _ = os.WriteFile(pendingPath(cat), []byte("5\n"), 0o600) }, &fakeVerifier{})
		if got := versionsOf(rec.last()); !reflect.DeepEqual(got, []string{"runner-pool@v5"}) {
			t.Errorf("recorded %v", got)
		}
	})

	t.Run("(g) the pending file cannot be written", func(t *testing.T) {
		rec := &fakeRecorder{err: errors.New("boom")}
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, dirName, pendingName, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
		logs := captureLog(t)
		s := newRecStore(t, dir, &fakeVerifier{}, floor, rec)
		bp, sp := write(t, t.TempDir(), withTiles(6, poolTile("runner-pool", "six")))
		if err := s.Apply(bp, sp); err != nil || s.Current().Version != 6 {
			t.Fatalf("Apply = %v, v%d", err, s.Current().Version)
		}
		if !strings.Contains(logs.String(), "could not write "+filepath.Join(dir, dirName, pendingName)) {
			t.Errorf("no line names the file: %s", logs.String())
		}
		if got := versionsOf(s.PendingVersions("runner-pool")); !reflect.DeepEqual(got, []string{"runner-pool@v5", "runner-pool@v6"}) {
			t.Errorf("in-memory pending %v", got)
		}
		rec.setErr(nil)
		s.RetryPending(context.Background(), "runner-pool")
		if len(s.PendingVersions("runner-pool")) != 0 {
			t.Error("a deploy's retry did not record the pending set")
		}
	})
}

// TC-1228-44: recorder calls are serialized, catalog readers never wait on
// one, and concurrent facts never lose a pending version. Run under -race.
func TestRecord_SerializedAndReadersNeverWait_TC1228_44(t *testing.T) {
	floor := withTiles(5, poolTile("runner-pool", "five"))

	t.Run("(a) readers do not wait on a blocked record", func(t *testing.T) {
		rec := &fakeRecorder{}
		s := newRecStore(t, t.TempDir(), &fakeVerifier{}, withTiles(5, ordinaryTile("o")), rec)
		rec.gate, rec.entered = make(chan struct{}), make(chan struct{}, 1)
		bp, sp := write(t, t.TempDir(), withTiles(6, poolTile("runner-pool", "six")))
		done := make(chan error, 1)
		go func() { done <- s.Apply(bp, sp) }()
		<-rec.entered
		finished := make(chan struct{})
		go func() {
			_ = s.Current()
			_, _, _ = s.GetVersioned("o")
			_, _, _ = s.State()
			_ = s.PendingVersions("runner-pool")
			s.RetryPending(context.Background(), "other-tile")
			close(finished)
		}()
		select {
		case <-finished:
		case <-time.After(2 * time.Second):
			t.Fatal("a reader waited on the blocked record")
		}
		close(rec.gate)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("(b) the recorder is never called concurrently", func(t *testing.T) {
		rec := &fakeRecorder{err: errors.New("boom")}
		s := newRecStore(t, t.TempDir(), &fakeVerifier{}, floor, rec)
		rec.setErr(nil)
		rec.during = func() { time.Sleep(20 * time.Millisecond) }
		bp, sp := write(t, t.TempDir(), withTiles(6, poolTile("runner-pool", "six")))
		var wg sync.WaitGroup
		wg.Add(3)
		go func() { defer wg.Done(); _ = s.Apply(bp, sp) }()
		go func() { defer wg.Done(); s.RetryPending(context.Background(), "runner-pool") }()
		go func() { defer wg.Done(); s.RetryPending(context.Background(), "runner-pool") }()
		wg.Wait()
		if m := rec.maxSeen.Load(); m != 1 {
			t.Errorf("up to %d recorder calls in flight, want 1", m)
		}
	})

	t.Run("(c) a retry's success does not lose an Apply's failed versions", func(t *testing.T) {
		rec := &fakeRecorder{err: errors.New("boom")}
		dir := t.TempDir()
		s := newRecStore(t, dir, &fakeVerifier{}, floor, rec) // v5 pending
		rec.setErr(nil)
		rec.gate, rec.entered = make(chan struct{}), make(chan struct{}, 2)
		rec.errs = []error{nil, errors.New("boom")} // the retry succeeds, the Apply fails
		retried := make(chan struct{})
		go func() { s.RetryPending(context.Background(), "runner-pool"); close(retried) }()
		<-rec.entered // the retry holds the record lock, with v5 in hand
		bp, sp := write(t, t.TempDir(), withTiles(6, poolTile("runner-pool", "six")))
		applied := make(chan error, 1)
		go func() { applied <- s.Apply(bp, sp) }()
		rec.gate <- struct{}{} // the retry's record of v5 succeeds
		<-retried
		<-rec.entered // the Apply's record of v6
		rec.gate <- struct{}{}
		if err := <-applied; err != nil {
			t.Fatal(err)
		}
		if got := versionsOf(s.PendingVersions("runner-pool")); !reflect.DeepEqual(got, []string{"runner-pool@v6"}) {
			t.Errorf("pending %v, want v6 alone", got)
		}
		if got, _ := readPendingFile(t, dir); got != "6\n" {
			t.Errorf("pending file %q, want 6", got)
		}
		rec.gate, rec.entered = nil, nil
		s.RetryPending(context.Background(), "runner-pool")
		if got := versionsOf(rec.last()); !reflect.DeepEqual(got, []string{"runner-pool@v6"}) {
			t.Errorf("the next fact recorded %v, want v6", got)
		}
	})
}

// linesNaming counts the lines of text that hold sub.
func linesNaming(text, sub string) int {
	n := 0
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

// captureLog sends the standard logger, catalogsync's, to a buffer for the
// rest of the test.
func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	b := &syncBuffer{}
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(b)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(flags) })
	return b
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// pathVerifier fails the bundle paths in fail.
type pathVerifier struct{ fail map[string]bool }

func (v *pathVerifier) VerifyForPurpose(artifactPath, _ string) error {
	if v.fail[artifactPath] {
		return errors.New("signature does not verify")
	}
	return nil
}

// persistBundleIn is persistBundle into the catalog directory cat.
func persistBundleIn(t *testing.T, cat string, b tileschema.Bundle) {
	t.Helper()
	persistBundle(t, filepath.Dir(cat), b)
}
