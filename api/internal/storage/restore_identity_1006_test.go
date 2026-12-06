package storage

import (
	"archive/tar"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The restore of the sign-in data (geekdojo/geekdojo-brain#1006): the
// cluster and identity-version refusals before staging, the extraction of
// the data tree, the report's entries, and the apply that waits for the
// sign-in database's own start step.

var fixtureIdentityVersions = IdentityVersions{Keycloak: fixtureKCVersion, PostgresMajor: fixturePGMajor}

// boardVersions is a RestoreConfig.IdentityVersions answering v.
func boardVersions(v IdentityVersions) func(context.Context) (*IdentityVersions, error) {
	return func(context.Context) (*IdentityVersions, error) { return &v, nil }
}

// newSignInRestoreHarness is a restore harness whose generation carries the
// sign-in data, on a board running the fixture's versions.
func newSignInRestoreHarness(t *testing.T, opts generationOpts) *restoreHarness {
	t.Helper()
	opts.complete, opts.signIn = true, true
	h := newRestoreHarness(t, opts)
	h.cfg.IdentityVersions = boardVersions(fixtureIdentityVersions)
	return h
}

// prepareRefused runs PrepareRestore on a read-only data dir and returns its
// error, failing when the data dir changed.
func prepareRefused(t *testing.T, h *restoreHarness) error {
	t.Helper()
	before := dataDirEntries(t, h.dataDir)
	readOnly(t, h.dataDir)
	_, err := PrepareRestore(context.Background(), h.cfg, h.request(h.key.priv.Bytes()))
	if after := dataDirEntries(t, h.dataDir); !slices.Equal(before, after) {
		t.Errorf("data dir %v became %v", before, after)
	}
	return err
}

// TC-1006-03: an archive from another cluster, or with no cluster id on
// either side, is refused with RestoreClusterError before anything is
// staged.
func TestPrepareRestoreRefusesAnotherCluster(t *testing.T) {
	for name, tc := range map[string]struct {
		opts    generationOpts
		running string
		want    string
	}{
		"another cluster": {generationOpts{complete: true, clusterID: "away1"}, "home1",
			"This backup was taken on cluster away1, and this control plane was flashed as cluster home1. Flash this board with cluster id away1 and restore again."},
		"board has none": {generationOpts{complete: true}, "",
			"This control plane was flashed with no cluster id, so it cannot tell whether this backup belongs to it. Flash this board with cluster id home1 and restore again."},
		"archive has none": {generationOpts{complete: true, tamper: innerManifestEdit(func(m map[string]any) { m["clusterId"] = "" })}, "home1",
			"This backup records no cluster id, so this control plane cannot tell which cluster took it. Restore a backup this cluster took."},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRestoreHarness(t, tc.opts)
			h.cfg.ClusterID = tc.running
			err := prepareRefused(t, h)
			var ce *RestoreClusterError
			if !errors.As(err, &ce) || !errors.Is(err, ErrRestoreCluster) || errors.Is(err, ErrRestoreArchive) || errors.Is(err, os.ErrPermission) {
				t.Fatalf("err = %v, want only a RestoreClusterError", err)
			}
			if got := ce.Sentence(); got != tc.want {
				t.Errorf("sentence = %q\nwant       %q", got, tc.want)
			}
		})
	}
}

// TC-1006-10: the archive's sign-in versions must be the board's exactly;
// an unreadable board reading, a board with no sign-in service under an
// archive with sign-in data and a board with one under an archive without
// are each refused with RestoreIdentityVersionError before staging.
func TestPrepareRestoreRefusesOtherSignInVersions(t *testing.T) {
	unreadable := func(err error) func(context.Context) (*IdentityVersions, error) {
		return func(context.Context) (*IdentityVersions, error) { return nil, err }
	}
	const couldNot = "This control plane could not read its own sign-in service versions, so it cannot tell whether this backup's sign-in data belongs to it. Nothing was changed; restart the control plane and restore again, and if this returns the api log names the cause."
	for name, tc := range map[string]struct {
		signIn bool
		tamper func(t *testing.T, in []byte, m *Manifest) []byte
		board  func(context.Context) (*IdentityVersions, error)
		want   string
	}{
		"another sign-in release": {signIn: true, board: boardVersions(IdentityVersions{Keycloak: "26.9.0", PostgresMajor: "18"}),
			want: "This backup's sign-in data was written by sign-in service 26.8.2 on database version 18, and this control plane runs sign-in service 26.9.0 on database version 18. Flash release 2026.10.2 onto this board and restore again."},
		"another database major": {signIn: true, board: boardVersions(IdentityVersions{Keycloak: "26.8.2", PostgresMajor: "19"}),
			want: "This backup's sign-in data was written by sign-in service 26.8.2 on database version 18, and this control plane runs sign-in service 26.8.2 on database version 19. Flash release 2026.10.2 onto this board and restore again."},
		"marker absent":         {signIn: true, board: unreadable(os.ErrNotExist), want: couldNot},
		"marker empty":          {signIn: true, board: unreadable(errors.New("the version marker is empty")), want: couldNot},
		"marker unreadable":     {signIn: true, board: unreadable(os.ErrPermission), want: couldNot},
		"PG_VERSION unreadable": {signIn: true, board: unreadable(errors.New("PG_VERSION: permission denied")), want: couldNot},
		"board has no sign-in service": {signIn: true,
			want: "This backup's sign-in data was written by sign-in service 26.8.2 on database version 18, and this control plane runs no sign-in service. Flash release 2026.10.2 onto this board and restore again."},
		"archive has no sign-in data": {board: boardVersions(fixtureIdentityVersions),
			want: "This backup carries no sign-in data, and this control plane runs sign-in service 26.8.2 on database version 18, so restoring it would leave sign-in empty. Restore a backup taken with sign-in running."},
		"archive has members and no versions": {signIn: true, board: boardVersions(fixtureIdentityVersions),
			tamper: innerManifestEdit(func(m map[string]any) { delete(m, "identityVersions") }),
			want:   "This backup carries no sign-in data, and this control plane runs sign-in service 26.8.2 on database version 18, so restoring it would leave sign-in empty. Restore a backup taken with sign-in running."},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRestoreHarness(t, generationOpts{complete: true, signIn: tc.signIn, tamper: tc.tamper})
			h.cfg.IdentityVersions = tc.board
			err := prepareRefused(t, h)
			var ve *RestoreIdentityVersionError
			if !errors.As(err, &ve) || !errors.Is(err, ErrRestoreIdentityVersion) || errors.Is(err, ErrRestoreArchive) {
				t.Fatalf("err = %v, want a RestoreIdentityVersionError", err)
			}
			if got := ve.Sentence(); got != tc.want {
				t.Errorf("sentence = %q\nwant       %q", got, tc.want)
			}
		})
	}
	// The same versions stage.
	h := newSignInRestoreHarness(t, generationOpts{})
	if _, err := PrepareRestore(context.Background(), h.cfg, h.request(h.key.priv.Bytes())); err != nil {
		t.Fatalf("same versions: %v", err)
	}
}

// tamperBoth edits the inner manifest and appends extra members.
func tamperBoth(edit func(map[string]any), extra func(tw *tar.Writer)) func(t *testing.T, in []byte, m *Manifest) []byte {
	return func(t *testing.T, in []byte, m *Manifest) []byte {
		out := in
		if edit != nil {
			out = innerManifestEdit(edit)(t, out, m)
		}
		return rewriteTar(t, out, func(h *tar.Header, b []byte) (*tar.Header, []byte, bool) { return h, b, true }, extra)
	}
}

// editEntry changes the inner manifest entry at path.
func editEntry(path string, edit func(map[string]any)) func(map[string]any) {
	return func(m map[string]any) {
		for _, e := range m["entries"].([]any) {
			if em := e.(map[string]any); em["path"] == path {
				edit(em)
			}
		}
	}
}

// TC-1006-11: a directory entry outside identity/data, a directory member
// the manifest does not declare, a directory entry with a size and a symlink
// under identity/data are each refused as ErrRestoreArchive with the staging
// directory removed; a good archive stages the tree, the empty directory
// included, directories 0700 and files 0600.
func TestPrepareRestoreExtractsTheSignInTree(t *testing.T) {
	for name, tamper := range map[string]func(t *testing.T, in []byte, m *Manifest) []byte{
		"dir outside identity/data": tamperBoth(func(m map[string]any) {
			m["entries"] = append(m["entries"].([]any), map[string]any{"path": "trust/extra", "sizeBytes": 0, "sha256": "", "type": "dir"})
		}, nil),
		"undeclared dir member": tamperBoth(nil, addTarEntry("identity/data/undeclared", tar.TypeDir, "", nil)),
		"dir with a size":       tamperBoth(editEntry("identity/data/pg_tblspc", func(e map[string]any) { e["sizeBytes"] = 1 }), nil),
		"symlink":               tamperBoth(nil, addTarEntry("identity/data/link", tar.TypeSymlink, "/etc/passwd", nil)),
	} {
		t.Run(name, func(t *testing.T) {
			h := newSignInRestoreHarness(t, generationOpts{tamper: tamper})
			_, err := PrepareRestore(context.Background(), h.cfg, h.request(h.key.priv.Bytes()))
			if !errors.Is(err, ErrRestoreArchive) {
				t.Fatalf("err = %v, want ErrRestoreArchive", err)
			}
			if got := dataDirEntries(t, h.dataDir); len(got) != 0 {
				t.Fatalf("data dir holds %v", got)
			}
		})
	}

	h := newSignInRestoreHarness(t, generationOpts{})
	if _, err := PrepareRestore(context.Background(), h.cfg, h.request(h.key.priv.Bytes())); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(h.dataDir, restorePendingDirName, "identity", "data")
	files := identityDataFixture()
	seen := map[string]bool{}
	err := filepath.WalkDir(staged, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(staged, p)
		rel = filepath.ToSlash(rel)
		seen[rel] = true
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			if info.Mode().Perm() != 0o700 {
				t.Errorf("%s is %o, want 0700", rel, info.Mode().Perm())
			}
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if info.Mode().Perm() != 0o600 || string(b) != string(files[rel]) {
			t.Errorf("%s: mode %o, bytes differ %v", rel, info.Mode().Perm(), string(b) != string(files[rel]))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{".", "pg_tblspc", "base", "base/1", "global", "PG_VERSION", "base/1/1259", "global/pg_control"} {
		if !seen[want] {
			t.Errorf("staged tree lacks %s: %v", want, seen)
		}
	}
	if len(seen) != 8 {
		t.Errorf("staged tree %v, want exactly the fixture", seen)
	}
	if b, err := os.ReadFile(filepath.Join(h.dataDir, restorePendingDirName, "identity", "keycloak-version")); err != nil || string(b) != fixtureKCVersion {
		t.Errorf("staged version member %q (%v)", b, err)
	}
}

// writeApplied writes restore-pending/identity/applied, as Identity 5.4's
// hook does once it has applied the sign-in data.
func writeApplied(t *testing.T, dataDir string) {
	t.Helper()
	writeTestFile(t, filepath.Join(dataDir, restorePendingDirName, "identity", storeAppliedMarkerName), "")
}

// TC-1006-12: the report lists one entry for each regular file under
// identity/data and one for identity/keycloak-version, with the manifest's
// size and sha256, none for a directory; and LatestRestore returns them
// after the apply records it.
func TestRestoreReportListsTheSignInMembers(t *testing.T) {
	h := newSignInRestoreHarness(t, generationOpts{})
	report, err := PrepareRestore(context.Background(), h.cfg, h.request(h.key.priv.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]byte{identityVersionArchivePath: []byte(fixtureKCVersion)}
	for rel, b := range identityDataFixture() {
		want["identity/data/"+rel] = b
	}
	identityEntries := func(r *RestoreReport) map[string]RestoredEntry {
		out := map[string]RestoredEntry{}
		for _, e := range r.Restored {
			if strings.HasPrefix(e.Path, "identity/") {
				out[e.Path] = e
			}
		}
		return out
	}
	got := identityEntries(report)
	if len(got) != len(want) {
		t.Fatalf("identity entries %v, want %d", got, len(want))
	}
	for p, b := range want {
		e, ok := got[p]
		if !ok || e.SizeBytes != int64(len(b)) || e.SHA256 != mustSHA(b) || e.Note == "" {
			t.Errorf("%s: entry %+v", p, e)
		}
	}
	if !report.RestoredIdentity() || !strings.Contains(report.Warning, restoreSignInWarning) {
		t.Errorf("RestoredIdentity %v, warning %q", report.RestoredIdentity(), report.Warning)
	}

	writeApplied(t, h.dataDir)
	if _, ok, err := ApplyPendingRestore(RestoreLayout{DataDir: h.dataDir}); err != nil || !ok {
		t.Fatalf("ApplyPendingRestore = %v, %v", ok, err)
	}
	st, err := OpenStore(context.Background(), filepath.Join(h.dataDir, "rasputin-ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := RecordAppliedRestore(context.Background(), st, h.dataDir); err != nil {
		t.Fatal(err)
	}
	latest, err := st.LatestRestore(context.Background())
	if err != nil || latest == nil {
		t.Fatalf("LatestRestore = %v, %v", latest, err)
	}
	if lg := identityEntries(latest); len(lg) != len(got) {
		t.Errorf("recorded identity entries %v, want %v", lg, got)
	} else {
		for p, e := range got {
			if lg[p] != e {
				t.Errorf("%s recorded %+v, want %+v", p, lg[p], e)
			}
		}
	}
}

// replacedDirs lists the restore-replaced-* directories under dataDir.
func replacedDirs(t *testing.T, dataDir string) []string {
	t.Helper()
	var out []string
	for _, n := range dataDirEntries(t, dataDir) {
		if strings.HasPrefix(n, restoreReplacedPrefix) {
			out = append(out, n)
		}
	}
	return out
}

// TC-1006-13: with the sign-in data staged and applied missing, the apply
// starts the sign-in database once and checks again, and is fatal with
// errIdentityNotApplied, the start's error included, when applied is still
// missing (or is a directory or a symlink), the start fails, or there is no
// start to ask; restore-pending and the live files are then untouched. A
// start that writes applied lets the apply finish without moving anything
// under identity/; applied already present means no start.
func TestApplyWaitsForTheSignInDataToBeApplied(t *testing.T) {
	type variant struct {
		pre       func(t *testing.T, dataDir string)
		start     func(t *testing.T, dataDir string) error
		nilStart  bool
		ok        bool
		wantCalls int
		inErr     string
	}
	for name, v := range map[string]variant{
		"no start":                {nilStart: true},
		"start writes no applied": {start: func(*testing.T, string) error { return nil }, wantCalls: 1},
		"start fails":             {start: func(*testing.T, string) error { return errors.New("Job for keycloak-db.service failed") }, wantCalls: 1, inErr: "Job for keycloak-db.service failed"},
		"applied is a directory": {pre: func(t *testing.T, d string) {
			mustMkdirAll(t, filepath.Join(d, restorePendingDirName, "identity", storeAppliedMarkerName))
		}, start: func(*testing.T, string) error { return nil }, wantCalls: 1},
		"applied is a symlink": {pre: func(t *testing.T, d string) {
			if err := os.Symlink("/etc/hostname", filepath.Join(d, restorePendingDirName, "identity", storeAppliedMarkerName)); err != nil {
				t.Fatal(err)
			}
		}, start: func(*testing.T, string) error { return nil }, wantCalls: 1},
		"start applies": {start: func(t *testing.T, d string) error { writeApplied(t, d); return nil }, ok: true, wantCalls: 1},
		"already applied": {pre: func(t *testing.T, d string) { writeApplied(t, d) },
			start: func(*testing.T, string) error { return errors.New("must not be called") }, ok: true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSignInRestoreHarness(t, generationOpts{})
			if _, err := PrepareRestore(context.Background(), h.cfg, h.request(h.key.priv.Bytes())); err != nil {
				t.Fatal(err)
			}
			live := filepath.Join(h.dataDir, "rasputin.db")
			writeTestFile(t, live, "THE FRESH DATABASE")
			if v.pre != nil {
				v.pre(t, h.dataDir)
			}
			calls := 0
			layout := RestoreLayout{DataDir: h.dataDir}
			if !v.nilStart {
				layout.StartIdentity = func() error { calls++; return v.start(t, h.dataDir) }
			}
			stagedData := filepath.Join(h.dataDir, restorePendingDirName, "identity", "data", "PG_VERSION")
			rep, ok, err := ApplyPendingRestore(layout)
			if calls != v.wantCalls {
				t.Errorf("StartIdentity called %d time(s), want %d", calls, v.wantCalls)
			}
			if v.ok {
				if err != nil || !ok || rep == nil {
					t.Fatalf("ApplyPendingRestore = %v, %v", ok, err)
				}
				// Nothing under identity/ was moved by the api: the staged
				// data went with restore-pending into restore-applied.
				if _, err := os.Stat(filepath.Join(h.dataDir, restoreAppliedDirName, "identity", "data", "PG_VERSION")); err != nil {
					t.Errorf("the staged sign-in data moved: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrRestoreApplyFailed) || !strings.Contains(err.Error(), errIdentityNotApplied) || ok {
				t.Fatalf("err = %v, want fatal with %q", err, errIdentityNotApplied)
			}
			if v.inErr != "" && !strings.Contains(err.Error(), v.inErr) {
				t.Errorf("err %q lacks the start's error", err)
			}
			if b, _ := os.ReadFile(live); string(b) != "THE FRESH DATABASE" {
				t.Error("the live database was touched")
			}
			if _, err := os.Stat(stagedData); err != nil {
				t.Errorf("restore-pending was touched: %v", err)
			}
			if r := replacedDirs(t, h.dataDir); len(r) != 0 {
				t.Errorf("a refused apply made %v", r)
			}
		})
	}
}
