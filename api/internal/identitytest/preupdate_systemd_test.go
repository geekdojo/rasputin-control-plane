package identitytest

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/coldcopy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/proctest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
	"github.com/geekdojo/rasputin-control-plane/api/internal/sysunit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// TestIdentitySystemd_PreUpdateCopy is TC-1008-26
// (geekdojo/geekdojo-brain#1008): the production cold-copy control over the
// real-systemd pair, under the identity copier, copies the stopped
// database's data directory and starts the pair again; the copy restores
// under the pinned PostgreSQL with the realm in it; its retirement leaves no
// file; and a killed database container reads NRestarts=1 through
// sysunit.ShowExits once systemd has restarted the unit, with the Result it
// read logged (F-1008-01, F-1008-10).
func TestIdentitySystemd_PreUpdateCopy(t *testing.T) {
	cfg, ok := systemdPreflight(t)
	if !ok {
		return
	}
	ctx := waitCtx(t)
	pair := newPair(t, cfg)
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

	// The official image's PGDATA under the pair's mount.
	dataDir := filepath.Join(pair.PGData, "18", "docker")
	if _, err := os.Stat(filepath.Join(dataDir, "PG_VERSION")); err != nil {
		t.Fatalf("the database's data directory is not at %s: %v", dataDir, err)
	}
	marker := filepath.Join(t.TempDir(), "keycloak-version")
	if err := os.WriteFile(marker, []byte("26.8.2\n"), 0o600); err != nil {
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
	// The walk is taken when the copy has been written and before the pair
	// starts again: the data directory the copy saw.
	src := &walkBeforeStart{Control: control, dataDir: dataDir}
	copyPath := filepath.Join(t.TempDir(), "identity-preupdate.tar")
	copier, err := storage.NewIdentityPreUpdateCopier(storage.IdentityPreUpdateDeps{
		Source: src, Lock: freeLock{}, DataDir: dataDir, CopyPath: copyPath,
		AsidePath: filepath.Join(filepath.Dir(copyPath), "identity-rolled-back.tar"), Free: storage.FreeBytes, Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	sc := &jobs.StepCtx{Ctx: ctx, JobID: "upd-1008", Log: func(level, msg string) { t.Logf("job %s: %s", level, msg) }}
	res, err := copier.CopyBeforeUpdate(sc)
	if err != nil {
		t.Fatalf("CopyBeforeUpdate: %v\n%s\n%s", err, rec.Text(), pair.KCOutput())
	}
	t.Logf("TC-1008-26 copy result: %s", res)

	// The copier returned only once the service answered ready and both
	// units are active again.
	if err := client.Ready(ctx); err != nil {
		t.Errorf("after the copy /health/ready: %v", err)
	}
	for _, u := range []string{pair.DBUnit, pair.KCUnit} {
		if active, err := sysunit.IsActive(ctx, cfg.Run, u); err != nil || !active {
			t.Errorf("after the copy %s active = %v (%v)", u, active, err)
		}
	}

	// The tar is 0600 and lists every file and directory with its mode and
	// owner.
	info, err := os.Stat(copyPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("copy %s: %v, mode %v; want 0600", copyPath, err, info)
	}
	got := tarListing(t, copyPath)
	if src.walk == nil {
		t.Fatal("the pair was started again without the copy's walk")
	}
	for rel, w := range src.walk {
		if g, ok := got[rel]; !ok {
			t.Errorf("the copy has no %s", rel)
		} else if g != w {
			t.Errorf("%s: copy %+v, data directory %+v", rel, g, w)
		}
	}
	for rel := range got {
		if _, ok := src.walk[rel]; !ok {
			t.Errorf("the copy has %s, which the data directory did not", rel)
		}
	}
	t.Logf("TC-1008-26 the copy lists %d entries, matching the walk", len(got))

	// Restored into a fresh directory, it starts under the pinned
	// PostgreSQL, and the realm is in it.
	// The mount point and the version directory are 0755 root, as the
	// pair's are, so the image's postgres user reaches the data directory.
	restored := filepath.Join(t.TempDir(), "pg")
	for _, d := range []string{restored, filepath.Join(restored, "18")} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	extract(t, copyPath, filepath.Join(restored, "18", "docker"))
	id, err := pair.d.runDetached(ctx, "--label", pair.label(), "-v", restored+":/var/lib/postgresql", PostgresImage)
	if err != nil {
		t.Fatalf("start the restored database: %v", err)
	}
	t.Cleanup(func() { _ = pair.d.rm(context.Background(), id) })
	if err := pair.d.awaitPostgres(ctx, cfg.Logger, id, "-h", "127.0.0.1", "-U", dbUser, "-d", dbName); err != nil {
		t.Fatalf("the restored database never answered pg_isready: %v", err)
	}
	out, err := pair.d.exec(ctx, id, "psql", "-U", dbUser, "-d", dbName, "-X", "-A", "-t", "-c", "SELECT count(*) FROM realm")
	n, cerr := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || cerr != nil || n < 1 {
		t.Fatalf("SELECT count(*) FROM realm in the restored copy: %q (%v, %v), want at least 1", out, err, cerr)
	}
	t.Logf("TC-1008-26 the restored copy holds %d realm(s)", n)
	if err := pair.d.rm(ctx, id); err != nil {
		t.Fatalf("remove the restored database: %v", err)
	}

	// The retirement leaves no file.
	if err := copier.RetireCopy(ctx, sc.JobID); err != nil {
		t.Fatalf("RetireCopy: %v", err)
	}
	if _, err := os.Stat(copyPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("after RetireCopy: %v, want no file", err)
	}

	// The database's container killed: systemd restarts the unit, whose
	// main process is the docker run client, and ShowExits reads it.
	before, err := sysunit.ShowExits(ctx, cfg.Run, pair.DBUnit)
	if err != nil || len(before) != 1 || before[0].NRestarts != 0 {
		t.Fatalf("before the kill ShowExits = %+v (%v), want NRestarts=0", before, err)
	}
	ids, err := pair.DBContainer(ctx)
	if err != nil || ids == "" {
		t.Fatalf("the database's container: %q (%v)", ids, err)
	}
	if out, err := cfg.Run(ctx, cfg.DockerBin, "kill", strings.Fields(ids)[0]); err != nil {
		t.Fatalf("docker kill: %v: %s", err, out)
	}
	var exits []sysunit.Exit
	err = proctest.Await(ctx, nil, func(ctx context.Context) (bool, string, error) {
		e, err := sysunit.ShowExits(ctx, cfg.Run, pair.DBUnit)
		if err != nil {
			return false, "", err
		}
		exits = e
		return len(e) == 1 && e[0].NRestarts >= 1, fmt.Sprintf("%+v", e), nil
	}, func(last string) { cfg.Logger.Info("database unit exits", "unit", pair.DBUnit, "exits", last) })
	if err != nil {
		t.Fatal(errNamed("systemd restarted the database unit after its container was killed", err))
	}
	if exits[0].NRestarts != 1 {
		t.Fatalf("after one kill NRestarts = %d, want 1", exits[0].NRestarts)
	}
	// Read again once the unit is active again: NRestarts survives the
	// restart, and the Result logged is the one a gate reading after the
	// restart sees (F-1008-10: systemd sets it back to success on the start).
	if err := pair.AwaitDBReady(ctx); err != nil {
		t.Fatal(err)
	}
	after, err := sysunit.ShowExits(ctx, cfg.Run, pair.DBUnit)
	if err != nil || len(after) != 1 {
		t.Fatalf("once the database unit is active again ShowExits = %+v (%v)", after, err)
	}
	if after[0].NRestarts < 1 {
		t.Fatalf("once the database unit is active again NRestarts = %d, want at least 1", after[0].NRestarts)
	}
	t.Logf("TC-1008-26 before the restart the database unit read NRestarts=%d Result=%s; once active again it reads NRestarts=%d Result=%s",
		exits[0].NRestarts, exits[0].Result, after[0].NRestarts, after[0].Result)
}

// walkBeforeStart is the production control, recording the data
// directory's walk just before the copier starts the pair again.
type walkBeforeStart struct {
	*coldcopy.Control
	dataDir string
	walk    map[string]tarEntry
}

func (w *walkBeforeStart) Start(ctx context.Context) error {
	m := map[string]tarEntry{}
	err := filepath.WalkDir(w.dataDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("no owner for %s", p)
		}
		rel, err := filepath.Rel(w.dataDir, p)
		if err != nil {
			return err
		}
		m[filepath.ToSlash(rel)] = tarEntry{dir: d.IsDir(), mode: int64(info.Mode().Perm()), uid: int(st.Uid), gid: int(st.Gid)}
		return nil
	})
	if err != nil {
		return err
	}
	w.walk = m
	return w.Control.Start(ctx)
}

// tarEntry is what the test compares for one entry.
type tarEntry struct {
	dir      bool
	mode     int64
	uid, gid int
}

const identityDataPrefix = "identity/data"

// tarListing is the copy's identity/data entries by their path under the
// data directory ("." for the directory itself).
func tarListing(t *testing.T, p string) map[string]tarEntry {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]tarEntry{}
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		name := strings.TrimSuffix(h.Name, "/")
		if name != identityDataPrefix && !strings.HasPrefix(name, identityDataPrefix+"/") {
			continue
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(name, identityDataPrefix), "/")
		if rel == "" {
			rel = "."
		}
		out[rel] = tarEntry{dir: h.Typeflag == tar.TypeDir, mode: h.Mode, uid: h.Uid, gid: h.Gid}
	}
}

// extract writes the copy's identity/data entries under dst with their
// modes and owners.
func extract(t *testing.T, p, dst string) {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tr := tar.NewReader(f)
	var dirs []*tar.Header
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		name := strings.TrimSuffix(h.Name, "/")
		if name != identityDataPrefix && !strings.HasPrefix(name, identityDataPrefix+"/") {
			continue
		}
		target := filepath.Join(dst, filepath.FromSlash(strings.TrimPrefix(path.Clean(name), identityDataPrefix)))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				t.Fatal(err)
			}
			dirs = append(dirs, h)
		case tar.TypeReg:
			w, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, os.FileMode(h.Mode))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.Copy(w, tr); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.Lchown(target, h.Uid, h.Gid); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatalf("%s: type %c in the copy", h.Name, h.Typeflag)
		}
	}
	for _, h := range dirs {
		target := filepath.Join(dst, filepath.FromSlash(strings.TrimPrefix(path.Clean(strings.TrimSuffix(h.Name, "/")), identityDataPrefix)))
		if err := os.Chmod(target, os.FileMode(h.Mode)); err != nil {
			t.Fatal(err)
		}
		if err := os.Lchown(target, h.Uid, h.Gid); err != nil {
			t.Fatal(err)
		}
	}
}

// freeLock is the update lock with no seal rotation to wait for.
type freeLock struct{}

func (freeLock) AcquireForUpdate(context.Context, string) error { return nil }
func (freeLock) Release(string)                                 {}
