package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// cmdLog is a fake runFunc's ordered command log.
type cmdLog struct {
	calls []string
	// on, when set, runs at the call and returns its reply.
	on func(argv string) ([]byte, error)
}

func (c *cmdLog) run(_ context.Context, name string, args ...string) ([]byte, error) {
	argv := strings.Join(append([]string{name}, args...), " ")
	c.calls = append(c.calls, argv)
	if c.on != nil {
		return c.on(argv)
	}
	return nil, nil
}

// TC-1006-14: under keycloak the prepared restore's restart hook stops the
// sign-in database (and Keycloak with it) before the exit, after the
// store's stop under openbao; a failed stop is one ERROR record naming the
// unit and systemctl's output, and the exit still happens; under off and
// mock there is no identity stop.
func TestRestoreRestartStopsTheSignInDatabase(t *testing.T) {
	for _, tc := range []struct {
		name, backend, mode string
		stopErr             error
		want                []string
	}{
		{"keycloak", "", identityModeKeycloak, nil, []string{"systemctl stop keycloak-db.service", "exit"}},
		{"keycloak and openbao", storeModeOpenBao, identityModeKeycloak, nil,
			[]string{"systemctl stop openbao.service", "systemctl stop keycloak-db.service", "exit"}},
		{"keycloak stop fails", "", identityModeKeycloak, errors.New("exit status 1"), []string{"systemctl stop keycloak-db.service", "exit"}},
		{"off", storeModeOpenBao, identityModeOff, nil, []string{"systemctl stop openbao.service", "exit"}},
		{"mock", "", identityModeMock, nil, []string{"exit"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &cmdLog{on: func(string) ([]byte, error) { return []byte("Job for keycloak-db.service failed."), tc.stopErr }}
			log, rec := logkittest.New()
			restoreRestartHook(log, tc.backend, tc.mode, c.run, func() { c.calls = append(c.calls, "exit") })()
			if !reflect.DeepEqual(c.calls, tc.want) {
				t.Fatalf("calls %v, want %v", c.calls, tc.want)
			}
			errs := rec.Matching(slog.LevelError, "stopping the sign-in database before the restart failed")
			if tc.stopErr == nil {
				if len(errs) != 0 {
					t.Fatalf("an ERROR without a failure:\n%s", rec.Text())
				}
				return
			}
			if len(errs) != 1 {
				t.Fatalf("%d ERRORs, want 1:\n%s", len(errs), rec.Text())
			}
			for k, want := range map[string]string{"event": "storage.restore_identity_stop_failed", "unit": "keycloak-db.service"} {
				if got, _ := logkittest.Attr(errs[0], k); got != want {
					t.Errorf("%s = %q, want %q", k, got, want)
				}
			}
			if got, _ := logkittest.Attr(errs[0], "err"); !strings.Contains(got, "exit status 1") || !strings.Contains(got, "Job for keycloak-db.service failed.") {
				t.Errorf("err = %q, want the error and systemctl's output", got)
			}
		})
	}
}

// TC-1006-15: the restore boot's StartIdentity issues one command, the
// blocking start of keycloak-db.service, and none naming keycloak.service;
// its error names the unit and systemctl's output.
func TestStartIdentityIsOneBlockingDatabaseStart(t *testing.T) {
	c := &cmdLog{}
	if err := restoreStartIdentity(identityModeKeycloak, c.run)(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"systemctl start keycloak-db.service"}; !reflect.DeepEqual(c.calls, want) {
		t.Fatalf("calls %v, want %v", c.calls, want)
	}

	c = &cmdLog{on: func(string) ([]byte, error) {
		return []byte("Job for keycloak-db.service failed because the control process exited with error code.\n"), errors.New("exit status 1")
	}}
	err := restoreStartIdentity(identityModeKeycloak, c.run)()
	if err == nil || !strings.Contains(err.Error(), "keycloak-db.service") || !strings.Contains(err.Error(), "the control process exited with error code") {
		t.Fatalf("err = %v, want the unit and systemctl's output", err)
	}
	if len(c.calls) != 1 {
		t.Fatalf("calls %v, want one", c.calls)
	}

	for _, mode := range []string{"", identityModeOff, identityModeMock} {
		if restoreStartIdentity(mode, c.run) != nil {
			t.Errorf("mode %q: a StartIdentity outside keycloak", mode)
		}
	}
}

// pendingRestore stages a prepared restore under dataDir the way
// PrepareRestore leaves it: the report, the controlplane CA pair and, when
// signIn, the sign-in data's members. It returns the staged mesh-ca.pem's
// sha256.
func pendingRestore(t *testing.T, dataDir string, signIn, applied bool) string {
	t.Helper()
	pending := filepath.Join(dataDir, "restore-pending")
	write := func(rel, body string) storage.RestoredEntry {
		p := filepath.Join(pending, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(body))
		return storage.RestoredEntry{Path: rel, SizeBytes: int64(len(body)), SHA256: hex.EncodeToString(sum[:])}
	}
	pem := write("trust/mesh-ca.pem", "the archive's controlplane CA")
	rep := storage.RestoreReport{ID: "r1", Phase: storage.RestorePhase, GenerationID: "g1",
		Restored: []storage.RestoredEntry{write("trust/mesh-ca.key", "the archive's key"), pem}}
	if signIn {
		rep.Restored = append(rep.Restored, write("identity/data/PG_VERSION", "18\n"), write("identity/keycloak-version", "26.8.2\n"))
	}
	if applied {
		write("identity/applied", "")
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pending, "restore.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return pem.SHA256
}

// TC-1006-16: the restore boot runs ApplyPendingRestore, then
// restartIdentityAfterRestore, as main does. Keycloak is restarted once,
// without waiting, and at that moment the live mesh-ca.pem is the
// archive's. With applied already present the restart is still issued;
// with no sign-in data staged nothing names keycloak.service; a failed
// restart is one ERROR record and the start goes on.
func TestKeycloakRestartsOntoTheRestoredCA(t *testing.T) {
	const restart = "systemctl restart --no-block keycloak.service"
	for _, tc := range []struct {
		name            string
		signIn, applied bool
		restartErr      error
		want            []string
	}{
		{"applied by the database start", true, false, nil, []string{"systemctl start keycloak-db.service", restart}},
		{"applied at boot", true, true, nil, []string{restart}},
		{"no sign-in data", false, false, nil, nil},
		{"restart fails", true, true, errors.New("exit status 1"), []string{restart}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			trust := filepath.Join(dataDir, "trust")
			if err := os.MkdirAll(trust, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{"mesh-ca.key", "mesh-ca.pem"} {
				if err := os.WriteFile(filepath.Join(trust, f), []byte("this install's "+f), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			wantPEM := pendingRestore(t, dataDir, tc.signIn, tc.applied)
			var livePEM string
			c := &cmdLog{}
			c.on = func(argv string) ([]byte, error) {
				switch argv {
				case "systemctl start keycloak-db.service":
					// The sign-in database's apply step.
					return nil, os.WriteFile(filepath.Join(dataDir, "restore-pending", "identity", "applied"), nil, 0o600)
				case restart:
					b, err := os.ReadFile(filepath.Join(trust, "mesh-ca.pem"))
					if err != nil {
						t.Fatal(err)
					}
					sum := sha256.Sum256(b)
					livePEM = hex.EncodeToString(sum[:])
					return []byte("Failed to restart keycloak.service: Unit keycloak.service not found."), tc.restartErr
				}
				return nil, nil
			}
			rep, restored, err := storage.ApplyPendingRestore(storage.RestoreLayout{DataDir: dataDir,
				StartIdentity: restoreStartIdentity(identityModeKeycloak, c.run)})
			if err != nil || !restored {
				t.Fatalf("apply: restored %t, %v", restored, err)
			}
			log, rec := logkittest.New()
			restartIdentityAfterRestore(context.Background(), rep, c.run, log)
			if !reflect.DeepEqual(c.calls, tc.want) {
				t.Fatalf("calls %v, want %v", c.calls, tc.want)
			}
			if tc.signIn && livePEM != wantPEM {
				t.Fatalf("the live mesh-ca.pem at the restart is %s, want the archive's %s", livePEM, wantPEM)
			}
			errs := rec.Matching(slog.LevelError, "restarting the sign-in service onto the restored CA failed")
			if tc.restartErr == nil {
				if len(errs) != 0 {
					t.Fatalf("an ERROR without a failure:\n%s", rec.Text())
				}
				return
			}
			if len(errs) != 1 {
				t.Fatalf("%d ERRORs, want 1:\n%s", len(errs), rec.Text())
			}
			for k, want := range map[string]string{"event": "storage.restore_identity_restart_failed", "unit": "keycloak.service",
				"note": "a reboot loads the restored CA"} {
				if got, _ := logkittest.Attr(errs[0], k); got != want {
					t.Errorf("%s = %q, want %q", k, got, want)
				}
			}
			if got, _ := logkittest.Attr(errs[0], "err"); !strings.Contains(got, "exit status 1") || !strings.Contains(got, "not found") {
				t.Errorf("err = %q", got)
			}
		})
	}
	// An ordinary start applies nothing and restarts nothing.
	c := &cmdLog{}
	restartIdentityAfterRestore(context.Background(), nil, c.run, slog.New(slog.DiscardHandler))
	if len(c.calls) != 0 {
		t.Fatalf("calls %v on an ordinary start", c.calls)
	}
}

// The board's sign-in versions are the marker and PG_VERSION, trimmed; one
// absent or empty is an error, which a prepare refuses as "could not
// check"; outside keycloak there is no reader and no sign-in data dir.
func TestBoardIdentityVersions(t *testing.T) {
	const pgPath = "data/identity-db/data/PG_VERSION"
	marker := strings.TrimPrefix(identityVersionMarker, "/")
	full := fstest.MapFS{marker: {Data: []byte("26.8.2\n")}, pgPath: {Data: []byte("18\n")}}
	got, err := restoreIdentityVersions(identityModeKeycloak, full, "/data")(context.Background())
	if err != nil || *got != (storage.IdentityVersions{Keycloak: "26.8.2", PostgresMajor: "18"}) {
		t.Fatalf("versions %+v, %v", got, err)
	}
	for name, fsys := range map[string]fstest.MapFS{
		"no marker":     {pgPath: {Data: []byte("18\n")}},
		"no PG_VERSION": {marker: {Data: []byte("26.8.2\n")}},
		"empty PG":      {marker: {Data: []byte("26.8.2\n")}, pgPath: {Data: []byte(" \n")}},
	} {
		if v, err := boardIdentityVersions(fsys, "/data")(context.Background()); err == nil {
			t.Errorf("%s: versions %+v, want an error", name, v)
		}
	}
	if restoreIdentityVersions(identityModeOff, full, "/data") != nil || identityDataDirFor(identityModeMock, "/data") != "" {
		t.Fatal("a sign-in restore input outside keycloak")
	}
	if got := identityDataDirFor(identityModeKeycloak, "/data"); got != "/data/identity-db/data" {
		t.Fatalf("data dir %q", got)
	}
}
