package main

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
)

// The sign-in data's part of a restore (geekdojo/geekdojo-brain#1006,
// Identity 5.3), under keycloak only:
//
//   - the board's sign-in versions, which a prepare compares with the
//     archive's (storage.RestoreConfig.IdentityVersions);
//   - the restore boot's database start, which runs the sign-in database's
//     apply step (Identity 5.4's first ExecStartPre= of keycloak-db.service)
//     and returns once it has run (storage.RestoreLayout.StartIdentity);
//   - the restart of keycloak.service once the restored controlplane CA is
//     live, so its LoadCredential=mesh-ca.pem loads the restored CA;
//   - the restart hook's stop of the sign-in database (osoutcome_wiring.go).

const (
	// identityRestoreStopTimeout bounds the restart hook's stop of the
	// sign-in database, which also stops keycloak.service through Requires=:
	// the two units' default 90 s stop timeouts summed, so the call never
	// gives up before systemd does.
	identityRestoreStopTimeout = 3 * time.Minute
	// identityUnitCallTimeout bounds the --no-block enqueue of the restart of
	// keycloak.service; it waits on nothing but systemd taking the job.
	identityUnitCallTimeout = 10 * time.Second
	// identityPGVersionFile is PostgreSQL's major-version file in its data
	// directory.
	identityPGVersionFile = "PG_VERSION"
)

// boardIdentityVersions reads this board's sign-in versions: the version
// gate's marker and the sign-in database's PG_VERSION. Either one absent,
// empty or unreadable is an error, which the prepare turns into its "could
// not check" refusal. fsys is rooted at "/".
func boardIdentityVersions(fsys fs.FS, dataDir string) func(ctx context.Context) (*storage.IdentityVersions, error) {
	marker := identitystate.MarkerFile(fsys, identityVersionMarker)
	pgVersion := filepath.Join(dataDir, identityDBDataDir, identityPGVersionFile)
	return func(ctx context.Context) (*storage.IdentityVersions, error) {
		kc, err := marker(ctx)
		if err != nil {
			return nil, err
		}
		b, err := fs.ReadFile(fsys, strings.TrimPrefix(pgVersion, "/"))
		if err != nil {
			return nil, fmt.Errorf("reading the sign-in database's PG_VERSION: %w", err)
		}
		pg := strings.TrimSpace(string(b))
		if pg == "" || len(pg) > 16 {
			return nil, fmt.Errorf("the sign-in database's PG_VERSION is empty or unusable (%d byte(s))", len(b))
		}
		return &storage.IdentityVersions{Keycloak: kc, PostgresMajor: pg}, nil
	}
}

// startIdentity is the restore boot's start of the sign-in database: one
// blocking `systemctl start keycloak-db.service`. The unit is Type=notify, so
// a success means every ExecStartPre= (the apply step first) has run and
// PostgreSQL is up. It joins any start job systemd already queued. It has no
// bound of its own: systemd's start timeouts bound it.
func startIdentity(run runFunc) func() error {
	return func() error {
		out, err := run(context.Background(), "systemctl", "start", identityDBUnit)
		if err != nil {
			return fmt.Errorf("systemctl start %s: %w: %s", identityDBUnit, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
}

// restartIdentityAfterRestore restarts keycloak.service, without waiting,
// after a restore that carried the sign-in data was applied: the restored
// controlplane CA is live by then, and the restart loads it. A failure is one
// ERROR record and the start goes on; a reboot loads the restored CA.
func restartIdentityAfterRestore(ctx context.Context, rep *storage.RestoreReport, run runFunc, logger *slog.Logger) {
	if rep == nil || !rep.RestoredIdentity() {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, identityUnitCallTimeout)
	defer cancel()
	out, err := run(cctx, "systemctl", "restart", "--no-block", identityUnit)
	if err != nil {
		logger.ErrorContext(ctx, "restore: restarting the sign-in service onto the restored CA failed",
			"event", "storage.restore_identity_restart_failed", "unit", identityUnit,
			"err", fmt.Sprintf("%v: %s", err, strings.TrimSpace(string(out))),
			"note", "a reboot loads the restored CA")
	}
}

// restoreIdentityVersions is RestoreConfig.IdentityVersions for the wired
// identity mode: the board's versions under keycloak, nil otherwise, where a
// prepare refuses an archive that carries the sign-in data.
func restoreIdentityVersions(mode string, fsys fs.FS, dataDir string) func(ctx context.Context) (*storage.IdentityVersions, error) {
	if mode != identityModeKeycloak {
		return nil
	}
	return boardIdentityVersions(fsys, dataDir)
}

// restoreStartIdentity is RestoreLayout.StartIdentity for the identity
// backend the environment names: the database start under keycloak, nil
// otherwise. It reads the environment, not the wired mode, because the apply
// runs before the identity service is wired, and the OS's apply step runs
// whenever the units exist.
func restoreStartIdentity(backend string, run runFunc) func() error {
	if backend != identityModeKeycloak {
		return nil
	}
	return startIdentity(run)
}

// identityDataDirFor is IdentitySources.IdentityDataDir for the wired
// identity mode: the sign-in database's data directory under keycloak, empty
// otherwise.
func identityDataDirFor(mode, dataDir string) string {
	if mode != identityModeKeycloak {
		return ""
	}
	return filepath.Join(dataDir, identityDBDataDir)
}
