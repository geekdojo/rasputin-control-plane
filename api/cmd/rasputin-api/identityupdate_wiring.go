package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/coldcopy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/converge"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/move"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitystate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
	"github.com/geekdojo/rasputin-control-plane/api/internal/sysunit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/updater"
)

// The identity service's part of an OS update of its host
// (geekdojo/geekdojo-brain#1008): the copy of its data before install
// (copy_identity), and its gate on the update's commit, which retires that
// copy, and the set-aside copy a fallback left (#1009), once the update
// commits. Both exist under keycloak only; under off
// and mock there is no identity data to copy, copy_identity skips, and the
// commit does not wait for an identity service.

const (
	// identityDBDataDir is PostgreSQL's data directory under the data dir
	// (keycloak-db.service's `postgres -D`).
	identityDBDataDir = "identity-db/data"
	// identityPreUpdateCopy is the copy's file under the data dir, which the
	// OS's at-rest inventory lists as root's, 0600.
	identityPreUpdateCopy = "identity-preupdate.tar"
	// identityRolledBack is where the OS's identity rollback gate sets the
	// live data aside when it puts the copy back after a fallback
	// (geekdojo/geekdojo-brain#1009); the commit retires it with the copy.
	identityRolledBack = "identity-rolled-back.tar"
)

// identityUpdateDeps is what the wiring takes from main.
type identityUpdateDeps struct {
	mode    string
	monitor *identitystate.Monitor
	// health answers /health/ready: the identity client.
	health idclient.Readier
	run    runFunc
	// fsys is the root the version marker is read from.
	fsys fs.FS
	// lock is the store's capture gate, nil with no store.
	lock        storage.UpdateLock
	ledger      updater.IdentityLedger
	movePending func(ctx context.Context) (bool, error)
	dataDir     string
	apiStart    time.Time
	now         func() time.Time
	log         *slog.Logger
}

// identityUpdate is what identityUpdateWiring built: all nil outside
// keycloak. control is the identity service's stop, copy and start, which
// the backup's sign-in data capture reuses (geekdojo/geekdojo-brain#1006).
type identityUpdate struct {
	copier  updater.StoreCopier
	check   *updater.SelfIdentityCheck
	control storage.IdentitySource
}

// identityUpdateWiring builds the identity copy and the identity commit
// check under keycloak, and nothing otherwise.
func identityUpdateWiring(d identityUpdateDeps) (identityUpdate, error) {
	if d.mode != identityModeKeycloak {
		return identityUpdate{}, nil
	}
	if d.monitor == nil || d.health == nil || d.run == nil || d.fsys == nil || d.ledger == nil || d.movePending == nil ||
		d.now == nil || d.log == nil {
		return identityUpdate{}, errors.New("identity update: a collaborator is nil under keycloak")
	}
	control, err := coldcopy.New(coldcopy.Deps{
		DBUnit: identityDBUnit, KCUnit: identityUnit, Run: coldcopy.RunFunc(d.run),
		Readiness: d.monitor.ServiceOnly(), Quiesce: d.monitor.Quiesce, Health: d.health,
		Marker: identitystate.MarkerFile(d.fsys, identityVersionMarker), Log: d.log,
	})
	if err != nil {
		return identityUpdate{}, fmt.Errorf("identity update: %w", err)
	}
	lock := d.lock
	if lock == nil {
		lock = noStoreRotationLock{}
	}
	copier, err := storage.NewIdentityPreUpdateCopier(storage.IdentityPreUpdateDeps{
		Source: control, Lock: lock, DataDir: filepath.Join(d.dataDir, identityDBDataDir),
		CopyPath: filepath.Join(d.dataDir, identityPreUpdateCopy), AsidePath: filepath.Join(d.dataDir, identityRolledBack),
		Free: storage.FreeBytes, Log: d.log,
	})
	if err != nil {
		return identityUpdate{}, fmt.Errorf("identity update: %w", err)
	}
	run := d.run
	check, err := updater.NewSelfIdentityCheck(updater.IdentityCheckDeps{
		State: d.monitor,
		Exits: func(ctx context.Context) ([]sysunit.Exit, error) {
			return sysunit.ShowExits(ctx, run, identityDBUnit, identityUnit)
		},
		Ledger: d.ledger, ConvergeKind: converge.ConvergeKind, MoveKind: move.Kind,
		MovePending: d.movePending, Retirer: copier, ApiStart: d.apiStart, Now: d.now, Log: d.log,
	})
	if err != nil {
		return identityUpdate{}, fmt.Errorf("identity update: %w", err)
	}
	return identityUpdate{copier: copier, check: check, control: control}, nil
}

// commitChecks is the commit gate's list: the store's check when there is
// one, then the private network's (geekdojo/geekdojo-brain#1037), then the
// identity service's, then the accounts' start sweep's
// (geekdojo/geekdojo-brain#1287), which waits on identity being ready. Both
// window-bound checks come before identity's, which ignores the window and
// can outlast it. A nil check is left out, so no typed nil lands in the
// list.
func commitChecks(store *updater.SelfStoreCheck, mesh *updater.SelfMeshCheck, identity *updater.SelfIdentityCheck,
	sweep *accounts.SweepCheck) []updater.CommitCheck {
	var out []updater.CommitCheck
	if store != nil {
		out = append(out, store)
	}
	if mesh != nil {
		out = append(out, mesh)
	}
	if identity != nil {
		out = append(out, identity)
	}
	if sweep != nil {
		out = append(out, sweep)
	}
	return out
}
