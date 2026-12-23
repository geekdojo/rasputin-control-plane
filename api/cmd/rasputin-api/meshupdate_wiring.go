package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"

	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
	"github.com/geekdojo/rasputin-control-plane/api/internal/updater"
)

// The private network coordinator's part of an OS update of its host
// (geekdojo/geekdojo-brain#1037, Identity 8.3): the data's version check
// before every container start, the copy of its data before install
// (copy_mesh), and its gate on the update's commit, which retires that copy
// and the set-aside copy a put-back left. The check runs wherever the api
// supervises the container; the copy and the commit gate exist in
// self-hosted Docker mode only, and nothing under mock, external or
// unavailable mesh.

const (
	// meshVersionKind is the gate's outcome record's job kind.
	meshVersionKind = "mesh.version_check"
	// meshVersionRecord is the record's directory under the run dir.
	meshVersionRecord = "rasputin-mesh-version"
	// meshPreUpdateCopy and meshRolledBack are the copy and the aside under
	// the data dir, beside mesh/ and outside the backed-up mesh/headscale
	// tree; the OS's at-rest inventory lists both as root's, 0600.
	meshPreUpdateCopy = "headscale-preupdate.tar"
	meshRolledBack    = "headscale-rolled-back.tar"
	// meshVersionMarker is the data's marker in the supervisor's state
	// directory, inside the backed-up tree, so a restore brings it back.
	meshVersionMarker = "headscale-version"
)

// headscaleStateDir is the supervisor's state directory under the mesh state
// directory: newDockerSupervisor's StateDir, and the gate's data and marker.
func headscaleStateDir(meshStateDir string) string { return filepath.Join(meshStateDir, "headscale") }

// meshDockerDeps is what a Docker supervisor takes from main beyond its
// environment: the data gate and the logger, both required.
type meshDockerDeps struct {
	gate mesh.DataGate
	log  *slog.Logger
	// signIn is the self-hosted supervisor's sign-in, nil for none
	// (meshSignInConfig, geekdojo/geekdojo-brain#1035).
	signIn *mesh.SignInConfig
}

// meshDataGateWiring builds the gate over the supervisor's data under
// meshStateDir, the copy and aside under dataDir, and the record under
// runDir, telling the outcome reader after each record write.
func meshDataGateWiring(dataDir, meshStateDir, runDir, bootIDPath string, outcomes interface {
	ReadKind(ctx context.Context, kind string) error
}, log *slog.Logger) (*storage.MeshDataGate, error) {
	if outcomes == nil {
		return nil, errors.New("mesh data gate: the outcome reader is nil")
	}
	boot := fileBootID(bootIDPath)
	state := headscaleStateDir(meshStateDir)
	g, err := storage.NewMeshDataGate(storage.MeshDataGateDeps{
		DataDir: filepath.Join(state, "data"), MarkerPath: filepath.Join(state, meshVersionMarker),
		CopyPath: filepath.Join(dataDir, meshPreUpdateCopy), AsidePath: filepath.Join(dataDir, meshRolledBack),
		RecordPath: filepath.Join(runDir, meshVersionRecord, "outcome"),
		BootID: func() string {
			id, err := boot()
			if err != nil {
				return ""
			}
			return id
		},
		Recorded: func(ctx context.Context) error { return outcomes.ReadKind(ctx, meshVersionKind) },
		Log:      log,
	})
	if err != nil {
		return nil, fmt.Errorf("mesh data gate: %w", err)
	}
	return g, nil
}

// meshUpdateDeps is what meshUpdateWiring takes from main.
type meshUpdateDeps struct {
	// docker is the self-hosted supervisor, nil on every other mesh path.
	docker *mesh.DockerSupervisor
	// started is the mesh service's start fact.
	started updater.MeshStarted
	// lock is the store's capture gate, nil with no store.
	lock         storage.UpdateLock
	dataDir      string
	meshStateDir string
	log          *slog.Logger
}

// meshUpdate is what meshUpdateWiring built: both nil outside self-hosted
// Docker mode.
type meshUpdate struct {
	copier updater.StoreCopier
	check  *updater.SelfMeshCheck
}

// meshUpdateWiring builds the coordinator data's copy and the commit check
// in self-hosted Docker mode, and nothing otherwise.
func meshUpdateWiring(d meshUpdateDeps) (meshUpdate, error) {
	if d.docker == nil {
		return meshUpdate{}, nil
	}
	if d.started == nil || d.log == nil {
		return meshUpdate{}, errors.New("mesh update: a collaborator is nil in self-hosted mode")
	}
	lock := d.lock
	if lock == nil {
		lock = noStoreRotationLock{}
	}
	state := headscaleStateDir(d.meshStateDir)
	copier, err := storage.NewMeshPreUpdateCopier(storage.MeshPreUpdateDeps{
		Source: d.docker, Lock: lock, DataDir: filepath.Join(state, "data"),
		CopyPath: filepath.Join(d.dataDir, meshPreUpdateCopy), AsidePath: filepath.Join(d.dataDir, meshRolledBack),
		MarkerPath: filepath.Join(state, meshVersionMarker), Free: storage.FreeBytes, Log: d.log,
	})
	if err != nil {
		return meshUpdate{}, fmt.Errorf("mesh update: %w", err)
	}
	check, err := updater.NewSelfMeshCheck(d.started, copier, d.log)
	if err != nil {
		return meshUpdate{}, fmt.Errorf("mesh update: %w", err)
	}
	return meshUpdate{copier: copier, check: check}, nil
}
