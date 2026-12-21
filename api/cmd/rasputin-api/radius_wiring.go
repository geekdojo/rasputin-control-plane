package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// The RADIUS server (geekdojo/geekdojo-brain#1042, Identity 9.1): off by
// default, one container, converged on facts.

// defaultRadiusImage is the pinned FreeRADIUS image, from the embedded
// mesh-images.json the OS build bakes from. Digest-pinned, and checked by
// tileschema.ValidateImagePin before use (wireRadius).
var defaultRadiusImage, _ = mesh.BakedImageRef("freeradius")

// radiusRunDir holds the generations, on tmpfs, so a reboot leaves the
// container's bind source missing and only a converge brings it back.
const radiusRunDir = "/run/rasputin/radius"

// radiusRunner is the slice of the job runner RADIUS uses.
type radiusRunner interface {
	radius.ChildSubmitter
	Register(w jobs.Workflow)
	Submit(ctx context.Context, kind string, spec any, createdBy string) (*jobs.Job, error)
}

// radiusLAN is the slice of the LAN watcher RADIUS uses.
type radiusLAN interface {
	Snapshot() lanaddr.Snapshot
	Subscribe(fn func(prev, next lanaddr.Snapshot))
}

// radiusWiring is what wireRadius is given.
type radiusWiring struct {
	dbPath, dataDir, trustDir, clusterID string
	runner                               radiusRunner
	lan                                  radiusLAN
	cpCA                                 *tlsca.CA
	sweeper                              *tlsca.LeafSweeper
	alerts                               interface {
		SetRadiusAlerts(fn func(ctx context.Context, now time.Time) []proto.Alert)
	}
	caDeps tlsca.Deps
	run    radius.CmdRunner
	stream radius.StreamFunc
	rand   io.Reader
	log    *slog.Logger
	// The appliance defaults; a test passes its own.
	runDir string
	owner  radius.Owner
	chown  radius.ChownFunc
}

// wireRadius opens the RADIUS state, registers the five workflows, the
// server leaf's sweep consumer and the alert, and subscribes to the LAN
// addresses. The subscription fires once at once, which is the api-start
// converge, and again on each change in the link's addresses. A store that
// will not open is an error main treats as fatal, like every other store.
func wireRadius(ctx context.Context, w radiusWiring) error {
	store, err := radius.OpenStore(ctx, w.dbPath)
	if err != nil {
		return fmt.Errorf("radius: %w", err)
	}
	leafDir := filepath.Join(w.dataDir, "tls", "radius")
	resolve := resolveRadiusImageTemporary(w.run, "docker", defaultRadiusImage, w.log)
	if err := tileschema.ValidateImagePin(defaultRadiusImage); err != nil {
		// The pin is embedded at build time; a refused one is a build bug.
		// RADIUS stays off-able and every converge fails with this reason.
		w.log.ErrorContext(ctx, "radius image pin refused", "image", defaultRadiusImage, "err", err.Error())
		resolve = func(context.Context) (string, string, error) {
			return "", "", fmt.Errorf("radius: the FreeRADIUS pin %q is refused: %w", defaultRadiusImage, err)
		}
	}
	conv, err := radius.NewConverger(radius.ConvergerDeps{
		Store:        store,
		Docker:       radius.Docker{Bin: "docker", Run: w.run, Stream: w.stream},
		ResolveImage: resolve,
		NetworkCA: func() (*tlsca.CA, error) {
			return tlsca.Load(tlsca.NetworkAccessConfig(), w.trustDir, w.caDeps)
		},
		ControlplaneCA: w.cpCA, LeafDir: leafDir,
		LAN: w.lan.Snapshot, Devices: radius.NoDevices{},
		RunDir: w.runDir, ClusterID: w.clusterID, Owner: w.owner, Chown: w.chown,
		Rand: w.rand, Log: w.log,
	})
	if err != nil {
		return err
	}
	jb, err := radius.NewJobs(radius.JobDeps{
		Store: store, Converger: conv, TrustDir: w.trustDir, CADeps: w.caDeps,
		ControlplaneCA: w.cpCA, LeafDir: leafDir, ClusterID: w.clusterID, Jobs: w.runner,
	})
	if err != nil {
		return err
	}
	for _, wf := range jb.Workflows() {
		w.runner.Register(wf)
	}
	submit := func(ctx context.Context) error { return radius.SubmitConverge(ctx, w.runner.Submit) }
	if err := w.sweeper.Register(radius.LeafConsumer(store, w.cpCA, leafDir, w.clusterID, submit)); err != nil {
		return err
	}
	w.alerts.SetRadiusAlerts(conv.Alerts)
	first := true
	w.lan.Subscribe(func(prev, next lanaddr.Snapshot) {
		if !first && sameIPs(prev.LinkIPs(), next.LinkIPs()) {
			return
		}
		first = false
		if err := submit(ctx); err != nil {
			w.log.ErrorContext(ctx, "radius: submit a converge on a LAN change", "err", err.Error())
		}
	})
	return nil
}

// radiusWiringDefaults fills the appliance's run dir, owner and chown.
func radiusWiringDefaults(w radiusWiring) radiusWiring {
	w.runDir = radiusRunDir
	w.owner = radius.Owner{UID: radius.ApplianceUID, GID: radius.ApplianceGID}
	w.chown = os.Chown
	return w
}

func sameIPs(a, b []net.IP) bool {
	return slices.EqualFunc(a, b, func(x, y net.IP) bool { return x.Equal(y) })
}

// resolveRadiusImageTemporary settles the image a converge runs: ref when
// docker already holds it, else a digest-verified pull of ref. It returns
// ref and the image ID docker reports for it.
//
// TEMPORARY until geekdojo/rasputin-control-plane#674 merges. The approved
// plan binds mesh.ResolveImage here, extracted from the mesh supervisor's
// ensureImage after #674; that one also runs the OS-baked image by its
// recorded ID, which this resolver does not, so an appliance with no
// internet cannot start RADIUS from the baked tarball until the extraction
// lands. Replacing this function with mesh.ResolveImage is a wiring change:
// the converger takes any radius.ResolveImageFunc.
func resolveRadiusImageTemporary(run radius.CmdRunner, dockerBin, ref string, log *slog.Logger) radius.ResolveImageFunc {
	inspect := func(ctx context.Context) (string, error) {
		out, err := run(ctx, dockerBin, "image", "inspect", "--format", "{{.Id}}", ref)
		if err != nil {
			return "", fmt.Errorf("docker image inspect %s: %w", ref, err)
		}
		id := strings.TrimSpace(string(out))
		if id == "" {
			return "", errors.New("docker image inspect " + ref + ": no image ID")
		}
		return id, nil
	}
	return func(ctx context.Context) (string, string, error) {
		if ref == "" {
			return "", "", errors.New("radius: the build carries no FreeRADIUS pin")
		}
		if id, err := inspect(ctx); err == nil {
			log.DebugContext(ctx, "radius image", "image", ref, "id", id, "source", "local")
			return ref, id, nil
		}
		log.InfoContext(ctx, "radius image: pulling", "image", ref, "source", "pull")
		if _, err := run(ctx, dockerBin, "pull", ref); err != nil {
			return "", "", fmt.Errorf("radius: docker pull %s: %w", ref, err)
		}
		id, err := inspect(ctx)
		if err != nil {
			return "", "", fmt.Errorf("radius: after the pull: %w", err)
		}
		log.InfoContext(ctx, "radius image", "image", ref, "id", id, "source", "pull")
		return ref, id, nil
	}
}
