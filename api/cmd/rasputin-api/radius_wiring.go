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
	"time"

	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/pwpolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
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
	// SubmitFor submits a device registry write for its administrator,
	// with the shared secret held beside the job (#1045).
	SubmitFor(ctx context.Context, by authz.Submitter, kind string, spec any, prepare func(jobID string) error) (*jobs.Job, error)
}

// radiusSecrets is the slice of the secrets service the device registry
// uses (*secrets.Service, geekdojo/geekdojo-brain#1045).
type radiusSecrets interface {
	Read(ctx context.Context, a secrets.Actor, r secrets.Ref) (secrets.Secret, error)
	Create(ctx context.Context, a secrets.Actor, r secrets.Ref, v secret.Value) (int, error)
	Replace(ctx context.Context, a secrets.Actor, r secrets.Ref, v secret.Value) (int, error)
	Delete(ctx context.Context, a secrets.Actor, r secrets.Ref) error
}

// radiusLAN is the slice of the LAN watcher RADIUS uses.
type radiusLAN interface {
	Snapshot() lanaddr.Snapshot
	Subscribe(fn func(prev, next lanaddr.Snapshot))
}

// radiusWiring is what wireRadius is given.
type radiusWiring struct {
	dbPath, dataDir, trustDir, clusterID string
	// store is the one RADIUS store, which main opens once and the network
	// credentials share (geekdojo/geekdojo-brain#1044); nil opens dbPath.
	store   *radius.Store
	runner  radiusRunner
	lan     radiusLAN
	cpCA    *tlsca.CA
	sweeper *tlsca.LeafSweeper
	alerts  interface {
		SetRadiusAlerts(fn func(ctx context.Context, now time.Time) []proto.Alert)
	}
	caDeps tlsca.Deps
	run    radius.CmdRunner
	stream radius.StreamFunc
	rand   io.Reader
	log    *slog.Logger
	// The RADIUS bridge (geekdojo/geekdojo-brain#1043). nodeKeys registers
	// the bridge key for selfNodeID. bridgeURL and bridgeHost are the node
	// listener's base URL and name, "" when this api runs none. The decider
	// is built only when identityMode is keycloak, over admin and clearer,
	// and set on srv; otherwise the bridge's routes answer 503.
	nodeKeys interface {
		SetNodeKeys(ctx context.Context, nodeID string, keys proto.NodeKeys) (inventory.NodeKeyChange, error)
	}
	selfNodeID, bridgeURL, bridgeHost string
	identityMode                      string
	admin                             radius.Admin
	clearer                           interface {
		ClearNetworkVerifier(ctx context.Context, accountID string) error
	}
	srv interface {
		SetRadiusBridge(b apipkg.RadiusBridge)
		SetRadiusDevices(d apipkg.RadiusDevices)
		SetRadiusStatus(st apipkg.RadiusStatus)
	}
	// disconnects is the one Disconnector (geekdojo/geekdojo-brain#1046),
	// whose unconfirmed sign-offs join the alerts; nil outside keycloak.
	disconnects *radius.Disconnector
	// The device registry (geekdojo/geekdojo-brain#1045): the secrets
	// service its shared secrets live in, the shipped deny-list directory,
	// and the secret store's readiness, whose first ready reading converges
	// again so a store sealed at boot brings its devices back; nil with no
	// store to wait for.
	secrets    radiusSecrets
	listDir    string
	storeReady firstReader
	// The appliance defaults; a test passes its own.
	runDir string
	owner  radius.Owner
	chown  radius.ChownFunc
}

// wireRadius opens the RADIUS state unless main passed it, registers the five workflows, the
// server leaf's sweep consumer and the alert, and subscribes to the LAN
// addresses. The subscription fires once at once, which is the api-start
// converge, and again on each change in the link's addresses. A store that
// will not open is an error main treats as fatal, like every other store.
func wireRadius(ctx context.Context, w radiusWiring) error {
	store := w.store
	if store == nil {
		var err error
		if store, err = radius.OpenStore(ctx, w.dbPath); err != nil {
			return fmt.Errorf("radius: %w", err)
		}
	}
	leafDir := filepath.Join(w.dataDir, "tls", "radius")
	resolve := resolveRadiusImage(w.run, "docker", defaultRadiusImage, w.log)
	if err := tileschema.ValidateImagePin(defaultRadiusImage); err != nil {
		// The pin is embedded at build time; a refused one is a build bug.
		// RADIUS stays off-able and every converge fails with this reason.
		w.log.ErrorContext(ctx, "radius image pin refused", "image", defaultRadiusImage, "err", err.Error())
		resolve = func(context.Context) (string, string, error) {
			return "", "", fmt.Errorf("radius: the FreeRADIUS pin %q is refused: %w", defaultRadiusImage, err)
		}
	}
	networkCA := func() (*tlsca.CA, error) {
		return tlsca.Load(tlsca.NetworkAccessConfig(), w.trustDir, w.caDeps)
	}
	registry, err := wireRadiusRegistry(w, store, networkCA)
	if err != nil {
		return err
	}
	conv, err := radius.NewConverger(radius.ConvergerDeps{
		Store:          store,
		Docker:         radius.Docker{Bin: "docker", Run: w.run, Stream: w.stream},
		ResolveImage:   resolve,
		NetworkCA:      networkCA,
		ControlplaneCA: w.cpCA, LeafDir: leafDir,
		LAN: w.lan.Snapshot, Devices: registry,
		RunDir: w.runDir, ClusterID: w.clusterID, Owner: w.owner, Chown: w.chown,
		BridgeKeyDir: filepath.Join(w.dataDir, "tls", "radius-bridge"), RegisterBridgeKey: registerBridgeKey(w),
		BridgeHost: w.bridgeHost, BridgeURL: w.bridgeURL,
		Rand: w.rand, Log: w.log,
	})
	if err != nil {
		return err
	}
	dec, err := wireRadiusDecider(w, store, registry)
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
	for _, wf := range slices.Concat(jb.Workflows(), registry.Workflows()) {
		w.runner.Register(wf)
	}
	w.srv.SetRadiusDevices(registry)
	// The RADIUS tab's read (geekdojo/geekdojo-brain#1047): the one store
	// and the converger's own alert, at the wall clock.
	status, err := radius.NewStatus(radius.StatusDeps{Store: store, Alerts: conv.Alerts, ClusterID: w.clusterID, Now: time.Now})
	if err != nil {
		return err
	}
	w.srv.SetRadiusStatus(status)
	submit := func(ctx context.Context) error { return radius.SubmitConverge(ctx, w.runner.Submit) }
	if err := w.sweeper.Register(radius.LeafConsumer(store, w.cpCA, leafDir, w.clusterID, submit)); err != nil {
		return err
	}
	alertSources := []radius.AlertSource{conv.Alerts, registry.Alerts}
	if dec != nil {
		alertSources = append(alertSources, dec.Alerts)
	}
	if w.disconnects != nil {
		alertSources = append(alertSources, w.disconnects.Alerts)
	}
	w.alerts.SetRadiusAlerts(radius.JoinAlerts(alertSources...))
	if w.storeReady != nil {
		w.storeReady.OnFirstReady(ctx, func(ctx context.Context) {
			if err := submit(ctx); err != nil {
				w.log.ErrorContext(ctx, "radius: submit a converge on the secret store's first ready reading", "err", err.Error())
			}
		})
	}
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

// registerBridgeKey records the bridge key's SPKI as the control plane's
// own node's radius key. With no self node id there is nobody to register
// it for, and the converge fails with reason bridge.
func registerBridgeKey(w radiusWiring) func(ctx context.Context, spki string) error {
	return func(ctx context.Context, spki string) error {
		if w.selfNodeID == "" {
			return errors.New("radius: RASPUTIN_SELF_NODE_ID is unset, so the bridge key has no node to register under")
		}
		_, err := w.nodeKeys.SetNodeKeys(ctx, w.selfNodeID, proto.NodeKeys{proto.NodeKeyRadius: spki})
		return err
	}
}

// wireRadiusDecider builds the decider over the identity service and sets it
// on the api's bridge routes. With the identity service off it builds none,
// and returns nil: the routes answer 503, which RADIUS takes as silence.
func wireRadiusDecider(w radiusWiring, store *radius.Store, devices *radius.Registry) (*radius.Decider, error) {
	if w.identityMode != identityModeKeycloak {
		return nil, nil
	}
	deps, err := radiusDeciderDeps(w, store, devices)
	if err != nil {
		return nil, err
	}
	dec, err := radius.NewDecider(deps)
	if err != nil {
		return nil, err
	}
	w.srv.SetRadiusBridge(dec)
	return dec, nil
}

// radiusDeciderDeps is the decider's collaborators: the identity service's
// accounts, the real Argon2id checker, the device registry and the wall
// clock.
func radiusDeciderDeps(w radiusWiring, store *radius.Store, devices *radius.Registry) (radius.DeciderDeps, error) {
	accounts, err := radius.NewKeycloakAccounts(w.admin, identityRealm, w.rand)
	if err != nil {
		return radius.DeciderDeps{}, err
	}
	return radius.DeciderDeps{
		Accounts: accounts, Clearer: w.clearer, Checker: radius.Argon2Checker{}, Devices: devices,
		Failures: store, State: store, Sessions: store, Now: time.Now, SelfNodeID: w.selfNodeID, Cap: radius.CheckCap,
		Rand: w.rand, Log: w.log,
	}, nil
}

// wireRadiusRegistry builds the one device registry: the converger's
// device source, the decider's device lookup, the routes' writes and an
// alert source. Its shared secrets are checked against the network
// password's shipped deny list.
func wireRadiusRegistry(w radiusWiring, store *radius.Store, networkCA func() (*tlsca.CA, error)) (*radius.Registry, error) {
	if w.secrets == nil {
		return nil, errors.New("radius: the device registry has no secrets service")
	}
	deny, err := pwpolicy.New(w.listDir, networkDenyPolicy)
	if err != nil {
		return nil, fmt.Errorf("radius: %w", err)
	}
	return radius.NewRegistry(radius.RegistryDeps{
		Store: store, Secrets: w.secrets, Deny: deny, Runner: w.runner, Jobs: w.runner, Downloads: radius.NewDownloads(),
		NetworkCA: networkCA, ControlplaneCA: w.cpCA, LAN: w.lan.Snapshot, Rand: w.rand, Now: time.Now, Log: w.log,
	})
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

// radiusPullTimeout caps a FreeRADIUS pull, as the mesh supervisor's default
// caps Headscale's.
const radiusPullTimeout = 5 * time.Minute

// resolveRadiusImage binds mesh.ResolveImage to ref: the OS-baked image by
// its recorded ID, else ref when docker holds it, else a digest-verified pull.
func resolveRadiusImage(run radius.CmdRunner, dockerBin, ref string, log *slog.Logger) radius.ResolveImageFunc {
	return func(ctx context.Context) (string, string, error) {
		if ref == "" {
			return "", "", errors.New("radius: the build carries no FreeRADIUS pin")
		}
		runRef, id, err := mesh.ResolveImage(ctx, mesh.CmdRunner(run), dockerBin, ref, radiusPullTimeout, log)
		if err != nil {
			return "", "", fmt.Errorf("radius: %w", err)
		}
		return runRef, id, nil
	}
}

// disconnectorWiring is wireDisconnector's collaborators: the one RADIUS
// store, the identity service's Admin API session, the secrets service the
// devices' shared secrets live in and the LAN watcher's snapshot.
type disconnectorWiring struct {
	mode    string
	store   *radius.Store
	admin   radius.Admin
	secrets interface {
		Read(ctx context.Context, a secrets.Actor, r secrets.Ref) (secrets.Secret, error)
	}
	lan  func() lanaddr.Snapshot
	rand io.Reader
	log  *slog.Logger
}

// wireDisconnector builds the one Disconnector, which signs a person off the
// network devices when they lose network access (geekdojo/geekdojo-brain#1046),
// under keycloak only: with no identity service there is no revocation to
// follow, and it returns nil. An error is a programming error, fatal to main.
func wireDisconnector(w disconnectorWiring) (*radius.Disconnector, error) {
	if w.mode != identityModeKeycloak {
		return nil, nil
	}
	if w.store == nil || w.secrets == nil {
		return nil, errors.New("radius: the Disconnector has no store or no secrets service")
	}
	accounts, err := radius.NewKeycloakAccounts(w.admin, identityRealm, w.rand)
	if err != nil {
		return nil, err
	}
	return radius.NewDisconnector(radius.DisconnectorDeps{
		State: w.store, Sessions: w.store, Devices: w.store, Accounts: accounts, Secrets: w.secrets,
		LAN: w.lan, Now: time.Now, Rand: w.rand, Log: w.log, Reply: radius.DisconnectReplyTimeout,
	})
}
