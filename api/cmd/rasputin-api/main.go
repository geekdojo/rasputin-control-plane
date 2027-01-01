package main

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/alerts"
	apipkg "github.com/geekdojo/rasputin-control-plane/api/internal/api"
	"github.com/geekdojo/rasputin-control-plane/api/internal/api/door/policy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/appsecret"
	"github.com/geekdojo/rasputin-control-plane/api/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/bmc"
	"github.com/geekdojo/rasputin-control-plane/api/internal/bmccert"
	"github.com/geekdojo/rasputin-control-plane/api/internal/bus"
	"github.com/geekdojo/rasputin-control-plane/api/internal/busauth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/bustls"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalog/floor"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
	"github.com/geekdojo/rasputin-control-plane/api/internal/console"
	"github.com/geekdojo/rasputin-control-plane/api/internal/credmac"
	"github.com/geekdojo/rasputin-control-plane/api/internal/execrun"
	"github.com/geekdojo/rasputin-control-plane/api/internal/firewall"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/blankmarker"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/logoutrelay"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/outside"
	"github.com/geekdojo/rasputin-control-plane/api/internal/ids"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/metrics"
	"github.com/geekdojo/rasputin-control-plane/api/internal/nameserver"
	"github.com/geekdojo/rasputin-control-plane/api/internal/nodetrust"
	"github.com/geekdojo/rasputin-control-plane/api/internal/obs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/releases"
	"github.com/geekdojo/rasputin-control-plane/api/internal/roster"
	"github.com/geekdojo/rasputin-control-plane/api/internal/scheduler"
	"github.com/geekdojo/rasputin-control-plane/api/internal/sdnotify"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/sealrotate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storemarker"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storemigrate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storestate"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore/storeswitch"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/api/internal/signinname"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storeaudit"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/api/internal/updater"
	"github.com/geekdojo/rasputin-control-plane/artifactsig"
	"github.com/geekdojo/rasputin-control-plane/backupxfer"
	"github.com/geekdojo/rasputin-control-plane/logkit"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// rasputin-api: the Rasputin control-plane backend.
//
// Architecture: projects/rasputin/design/control-plane/architecture.md
//   in the geekdojo-brain.

func main() {
	// `rasputin-api repair-code` (#321) runs before anything else: no
	// settings, logger or listener of the api's own.
	if isRepairCode(os.Args) {
		os.Exit(runRepairCode())
	}
	ctx, cancel := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer cancel()
	// apiStart is when this api started: the identity commit check counts
	// only identity jobs created since (geekdojo/geekdojo-brain#1008).
	apiStart := time.Now()

	// The process logger, built here at the composition root and injected
	// into every component that logs through it (logkit, ARCH-COMMON's
	// interim reference). Code this change did not touch still uses the
	// standard log package.
	logger := logkit.New(os.Stderr, logkit.RedactSecrets())

	dataDir := envOr("RASPUTIN_DATA_DIR", "./data")
	httpAddr := envOr("RASPUTIN_HTTP_ADDR", ":8080")
	// Native HTTPS for first-run WebAuthn bootstrap: browsers only run the
	// passkey ceremony in a secure context with a domain-name RP ID, so an
	// appliance reached as https://<cluster-id>.local must terminate TLS
	// itself. Empty (the default) keeps dev behavior exactly as before — plain
	// HTTP only. The OS image's systemd unit sets :443 (plus
	// RASPUTIN_HTTP_ADDR=:80). It deliberately does NOT set RASPUTIN_RP_ID,
	// RASPUTIN_RP_ORIGINS or RASPUTIN_PUBLIC_BASE_URL: those derive from
	// RASPUTIN_CLUSTER_ID as <cluster-id>.local (ADR-0003; see applianceOr).
	httpsAddr := os.Getenv("RASPUTIN_HTTPS_ADDR")
	// obsIngestAddr is the api's NODE listener: the dedicated mTLS port a
	// node's agent and its observability collector reach the api on
	// (geekdojo/geekdojo-brain#513, observability-stack.md §3.10). It defaults
	// to :8443 on all interfaces so nodes can reach it via rasputin.local, the
	// same mDNS path they already use for NATS.
	//
	// It binds whether or not HTTPS is on, and serves the api's controlplane-CA-signed
	// HTTPS leaf for every name, which a collector verifies by chain to the
	// controlplane CA (geekdojo/geekdojo-brain#672). Until that leaf has loaded —
	// after the clock gate — every handshake is refused and the collector
	// retries; with HTTPS off there is no leaf, every handshake is refused,
	// and no collector is deployed (collectorsWired). Set
	// RASPUTIN_OBS_INGEST_ADDR empty to turn it off.
	//
	// Not an open door: ClientAuth=RequireAnyClientCert plus a VerifyConnection
	// that admits only a registered node key. A caller without one never
	// completes the handshake, and VM stays loopback-only behind it.
	obsIngestAddr := envOr("RASPUTIN_OBS_INGEST_ADDR", ":8443")

	// Collector client leaves an earlier release minted under the controlplane CA
	// hold private keys nothing uses any more: no code mints, renews or
	// admits one. Deleted once, here (legacyleaves.go).
	removeLegacyCollectorLeaves(logger, legacyCollectorLeafDir(dataDir))

	// The JetStream store holds the job ledger: owner-only, existing installs
	// included. The data dir itself is shared with the agent and the OS
	// (/var/lib/rasputin) and keeps its mode.
	if err := atrest.EnsureSecretDir(filepath.Join(dataDir, "nats")); err != nil {
		log.Fatalf("rasputin-api: data dir: %v", err)
	}
	dbPath := filepath.Join(dataDir, "rasputin.db")

	// Restore-before-first-boot (design/storage.md §4.5, #291): if the
	// previous process prepared a restore, swap the restored identity set into
	// place NOW — before the bus, before the first OpenStore, before the mesh
	// CA is loaded — so everything below boots onto it exactly as it would on
	// any other start. Fatal on failure: a partition holding a prepared
	// restore that could not be applied must not come up as a fresh cluster
	// and offer first-run setup over the top of it. The trust and mesh dirs
	// are resolved here from the same env the sections below read, so the
	// files land where those sections will look.
	//
	// trustDir is resolved once, here, and serves both the restore layout and
	// the trust material set up further down.
	trustDir := trustDirFromEnv(dataDir)
	restoreLayout := storage.RestoreLayout{
		DataDir:      dataDir,
		TrustDir:     trustDir,
		MeshStateDir: envOr("RASPUTIN_MESH_STATE_DIR", filepath.Join(dataDir, "mesh")),
		BusDir:       filepath.Join(dataDir, "bus"),
		// A restore that carried the sign-in data waits on the sign-in
		// database's start, whose first step applies it (#1006).
		StartIdentity: restoreStartIdentity(identityBackendFromEnv(), execrun.CombinedOutput),
	}
	appliedRestore, restored, restoreErr := storage.ApplyPendingRestore(restoreLayout)
	if restoreErr != nil {
		log.Fatalf("rasputin-api: %v", restoreErr)
	}
	// The restored controlplane CA is live now: the sign-in service restarts
	// onto it (#1006).
	restartIdentityAfterRestore(ctx, appliedRestore, execrun.CombinedOutput, logger)
	if restored {
		log.Printf("rasputin-api: RESTORED the identity set from backup generation %s (cluster %q, key %s): %d file(s) put back, %d app volume(s) present in the generation and NOT restored (phase 2). Booting onto the restored identity.",
			appliedRestore.GenerationID, appliedRestore.ClusterID, appliedRestore.KeyID, len(appliedRestore.Restored), len(appliedRestore.AppVolumesPresent))
	}
	if n := storage.SweepRestoreStaging(dataDir); n > 0 {
		log.Printf("rasputin-api: swept %d abandoned restore staging director(ies)", n)
	}
	// A prepared restore ends this process so the unit can start a new one
	// onto the restored files. The exit is NON-ZERO on purpose: it restarts
	// under Restart=on-failure as well as Restart=always, and it is the
	// first deferred call registered so it runs last, after every store
	// below has closed. See restoreExit.
	defer restoreExit()

	// NATS bind defaults to 127.0.0.1:4222 (api-local agents only). Operators
	// federating agents from other nodes set RASPUTIN_NATS_HOST=0.0.0.0
	// (or a specific LAN IP) so the embedded server is reachable. Port
	// override is rarely useful but kept symmetric. -1 means any free port.
	natsHost := envOr(busauth.EnvNATSHost, "127.0.0.1")
	natsPort := bus.ParsePort(os.Getenv("RASPUTIN_NATS_PORT"))

	// Bus auth (RASPUTIN_BUS_AUTH=off|enforce). Under enforcement, external
	// agents must present a per-node join token that the in-process busauth
	// responder validates → mints a subject-scoped JWT; the api's own connection
	// authenticates as an AuthUser and bypasses the callout. See architecture §5.4.
	//
	// FAIL-CLOSED DEFAULT: enforce unless explicitly disabled with `=off`. Every
	// node is onboarded with a bound join token (firstboot fails loud without one)
	// and the controlplane preloads the matching hashes, so enforcement is the
	// safe default — a matched set has always shipped enforced (rasputin-provision
	// bakes `=enforce`). The old `off` default was fail-OPEN: a hand-written or
	// incomplete CP seed that omitted the setting silently degraded to an open bus
	// with no signal (bit rasputin-local 2026-07-12 — an OTA-test hand-seed left 24
	// nodes on an unauthenticated bus). Now the only way to an open bus is a
	// deliberate, visible `=off` (surfaced by the bus-auth-off alert). DEPLOY NOTE:
	// a cluster already running open should verify token-readiness (dry-run
	// reconciliation: every live node's token hashes to an active bound record)
	// before updating to a build carrying this default, or set `=off` explicitly.
	//
	// AND `=off` is REFUSED unless the bus binds loopback
	// (geekdojo/geekdojo-brain#511). With auth off every connection gets the
	// bus's full permissions and can claim any node's id; on a bus bound to
	// 0.0.0.0 or a LAN address that is every device that can reach this host.
	// Fatal, not a warning: the whole point is that the process must not come
	// up in that state, and the refusal names what to change. There is
	// deliberately no override — see busauth.ResolveEnforcement.
	busAuthEnforce, busAuthErr := busauth.ResolveEnforcement(os.Getenv(busauth.EnvEnforce), natsHost)
	if busAuthErr != nil {
		log.Fatalf("rasputin-api: %v", busAuthErr)
	}
	busCfg := bus.Config{Host: natsHost, Port: natsPort, StoreDir: filepath.Join(dataDir, "nats")}
	var (
		busIssuer *busauth.Issuer
		err       error
	)
	if busAuthEnforce {
		busIssuer, err = busauth.EnsureIssuer(filepath.Join(dataDir, "bus"))
		if err != nil {
			log.Fatalf("rasputin-api: bus auth issuer: %v", err)
		}
		apiPass, err := randomSecret()
		if err != nil {
			log.Fatalf("rasputin-api: bus auth secret: %v", err)
		}
		busCfg.AuthEnforce = true
		busCfg.IssuerPublicKey = busIssuer.PublicKey()
		busCfg.APIUser = "rasputin-api"
		busCfg.APIPass = apiPass
		log.Printf("rasputin-api: bus auth ENFORCED (issuer=%s)", busIssuer.PublicKey())
	} else {
		log.Printf("rasputin-api: bus auth OFF (explicitly disabled via %s=%s, and allowed only because the bus binds the loopback address %q — the bus accepts any connection from this machine; unset it to fail closed)",
			busauth.EnvEnforce, busauth.OffValue, natsHost)
	}

	// Bus TLS (geekdojo/geekdojo-brain#448, #517): the dedicated bus key — the
	// provisioned one firstboot wrote to <dataDir>/bus/bus.key, or one
	// generated now — served in its persisted certificate as server-auth TLS
	// that nodes trust by pin. The bus accepts only TLS.
	//
	// A key or certificate that will not load is survived, not fatal: the api
	// starts with a bus that serves NO network listener, raises a standing
	// alert naming the file, and refuses to mint seeds, because a controlplane
	// that will not start cannot be used to restore the file (#89). No node
	// can join meanwhile — none could anyway, since every node dials only TLS.
	busDir := filepath.Join(dataDir, "bus")
	busState, busKey, busCert := loadBusTLS(logger, busDir)
	warnRetiredBusTLS(logger, os.Getenv)
	applyBusTLS(&busCfg, busKey, busCert)
	if busKey != nil {
		// The pin, beside the token, for this controlplane's own agent. See
		// bustls.WriteAgentPinFile: a self-initialised controlplane has no
		// seed, so this file is its agent's only route to the pin. Survivable:
		// an agent that was seeded a pin does not need the file, so this is
		// logged rather than fatal (#89).
		if pinPath, perr := bustls.WriteAgentPinFile(busDir, busKey); perr != nil {
			logger.Error("rasputin-api: could not write the bus pin for this controlplane's agent; an agent with no seeded pin of its own cannot join",
				"file", pinPath, "err", perr.Error())
		} else {
			logger.Info("rasputin-api: bus pin for this controlplane's agent written", "file", pinPath)
		}
	}

	busSrv, err := bus.Start(ctx, busCfg)
	if err != nil {
		log.Fatalf("rasputin-api: bus: %v", err)
	}
	defer busSrv.Stop()
	if url, listening := busSrv.ClientURL(); listening {
		logger.Info("rasputin-api: bus listening", "url", url)
	}

	// Token store backs both the auth-callout responder and the token-mgmt
	// endpoints. Opened regardless of enforcement so an operator can mint
	// tokens BEFORE flipping enforce on.
	busTokenStore, err := busauth.OpenStore(ctx, dbPath)
	if err != nil {
		log.Fatalf("rasputin-api: bus token store: %v", err)
	}
	defer busTokenStore.Close()

	// Preload any provisioning matched-set tokens (hashes + node bindings) the
	// controlplane shipped with — firstboot drops the file on the persistent
	// partition (token-provisioning-pipeline.md §4c). Idempotent, so it's safe on
	// every boot; done regardless of enforcement so the tokens are known before a
	// later flip to enforce. A bad/missing file never blocks boot — a node that
	// can't join is a better failure than a controlplane that won't start. A file
	// binding a token to an invalid node id is refused whole (nothing loads) and
	// the error names the entry; see busauth.Store.PreloadHashes.
	//
	// Revocation tombstones first: see loadBusTokenState.
	loadBusTokenState(ctx, busTokenStore, dataDir)
	logUnboundBusTokens(ctx, busTokenStore)
	logRolelessBusTokens(ctx, busTokenStore)

	// The api's own node id — the system.update saga skips this one (the
	// operator updates the controlplane node manually after the cascade), and
	// it is the id the controlplane's own agent authenticates to the bus as.
	selfNodeID := os.Getenv("RASPUTIN_SELF_NODE_ID")

	// The controlplane's own agent authenticates with a join token like every
	// other node; the bus trusts nothing for coming from loopback
	// (geekdojo/geekdojo-brain#140). Mint it here, before the bus admits
	// anyone and long before READY=1, so the agent — ordered After= this unit —
	// finds the file on its first connect. Zero-touch: nobody provisions it.
	ensureSelfAgentToken(ctx, logger, busTokenStore, filepath.Join(dataDir, "bus", proto.BusAgentTokenFileName), selfNodeID)

	// The node registry (inventory.Registry) is the api's one in-memory node
	// list: membership and last-seen loaded from the nodes table by OpenStore,
	// token liveness pushed in by the token store below. EVERY node membership
	// and liveness decision the api makes reads it — the bus auth callout per
	// connection, the collector ingress per handshake, heartbeats,
	// registration, the collector reconcile and the mesh converge steps — so
	// none of them touches the database (geekdojo/geekdojo-brain#585).
	//
	// It is opened and loaded BEFORE the auth-callout responder starts, because
	// an unloaded registry admits nobody: a node connecting first would be
	// refused rather than served from a database read.
	invStore, err := openInventory(ctx, dbPath, time.Now)
	if err != nil {
		log.Fatalf("rasputin-api: inventory store: %v", err)
	}
	defer invStore.Close()
	// A failure here leaves every node holding no live token in the registry,
	// so node-facing admission refuses everyone: fail closed, and say so.
	if err := busTokenStore.SetNodeRegistry(ctx, invStore.Registry()); err != nil {
		log.Printf("rasputin-api: ⚠️  node registry: token liveness did not load: %v — the bus and the collector ingress admit no node until the api restarts cleanly", err)
	}
	// One fact, one cascade: a node stops being admitted when its last live
	// token is revoked or it is removed from inventory, and that fact closes
	// its bus sessions, closes its collector-ingress connections and ends its
	// contested-token alert (geekdojo/geekdojo-brain#500, #585). No timer, and
	// no second node-keyed cache beside the registry.
	invStore.Registry().OnNodeExcluded(func(nodeID string) {
		if busTokenStore.DisconnectNode(nodeID) > 0 {
			log.Printf("rasputin-api: node %q is no longer admitted (removed, or its last join token revoked) — its live bus session(s) are closed", nodeID)
		}
	})
	invStore.Registry().OnNodeExcluded(busTokenStore.ForgetNode)

	jobStore, err := jobs.OpenStore(ctx, dbPath)
	if err != nil {
		log.Fatalf("rasputin-api: jobs store: %v", err)
	}
	defer jobStore.Close()
	authStore, err := auth.OpenStore(ctx, dbPath)
	if err != nil {
		log.Fatalf("rasputin-api: auth store: %v", err)
	}
	defer authStore.Close()

	fwStore, err := firewall.OpenStore(ctx, dbPath)
	if err != nil {
		log.Fatalf("rasputin-api: firewall store: %v", err)
	}
	defer fwStore.Close()

	metricsStore, err := metrics.OpenStore(ctx, dbPath)
	if err != nil {
		log.Fatalf("rasputin-api: metrics store: %v", err)
	}
	defer metricsStore.Close()

	appsStore, err := apps.OpenStore(ctx, dbPath)
	if err != nil {
		log.Fatalf("rasputin-api: apps store: %v", err)
	}
	defer appsStore.Close()

	// The runner pool's settings and the runner-pool versions recorded from
	// signed catalogs (geekdojo/geekdojo-brain#1228). Opened before the
	// catalog store, which records every catalog it puts into effect here.
	runnerPoolStore, err := openRunnerPoolStore(ctx, dbPath, logger)
	if err != nil {
		log.Fatalf("rasputin-api: runner pool store: %v", err)
	}
	defer runnerPoolStore.Close()

	updaterStore, err := updater.OpenStore(ctx, dbPath)
	if err != nil {
		log.Fatalf("rasputin-api: updater store: %v", err)
	}
	defer updaterStore.Close()
	// A committed update whose node later registers on a different image
	// version is relabelled fallen_back (geekdojo/geekdojo-brain#894). Run from
	// the registration hook below.
	fallbacks, err := updater.NewFallbackDetector(updaterStore, busSrv.Conn(), logger, time.Now)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: fallback detector", "err", err.Error())
		os.Exit(1)
	}

	meshStore, err := mesh.OpenStore(ctx, dbPath)
	if err != nil {
		log.Fatalf("rasputin-api: mesh store: %v", err)
	}
	defer meshStore.Close()
	// Device→node bindings come only from enrols. Keep those the job ledger
	// proves, clear the rest (their nodes re-enrol on the next reconcile),
	// and make a second binding for one node impossible.
	if _, err := mesh.VerifyBindings(ctx, meshStore, mesh.JobsLedger{Store: jobStore}); err != nil {
		log.Printf("rasputin-api: ⚠️  verify mesh device bindings: %v", err)
	}

	bmcStore, err := bmc.OpenStore(ctx, dbPath)
	if err != nil {
		log.Fatalf("rasputin-api: bmc store: %v", err)
	}
	defer bmcStore.Close()

	setupStore, err := setup.OpenStore(ctx, dbPath)
	if err != nil {
		log.Fatalf("rasputin-api: setup store: %v", err)
	}
	defer setupStore.Close()
	// The secret store's empty-store marker (geekdojo/geekdojo-brain#765,
	// S15 part 7): two keys in this settings table, which a restore puts
	// back with the database and the store cannot wipe with its own data.
	storeMarker, err := storemarker.New(storemarker.Deps{Settings: setupStore, BootID: fileBootID(procBootIDPath), Log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store marker", "err", err.Error())
		os.Exit(1)
	}
	// The identity service's blank-identity marker (geekdojo/geekdojo-brain#1010,
	// Identity 5.7): two keys in the same settings table, re-based only by a
	// restore that put back the identity data.
	blankMarker, err := blankmarker.New(blankmarker.Deps{Settings: setupStore, BootID: fileBootID(procBootIDPath), Log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: blank-identity marker", "err", err.Error())
		os.Exit(1)
	}
	// The secret store's one-way switch marker (geekdojo/geekdojo-brain#604):
	// one key in the same settings table, set before the first operator value
	// reaches the store. Read once here; an unreadable marker is FATAL.
	storeSwitch, err := storeswitch.New(storeswitch.Deps{Settings: setupStore, Now: time.Now, Log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store switch marker", "err", err.Error())
		os.Exit(1)
	}
	storeSwitched, err := storeSwitchedAtBoot(ctx, storeSwitch)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store switch marker", "err", err.Error())
		os.Exit(1)
	}
	// The OS's pre-api outcome records (geekdojo/geekdojo-brain#833): read
	// into the job ledger just before READY, and again after each store
	// restart the api performs; their alert joins the aggregator below. The
	// store's init record also feeds the marker (#765).
	//
	// The store's roll-forward (geekdojo/geekdojo-brain#1132) observes two
	// of them: its trigger keeps the last provision record, and its Hold is
	// released by a migrate record once an abort left it on.
	migrateFiles, err := storemigrate.NewStateDir(storemigrate.ProductionDir, nil)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: store migration state", "err", err.Error())
		os.Exit(1)
	}
	migrateHold, err := storemigrate.NewHold(migrateFiles, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: store migration hold", "err", err.Error())
		os.Exit(1)
	}
	provisionSeen := &storemigrate.LastRecord{}
	outcomes, err := outcomeReaderWiring(jobStore, logger, outcomeRunDir, procBootIDPath, execrun.CombinedOutput,
		outcomeObservers{init: storeMarker.ObserveInit, provision: provisionSeen.Observe, migrate: migrateHold.Observe})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: os outcomes", "err", err.Error())
		os.Exit(1)
	}

	// The console root password (#587). Its hash is secret material: the
	// table lives in rasputin.db, which dbutil opens 0600.
	consoleStore, err := console.OpenStore(ctx, dbPath)
	if err != nil {
		log.Fatalf("rasputin-api: console store: %v", err)
	}
	defer consoleStore.Close()

	// backup_targets — design/storage.md §4.8's ledger of claimed backup disks.
	backupStore, err := storage.OpenStore(ctx, dbPath)
	if err != nil {
		log.Fatalf("rasputin-api: storage store: %v", err)
	}
	defer backupStore.Close()
	// The audit record (geekdojo/geekdojo-brain#322): audit_records in
	// rasputin.db, and the one Recorder every feed writes through.
	auditStore, auditRec, err := openAudit(ctx, dbPath, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: audit record", "err", err.Error())
		os.Exit(1)
	}
	defer auditStore.Close()
	// The record of a restore this start applied goes into the database it
	// restored — the one just opened. Idempotent; nothing to do on an
	// ordinary start.
	rep, err := storage.RecordAppliedRestore(ctx, backupStore, dataDir)
	if err != nil {
		log.Printf("rasputin-api: record applied restore: %v", err)
	} else if rep != nil {
		log.Printf("rasputin-api: restore %s from generation %s recorded in the restored database", rep.ID, rep.GenerationID)
		// The history rolled back with the database: say so in it (#322).
		recordRestored(ctx, auditRec, rep)
		// The restored database caught the generation's own backup run
		// mid-job; settle it from the manifest before runner.Recover fails it
		// as restarted mid-job (geekdojo/geekdojo-brain#903).
		rc, err := storage.NewRestoredRunReconciler(backupStore, jobStore, auditRec, logger, time.Now)
		if err != nil {
			logger.Log(ctx, logkit.LevelFatal, "rasputin-api: restored run reconciler", "err", err.Error())
			os.Exit(1)
		}
		if err := rc.Reconcile(ctx, rep); err != nil {
			logger.ErrorContext(ctx, "rasputin-api: reconcile the restored generation's backup run", "restore_id", rep.ID, "err", err.Error())
		}
	}
	// A restore that carried the store re-bases the empty-store marker on
	// this boot, before any outcome read can observe this boot's store init
	// (the store sweep below may restart the store at once) (#765). One that
	// carried the identity data re-bases the blank-identity marker, before
	// any identity reading and any fatal exit below (#1010).
	rebaseAfterRestore(ctx, storeMarker, rep, (*storage.RestoreReport).RestoredStore)
	rebaseAfterRestore(ctx, blankMarker, rep, (*storage.RestoreReport).RestoredIdentity)
	storeDataDir := filepath.Join(dataDir, storeDataDirName)

	// Trust material lives at <trustDir>/. Used by:
	//   - updater.Verifier (root-ca.pem; bundle signatures)
	//   - tlsca.Ensure (mesh-ca, store-ca and identity-ca .{key,pem}; the three TLS CAs)
	//   - the .mobileconfig endpoint (serves mesh-ca.pem to operator devices)
	// Set up ahead of mesh because the docker supervisor needs the controlplane CA
	// at construction time. See wiki design/control-plane/certificates.md.
	// trustDir was resolved above, before the restore layout.
	// Owner-only: it holds the controlplane CA key (tlsca.Ensure tightens it too).
	if err := atrest.EnsureSecretDir(trustDir); err != nil {
		log.Fatalf("rasputin-api: trust dir: %v", err)
	}

	// The app-secret seed (ADR-0006 Decision 11a, geekdojo/geekdojo-brain#520):
	// every ${secret:<name>} an installed tile declares is derived from this one
	// file, created once on first start and never replaced.
	//
	// FATAL, like the controlplane CA above. A start that could not read the seed must
	// not come up secret-less: a deploy would then either refuse (which is the
	// good case, and is what appsecret.Resolve does) or, in any future path that
	// forgot to check, send the literal placeholder to a container as a
	// password. And a start that could not read an EXISTING seed must not mint a
	// fresh one over it — every app secret on the cluster is a function of the
	// old one, the old values still live inside the apps' data volumes, and
	// there is nothing to re-derive them from. Failing to boot leaves the file
	// intact to be rolled back or restored; carrying on does not.
	appSecretSeed, appSecrets := loadAppSecrets(ctx, logger, os.Exit, trustDir)

	// The key the BMC selection and firewall state fingerprints are keyed
	// under (geekdojo/geekdojo-brain#827), derived from the seed on every
	// start and never written anywhere. FATAL for the same reason as the seed:
	// without it no fingerprint the api wrote can be checked.
	macKey, err := appSecretSeed.MACKey()
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: fingerprint key", "err", err.Error())
		os.Exit(1)
	}
	mac, err := credmac.New(macKey)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: fingerprint key", "err", err.Error())
		os.Exit(1)
	}
	fwSvc, err := firewall.NewService(fwStore, mac, auditRec)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: firewall service", "err", err.Error())
		os.Exit(1)
	}

	// Mesh subsystem. The controlplane self-hosts Headscale: when Docker is
	// present (production and most dev), the api brings up the Headscale
	// container, mints its own admin API key against it, and talks to it for
	// real — no operator input, no provision-time secret. Only when there's
	// no Docker daemon AND no external Headscale configured does it fall back
	// to the file-backed mock (CI, bare dev). Override the autodetect with
	// RASPUTIN_MESH_BACKEND=mock|headscale|auto (default auto); point at an
	// externally-managed Headscale with RASPUTIN_HEADSCALE_URL +
	// RASPUTIN_HEADSCALE_API_KEY. See wiki design/control-plane/mesh.md §2.
	meshStateDir := envOr("RASPUTIN_MESH_STATE_DIR", filepath.Join(dataDir, "mesh"))
	// Owner-only: it holds Headscale's state (its database, noise key and
	// leaf key) and, with the mock, pre-auth keys.
	if err := atrest.EnsureSecretDir(meshStateDir); err != nil {
		log.Fatalf("rasputin-api: mesh state dir: %v", err)
	}
	installName := envOr("RASPUTIN_INSTALL_NAME", "rasputin")
	// One clock gate for every certificate this process dates. The HTTPS
	// leaf's mint used to be the only thing that waited for NTP; handing the
	// gate to the CAs puts every leaf minted under them — Headscale's, each
	// node's collector leaf, each app's leaf — behind the same check, so none
	// of them can be anchored in a bogus pre-NTP window and read as expired
	// once the clock corrects. It waits at most once; see trustedClock.
	clockGate := newTrustedClock(ctx, clockGateTimeout)
	// The three CAs, through one code path (tlsca). The store CA signs the
	// secret store's server leaf and the api's client leaf at the store, and
	// the identity CA the identity service's leaves, both wired just below;
	// see ensureCAs for why neither failing to load is fatal.
	cpCA, storeCA, identityCA := ensureCAs(ctx, logger, os.Exit, trustDir, installName, strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID")),
		tlsca.Deps{Now: time.Now, Rand: cryptorand.Reader, LeafClock: clockGate.ok, Log: logger},
		storeDataDir, storeDataPresent(storeDataDir))
	// The secret store (geekdojo/geekdojo-brain#758). RASPUTIN_SECRETSTORE_BACKEND
	// selects it; a refused setting turns it off with a configfault and the api
	// starts anyway. Wiring reads no leaf: on first boot neither exists until
	// the startup sweep mints them, in its own goroutine, behind the same clock
	// gate, and independent of RASPUTIN_HTTPS_ADDR. The login session (#759)
	// is wired below, and the secrets service (#761) over it.
	storeBackend := secretStoreBackendFromEnv()
	storeW, err := wireSecretStore(ctx, logger, storeBackend, secretStoreAddrFromEnv(),
		storeCA, dataDir, execrun.CombinedOutput, outcomes.AfterStoreRestart)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store", "err", err.Error())
		os.Exit(1)
	}
	// The identity CA's six leaves (geekdojo/geekdojo-brain#977), on a
	// sweeper of their own; nil, and skipped, when the identity CA did not
	// load. See identityca_wiring.go.
	// The identity service's client (geekdojo/geekdojo-brain#978):
	// RASPUTIN_IDENTITY_BACKEND selects it, and a refused setting, or the
	// mock on a release build, turns it off with a configfault. It is wired before the identity leaves, so its
	// CloseIdleConnections is the api client leaf's reload. See
	// identity_wiring.go.
	// The restored alert's holder (#1127): set once the alerts service exists.
	adminRestored := &atomic.Pointer[restoredFunc]{}
	identityW, err := wireIdentityFromEnv(ctx, logger, identityCA, dataDir, execrun.CombinedOutput, execrun.CombinedOutputInput, adminRestored)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: identity service", "err", err.Error())
		os.Exit(1)
	}
	identitySweeper, err := wireIdentityLeaves(identityCA, dataDir, execrun.CombinedOutput, identityW.reload)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: identity leaves", "err", err.Error())
		os.Exit(1)
	}
	logger.InfoContext(ctx, "identity service wired", "mode", identityW.mode)
	// The store sweep's one report is the cert-mount tune leaf's usable fact
	// (geekdojo/geekdojo-brain#1173): read in its own goroutine, so start
	// never waits on the mint.
	storeSweepReport := startLeafSweep(ctx, storeW.sweeper, logger, "secretstore")
	go watchCertTuneLeaf(ctx, storeSweepReport, storeW.tune, logger)
	startLeafSweep(ctx, identitySweeper, logger, "identity")
	logger.InfoContext(ctx, "secret store wired", "mode", storeW.mode)
	// The store's readiness (geekdojo/geekdojo-brain#760): with a backend
	// requested, a monitor whose Gate (wired below, in front of the store
	// source) refuses secret-bearing deploys until the store reads ready, and
	// whose alerts report a store that cannot serve secrets. It makes no store call, so the api starts whatever state
	// the store is in. Every store consumer below takes readiness.store.
	readiness, err := storeReadinessWiring(storeBackend, storeSwitched, storeW.mode, storeW.store, jobStore, time.Now, storeMarker.Blank, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store readiness", "err", err.Error())
		os.Exit(1)
	}
	// The backup's capture of the store (#765): wired whenever a backend
	// other than the mock is requested, so a refused one fails every backup
	// closed rather than writing an archive without the store.
	sealFiles, err := sealrotate.NewFiles(sealrotate.ProductionPaths())
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: seal files", "err", err.Error())
		os.Exit(1)
	}
	storeBackup, err := storeBackupWiring(storeBackend, storestate.QuiesceBackup, readiness.monitor, readiness.store, sealFiles,
		execrun.CombinedOutput, outcomes.AfterStoreRestart, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store backup", "err", err.Error())
		os.Exit(1)
	}
	// The same control, quiescing for an OS update: the copy node.update
	// takes of the store before it installs on the store's host
	// (geekdojo/geekdojo-brain#800). Wired under the same rule as the backup's.
	storeUpdateCopy, err := storeBackupWiring(storeBackend, storestate.QuiesceOSUpdate, readiness.monitor, readiness.store, sealFiles,
		execrun.CombinedOutput, outcomes.AfterStoreRestart, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store update copy", "err", err.Error())
		os.Exit(1)
	}
	// The same control, quiescing for the store's roll-forward
	// (geekdojo/geekdojo-brain#1132). An api that died mid-migration left
	// its files behind: Recover finishes them now, before the secrets
	// service, the app relay or the job runner exists, so nothing reads a
	// store that is not yet back on its old data.
	storeMigrateControl, err := storeBackupWiring(storeBackend, storestate.QuiesceMigration, readiness.monitor, readiness.store, sealFiles,
		execrun.CombinedOutput, outcomes.AfterStoreRestart, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store migration control", "err", err.Error())
		os.Exit(1)
	}
	if err := storeMigrateRecover(ctx, storeW.mode, migrateFiles, storeMigrateControl, logger); err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store migration recovery", "err", err.Error())
		os.Exit(1)
	}
	// The api's login session at the store (geekdojo/geekdojo-brain#759). It
	// logs in on the first call that needs a token, not here. #761's
	// repository is its first consumer.
	storeSession, err := storeSessionWiring(storeW.login, readiness.store, readiness.observer, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store session", "err", err.Error())
		os.Exit(1)
	}
	// The api's key session at the store (geekdojo/geekdojo-brain#1084): the
	// rasputin-app-keys identity, over its own leaf and client, kept off the
	// readiness observer. Only the secrets service's key ops use it.
	storeKeySession, err := storeKeySessionWiring(storeW.keyLogin, storeW.keyTransit, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store key session", "err", err.Error())
		os.Exit(1)
	}
	// The secrets service and its KV repository (geekdojo/geekdojo-brain#761).
	// Under openbao both sessions sit behind the roll-forward's Hold (#1132).
	heldSession, heldKeySession := storeMigrateHeld(storeW.mode, migrateHold, storeSession, storeKeySession)
	secretsSvc, err := secretsWiring(heldSession, heldKeySession, appsStore, storeSwitchFor(storeBackend, storeSwitch), logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secrets service", "err", err.Error())
		os.Exit(1)
	}
	// What every path that destroys an app's secrets needs of the store
	// (geekdojo/geekdojo-brain#783): app delete, the release step of upgrade
	// and edit, and node removal.
	appSecretDeps := apps.DeleteSecretsDeps{Secrets: secretsSvc, Store: appStoreState{monitor: readiness.monitor}, Log: logger}
	// The deploy family's secret source (geekdojo/geekdojo-brain#762, S14):
	// with a backend requested, the readiness Gate around the store source,
	// which reads each ${secret:} value through the secrets service and
	// creates an absent one from the seed; with none, the HKDF source alone.
	storeSource, err := appsecret.NewStoreSource(appsecret.StoreSourceDeps{
		Secrets: secretsSvc, Apps: appTargetNodes{store: appsStore}, Refs: appSecretRefs{store: appsStore}, Seed: appSecretSeed,
		Operator: appOperatorSecrets{store: appsStore}, Log: logger,
	})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: store secret source", "err", err.Error())
		os.Exit(1)
	}
	// Both sources go behind the operator-secret gate (#780): a secret the
	// app's owner supplies is never derived, whichever source resolves.
	gatedStore, gatedHKDF, err := operatorGated(storeSource, appSecrets, appsStore, secretsSvc, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: operator secret gate", "err", err.Error())
		os.Exit(1)
	}
	deploySource, err := deploySourceWiring(readiness.monitor, gatedStore, gatedHKDF, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: deploy secret source", "err", err.Error())
		os.Exit(1)
	}
	// The operator secret service behind GET/PUT /api/apps/{id}/secrets
	// (geekdojo/geekdojo-brain#604).
	// App sign-in's clients and their vault (geekdojo/geekdojo-brain#1027):
	// the app sagas' sso_client and teardown steps, the door's lookup, the
	// converger's bindings and the identity state's apps-paused fact. Its
	// identity side is bound once the converger is built, below.
	appSSOW, err := appSSOWiring(appSSODeps{mode: identityW.mode, dir: identityVaultDir, store: appsStore, secrets: deploySource,
		clusterID: strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID")), write: atrest.WriteOwnedSecretFile, remove: os.Remove, log: logger,
		storeState: appStoreState{monitor: readiness.monitor}})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: app sign-in", "err", err.Error())
		os.Exit(1)
	}
	operatorSecrets, err := apps.NewOperatorSecrets(apps.OperatorSecretsDeps{Apps: appsStore, Secrets: secretsSvc, Refs: appsStore,
		Rematerialize: appSSOW.clients.Materialize, Log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: operator secrets", "err", err.Error())
		os.Exit(1)
	}
	// The store's audit file rotation and the data partition's free-space alert
	// (ADR-0010 S11, geekdojo/geekdojo-brain#799).
	storeAud, err := storeAuditWiring(storeW.mode, dataDir, readiness.store, execrun.CombinedOutput, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: store audit", "err", err.Error())
		os.Exit(1)
	}
	// One renewal driver for every controlplane-CA leaf this controlplane holds
	// (§7.1). Consumers register below as they are built; the sweep itself is
	// a job on the schedule, and what it does is decided by each leaf's
	// NotAfter, not by the tick.
	leafSweeper := tlsca.NewLeafSweeper(cpCA)
	defaultLogin := envOr("RASPUTIN_MESH_LOGIN_SERVER", "https://mesh.rasputin.local")
	// The coordinator data's version check, before every container start the
	// supervisor performs (geekdojo/geekdojo-brain#1037); its record is read
	// through the outcome reader built above.
	meshGate, err := meshDataGateWiring(dataDir, meshStateDir, outcomeRunDir, procBootIDPath, outcomes, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: mesh data gate", "err", err.Error())
		os.Exit(1)
	}
	// The sign-in door table (geekdojo/geekdojo-brain#983), built once from
	// the cluster id. Read here, before the mesh, because the self-hosted
	// Headscale signs people in at the home door (geekdojo/geekdojo-brain#1035).
	doorTable, doorErr := doorTableFromEnv()
	meshSignInCfg := meshSignInConfig(identityW.mode, doorTable, doorErr, consoleHost())
	mw, err := wireMesh(meshStateDir, cpCA, defaultLogin, meshDockerDeps{gate: meshGate, log: logger, signIn: meshSignInCfg})
	if err != nil {
		log.Fatalf("rasputin-api: mesh: %v", err)
	}
	// Headscale serves a controlplane-CA leaf and reads it only at container start, so
	// its renewal needs a restart to reach a client. Registered only for the
	// self-hosted Docker backend: the mock has no container, and an external
	// Headscale brings its own certificate.
	selfHostedMesh := false
	if sup, ok := mw.sup.(*mesh.DockerSupervisor); ok && sup != nil {
		selfHostedMesh = true
		if err := leafSweeper.Register(sup.LeafConsumer()); err != nil {
			log.Fatalf("rasputin-api: leaf sweep: %v", err)
		}
	}
	// The scheduler's mesh.reconcile cadence (also read where the scheduler
	// is built). The mesh service needs it too: the staleness bound on "on
	// the mesh" is three of these (mesh.Service.MembershipMaxAge), so the
	// two must agree.
	meshReconcileEvery := parseDurationOr(os.Getenv("RASPUTIN_MESH_RECONCILE_INTERVAL"), 5*time.Minute)
	// Node trust (geekdojo/geekdojo-brain#741): the bundle every node is
	// given, whatever the mesh backend — the controlplane CA always, plus the
	// operator's CA on the external path — delivered on trust.install. The
	// agent's own HTTPS clients verify the api against it on every backend,
	// the mock and the unavailable one included.
	nodeBundle := nodeTrustBundle(cpCA, mw)
	nodeTrust, err := nodetrust.New(nodetrust.Options{Bundle: nodeBundle, Nodes: invStore, Log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: node trust", "err", err.Error())
		os.Exit(1)
	}
	// The door table (read above, before the mesh) and the one predicate that
	// withholds the app door while an app holds a reserved name or the apps
	// list cannot be read. The same table and predicate go to the mesh
	// projection here, and to the nameserver, the door leaves and :443's
	// certificate selection below.
	doorsOn := wireDoorTable(ctx, logger, doorTable, doorErr)
	appDoor := appDoorWithholding{ctx: ctx, apps: appsStore, log: logger}
	appDoorHost := ""
	if doorsOn {
		appDoorHost = doorTable.App.Host
		warnIfWithheld(ctx, logger, appDoor)
	}
	// The renamed-device alert's holder: set once the alerts service exists.
	deviceRenamed := &atomic.Pointer[deviceRenamedFunc]{}
	meshSvc := mesh.NewService(mesh.Config{
		LoginServer:       mw.login,
		NodeLoginServer:   mw.nodeLogin,
		SelfLoginServer:   mw.selfLogin,
		DefaultUser:       envOr("RASPUTIN_MESH_DEFAULT_USER", "rasputin-operator"),
		HeadplaneURL:      os.Getenv("RASPUTIN_HEADPLANE_URL"),
		ReconcileInterval: meshReconcileEvery,
		Trust:             nodeTrust,
		TrustFingerprint:  nodeTrust,
		LegacyTrustBundle: nodeBundle,
		ClusterID:         strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID")),
		AppDoorHost:       appDoorHost,
		SelfNodeID:        selfNodeID,
		AppDoorWithheld:   appDoor.withheld,
		DeviceRenamed:     deviceRenamedVia(deviceRenamed, logger),
		Log:               logger,
		SignInIssuer:      meshSignInIssuer(mw.docker, meshSignInCfg),
		Now:               time.Now,
	}, meshStore, mw.client, mw.sup)
	// The node↔mesh-device join (geekdojo/geekdojo-brain#401): every reader
	// of a node's status — /api/nodes, the transition ticker, the alerts
	// aggregator, ExplainNoResponder — derives OFF BUS from this one lookup.
	invStore.SetMeshLookup(meshSvc.Membership)
	if mw.bootstrap != nil {
		meshSvc.SetBootstrap(mw.bootstrap)
	}
	// Feed the tailnet app-name DNS projection (ADR-0004 §9): each app resolves at
	// <app>.<cluster-id>.internal → its target node's tailnet IP via Headscale
	// extra_records. Read live per reconcile (store error → project nothing).
	meshSvc.SetAppLister(func() []mesh.AppDNS {
		list, err := appsStore.List(ctx)
		if err != nil {
			log.Printf("rasputin-api: mesh app-DNS projection: %v", err)
			return nil
		}
		out := make([]mesh.AppDNS, 0, len(list))
		for _, a := range list {
			out = append(out, mesh.AppDNS{Name: a.Name, TargetNode: a.TargetNode})
		}
		return out
	})
	// Start is non-blocking: mesh bring-up runs in the background so a slow or
	// failing Headscale never delays /healthz or kills the api.
	_ = meshSvc.Start(ctx)
	defer meshSvc.Stop()

	// Bundles live on disk; the api streams them to agents. The publisher
	// root that signs them is resolved ONCE, through the same resolver the
	// node's agent uses: the root the OS image bakes, and on a non-release
	// build RASPUTIN_TRUST_ROOT. It is owned by Rasputin Inc. (a separate CA
	// from the controlplane TLS CA above — see certificates.md for why), and
	// both the updater and the catalog verify against this one file
	// (geekdojo/geekdojo-brain#529).
	bundleDir := envOr("RASPUTIN_BUNDLE_DIR", filepath.Join(dataDir, "bundles"))
	if err := os.MkdirAll(bundleDir, 0o755); err != nil {
		log.Fatalf("rasputin-api: bundle dir: %v", err)
	}
	publisherRoot := artifactsig.TrustRootPath()
	warnIgnoredReleaseSettings(logger, artifactsig.ReleaseBuild(), os.Getenv)
	warnLegacyTrustRoot(logger, trustDir, publisherRoot)
	verifier, catalogVerifier := wirePublisherTrust(logger, publisherRoot)
	// Public URL the agent uses to fetch bundles. In dev the api is at
	// :8080; on an appliance it is https://<cluster-id>.local, the control
	// plane's own name on the LAN, unless RASPUTIN_PUBLIC_BASE_URL overrides it.
	publicBaseURL := envOr("RASPUTIN_PUBLIC_BASE_URL", applianceOr(
		func(h string) string { return "https://" + h }, "http://localhost:8080"))
	// The control plane's own LAN IPv4, followed from kernel address events
	// rather than looked up once at start (geekdojo/geekdojo-brain#431). Every
	// consumer below — the nameserver's listeners and self answers, the
	// firewall's DNS forward, this node's inventory row, the HTTPS leaf's IP
	// SAN — reads it from here or subscribes to its changes. Started this early
	// so the address is known before anything that reports it is wired.
	lanWatch := lanaddr.NewWatcher(lanaddr.SystemSource())
	if err := lanWatch.Start(ctx); err != nil {
		log.Printf("rasputin-api: LAN address changes will not be followed (%v); using the start-time address: %s", err, lanWatch.Snapshot())
	}
	// The home sign-in name's mDNS responder (#995), on the same addresses.
	// Wait is deferred so the goodbye goes out before exit; it is nil-safe.
	signinName := wireSigninName(ctx, logger, doorTable, doorErr, lanWatch,
		signinname.GroupOpener(signinname.SystemClock{}), signinname.SystemClock{})
	defer signinName.Wait()
	// The BMC host's node id lives in settings (bmc.host_node_id,
	// bmc-settings.md S-5) and is read live so a Settings change
	// redirects routing without a restart. The env var seeds first boot
	// only (seedObsEnabled recipe); the operator's choice wins after.
	seedBMCHostNode(ctx, setupStore, envOr("RASPUTIN_BMC_HOST_NODE_ID", selfNodeID))
	bmcSvc, err := bmc.NewService(bmc.Config{HostFn: func(ctx context.Context) string {
		v, err := setupStore.Get(ctx, setup.KeyBMCHostNode)
		if err != nil {
			log.Printf("bmc: read %s: %v", setup.KeyBMCHostNode, err)
			return ""
		}
		return v
	}, MAC: mac}, bmcStore, busSrv.Conn())
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: bmc service", "err", err.Error())
		os.Exit(1)
	}

	// Setup wizard service. Probes are functions over the other
	// subsystems' stores; defined here so the setup package stays narrow
	// and import-cycle-free.
	setupSvc := setup.NewService(setupStore, setup.Probes{
		// auth's FirstRun, the one first-run predicate. The store form is
		// used only because the auth Service is built further down.
		HasUsers: func(ctx context.Context) (bool, error) {
			firstRun, err := authStore.FirstRun(ctx)
			if err != nil {
				return false, err
			}
			return !firstRun, nil
		},
		TrustConfigured: func() bool { return verifier.TrustConfigured() },
		HasFirewallNode: func(ctx context.Context) (bool, error) {
			nodes, err := invStore.ListByRole(ctx, proto.RoleFirewall)
			if err != nil {
				return false, err
			}
			return len(nodes) > 0, nil
		},
		ConsoleRootSet: func(ctx context.Context) (bool, error) {
			id, err := consoleStore.CurrentHashID(ctx)
			return id != "", err
		},
	}, selfNodeID, clusterHostname(), strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID")))

	// Capture the operator's SSH key as a cluster setting on first sight:
	// the first key line of the control plane's own authorized_keys is the
	// bootstrap seed's key, so a fresh cluster prefills the Add-node wizard
	// before it's ever opened. Only fires while the setting has NEVER been set
	// (an operator's explicit clear sticks); best-effort — a missing
	// or unreadable file must never block boot (dev api has no seed).
	akPath := cpAuthorizedKeysFromEnv()
	if key, others, err := setupSvc.SeedOperatorSSHKeyFromFile(ctx, akPath); err != nil {
		log.Printf("setup: seed operator SSH key from %s: %v (continuing)", akPath, err)
	} else if key != "" {
		log.Printf("setup: captured operator SSH key from %s (first of %d key line(s); the setting holds one)", akPath, others+1)
	}

	// Default origins cover both ways the UI reaches the api on localhost:
	// the Next dev server (:3000, cross-origin) and the api-served static
	// export (:8080, same-origin — including `ssh -L 8080:localhost:8080`
	// tunnels, still a valid escape hatch). On a real appliance the defaults
	// derive from RASPUTIN_CLUSTER_ID instead — RP ID <cluster-id>.local and
	// origin https://<cluster-id>.local (ADR-0003) — and the OS image enables
	// the native HTTPS listener (RASPUTIN_HTTPS_ADDR above) so the passkey
	// ceremony gets its secure context without any tunnel.
	ignored, why := secureCookies()
	warnSecureCookiesNotHonoured(logger, ignored, why)
	// The designations (geekdojo/geekdojo-brain#990), in every identity mode.
	designations, err := accounts.OpenDesignations(ctx, dbPath, time.Now)
	if err != nil {
		log.Fatalf("rasputin-api: designations: %v", err)
	}
	defer designations.Close()
	// The role table (geekdojo/geekdojo-brain#1286), loaded before the auth
	// service, the job runner's recovery and the listener: a store that
	// can't be read leaves the built-in roles, marked degraded.
	rolesW, err := wireRoles(ctx, designations, logger)
	if err != nil {
		log.Fatalf("rasputin-api: roles: %v", err)
	}
	// The console-role put-back alert, set once the alerts service is built.
	var roleAlertHolder atomic.Pointer[roleAlertFunc]
	// The console's sessions (geekdojo/geekdojo-brain#989): rows in this
	// same database, minted only by a sign-in through the home door.
	consoleSessions, err := auth.NewConsoleSessions(authStore, time.Now, cryptorand.Reader)
	if err != nil {
		log.Fatalf("rasputin-api: console sessions: %v", err)
	}
	// The cluster's first account (geekdojo/geekdojo-brain#1167): its row,
	// in the same database, stamped by this clock.
	firstAdmins, err := auth.NewFirstAdmins(authStore, time.Now)
	if err != nil {
		log.Fatalf("rasputin-api: first account: %v", err)
	}
	// The app door's account sessions (geekdojo/geekdojo-brain#319): "Your
	// account", in the same database.
	accountSessions, err := auth.NewAccountSessions(authStore, time.Now, cryptorand.Reader)
	if err != nil {
		log.Fatalf("rasputin-api: account sessions: %v", err)
	}
	// /ws/me's hub and the store over both session stores that signals it
	// (#1022, #319): the role-change sink, the reset returns, the accounts
	// revoker and Profile take that store.
	me, err := wireMe(consoleSessions, accountSessions)
	if err != nil {
		log.Fatalf("rasputin-api: %v", err)
	}
	authCfg := auth.Config{
		RPDisplayName: envOr("RASPUTIN_RP_NAME", "Rasputin"),
		RPID:          rpIDFromEnv(),
		RPOrigins:     consoleRPOrigins(ctx, logger, doorTable, doorsOn), // never a sign-in door's origin (#986)
		Sessions:      consoleSessions,
		Accounts:      accountSessions,
		MeEvents:      me.hub,
		Roles:         rolesW.roles,
	}
	// Say what this node believes its identity IS, on startup, verbatim.
	//
	// These four values are DERIVED from RASPUTIN_CLUSTER_ID now (ADR-0003), and
	// until this line they appeared in no log, no endpoint and no health check —
	// so a wrong derivation surfaced only when an operator's passkey silently
	// failed to work. WebAuthn binds credentials to the RP ID, which makes this
	// the least forgiving value on the box to get wrong quietly.
	//
	// It is also the only channel CI can see: the QEMU boot smoke has no shell
	// into the guest and asserts by grepping the serial console. A value that
	// never reaches the console is a value no build can ever check — the exact
	// gap that let a truncated RASPUTIN_MDNS_RECOVER_CMD ship for a whole
	// release past green CI (rasputin-os #23).
	log.Printf("rasputin-api: cluster identity: rp-id=%q origins=%q public-base-url=%q (cluster-id=%q)",
		authCfg.RPID, strings.Join(authCfg.RPOrigins, ","), publicBaseURL,
		envOr("RASPUTIN_CLUSTER_ID", "<unset — dev defaults>"))
	// A provisioned appliance (self-node id set) that still derived a loopback
	// public-base-url is misconfigured: nodes cannot fetch update bundles from
	// here, and node.update will be refused (see updater.remoteLoopbackBundleURL).
	// This is the RASPUTIN_CLUSTER_ID-unset trap on a cluster whose node.env
	// predates per-cluster naming — the rasputin-os backfill migration fixes it
	// going forward; warn loudly (and greppably, for CI) if we hit it. #75.
	if selfNodeID != "" && updater.IsLoopbackURL(publicBaseURL) {
		log.Printf("rasputin-api: WARNING — public-base-url is loopback (%q) on a provisioned appliance (self-node %s); nodes cannot fetch update bundles and node.update will be refused. Set RASPUTIN_CLUSTER_ID (default %q) in /var/lib/rasputin/node.env and restart. See control-plane #75.",
			publicBaseURL, selfNodeID, "rasputin")
	}

	authSvc, err := auth.NewService(authStore, authCfg, auditRec)
	if err != nil {
		log.Fatalf("rasputin-api: auth service: %v", err)
	}
	authSvc.Start(ctx)
	defer authSvc.Stop()

	// App catalog (ADR-0006). The floor embedded in this build is what a
	// cluster has before it has ever completed a verified fetch; the poller
	// (started further down, once the server exists) replaces it with the
	// newest signed catalog it can verify. Resolution has no third case, so
	// nothing here merges the two.
	//
	// Built HERE, ahead of the runner, because the runner's kind policy
	// reads an upgrade's target tier from it (geekdojo/geekdojo-brain#1001),
	// and so ahead of the backup workflow, whose fan-out reads it too: this
	// store is the catalog /api/catalog serves, and the fan-out must join
	// installed apps against THAT — not against the tile
	// set embedded in the binary. On e3bench 2026-09-03 the fan-out was wired
	// to catalog.MustLoad(), whose tiles carry no `volumes`, while the store
	// served a verified v17 that classified Vaultwarden's; the run recorded no
	// app volumes and stamped the archive complete.
	//
	// A floor that does not parse is a BUILD defect — every cluster from this
	// image would inherit it — so it is fatal rather than degraded.
	catalogFloor, err := floor.Load()
	if err != nil {
		log.Fatalf("rasputin-api: %v", err)
	}
	catalogStore, err := catalogsync.New(dataDir, catalogVerifier, catalogFloor, runnerPoolStore)
	if err != nil {
		log.Fatalf("rasputin-api: catalog store: %v", err)
	}
	// The runner-pool grant (geekdojo/geekdojo-brain#1228), over the recorded
	// versions and the catalog's pending set.
	runnerPoolGrant, err := newRunnerPoolGrant(runnerPoolStore, catalogStore, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: runner pool grant", "err", err.Error())
		os.Exit(1)
	}
	// The runner pool's GitHub App binding (geekdojo/geekdojo-brain#1223):
	// the console routes and the relay's github.token both use it, for a
	// coordinator the runner-pool grant grants.
	poolCreds, err := newPoolCredentials(secretsSvc, appsStore, runnerPoolGrant, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: runner pool credentials", "err", err.Error())
		os.Exit(1)
	}
	// Every job is decided by kind before anything exists
	// (geekdojo/geekdojo-brain#1001): the kind table, reading an app job's
	// tiers from the apps store and the catalog in effect.
	tiers, err := apps.NewTierReader(appsStore, catalogStore.GetVersioned)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: app tier reader", "err", err.Error())
		os.Exit(1)
	}
	// The move's state is read through the holder, filled once the move is
	// wired below (#1004): the identity commit check and C9's alert read it.
	moveHolder := &moveStateHolder{}
	kindPolicy, err := authz.NewKindPolicy(tiers)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: job kind policy", "err", err.Error())
		os.Exit(1)
	}
	runner, err := jobs.NewRecordedRunner(jobStore, busSrv.Conn(), kindPolicy, auditRec, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: job runner", "err", err.Error())
		os.Exit(1)
	}
	runner.Register(jobs.PingWorkflow())
	runner.Register(jobs.RebootWorkflow())
	// Firewall is managed in every mode except LAN-peer, where the existing
	// router firewalls and our box (if any) is idle. Unset mode (pre-wizard)
	// defaults to managed so a mid-setup box still reconciles.
	fwManaged := func(ctx context.Context) (bool, error) {
		m, err := setupStore.Get(ctx, setup.KeyMode)
		if err != nil {
			return false, err
		}
		return setup.Mode(m) != setup.ModeLANPeer, nil
	}
	runner.Register(firewall.ApplyWorkflow(fwSvc, invStore, busSrv.Conn(), fwManaged))
	runner.Register(firewall.ReconcileWorkflow(fwSvc, invStore, busSrv.Conn(), fwManaged))
	runner.Register(firewall.SetActiveWorkflow(invStore, busSrv.Conn()))
	// AA-11 Mode-A/C zero-touch DNS (ADR-0004 §10): keep the firewall's dnsmasq
	// conditional-forward for <cluster-id>.internal pointed at the control plane's
	// current LAN IP, auto-applying when it moves. Gated to firewall-present modes
	// by fwManaged; a dev box with no cluster id emits no forward. Submitted on
	// facts only — a LAN address change, the firewall agent registering, a mode
	// change, an edit to the forward — never on a timer (#431); see
	// submitDNSForward below and the api's setup/intent handlers.
	runner.Register(firewall.DNSForwardWorkflow(fwStore, fwSvc, runner, firewall.DNSForwardConfig{
		Zone: func() string {
			if id := strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID")); id != "" {
				return id + ".internal"
			}
			return ""
		},
		Target: func() string {
			return ipString(lanWatch.PrimaryIP())
		},
		Managed: fwManaged,
		Inv:     invStore,
	}))
	submitDNSForward := func(reason string) {
		if _, err := runner.Submit(ctx, "firewall.dns_forward", nil, reason); err != nil {
			log.Printf("rasputin-api: dns_forward submit (%s): %v", reason, err)
		}
	}
	// Per-app TLS leaves (ADR-0004 §6). ONE rotator serves every path that puts
	// a leaf on a node — the deploy saga, revert, edit, upgrade, the reconcile
	// recovery, the renewal sweep and the exposure toggle — because they all want
	// the same thing: the app's current leaf, minted only if the one on disk is
	// no longer usable, persisted only once the node has accepted it. The deploy
	// saga used to have a minter of its own that never persisted, which made the
	// first renewal sweep after any deploy mint a second leaf and re-ship it
	// (geekdojo/geekdojo-brain#603). nil (no CA) disables leaf delivery; the app
	// still deploys, just without the proxy.
	var (
		rotateAppLeaf apps.LeafRotator
		removeAppLeaf apps.LeafRemover
	)
	if cpCA != nil {
		clusterID := strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID"))
		appLeafDir := filepath.Join(dataDir, "tls", "apps")
		rotateAppLeaf = newAppLeafRotator(cpCA, appLeafDir, clusterID)
		removeAppLeaf = func(appID string) error {
			return removeAppLeafDir(appLeafDir, appID)
		}
	}
	// The deploy-family constructors refuse a missing secret source; must
	// turns that refusal into a FATAL exit instead of a saga that cannot run.
	must := workflowOrExit(ctx, logger, os.Exit)
	runner.Register(apps.StopWorkflow(appsStore, invStore, busSrv.Conn()))
	// app.edit's compose (#410) is held in composeStash, never in the job
	// spec; the server is given the same stash below, and the workflow
	// discards what it holds when the job ends.
	composeStash := apps.NewComposeStash()
	// app.delete deletes the app's secret store entries with its volumes
	// (#783), and refuses up front when the store cannot take the deletes.
	//
	// The app-identity switch (geekdojo/geekdojo-brain#1080, #1081): one value
	// for the push sagas, the delete saga and the relay service. Its tile list
	// (appIdentityGrants) is empty, so the delete keeps its four steps; a
	// runner-pool coordinator the runner-pool grant grants is issued its
	// socket (geekdojo/geekdojo-brain#1228).
	appIdentity, err := newAppIdentity(cpCA, busSrv.Conn(), invStore)
	if err == nil {
		// The runner-pool grant (geekdojo/geekdojo-brain#1228): a coordinator
		// whose compose is a recorded runner-pool version gets its relay
		// socket. Any() stays false, so the delete keeps its steps.
		appIdentity, err = withRunnerPoolGrant(appIdentity, runnerPoolGrant, catalogStore)
	}
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: app identity", "err", err.Error())
		os.Exit(1)
	}
	// The runner pool's service and its four job kinds, registered before
	// runner.Recover so a start job left running is finished by its hook
	// (geekdojo/geekdojo-brain#1228).
	runnerPool, err := newRunnerPoolService(ctx, runnerPoolDeps{DBPath: dbPath, Store: runnerPoolStore,
		Grant: runnerPoolGrant, Apps: appsStore, Inventory: invStore, Setup: setupStore, Tokens: poolCreds, Bus: busSrv.Conn(), Runner: runner, Jobs: jobStore, Log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: runner pools", "err", err.Error())
		os.Exit(1)
	}
	defer runnerPool.Attempts.Close()
	runnerPools, runnerPoolHolds := runnerPool.Service, runnerPool.Holds
	runner.Register(must(apps.DeleteWorkflow(appsStore, invStore, busSrv.Conn(), removeAppLeaf, appSecretDeps, appIdentity, appSSOW.clients)))
	// app.sso_reopen_window (#1028): reopen an app's administrators-first
	// window.
	appSSOW.register(runner)
	// An app's calls on its relay socket, carried by its agent. Subscribed
	// here, before admitAgents below, like every subscriber of agent
	// subjects (geekdojo/geekdojo-brain#623). The correlation id a reply
	// carries is crypto/rand's Text, as the HTTP server's.
	if _, err := wireAppRelay(busSrv.Conn(), appsStore, appIdentity, secretsSvc, poolCreds, logger, cryptorand.Text); err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: app relay", "err", err.Error())
		os.Exit(1)
	}
	// A sign-in app's platform values (#1026): one value for the four push
	// sagas and the reconcile, which redeploys an app whose CA is stale.
	platformValues, err := newPlatformValues(doorsOn, doorTable, strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID")), cpCA)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: platform values", "err", err.Error())
		os.Exit(1)
	}
	runner.Register(must(apps.ReconcileWorkflow(appsStore, invStore, busSrv.Conn(), rotateAppLeaf, platformValues, runner)))
	runner.Register(apps.RotateLeavesWorkflow(appsStore, invStore, busSrv.Conn(), rotateAppLeaf))
	// node.update is registered below, after the seal rotation: its copy of
	// the secret store takes the rotation's capture gate (#800).
	runner.Register(updater.SystemUpdateWorkflow(updaterStore, invStore, jobStore, runner, busSrv.Conn(), updater.SystemUpdateConfig{
		SelfNodeID: selfNodeID,
		Memory:     metricsStore,
		Log:        logger,
		Holds:      runnerPoolHolds,
	}))
	// The console root password reaches every node in inventory, the
	// controlplane included, over that node's own command lane (#587).
	//
	// List THEN Presence, the same pair bustls uses: a bare List returns
	// rows with no derived Status, and the push job reads Status to tell an
	// offline node from one whose agent predates the verb. Without the
	// Presence call every unanswered node reads as the same blank.
	runner.Register(console.PushWorkflow(consoleStore, func(ctx context.Context) ([]*proto.Node, error) {
		nodes, err := invStore.List(ctx)
		if err == nil {
			invStore.Presence(ctx, nodes)
		}
		return nodes, err
	}, logger, time.Now))
	runner.Register(mesh.ApplyWorkflow(meshSvc, invStore, busSrv.Conn()))
	runner.Register(mesh.ReconcileWorkflow(meshSvc, invStore, jobStore, runner, busSrv.Conn()))
	runner.Register(mesh.EnrollNodeWorkflow(meshSvc, invStore, busSrv.Conn()))
	runner.Register(nodeTrust.ConvergeWorkflow())
	// The SSH guard's cluster roster (geekdojo/geekdojo-brain#1299): an event
	// pass on each inventory change that alters it, and the refresh entry in
	// reconcileEntries.
	rosterSvc, err := wireRoster(ctx, invStore, meshSvc, meshStore, setupStore, runner, busSrv.Conn(), logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: cluster roster", "err", err.Error())
		os.Exit(1)
	}
	runner.Register(storeAud.workflow)
	// The controlplane's ONE leaf-renewal driver (§7.1). Everything holding a
	// controlplane-CA leaf registers with the sweeper — the api's own HTTPS leaf and
	// Headscale's below — and the leaf lifecycles that own a delivery contract of their own run as
	// fan-outs from the same job, so there is one thing to look at when a
	// certificate is about to lapse. See tlsca/sweep.go.
	runner.Register(tlsca.LeafSweepWorkflow(tlsca.LeafSweepDeps{
		// The store CA's leaves have a sweeper of their own (a sweeper is
		// bound to one CA); it is nil, and skipped, unless the store is
		// openbao.
		Sweepers: []*tlsca.LeafSweeper{leafSweeper, storeW.sweeper, identitySweeper},
		FanOut: []tlsca.LeafFanOut{{
			// The per-app leaves keep their prepare → ship → commit contract
			// (the on-disk copy must not advance past what the node holds),
			// so the sweep submits their sweep rather than re-minting them.
			Name: "apps.leaf_rotate",
			Run: func(sc *jobs.StepCtx) error {
				_, err := runner.Submit(sc.Ctx, "apps.leaf_rotate", nil, "mesh-leaf-sweep")
				return err
			},
		}},
	}))
	// The app sagas that push a compose to an agent (deploy, revert, edit and
	// upgrade) register here rather than with the other app sagas above
	// because app.upgrade's new compose comes from this store and nowhere else.
	registerAppPushWorkflows(runner.Register, must, appPushDeps{
		Apps: appsStore, Inventory: invStore, Conn: busSrv.Conn(), Rotate: rotateAppLeaf, Stash: composeStash,
		Tiles: catalogStore.GetVersioned, Secrets: deploySource, SecretDeps: appSecretDeps, Identity: appIdentity,
		Platform: platformValues, SSO: appSSOW.clients,
	})
	// backup.target.claim — the only path in the system that formats a disk
	// (design/storage.md §4.8). The cluster id is stamped into the on-disk
	// marker so a disk can say which cluster wrote it.
	runner.Register(storage.ClaimWorkflow(backupStore, invStore, storage.Config{
		ClusterID: strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID")),
	}))
	// backup.run — design/storage.md §4.1's producer: snapshot the identity
	// set, seal it to the target's PUBLIC key, land it as a generation, prune
	// to four. Registered unconditionally; a cluster with no claimed target
	// gets a clean refusal at step 1 rather than a missing workflow.
	//
	// SCOPE: every generation this build writes is `full` — the database,
	// the controlplane CA, Headscale state, AND every `critical`/`state` volume of
	// every installed app on EVERY node, each sealed on the node that hosts
	// it and uploaded to this api's ingest endpoint on a per-member
	// credential (backupxfer, #295/#296). A volume the run could not take is
	// FAILED, named, and fails the run. The saga says so in its own log
	// lines, its manifest, its ledger row and the generation's name on the
	// platter.
	//
	// The ingest endpoint and the workflow share ONE *backupxfer.Ingest: the
	// credentials the fan-out mints are verifiable by exactly the handler
	// that receives them, and by nothing else. The signing key is minted
	// here, per process, from crypto/rand, and lives nowhere else — a run
	// does not survive an api restart, so neither need its credentials.
	//
	// The api does NOT decide where the archive is staged, and nothing here
	// creates a staging directory. The agent on the target node owns that root
	// — it is the containment boundary for the verb that reads it — and reports
	// it in the preflight ack, step 2, before the saga stages anything. The api
	// deriving its own was the 2026-09-02 e3bench failure: it sealed 105 MB into
	// <dataDir>/backup-staging and the agent looked in
	// <stateDir>/backup-staging, on the only configuration that ships.
	//
	// §4.7's third discipline is unchanged, just moved to where the directory
	// is known: the agent sweeps its root at start, and the saga sweeps it again
	// at the top of the snapshot step, before the free-space guard sizes the run.
	backupAuthority, err := backupxfer.NewAuthority()
	if err != nil {
		log.Fatalf("rasputin-api: backup ingest authority: %v", err)
	}
	// RASPUTIN_BACKUP_INGEST_CONCURRENCY is the inbound-upload semaphore —
	// design/storage.md §4.7's backpressure. One by default: the fan-out is
	// serial and the target may be spinning media.
	backupIngest := backupxfer.New(backupAuthority, parseIntOr(os.Getenv("RASPUTIN_BACKUP_INGEST_CONCURRENCY"), backupxfer.DefaultConcurrency), logger)
	// The node listener's base URL, derived once: the backup transfer router
	// sends every node there, and the collectors below write to it. "" when
	// this api runs none (HTTPS off, a dev box), and then no node has a
	// backup transfer route, said once at WARN and per route.
	nodeListenerBase, nodeListenerServerName, err := nodeListenerBaseURL(logger, publicBaseURL, obsIngestAddr, httpsAddr)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: node listener endpoint", "err", err.Error())
		os.Exit(1)
	}
	// Each node's backup transfer route, or why it has none
	// (storage.TransferRouter): decided per node before any app stops, from
	// what its agent advertises and the keys it registered.
	transferRouter, err := storage.NewTransferRouter(invStore, nodeListenerBase)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: backup transfer router", "err", err.Error())
		os.Exit(1)
	}
	// backup.restore_app — design/storage.md §4.5's restore, phase 2 (#291):
	// one app's classified volumes, from one generation, back to the node
	// that hosts the app. The operator's browser lends the archive's private
	// key for one restore; it lives in restoreSessions, in memory, never in
	// a job spec, and dies with the job. The api unseals each member and
	// streams the PLAINTEXT tar to the hosting node from restoreEgress on a
	// credential signed by the SAME authority as the upload credentials,
	// with a Use the ingest refuses. backup.run refuses to start while a
	// restore holds a session, and a restore refuses while a run is in
	// flight: one party on the target at a time.
	restoreSessions := storage.NewRestoreSessions()
	restoreEgress := storage.NewRestoreEgress(backupAuthority, restoreSessions, logger)
	appRestoreCfg := storage.RestoreAppConfig{
		NC:         busSrv.Conn(),
		SelfNodeID: selfNodeID,
		Apps:       appsStore,
		Tiles:      catalogStore,
		Inventory:  invStore,
		Sessions:   restoreSessions,
		Egress:     restoreEgress,
		Router:     transferRouter,
		Store:      backupStore,
	}
	runner.Register(storage.RestoreAppWorkflow(backupStore, appRestoreCfg))
	// The seal-key rotation (geekdojo/geekdojo-brain#830): an on-demand job,
	// registered in every mode and never scheduled. Under openbao its gate is
	// the backup's capture lock below, and its incomplete-rotation alert joins
	// the store's readiness alerts.
	sealRot, err := sealRotateWiring(sealRotateDeps{
		mode: storeW.mode, addr: secretStoreAddrFromEnv(), storeCA: storeCA,
		store: readiness.store, run: execrun.CombinedOutput, monitor: readiness.monitor,
		restores: restoreSessions, jobRunning: jobRunning(jobStore),
		rand: cryptorand.Reader, now: time.Now, log: logger,
		afterStoreRestart: outcomes.AfterStoreRestart,
	})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: seal rotation", "err", err.Error())
		os.Exit(1)
	}
	runner.Register(sealRot.workflow)
	// The store's restart after a sustained full disk failed it and the data
	// partition has room again (geekdojo/geekdojo-brain#874): registered in
	// every mode, scheduled and armed at start only under openbao.
	storeRecov, err := storeRecoverWiring(storeRecoverDeps{
		mode: storeW.mode, dataDir: dataDir, monitor: readiness.monitor, restores: restoreSessions,
		run: execrun.CombinedOutput, afterStoreRestart: outcomes.AfterStoreRestart, log: logger,
	})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store recovery", "err", err.Error())
		os.Exit(1)
	}
	runner.Register(storeRecov.workflow)
	// identity.recover_admin (#978), under keycloak only: a System job, so
	// POST /api/jobs refuses it. Only its trigger submits it (#1127).
	identityW.register(runner)
	// identity.revoke, the app-access grant and the removed-name list
	// (#991), under keycloak only: a System job, so POST /api/jobs refuses it.
	// The one second-step marker writer: the drain's sink and the
	// designated-role grant's (#990). The one accounts lock is the marker
	// writer's and every account change's: each reads the whole account and
	// writes it back (#994).
	accountsLock := &sync.Mutex{}
	markersW := markerWriter(ctx, identityW, doorTable, doorErr, accountsLock, logger)
	// The one clock-sync fact: converge's authenticator-app input, the
	// console sign-in's (#1150) and the require-a-second-step request's
	// (#1167) read the same outage state.
	clockFact := &clockSyncFact{read: readClockSync, log: logger}
	// The one RADIUS store (geekdojo/geekdojo-brain#1042), opened once: the
	// network credentials and wireRadius share it (#1044).
	radiusStore, err := radius.OpenStore(ctx, dbPath)
	if err != nil {
		log.Fatalf("rasputin-api: radius: %v", err)
	}
	// The network-access CA's leaves are dated and logged as the RADIUS
	// server's are.
	radiusCADeps := tlsca.Deps{Now: time.Now, Rand: cryptorand.Reader, LeafClock: clockGate.ok, Log: logger}
	// The one Disconnector (geekdojo/geekdojo-brain#1046), under keycloak
	// only: lost network access signs the person off the network devices,
	// from the revoker's network step and the credential jobs, and its
	// unconfirmed sign-offs are RADIUS alerts.
	signOff, err := wireDisconnector(disconnectorWiring{mode: identityW.mode, store: radiusStore, admin: identityW.session,
		secrets: secretsSvc, lan: lanWatch.Snapshot, rand: cryptorand.Reader, log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: radius disconnect", "err", err.Error())
		os.Exit(1)
	}
	// Ended access signs the person's own devices out of the private network
	// (geekdojo/geekdojo-brain#1036).
	devicesHook, err := mesh.NewDeviceHook(meshSvc)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: mesh devices", "err", err.Error())
		os.Exit(1)
	}
	// The logout relay's register (#1029): the revoker's session ender
	// records each sign-out's job in it, and its apps step reads it.
	logoutReg := newLogoutRegister(identityW.mode, doorsOn)
	// The one outside apps' store, opened once in every identity mode: the
	// secret store's roll-forward lists its rows whatever the mode
	// (geekdojo/geekdojo-brain#1189).
	outsideStore, err := outside.OpenStore(ctx, dbPath)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: outside apps", "err", err.Error())
		os.Exit(1)
	}
	// The outside apps and devices (#1032), under keycloak only: built, and
	// their three workflows registered, before runner.Recover.
	outsideW, err := buildOutside(ctx, outsideDeps{mode: identityW.mode, dbPath: dbPath, store: outsideStore, late: appSSOW.late, vault: appSSOW.vault,
		secrets: secretsSvc, storeState: appStoreState{monitor: readiness.monitor}, runner: runner, now: time.Now, log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: outside apps", "err", err.Error())
		os.Exit(1)
	}
	acct, err := wireAccounts(ctx, accountsDeps{mode: identityW.mode, admin: identityW.session, dbPath: dbPath, mac: mac,
		console: me.console, moved: authStore, kinds: kindPolicy, runner: runner, listDir: identityDenylists, tiles: appSSOW.clients,
		designations: designations, markers: markersW, firstAdmins: firstAdmins, clock: clockFact, lock: accountsLock,
		networkHook: networkHookFor(identityW.session, cryptorand.Reader, accountsLock, signOff),
		appsHook:    logoutReg.appsHook(), wrapSessions: logoutReg.wrapSessions(), signInApps: signInAppsFor(appsStore), devicesHook: devicesHook,
		roles: rolesW.roles, roleLoader: rolesW.loader, roleAlerts: roleAlertsVia(&roleAlertHolder), outside: outsideW.groupApps(), log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: accounts", "err", err.Error())
		os.Exit(1)
	}
	acct.register(runner)
	// The logout relay itself (#1029): an app's back-channel path, and its
	// delivery job.
	var logoutTargets logoutrelay.Targets
	if acct.signInApps != nil {
		logoutTargets = acct.signInApps
	}
	logoutHandler, err := logoutRelayWiring(ctx, logoutRelayDeps{reg: logoutReg, table: doorTable, client: identityW.client,
		targets: logoutTargets, runner: runner, bus: busSrv.Conn(), silence: invStore, now: time.Now, log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: logout relay", "err", err.Error())
		os.Exit(1)
	}
	if logoutHandler != nil {
		authSvc.SetAppBackchannel(logoutHandler)
	}
	// A person's own private-network devices (#1036), under keycloak only.
	meshDevs, err := wireMeshDevices(meshDevicesDeps{devices: meshSvc, requests: acct.requests, runner: runner,
		changed: me.hub.Changed, log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: mesh devices", "err", err.Error())
		os.Exit(1)
	}
	// A person's network password and device certificates (#1044), under
	// keycloak only: their workflows, and their two fresh-sign-in actions
	// beside the accounts'.
	netCreds, err := wireNetworkCredentials(ctx, networkCredentialDeps{mode: identityW.mode, admin: identityW.session,
		users: acct.users, fresh: acct.fresh, lock: accountsLock, store: radiusStore, signOff: signOff, listDir: identityDenylists,
		trustDir: trustDir, clusterID: strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID")), caDeps: radiusCADeps, cpCA: cpCA,
		runner: runner, rand: cryptorand.Reader, now: time.Now, log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: network credentials", "err", err.Error())
		os.Exit(1)
	}
	acct.more = netCreds.actions()
	// The identity service's state, its identity:<state> alert and
	// identity.recover, the pair's restart after a full disk
	// (geekdojo/geekdojo-brain#979), under keycloak only. Nothing on the
	// start path reads the monitor.
	identityState, err := identityStateWiring(identityStateDeps{
		mode: identityW.mode, client: identityW.client, ledger: jobStore, settings: setupStore,
		outcomes: outcomes, jobRunning: jobRunning(jobStore), run: execrun.CombinedOutput,
		fsys: os.DirFS("/"), remove: os.Remove, free: storage.FreeBytes, dataDir: dataDir,
		restores: restoreSessions, features: identityFeatures(identityW.mode, identityW.session, logger),
		session: identityW.session, firstAdmins: firstAdmins, blankMarker: blankMarker, appsPaused: appSSOW.clients.PausedFact,
		now: time.Now, log: logger,
	})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: identity state", "err", err.Error())
		os.Exit(1)
	}
	identityState.register(runner)
	// The accounts' start sweep, its gate on the account requests and its
	// commit check (geekdojo/geekdojo-brain#1287), on identity's readiness
	// fact, under keycloak only.
	if acct, err = acct.withSweep(identityState.monitor, time.Now, logger); err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: accounts start sweep", "err", err.Error())
		os.Exit(1)
	}
	// identity.restart (#321): the break-glass repair page's RESTART, under
	// keycloak only, behind identity.recover's guards.
	identityRestart, err := identityRestartWiring(identityState.monitor, restoreSessions, execrun.CombinedOutput, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: identity restart", "err", err.Error())
		os.Exit(1)
	}
	if identityRestart != nil {
		runner.Register(identityRestart.Workflow())
	}
	// identity.converge, identity.migrate and identity.arm (#981), under keycloak only.
	identityConv, err := identityConvergeWiring(identityConvergeDeps{mode: identityW.mode, session: identityW.session, monitor: identityState.monitor,
		ledger: jobStore, settings: setupStore, createArmed: atrest.CreateSecretFile, stat: os.Stat,
		console: consoleConvergeInputs(doorsOn, consoleHost(), doorTable, meshCallbackURL(mw.docker, meshSignInCfg)), firstRun: authStore.FirstRun, appBindings: mergeBindings(appSSOW.clients.Bindings, outsideW.bindings),
		clock: clockFact, rand: cryptorand.Reader, now: time.Now, log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: identity converge", "err", err.Error())
		os.Exit(1)
	}
	identityConv.register(runner)
	// The converger's client bindings from the api's own records, before
	// the doors mount, so no client is judged on an empty record
	// (F-987-28, geekdojo/geekdojo-brain#1027).
	if identityConv.converger != nil {
		if err := identityConv.converger.SeedBindings(ctx); err != nil {
			logger.Log(ctx, logkit.LevelFatal, "rasputin-api: identity bindings", "err", err.Error())
			os.Exit(1)
		}
	}
	// The app sign-in clients' identity side and their sweep,
	// apps.sso_converge, under keycloak only (#1027).
	ssoSweep, ssoSweepEntry, err := appSSOW.bindIdentity(identityConv, identityState.monitor, jobStore, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: app sign-in", "err", err.Error())
		os.Exit(1)
	}
	// The groups' side of the app clients: an app's delete removes its
	// group-app rows, and a groups client created makes the sync due
	// (#1205). Bound before runner.Recover, like the identity side.
	if err := appSSOW.bindGroupApps(acct.groupApps, acct.appSync, identityState.events); err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: app sign-in", "err", err.Error())
		os.Exit(1)
	}
	if ssoSweep != nil {
		runner.Register(*ssoSweep)
	}
	// The private network's sign-in converge, mesh.signin_converge, for a
	// self-hosted Headscale with sign-in set (#1035).
	var meshSignInW meshSignIn
	if meshSignInCfg != nil && mw.docker != nil {
		meshSignInW, err = meshSignInWiring(meshSignInDeps{sup: mw.docker, signIn: meshSignInCfg, session: identityW.session,
			monitor: identityState.monitor, ledger: jobStore, now: time.Now, log: logger, caPEM: cpCA.CertPEM, doorAddr: doorDialAddr(httpsAddr)})
		if err != nil {
			logger.Log(ctx, logkit.LevelFatal, "rasputin-api: mesh sign-in", "err", err.Error())
			os.Exit(1)
		}
	}
	if meshSignInW.workflow != nil {
		runner.Register(*meshSignInW.workflow)
	}
	// Every recorded app client's vault entry, on the store's first ready
	// reading, or once now with no store (F-1027-03). storeFirst also keeps
	// each pass registered through it, and the store's roll-forward runs them
	// again when it ends (#1189).
	var storeFirst firstReader
	var rerunPasses func()
	if readiness.monitor != nil {
		passes := newStorePasses(readiness.monitor, logger)
		storeFirst, rerunPasses = passes, passes.rerun
	}
	appSSOW.materializeOnStoreReady(ctx, storeFirst)
	// identity.move (#1004), under keycloak only: a System job its trigger
	// submits, and a repair session's re-run in C9's state.
	// The move's bridge (#1005) sends its person on to the home door, so it
	// is installed only with the doors on.
	bridgeOrigin := ""
	if doorsOn {
		bridgeOrigin = "https://" + doorTable.Home.Host
	}
	identityMv, err := identityMoveWiring(ctx, identityMoveDeps{mode: identityW.mode, dbPath: dbPath, session: identityW.session,
		oldUsers: authStore, acct: acct, firstAdmins: firstAdmins, monitor: identityState.monitor,
		converger: identityConv.converger, ledger: jobStore, holder: moveHolder,
		auth: authSvc, runner: runner, signInOrigin: bridgeOrigin, newCorrelationID: cryptorand.Text, rand: cryptorand.Reader,
		now: time.Now, log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: identity move", "err", err.Error())
		os.Exit(1)
	}
	defer identityMv.close()
	identityMv.register(runner)
	// identity.reference_check (#1010), under keycloak only: once per api
	// process, on the first ready reading.
	identityRefs, err := identityRefCheckWiring(identityRefCheckDeps{mode: identityW.mode, monitor: identityState.monitor,
		ledger: jobStore, designations: designations, moves: identityMv.store, removed: acct.removed, persons: acct.users, log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: identity reference check", "err", err.Error())
		os.Exit(1)
	}
	identityRefs.register(runner)
	wireControlGate(authSvc, identityConv, acct.groupRoleGate()) // the control lock, under keycloak only (#987)
	// The console's sign-in through the home door, under keycloak with the
	// doors on (#989); its role-change sink joins the drain below.
	var consoleReady auth.Readiness
	if identityState.monitor != nil {
		consoleReady = identityState.monitor
	}
	consoleSI, err := consoleSignInWiring(ctx, consoleSignInDeps{mode: identityW.mode, doorsOn: doorsOn, table: doorTable,
		host: consoleHost(), client: identityW.client, session: identityW.session, ready: consoleReady,
		sessions: consoleSessions, me: me, identity: acct.sessions, actions: acct.actions(),
		firstRun: authStore, claimer: acct.claimer(), observer: acct.signInObserver(), accounts: acct.signIn, clock: clockFact,
		name: signinNamePublished{state: signinName, now: time.Now}, now: time.Now, roles: rolesW.roles, log: logger})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: console sign-in", "err", err.Error())
		os.Exit(1)
	}
	consoleSI.install(authSvc)
	// "Your account"'s sign-in at the app door, under the same conditions
	// (#319).
	accountSI, err := accountSignInWiring(ctx, accountSignInDeps{mode: identityW.mode, doorsOn: doorsOn, table: doorTable,
		client: identityW.client, session: identityW.session, ready: consoleReady, sessions: accountSessions,
		actions: acct.actions(), accounts: acct.signIn, clock: clockFact, now: time.Now, log: logger})
	if err == nil {
		err = installAccountSignIn(authSvc, accountSI)
	}
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: account sign-in", "err", err.Error())
		os.Exit(1)
	}
	// identity.recover_admin's trigger (#1127): due only once the restored
	// alert's holder is set below, and then on its fact.
	adminEntry, adminTrigger, err := identityAdminTrigger(identityW.mode, identityState.monitor, identityW.session, jobStore,
		adminRestored, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: identity admin trigger", "err", err.Error())
		os.Exit(1)
	}
	// The store's copy before an OS update of its host, and the reference
	// check that reports entries lost when the store's data is put back
	// (geekdojo/geekdojo-brain#800).
	rollback, err := storeRollbackWiring(storeRollbackDeps{
		mode: storeW.mode, copyStore: storeUpdateCopy, lock: sealRot.updateLock(),
		storeDataDir: storeDataDir, copyPath: filepath.Join(dataDir, "openbao-preupdate.tar"),
		refs: appSecretRefs{store: appsStore}, secrets: secretsSvc,
		runner: runner, log: logger,
	})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store rollback", "err", err.Error())
		os.Exit(1)
	}
	// The store's cert-mount tune (geekdojo/geekdojo-brain#1173): its job,
	// and the store's first-ready check that the coordinator below runs: the
	// reference check first, then the tune gate's store-ready fact.
	storeReadyCheck, err := aliasTuneWiring(storeW, runner, rollback.check, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store cert tune", "err", err.Error())
		os.Exit(1)
	}
	// The store's roll-forward (geekdojo/geekdojo-brain#1132): its job, and
	// the store's one first-ready coordinator, which submits the migration
	// or the reference check above, and orders the check after the
	// migration. Its repository reads and writes over the raw session: the
	// Hold keeps everything else off the store while it runs.
	migrateRecords, err := newOutcomeRecords(outcomeRunDir)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store migration", "err", err.Error())
		os.Exit(1)
	}
	migrateRepo, err := secrets.NewRepository(storeSession)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store migration", "err", err.Error())
		os.Exit(1)
	}
	storeMig, err := storeMigrateWiring(storeMigrateDeps{
		mode: storeW.mode, hold: migrateHold, files: migrateFiles, provision: provisionSeen, inventory: appsStore,
		repo: migrateRepo, control: storeMigrateControl, lock: sealRot.captureLock(), marker: storeMarker,
		settings: setupStore, records: migrateRecords, run: execrun.CombinedOutput, bootID: fileBootID(procBootIDPath),
		monitor: readiness.monitor, runner: runner, check: storeReadyCheck, rerun: rerunPasses, log: logger,
		// The key guard counts the same index the inventory reads (#1189).
		transitKeys: appsStore,
		devices:     deviceSecretInventory{radius: radiusStore, outside: outsideStore, jobs: jobStore},
	})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: secret store migration", "err", err.Error())
		os.Exit(1)
	}
	// The same hosts' update of themselves commits only once their own store
	// answers ready (geekdojo/geekdojo-brain#767), and the commit retires the
	// copy the update took (#873).
	selfStoreCheck, err := selfStoreCheckWiring(rollback.retirer, readiness.store, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: self-update store check", "err", err.Error())
		os.Exit(1)
	}
	// The identity data's copy before an OS update of its host, and the
	// identity service's gate on that update's commit, which retires the
	// copy (geekdojo/geekdojo-brain#1008), under keycloak only.
	identityUpd, err := identityUpdateWiring(identityUpdateDeps{
		mode: identityW.mode, monitor: identityState.monitor, health: identityW.client, run: execrun.CombinedOutput,
		fsys: os.DirFS("/"), lock: sealRot.updateLock(), ledger: jobStore, movePending: moveHolder.Pending,
		dataDir: dataDir, apiStart: apiStart, now: time.Now, log: logger,
	})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: identity update", "err", err.Error())
		os.Exit(1)
	}
	// The coordinator data's copy before an OS update of its host, and the
	// private network's gate on that update's commit, which retires the copy
	// (geekdojo/geekdojo-brain#1037), in self-hosted Docker mode only.
	meshUpd, err := meshUpdateWiring(meshUpdateDeps{
		docker: mw.docker, started: meshSvc, lock: sealRot.updateLock(), dataDir: dataDir,
		meshStateDir: meshStateDir, log: logger,
	})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: mesh update", "err", err.Error())
		os.Exit(1)
	}
	selfChecks := commitChecks(selfStoreCheck, meshUpd.check, identityUpd.check, acct.sweepCheck)
	runner.Register(updater.UpdateWorkflow(updaterStore, invStore, busSrv.Conn(), updater.Config{
		PublicBaseURL: publicBaseURL,
		SelfNodeID:    selfNodeID,
		StoreCopy:     rollback.copier,
		IdentityCopy:  identityUpd.copier,
		MeshCopy:      meshUpd.copier,
		Log:           logger,
		CommitChecks:  selfChecks,
		Holds:         runnerPoolHolds,
		Memory:        metricsStore,
	}))
	// storage.reconcile — #398: every five minutes, storage.inspect plus a
	// write probe on each claimed target, recorded on the row beside the
	// claim status, alerted on, and cited by backup.run's refusal. The gap
	// between weekly runs is where a target leaves the bus unnoticed.
	runner.Register(storage.TargetHealthWorkflow(backupStore, invStore))
	runner.Register(storage.RunWorkflow(backupStore, storage.RunConfig{
		Restores:            restoreSessions,
		ClusterID:           strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID")),
		ControlPlaneVersion: ControlPlaneVersion,
		// The operator's schedule — cadence and retention depth — read live
		// at the start of every run, the way the Due gate reads the cadence
		// on every tick; and the job ledger, read at pre-flight for the
		// manifests earlier runs kept, which is where every captured volume's
		// size on the target is recorded (storage/target_estimate.go).
		Settings: setupStore,
		Jobs:     jobStore,
		// The transport: the endpoint members land at, and the router that
		// hands each node its URL for it — the node listener for an agent
		// that presents its key, else the public base the update bundles
		// are served from.
		Ingest: backupIngest,
		Router: transferRouter,
		// Step 1 refuses a target on any other node: the archive is sealed here
		// and read by the agent beside it, and that is also what keeps the
		// staging root the api acts on coming from this host.
		SelfNodeID: selfNodeID,
		Sources: backupSources(storage.IdentitySources{
			TrustDir:     trustDir,
			MeshStateDir: meshStateDir,
			BusDir:       filepath.Join(dataDir, "bus"),
			// The sign-in database's data, captured cold in step 3c under
			// keycloak only (#1006).
			IdentityDataDir: identityDataDirFor(identityW.mode, dataDir),
		}, storeBackup, storeDataDir),
		// The identity service's stop, copy and start; nil outside keycloak,
		// and then there is no step 3c (#1006).
		Identity: identityUpd.control,
		// The secret store, captured straight after the database snapshot
		// into a version-3 archive; nil without a store (#765).
		SecretStore: storeBackup,
		// So a node whose agent does not answer a stage request is recorded
		// as offline, or as online with an agent that predates the verb —
		// whichever inventory says it is.
		Inventory: invStore,
		DB:        backupStore.DB(),
		DBPath:    dbPath,
		// §4.5's app-volume fan-out, and its only two inputs: what is installed
		// (and on which node) joined to the tile that classifies each of its
		// volumes. Both required — step 1 refuses a run that cannot enumerate
		// them rather than writing an archive that would silently contain no
		// app data.
		//
		// Tiles is the LIVE catalog — the same store /api/catalog serves from,
		// fetched bundle or floor — never catalog.MustLoad(). The embedded
		// tile set is a second copy of the catalog that predates the volume
		// classifications, and a fan-out reading it sees every app as
		// volume-less; see the catalogStore comment above.
		Apps:  appsStore,
		Tiles: catalogStore,
		// A backup's capture waits while a seal-key rotation runs, and is
		// refused while one has stopped part way (#830, AC4).
		CaptureLock: sealRot.captureLock(),
	}))
	runner.Register(bmc.PowerWorkflow(bmcSvc, invStore))
	// bmc.configure is registered after NewServer below — it needs the
	// server's SoL SessionManager to refuse swaps under a live console.

	// Abort any jobs left in-flight from a previous run before we expose
	// HTTP. v0 policy is honest-failure, not resume — see saga.go — EXCEPT a
	// control-plane self-update, which intentionally reboots the api mid-saga:
	// the decider defers it so ResumeSelfUpdates can finish it on the new slot.
	// Since #56 that applies to the parent system.update too, when self was
	// the last target of a fleet run — ResumeSystemUpdates finishes that one.
	runner.SetRecoverDecider(updater.SelfUpdateRecoverDecider(ctx, jobStore, selfNodeID))
	if err := runner.Recover(ctx); err != nil {
		log.Fatalf("rasputin-api: recover in-flight jobs: %v", err)
	}
	// The runner pool's starts an earlier run left starting are finished,
	// then its relay endpoint subscribes: after Recover, before agents are
	// admitted (geekdojo/geekdojo-brain#1228, #623). Deferred here, it stops
	// after admission has stopped.
	stopRunnerPools, err := startRunnerPools(ctx, runnerPool, busSrv.Conn(), logger, cryptorand.Text)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: runner pool relay", "err", err.Error())
		os.Exit(1)
	}
	defer stopRunnerPools()
	// Clear per-node update rows stranded in_progress by a job that already
	// reached a terminal state (#53). The OnTerminal hook closes this path
	// going forward; this one-shot sweep is what reaches back to rows stranded
	// before it existed, or by a process that died between failing the job and
	// firing the hook. Runs AFTER Recover so orphans it just failed are swept
	// in the same pass. Non-fatal: a stale history row is a display problem,
	// not a reason to refuse to start.
	if err := updater.ReconcileStrandedRows(ctx, updaterStore, jobStore); err != nil {
		log.Printf("rasputin-api: reconcile stranded node_updates: %v", err)
	}
	// Same sweep for backup-target claims: a row left `pending` by a process
	// that died mid-saga renders as a claim still running, forever.
	if err := storage.ReconcileStrandedRows(ctx, backupStore, jobStore); err != nil {
		log.Printf("rasputin-api: reconcile stranded backup_targets: %v", err)
	}
	// And for backup RUNS. A row left `running` by a process that died mid-saga
	// renders as a backup still in progress, forever — which is the one
	// appearance §4.4 says a failed backup must never be able to take.
	if err := storage.ReconcileStrandedRuns(ctx, backupStore, jobStore); err != nil {
		log.Printf("rasputin-api: reconcile stranded backup_runs: %v", err)
	}
	// Finish any self-update that rebooted us onto the new slot (no-op when
	// there isn't one). Non-blocking — reconciles in the background once the
	// co-located agent reconnects.
	updater.ResumeSelfUpdates(ctx, updaterStore, invStore, jobStore, runner, busSrv.Conn(), selfNodeID, selfChecks, logger)
	// And the fleet run that self-update belonged to, if it was one (#56).
	// Ordered after ResumeSelfUpdates because it waits on the child that call
	// drives — starting it first would just poll for longer.
	updater.ResumeSystemUpdates(ctx, jobStore, runner, busSrv.Conn(), selfNodeID)

	invSvc := inventory.NewService(invStore, busSrv.Conn(), logger)
	// On a firewall-role node's FIRST registration, seed the stock-equivalent
	// baseline firewall rules (Allow-DHCP-Renew / Allow-Ping / Allow-IGMP) as
	// real, visible, deletable intents. SeedBaselineRules is idempotent via a
	// persistent marker and never reseeds, so a baseline rule the operator
	// later deletes does not resurrect. Errors are logged and swallowed — a
	// seeding failure must never break node registration. Wired here (not in
	// the inventory package) to avoid an inventory→firewall import cycle.
	invSvc.SetOnNodeAdded(func(hookCtx context.Context, n *proto.Node) {
		// Firewall-only: seed the stock-equivalent baseline rules.
		if n.Role == proto.RoleFirewall {
			if _, err := firewall.SeedBaselineRules(hookCtx, fwStore, fwSvc, invStore, logger, n.ID); err != nil {
				log.Printf("rasputin-api: seed baseline firewall rules for %s: %v", n.ID, err)
			}
		}
		// Auto-enroll every managed node — firewall and control plane INCLUDED — into
		// the mesh so it receives the controlplane CA (needed to verify the control
		// plane's TLS when downloading update bundles) and a tailnet identity. The
		// control plane joins its own private network this way, with no person
		// acting (geekdojo/geekdojo-brain#984). Without this, a day-2 node added through the
		// wizard joins the bus but never the mesh, and its first update fails on the
		// bundle download with "certificate signed by unknown authority" (found on
		// bench-compute1 2026-06-22; and on the firewall 2026-07-02 once it became a
		// deployable A/B OTA target — the firewall was previously excluded here).
		// The DELETE /api/nodes cascade removes the headscale node + device.
		// This hook is best-effort fast-path only, and submits only once the mesh
		// is ready, so no enrol job fails on ErrMeshNotReady during bring-up: the
		// mesh.reconcile workflow's converge_enrollment step enrols any node this
		// leaves (one that registered before Headscale finished bring-up, or whose
		// enrol failed), every reconcile tick.
		if slices.Contains(mesh.AutoEnrollRoles, n.Role) && meshSvc.Ready() {
			if _, err := runner.Submit(hookCtx, "mesh.enroll_node", mesh.EnrollSpec{NodeID: n.ID}, "auto-enroll"); err != nil {
				log.Printf("rasputin-api: auto mesh-enroll %s: %v", n.ID, err)
			} else {
				log.Printf("rasputin-api: auto-enrolling %s (%s) into the mesh", n.ID, n.Role)
			}
		} else if slices.Contains(mesh.AutoEnrollRoles, n.Role) {
			logger.InfoContext(hookCtx, "mesh enrolment left to the mesh reconcile: mesh not ready", "node_id", n.ID, "role", n.Role)
		}
	})
	// Finish a baseline seed that a failed first registration left open, and
	// only such a seed: a cluster whose firewall registered before the seed
	// existed gets no writes. Off the start path, bounded; a failure logs a
	// warning and the next start or registration retries.
	go firewall.ResumeBaselineSeed(ctx, fwStore, fwSvc, invStore, logger, 30*time.Second)
	// This node's own row takes its LAN address from lanWatch, not from the
	// co-located agent's default-route guess, and moves when the address does
	// (see SetSelfLANIP). The RASPUTIN_SELF_NODE_ID guard keeps a dev api, which
	// has no node of its own, from writing anything.
	if selfNodeID != "" {
		invSvc.SetSelfLANIP(selfNodeID, func() string { return ipString(lanWatch.PrimaryIP()) })
	}
	// The firewall agent registers on every bus (re)connect. A dns_forward that
	// moved while the firewall was away could not be applied then; this is the
	// fact that says it can be now (#431). The saga applies only a forward that
	// changed or never landed, so a routine reconnect costs one no-op job.
	// And a node that registers without the cluster's console root password
	// is pushed it (#587) — including one enrolling for the first time,
	// which is what "nodes that join later receive it" means in practice.
	consoleConverger := console.NewConverger(consoleStore, func(hookCtx context.Context, kind string, spec any, createdBy string) error {
		_, err := runner.Submit(hookCtx, kind, spec, createdBy)
		return err
	})
	if err := console.ClearPendingOnStart(ctx, consoleStore); err != nil {
		log.Printf("rasputin-api: console root password: clear pending deliveries: %v", err)
	}
	onFirewallRegistration := dnsForwardOnFirewallRegistration(submitDNSForward)
	invSvc.SetOnRegistered(func(hookCtx context.Context, n *proto.Node) {
		onFirewallRegistration(hookCtx, n)
		consoleConverger.OnRegistered(hookCtx, n)
		fallbacks.OnRegistered(hookCtx, n)
		runnerPool.Recoverer.OnRegistered(hookCtx, n)
	})
	// A node whose registered key was REPLACED raises a crit alert
	// (geekdojo/geekdojo-brain#514). inventory audits the change in the log
	// itself; this is the operator-facing half.
	//
	// The alerts service is built further down — it needs stores that are not
	// open yet — while the hook must be installed BEFORE Start, or the bus
	// callback goroutine races the assignment. So the hook reads a pointer
	// published once, atomically, when the service exists. Until then a key
	// change is audited in the log and nowhere else, which is the same window
	// in which nothing is serving the alerts API either.
	var nodeKeyAlerts atomic.Pointer[alerts.Service]
	invSvc.SetOnNodeKeyChanged(func(hookCtx context.Context, change inventory.NodeKeyChange) {
		svc := nodeKeyAlerts.Load()
		if svc == nil {
			return
		}
		if err := svc.RaiseNodeKeyChanged(hookCtx, change); err != nil {
			log.Printf("rasputin-api: could not raise the node-key-change alert for %s: %v", change.NodeID, err)
		}
	})
	if err := invSvc.Start(ctx); err != nil {
		log.Fatalf("rasputin-api: inventory service: %v", err)
	}
	defer invSvc.Stop()
	if selfNodeID != "" {
		followLANPrimary(lanWatch, func(net.IP) {
			if err := invSvc.RefreshSelfLANIP(ctx); err != nil {
				log.Printf("rasputin-api: inventory: refresh this node's LAN IP: %v", err)
			}
		})
	}

	metricsSvc := metrics.NewService(metricsStore, busSrv.Conn())
	if err := metricsSvc.Start(ctx); err != nil {
		log.Fatalf("rasputin-api: metrics service: %v", err)
	}
	defer metricsSvc.Stop()

	// Authoritative DNS for the internal zone <cluster-id>.internal, plus the
	// <cluster>.local unicast name, both → the control plane's own LAN IP
	// (ADR-0004 §3/§8). Slice 1 serves CP-self answers only; node + app records
	// arrive with Slice 2. Binds each LAN address:53 by value — never 0.0.0.0 —
	// so systemd-resolved's 127.0.0.53 stub, which publishes the cluster's mDNS
	// .local (ADR-0003), is left untouched. A bind failure (no privilege on a
	// dev box) is logged and skipped, never fatal: a control plane that won't
	// start is worse than one without name resolution.
	//
	// The listeners follow lanWatch (#431): none while the node has no usable
	// LAN IPv4, started when one appears, rebound when the addresses on the
	// primary link change. It used to be one bind at start, on an address found
	// by a default-route lookup, so a control plane whose only address was the
	// no-DHCP fallback (no gateway, so no default route) never served DNS, and
	// one whose lease arrived or moved later kept its start-time bind.
	// nsResp is hoisted so the api server can hot-swap its AA-11 forwarding stub
	// after construction (below); nil when the nameserver is disabled/unstarted.
	var nsResp *nameserver.Responder
	if envOr("RASPUTIN_DNS", "on") != "off" {
		zone := proto.BaseDomain(os.Getenv("RASPUTIN_CLUSTER_ID"))
		// Project node + app A records live from inventory + apps, under the
		// **.lan subzone** (ADR-0004 §9): <hostname>.lan.<zone> → node LAN IP,
		// <app>.lan.<zone> → its target node's LAN IP. The bare base domain is the
		// tailnet name (MagicDNS / extra_records), so the CP nameserver serves LAN
		// IPs only under .lan and NXDOMAINs bare node/app names — a LAN-only client
		// can't route a tailnet IP anyway. Read on every query (store errors →
		// serve nothing that round, never crash).
		lanZone := "lan." + zone
		clusterSrc := nameserver.NewClusterSource(lanZone,
			func() []nameserver.NodeAddr {
				nodes, err := invStore.List(ctx)
				if err != nil {
					log.Printf("rasputin-api: nameserver node projection: %v", err)
					return nil
				}
				out := make([]nameserver.NodeAddr, 0, len(nodes))
				for _, n := range nodes {
					out = append(out, nameserver.NodeAddr{ID: n.ID, Hostname: n.Hostname, IP: net.ParseIP(n.LANIP)})
				}
				return out
			},
			func() []nameserver.AppRec {
				list, err := appsStore.List(ctx)
				if err != nil {
					log.Printf("rasputin-api: nameserver app projection: %v", err)
					return nil
				}
				out := make([]nameserver.AppRec, 0, len(list))
				for _, a := range list {
					out = append(out, nameserver.AppRec{Name: a.Name, TargetNode: a.TargetNode, ExposeLAN: a.ExposeLAN})
				}
				return out
			})
		nsSources := append(controlPlaneSources(zone, clusterHostname(), doorTable, doorsOn, lanWatch.PrimaryIP, appDoor.withheld), clusterSrc)
		nsResp = nameserver.NewResponder(zone, nsSources...)
		nsListeners := nameserver.NewListeners(ctx, 53, nsResp)
		defer func() { _ = nsListeners.Close() }()
		followLANNameserver(lanWatch, nsListeners, zone)
	}

	// IDS alert subscriber — appends each firewall snort alert to a JSONL
	// file the obs Alloy tails (when EnableLoki + EnableIDSPipe are on).
	// Even with obs off, the file is still written so operators can
	// `tail -f` / `jq` it from disk. Path is under dataDir so it survives
	// the same way every other persistent state does.
	//
	// idsLogDir is passed to mustWireObs so the supervisor knows where to
	// mount the host dir into the Alloy container; same constant both
	// sides → no path-mismatch class of bug.
	idsLogDir := filepath.Join(dataDir, "obs", "ids-alerts")
	idsLogPath := filepath.Join(idsLogDir, "alerts.jsonl")
	idsWriter, err := ids.NewWriter(idsLogPath)
	if err != nil {
		log.Fatalf("rasputin-api: ids writer: %v", err)
	}
	defer func() { _ = idsWriter.Close() }()
	idsSvc := ids.NewService(idsWriter, busSrv.Conn())
	if err := idsSvc.Start(ctx); err != nil {
		log.Fatalf("rasputin-api: ids service: %v", err)
	}
	defer idsSvc.Stop()

	// Tier 2 observability — VictoriaMetrics sidecar + metrics fan-out.
	// Off by default so dev runs don't require Docker. The supervisor is
	// always constructed; the operator's stored obs.enabled setting decides
	// whether the stack actually runs, and Settings toggles it at runtime
	// through the obs.enable / obs.disable jobs below. RASPUTIN_OBS_ENABLED
	// only seeds that setting on a first boot.
	// See wiki design/control-plane/observability-stack.md §3.8.
	seedObsEnabled(ctx, setupStore)
	obsEnabled := func(ctx context.Context) (bool, error) {
		return setupStore.GetBool(ctx, setup.KeyObsEnabled, false)
	}
	// The sign-in doors' metrics (#986): built here, before the fan-out reads
	// them; the HTTPS block binds the doors, their leaves and the listener.
	var doorReady policy.Readiness
	if identityState.monitor != nil {
		doorReady = identityState.monitor
	}
	var doorM *doorMetrics
	if doorsOn {
		doorM = &doorMetrics{ready: doorReady, name: signinName, withheld: appDoor.check, appOnline: meshSvc.AppDoorOnline, now: time.Now}
	}
	// The identity service's health (#1052); break-glass is built later, so
	// its gauge reads through a holder set below.
	breakglassH := &breakglassHolder{}
	identityHealthIn := identityHealthInputs{mode: identityW.mode, monitor: identityState.monitor, scraper: identityW.metrics,
		markers: markersW, converger: identityConv.converger, breakglass: breakglassH, history: auditRec, dataDir: dataDir, run: execrun.CombinedOutput}
	// The fan-out adds the secret store's health to the node metrics while
	// obs is on (geekdojo/geekdojo-brain#939).
	fanout := func(vm *obs.VMSink) metrics.Sink {
		return identityHealthFanout(doorMetricsFanout(signinNameFanout(obsFanout(vm, readiness, selfNodeID, storeDataDir, logger), vm, signinName, selfNodeID, logger),
			vm, doorM, selfNodeID, logger), vm, identityHealthIn, selfNodeID, logger)
	}
	obsSup, setObsSink, obsStatus := mustWireObs(ctx, logger, dataDir, selfNodeID, metricsSvc, idsLogDir, storeW.mode, obsEnabled, fanout)
	defer func() {
		// Only tear down what we brought up. Stop shells out to `docker
		// compose stop`; on a never-started stack that's a pointless
		// subprocess, and on a host with no runtime it's a noisy one.
		if on, err := obsEnabled(context.Background()); err != nil || !on {
			return
		}
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer stopCancel()
		if err := obsSup.Stop(stopCtx); err != nil {
			log.Printf("rasputin-api: obs supervisor stop: %v", err)
		}
	}()
	// The operator-facing toggle. Registered here rather than with the other
	// workflows above because these close over the supervisor + sink that
	// mustWireObs just built. Runner.Register is mutex-guarded and workflows
	// resolve at Submit time, so late registration is safe.
	setObsEnabled := func(ctx context.Context, on bool) error {
		return setupStore.SetBool(ctx, setup.KeyObsEnabled, on)
	}
	runner.Register(obs.EnableWorkflow(obsSup, setObsEnabled, setObsSink, func() bool {
		return dockerBinAvailable(obsDockerBin())
	}))
	runner.Register(obs.DisableWorkflow(obsSup, setObsEnabled, setObsSink))

	// Per-node observability collectors (Slice 1.2b, §3.10). Only when the
	// node listener is on AND it has a Mesh leaf to serve, which needs HTTPS:
	// a collector verifies the api by chain to the controlplane CA, so with no leaf
	// there is nothing it could verify (collectorsWired). Appliances always
	// run HTTPS; dev normally does not, and has no compute/storage nodes. The
	// reconcile converges the fleet to the operator's obs opt-in — deploy
	// collectors when on, tear them down when off.
	var obsCollectorEntries []scheduler.Entry
	if logCollectorWiring(logger, obsIngestAddr, httpsAddr) {
		// The same node-listener base the backup router was given, and the
		// server name derived with it: the cluster name.
		ingressBaseURL := nodeListenerBase
		ingressServerName := nodeListenerServerName
		// Every collector presents its node's registered collector key and
		// trusts the api by chain to the controlplane CA under the cluster name — the name the api's HTTPS leaf
		// carries by construction (fittedAPILeafSpec). No certificate is pinned, so
		// a renewed leaf needs no redeploy.
		collectorDeploy := obs.CollectorDeployDeps{
			Inv:            invStore,
			IngressBaseURL: ingressBaseURL, ServerName: ingressServerName,
			CAPEM: string(cpCA.CertPEM),
		}
		runner.Register(obs.CollectorReconcileWorkflow(obs.CollectorReconcileDeps{
			Inv: invStore, Jobs: jobStore, Runner: runner, Enabled: obsEnabled,
			Deploy: collectorDeploy,
		}))
		runner.Register(obs.CollectorDeployWorkflow(collectorDeploy))
		runner.Register(obs.CollectorTeardownWorkflow())
		obsCollectorReconcileEvery := parseDurationOr(
			os.Getenv("RASPUTIN_OBS_COLLECTOR_RECONCILE_INTERVAL"), 5*time.Minute)
		obsCollectorEntries = append(obsCollectorEntries, scheduler.Entry{
			Kind: obs.CollectorReconcileKind, Interval: obsCollectorReconcileEvery,
			InitialDelay: 2 * time.Minute,
		})
		log.Printf("rasputin-api: obs collectors enabled — ingress %s (server_name %s)", ingressBaseURL, ingressServerName)
	}

	// Reconciliation tickers. One scheduler entry per drift-prone
	// subsystem; staggered so the bus doesn't stampede at startup. All
	// intervals are env-overridable (parsed by parseDurationOr below).
	// Defaults match the firewall + mesh §6 docs (5 min).
	fwReconcileEvery := parseDurationOr(os.Getenv("RASPUTIN_FW_RECONCILE_INTERVAL"), 5*time.Minute)
	appsReconcileEvery := parseDurationOr(os.Getenv("RASPUTIN_APPS_RECONCILE_INTERVAL"), 5*time.Minute)
	// meshReconcileEvery is parsed where the mesh service is built, above.
	// controlplane-CA leaves live a year and renew at <60d left (mesh.renewWindow); the
	// sweep re-checks that fact, so a daily tick is ample and cheap (it reads
	// each leaf's NotAfter and does nothing until one enters the window). The
	// old per-app name is still honoured for an operator who set it.
	leafSweepEvery := parseDurationOr(
		envOr("RASPUTIN_LEAF_SWEEP_INTERVAL", os.Getenv("RASPUTIN_APPS_LEAF_ROTATE_INTERVAL")),
		tlsca.DefaultLeafSweepInterval)
	// Update discovery: the control plane reads signed releases directly from
	// each component's PUBLIC source repo over anonymous HTTPS — no token on the
	// appliance (ADR-0002; the rasputin-releases mirror is retired). Authenticity
	// is gated by the bundle signature, not repo privacy. RASPUTIN_RELEASE_API_BASE
	// is overridable for a proxy/CDN or tests.
	releaseChannel := envOr("RASPUTIN_RELEASE_CHANNEL", "stable")
	releaseAPIBase := envOr("RASPUTIN_RELEASE_API_BASE", "https://api.github.com")
	// The SAME verifier that gates an OTA install also gates the release
	// manifest the update decision is made from (geekdojo/geekdojo-brain#527) —
	// one verifier, bound to the release purpose, not a second one for
	// metadata. A control plane with no trust root passes a verifier that
	// refuses everything, so components at or above their signing floor fail to
	// resolve instead of resolving unverified. One instance serves the update
	// check and the security-floor watch.
	releaseSource := releases.NewGithubPublicSource(releaseAPIBase, verifier)
	// The OS security floor (geekdojo/geekdojo-brain#772): a daily read of the
	// newest OS manifest through the job system, and a crit alert while an OS
	// node runs below the floor it declares.
	secWatch, err := securityWatchWiring(releaseSource, invStore, releaseChannel, logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: security watch", "err", err.Error())
		os.Exit(1)
	}
	runner.Register(secWatch.workflow)
	sched := scheduler.New(runner, append(append(reconcileEntries(fwReconcileEvery, appsReconcileEvery, meshReconcileEvery, leafSweepEvery), []scheduler.Entry{
		// storage.reconcile (#398): the claimed backup target's health, with
		// a write probe. Fires only while a target is claimed (Due).
		{
			Kind:         storage.TargetHealthJobKind,
			Interval:     parseDurationOr(os.Getenv("RASPUTIN_STORAGE_RECONCILE_INTERVAL"), proto.BackupTargetHealthInterval),
			InitialDelay: 2 * time.Minute,
			Due:          storage.TargetHealthDue(backupStore),
		},
		backupRunEntry(
			parseDurationOr(os.Getenv("RASPUTIN_BACKUP_CHECK_INTERVAL"), time.Hour),
			storage.DueFunc(backupStore, setupStore, true),
		),
		secWatch.entry,
	}...), append(append(append(obsCollectorEntries, storeAud.entries()...), storeRecov.entries()...), append(append(append(identityState.entries(), entriesOf(adminEntry)...), identityConv.entries()...), append(append(append(entriesOf(identityMv.entry), entriesOf(identityRefs.entry)...), entriesOf(ssoSweepEntry)...), entriesOf(meshSignInW.entry)...)...)...)...))
	sched.Start(ctx)
	// The recoveries' readings on the fact of this start (F-874-02).
	storeRecov.start(ctx)
	identityState.start(ctx)
	drainSinks, err := meDrainSinks(me.hub, acct.drainSinks(consoleSI.adminSinks(identityConv.eventSinks()))) // /ws/me hears the drain (#319)
	if err != nil {
		log.Fatalf("rasputin-api: %v", err)
	}
	identityState.startEvents(ctx, identityW, setupStore, doorTable, doorErr, drainSinks, markersW, auditRec, logger) // the sign-in history drain, marked for this start (#985)
	defer sched.Stop()
	// firewall.dns_forward runs the moment the primary LAN address changes, and
	// once at start for the address this boot came up on. Every control-plane
	// reboot without a DHCP reservation is such a change, and until the forward
	// follows, the firewall sends <cluster-id>.internal to an address this node
	// no longer holds.
	followLANPrimary(lanWatch, func(net.IP) { submitDNSForward("lan-address-change") })

	// This start applied an identity restore: once agents have re-registered,
	// kick trust.converge so the restored controlplane CA reaches every node
	// still trusting the one the restore replaced (and mesh.reconcile for
	// agents too old for trust.install), and record on the report what it
	// found. See restore_trust.go.
	if restored && appliedRestore != nil {
		go kickTrustConvergenceAfterRestore(ctx, restoreTrustDeps{
			Log: logger, Now: time.Now, Submit: runner.Submit, Jobs: jobStore,
			Record: backupStore.RecordRestoreTrustRedelivery, MeshReady: meshSvc.Ready, Fingerprint: nodeTrust.Fingerprint,
			Settle: restoreTrustSettle, JobDeadline: restoreTrustReconcileDeadline, MeshDeadline: restoreTrustMeshDeadline,
		}, appliedRestore.ID)
	}

	// DELETE /api/nodes/{id} removes the node's apps and every secret they
	// had in the store (geekdojo/geekdojo-brain#783).
	nodeApps, err := apps.NewNodeApps(appsStore, appSecretDeps)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: node app remover", "err", err.Error())
		os.Exit(1)
	}
	// POST /api/bmc/csr signs a Super4C BMC's certificate request under the
	// controlplane CA (geekdojo/geekdojo-brain#1065). ensureCAs exits when that
	// CA will not load, so it is never nil here.
	bmcCSR, err := bmccert.New(cpCA, cpCA.Cert, cpCA.CertPEM, strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID")), logger)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: bmc certificate signer", "err", err.Error())
		os.Exit(1)
	}
	// busState is a value, never nil: bustls.Available or bustls.Unavailable.
	// The correlation id a coded error carries is crypto/rand's Text.
	srv, err := apipkg.NewServer(jobStore, runner, invStore, invSvc, fwStore, fwSvc, appsStore, metricsStore, updaterStore, verifier, bundleDir, trustDir, meshSvc, bmcSvc, setupSvc, authSvc, obsStatus, busTokenStore, busSrv.Conn(),
		busState, operatorSecrets, nodeApps, bmcCSR, logger, cryptorand.Text, auditRec, historyReader(auditRec, identityState.events))
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: api server", "err", err.Error())
		os.Exit(1)
	}
	// The SAME rotator closure the leaf-rotation workflow uses, so PATCH
	// /api/apps/{id} applies a LAN-exposure change (#197) to the proxy
	// immediately instead of leaving the .lan name resolving until the next
	// sweep. One rotator, two callers — a second one would differ in exactly
	// the case that matters, an offline node.
	srv.SetAppLeafRotator(rotateAppLeaf)
	srv.SetPoolCredentials(poolCreds)
	// GET /api/apps/{id}/runner-pool (geekdojo/geekdojo-brain#1228).
	srv.SetRunnerPools(runnerPools)
	// What runs on each board, the BMC warning, the fleet preview's waits
	// and the waiting view read the runner-pool holds
	// (geekdojo/geekdojo-brain#1229).
	srv.SetNodeClaims(runnerPoolHolds)
	// GET /api/roles reads the role table (geekdojo/geekdojo-brain#1286).
	srv.SetRoles(rolesW.roles)
	// The issuer the app drawer shows a manual sign-in app's owner (#1027):
	// the same platform values the push sagas deploy with.
	srv.SetAppSSOIssuer(platformValues)
	// GET/PUT /api/console/root-password and the Settings "apply to all
	// nodes" action. The store hands the api the hash on exactly one path,
	// the push step's dispatch; nothing the server serves can reach it.
	srv.SetConsole(consoleStore)
	if acct.resetter != nil { // the administrator's password reset (#992), under keycloak only
		srv.SetResetter(acct.resetter)
	}
	if acct.signInApps != nil { // Profile's APPS block (#1029), under keycloak only
		srv.SetSignInApps(acct.signInApps)
	}
	acct.installWaiting(srv)            // how many people wait for access (#990), under keycloak only
	acct.installRequests(srv)           // every account change (#994), under keycloak only
	meshDevs.install(srv)               // a person's own private-network devices (#1036), under keycloak only
	netCreds.install(srv)               // a person's network credentials (#1044), under keycloak only
	acct.installAccountsPage(srv)       // the Accounts page's reads, socket and reset acknowledgement (#1020), under keycloak only
	identityConv.installSigningKey(srv) // the signing key's compromise rotation (#1033), under keycloak only
	outsideW.install(ctx, srv, identityConv.keeper, setupStore, storeFirst)
	if acct.directory != nil && identityState.monitor != nil { // the Accounts page's status strip (#1020)
		srv.SetAccountsStatus(apipkg.AccountsStatusDeps{Identity: identityState.monitor, Doors: accountsDoors(doorM),
			HomeHost: doorTable.Home.Host, AppHost: doorTable.App.Host, Apps: accounts.NoAppSignIns{}})
	}
	// Profile's reads and changes, and me's appAccess (#319), under keycloak only.
	profileD := profileDeps{idw: identityW, acct: acct, table: doorTable, tableErr: doorErr, doorsOn: doorsOn, sessions: me.console,
		clock: clockFact, log: logger}
	if identityState.monitor != nil {
		profileD.ready = identityState.monitor
	}
	if err := errors.Join(wireProfile(profileD, srv), wireAccess(profileD, authSvc)); err != nil {
		log.Fatalf("rasputin-api: %v", err)
	}
	srv.SetNodeTrust(nodeTrust)
	srv.SetComposeStash(composeStash)
	// The backup-target ledger, for GET/POST /api/backup/targets, and the
	// ingest endpoint the nodes upload sealed volumes to.
	srv.SetBackupStore(backupStore)
	srv.SetBackupIngest(backupIngest)
	// The app-volume restore surface (#291 phase 2): the listing and the
	// custody-checked submit, and the egress endpoint the nodes fetch from.
	srv.SetAppRestore(&appRestoreCfg, restoreEgress)
	// The first-run restore surface. A prepared restore asks the process to
	// exit: cancel the signal context so the ordinary shutdown runs, and mark
	// the exit non-zero so the unit restarts it onto the restored identity.
	srv.SetRestore(&storage.RestoreConfig{
		NC:                  busSrv.Conn(),
		SelfNodeID:          selfNodeID,
		DataDir:             dataDir,
		ClusterID:           strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID")),
		ControlPlaneVersion: ControlPlaneVersion,
		Store:               backupStore,
		// Refuses a restore while a seal-key rotation runs (#765, AC8).
		SealGuard: sealRot.sealGuard(),
		// The board's sign-in versions, which an archive's must equal;
		// nil outside keycloak (#1006).
		IdentityVersions: restoreIdentityVersions(identityW.mode, os.DirFS("/"), dataDir),
	}, restoreRestartHook(logger, storeBackend, identityW.mode, execrun.CombinedOutput, func() {
		log.Printf("rasputin-api: a restore is prepared; shutting down to restart onto the restored identity")
		requestRestoreExit()
		cancel()
	}))

	// AA-11 DNS forwarding (ADR-0004 §10): reconcile the nameserver's off-zone
	// forwarding stub from the persisted setting, and hand the api the hook to
	// re-apply it when the operator toggles it. Blank upstream → inherit the CP's
	// DHCP resolver, falling back to a public resolver when that would loop
	// (detect-and-fall-back). Kept plain-typed so api needn't import nameserver.
	if nsResp != nil {
		applyDNS := func(ctx context.Context) (string, bool, error) {
			cfg, err := setupSvc.GetDNSForwarding(ctx)
			if err != nil {
				return "", false, err
			}
			if !cfg.Enabled {
				nsResp.SetForwarder(nil)
				return "", false, nil
			}
			up := nameserver.ResolveUpstream(cfg.Upstream, lanWatch.PrimaryIP(),
				nameserver.SystemUpstreams("/etc/resolv.conf", "/run/systemd/netif/leases"))
			nsResp.SetForwarder(nameserver.NewForwarder(nameserver.ForwarderConfig{
				Upstream: up.Addr,
				SelfIP:   lanWatch.PrimaryIP,
			}))
			return up.Addr, up.FellBack, nil
		}
		// Applied now, and again whenever the primary LAN address changes: the
		// inherited upstream skips our own address, and it comes from the DHCP
		// lease, so a lease arriving after start changes both inputs.
		followLANPrimary(lanWatch, func(net.IP) {
			if _, _, err := applyDNS(ctx); err != nil {
				log.Printf("rasputin-api: DNS forwarding apply: %v", err)
			}
		})
		srv.SetDNSForwardingApplier(applyDNS)
	}

	// Host LAN IP + MAC for the DNS-forwarding reservation guidance (AA-11) —
	// available whether or not the nameserver runs.
	srv.SetHostLANInfo(func() (string, string) {
		ip := lanWatch.PrimaryIP()
		if ip == nil {
			return "", ""
		}
		return ip.String(), hardwareAddrForIP(ip)
	})

	// bmc.configure: delivers the operator's Settings selection to the
	// host agent (bmc-settings.md §4); refuses while a console is open or
	// a bmc.power job is running. Registered here because it shares the
	// server's SoL SessionManager.
	runner.Register(bmc.ConfigureWorkflow(bmcSvc, invStore, setupStore, srv.BMCSessions(), func(ctx context.Context) (bool, error) {
		running, err := jobStore.ListJobsByStatus(ctx, []jobs.Status{jobs.StatusRunning})
		if err != nil {
			return false, err
		}
		for _, j := range running {
			if j.Kind == "bmc.power" {
				return true, nil
			}
		}
		return false, nil
	}, runnerPoolHolds, logger))
	// Event-driven reconcile: re-push the selection when the host
	// re-registers stale (reflash / missed push). No ticker
	// (bmc-settings.md §4).
	stopBMCReconcile, err := bmc.StartReconcile(busSrv.Conn(), setupStore, func(ctx context.Context) (bool, error) {
		// Stand down while any bmc.configure job is queued or running —
		// mid-job the advertised and desired states legitimately differ.
		inflight, ferr := jobStore.ListJobsByStatus(ctx, []jobs.Status{jobs.StatusQueued, jobs.StatusRunning})
		if ferr != nil {
			return false, ferr
		}
		for _, j := range inflight {
			if j.Kind == "bmc.configure" {
				return true, nil
			}
		}
		return false, nil
	}, func(ctx context.Context, kind string, spec any, createdBy string) error {
		_, serr := runner.Submit(ctx, kind, spec, createdBy)
		return serr
	}, logger, mac)
	if err != nil {
		log.Fatalf("rasputin-api: bmc reconcile: %v", err)
	}
	defer stopBMCReconcile()

	// Event-driven status seed: when a host advertises bmc-targets,
	// sweep a read-only status query across them so every reachable
	// node has a power state before the first operator verb.
	stopBMCSeed, err := bmc.StartStatusSeed(busSrv.Conn(), bmcSvc)
	if err != nil {
		log.Fatalf("rasputin-api: bmc status seed: %v", err)
	}
	defer stopBMCSeed()

	// Web UI (Next.js static export). The OS image installs it at the
	// default path (see rasputin-os package/rasputin-api); dev boxes
	// usually don't have it, so the api quietly stays headless there and
	// `next dev` serves the UI on :3000 instead.
	uiDir := envOr("RASPUTIN_UI_DIR", "/usr/share/rasputin/ui")
	if _, err := os.Stat(filepath.Join(uiDir, "index.html")); err == nil {
		srv.SetUIDir(uiDir)
		log.Printf("rasputin-api: serving web UI from %s", uiDir)
	} else {
		log.Printf("rasputin-api: no web UI at %s (%v); serving API only", uiDir, err)
	}

	// Real alerting (Slice 1.5): open the persisted alerts store and
	// wire a Service that merges aggregator + persisted views. Always
	// on — the store is shared with the rest of the api's SQLite and
	// is cheap when no rules are firing. The rule sync below and the
	// /ws/alerts push are no-ops until vmalert (in the obs compose
	// stack) reports an alert.
	alertsStore, err := alerts.OpenStore(ctx, dbPath)
	if err != nil {
		log.Fatalf("rasputin-api: alerts store: %v", err)
	}
	defer alertsStore.Close()
	alertsSvc := alerts.New(invStore, jobStore, appsStore, setupSvc, alertsStore, busSrv.Conn(), busAuthEnforce)
	raiseRenamed := deviceRenamedFunc(alertsSvc.RaiseTailnetDeviceRenamed)
	deviceRenamed.Store(&raiseRenamed)
	// The console-role put-back alert (#1286): a put-back before now is
	// pending in the integrity check, which raises it at its next check.
	raiseRoleRestored := roleAlertFunc(alertsSvc.RaiseConsoleRoleRestored)
	roleAlertHolder.Store(&raiseRoleRestored)
	// The assignable operations this release adds, which no custom role
	// gets, raised once in an alert (#1289).
	noteOperations(ctx, designations, alertsSvc, ControlPlaneVersion, time.Now(), logger)
	// A bus key or certificate that did not load is a standing crit alert
	// naming the file; an available bus raises none (bustls.State.Alert).
	alertsSvc.SetBusTLSAlert(busState.Alert)
	// A join token holds one live session: when two presenters take it from
	// each other, the token is in use from more than one place and the
	// operator has to see it (#500). Nothing is reported while no token has
	// been taken over.
	alertsSvc.SetBusSessionAlerts(busTokenStore.SessionAlerts)
	// Low free space on the data partition, which the store, its audit log,
	// this api's database and Docker share (#799).
	alertsSvc.SetDiskAlerts(storeAud.diskAlerts)
	// The store's readiness alert, and under openbao the incomplete
	// seal-key rotation's (#830), as one source.
	if storeAlerts := sealRot.storeAlerts(readiness.alerts); storeAlerts != nil {
		alertsSvc.SetStoreAlerts(storeAlerts)
	}
	// The identity service's state alert (#979) and the admin client's
	// still-refused alert (#1127), under keycloak only. Setting the restored
	// alert's holder is the fact identity.recover_admin's trigger waits on.
	identityState.wireAlerts(alertsSvc, adminTrigger, identityConv.alerts, acct.alerts)
	raiseRestored := restoredFunc(alertsSvc.RaiseIdentityAdminRestored)
	adminRestored.Store(&raiseRestored)
	// The OS outcome records' crit alert (#833), which replaces the generic
	// job-failed warn for their kinds.
	wireOutcomeAlerts(alertsSvc, outcomes)
	// The OS security-update alert (#772), computed on each read from the
	// floor the daily job last read and the inventory.
	alertsSvc.SetSecurityUpdateAlerts(secWatch.alerts)
	// The home sign-in name's alerts (#995), computed on read.
	if signinName != nil {
		alertsSvc.SetSigninNameAlerts(signinName.Alerts)
	}
	// Per-app backup state (design/storage.md §4.4, #298): one derivation over
	// the backup ledger, the fan-out records in the job ledger, the installed
	// apps joined to the LIVE catalog, and the schedule — read by the /api/apps
	// rows (the OVERDUE tile) and by the alerts aggregator (the alert), so the
	// two surfaces cannot disagree. `true` is the schedule's default-on, the
	// same value the scheduler's gate is given.
	backupStates := storage.NewBackupStates(backupStore, jobStore, appsStore, catalogStore, setupStore, true)
	srv.SetBackupStates(backupStates)
	alertsSvc.SetBackupStates(backupStates)
	// Backup-target health (#398): one crit alert per claimed target the
	// five-minute poll found missing, unmounted, unwritable or unreachable.
	alertsSvc.SetBackupTargets(backupStore)
	// OFF BUS vs OFFLINE (#401): the same join /api/nodes reads.
	alertsSvc.SetMeshMembership(meshSvc.Membership)
	alertsSvc.SetAppDoorReachAlerts(meshSvc.AppDoorReachAlerts)
	alertsSvc.SetMeshOwedAlerts(meshSvc.OwedExpiryAlerts)
	alertsSvc.SetSSHGuardAlerts(rosterSvc.Alerts)
	if fn := meshSignInW.alerts(); fn != nil {
		alertsSvc.SetMeshSignInAlerts(fn)
	}
	// The RADIUS server (geekdojo/geekdojo-brain#1042): off by default; its
	// workflows, server leaf, alert and LAN-change converge, and the decider
	// behind the node listener's RADIUS routes (geekdojo/geekdojo-brain#1043).
	if err := wireRadius(ctx, radiusWiringDefaults(radiusWiring{
		dbPath: dbPath, store: radiusStore, dataDir: dataDir, trustDir: trustDir, clusterID: strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID")),
		runner: runner, lan: lanWatch, cpCA: cpCA, sweeper: leafSweeper, alerts: alertsSvc,
		caDeps: radiusCADeps,
		run:    execrun.CombinedOutput, stream: radius.ExecStream, rand: cryptorand.Reader, log: logger,
		nodeKeys: invStore, selfNodeID: selfNodeID, bridgeURL: nodeListenerBase, bridgeHost: nodeListenerServerName,
		// The decider's clear after 100 failures takes the one accounts lock
		// (F-1044-06).
		identityMode: identityW.mode, admin: identityW.session, clearer: radius.LockedClearer{Users: acct.users, Lock: accountsLock}, srv: srv,
		// The device registry (#1045).
		secrets: secretsSvc, listDir: identityDenylists, storeReady: storeFirst,
		// The unconfirmed sign-offs' warnings (#1046).
		disconnects: signOff,
	})); err != nil {
		log.Fatalf("rasputin-api: %v", err)
	}
	srv.SetAlertsService(alertsSvc)
	// Break-glass (#321): the repair-code socket, the repair session's
	// routes, an administrator's normal sign-in ending it, and the warning
	// while nobody could become root here to make a code.
	breakglassW, err := wireBreakglass(ctx, breakglassDeps{
		monitor: identityState.monitor, restarter: identityRestart, alerts: alertsSvc, jobs: jobStore,
		host: consoleHost(), primaryIP: lanWatch.PrimaryIP, dataDir: dataDir, identityCA: identityCA != nil, log: logger,
		resets: acct.repairResets, mode: identityW.mode, run: execrun.CombinedOutput,
		arch: runtime.GOARCH, audit: auditRec,
	})
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-api: break-glass", "err", err.Error())
		os.Exit(1)
	}
	if breakglassW.svc != nil {
		breakglassH.set(breakglassW.svc)
		srv.SetRepair(breakglassW.svc)
		authSvc.SetAdminSignInHook(breakglassW.svc.AdminSignedIn)
		breakglassW.socket.Start(ctx)
	}
	alertsSvc.SetLastResortAlerts(lastResortAlerts(consoleStore, akPath))
	if identityW.mode == identityModeKeycloak {
		alertsSvc.SetLostAccountsAlerts(lostAccountsAlerts(moveHolder))
	}
	// The inventory hook installed before Start can raise alerts from here on.
	nodeKeyAlerts.Store(alertsSvc)

	// Agents are admitted to the bus only now, after every start-up subscriber
	// of agent subjects above — inventory, metrics, IDS, the BMC reconcile and
	// status seed — and the node-key alert sink, so a registration sent the
	// moment a node joins always has a listener (geekdojo/geekdojo-brain#623).
	// Nothing below subscribes to agent subjects; keep it that way, or wire
	// the new subscriber above this call. Deferred here, it stops first at
	// shutdown, before any subscriber goes away. Sessions are tracked before
	// the responder starts, so every admitted connection can be closed by a
	// revoke (certificates.md §4.2(1)).
	stopAdmission := admitAgents(ctx, logger, os.Exit, func() (func(), error) {
		return busauth.StartAdmission(busAuthEnforce, busSrv, busIssuer, busTokenStore)
	})
	defer stopAdmission()
	// Rule alerts: vmalert evaluates the rules on its own schedule and
	// writes its verdicts to VictoriaMetrics as ALERTS series; nothing calls
	// the api. This loop reads them back and mirrors them into the alerts
	// store (fire, resolve). See alerts.RunRuleSync for why it is a periodic
	// re-read and obs.RuleAlertFreshness for the staleness bound.
	ruleAlerts, err := obs.NewRuleAlertsClient(obs.RuleAlertsClientConfig{Supervisor: obsSup})
	if err != nil {
		log.Fatalf("rasputin-api: rule alerts client: %v", err)
	}
	go alertsSvc.RunRuleSync(ctx, func(ctx context.Context) ([]alerts.FiringRule, error) {
		on, err := obsEnabled(ctx)
		if err != nil {
			return nil, err
		}
		if !on {
			// Observability is off, so vmalert is not running and nothing
			// it last reported is current: nothing is firing.
			return nil, nil
		}
		firing, err := ruleAlerts.Firing(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]alerts.FiringRule, 0, len(firing))
		for _, a := range firing {
			out = append(out, alerts.FiringRule{
				Labels:   a.Labels,
				ActiveAt: a.ActiveAt,
				Summary:  obs.RuleAlertSummary(a.Labels),
			})
		}
		return out, nil
	}, obs.VMAlertEvaluationInterval)
	// The release source and channel are built above, before the scheduler,
	// because the security-floor watch reads through the same source.
	srv.SetReleaseSource(releaseSource, releaseChannel)
	srv.SetReleaseDownloadBase(envOr("RASPUTIN_RELEASE_DOWNLOAD_BASE", "https://github.com"))
	log.Printf("rasputin-api: update channel = %s (direct from source repos)", releaseChannel)

	// App catalog polling (ADR-0006). catalogStore itself is built above,
	// before the backup workflow registers, because the fan-out reads it; the
	// poller replaces its floor with the newest signed catalog it can verify.
	// A release build fetches only Geekdojo's catalog; the variables it
	// ignores were reported at startup by warnIgnoredReleaseSettings.
	catalogRepo, catalogAPIBase, _ := catalogSource(releaseAPIBase)
	catalogPoller := catalogsync.NewPoller(
		catalogsync.NewFetcher(catalogRepo, catalogAPIBase, releaseChannel),
		catalogStore,
	)
	srv.SetCatalogSync(catalogStore, catalogPoller)
	go catalogPoller.Run(ctx)
	{
		v, fetched, note := catalogStore.State()
		src := "embedded floor"
		if fetched {
			src = "verified fetch"
		}
		log.Printf("rasputin-api: app catalog v%d (%s), polling %s every %s%s",
			v, src, releaseChannel, catalogsync.DefaultInterval,
			map[bool]string{true: " — " + note, false: ""}[note != ""])
	}

	handler := srv.Handler()

	// With HTTPS on, the plain-HTTP listener demotes to the bootstrap
	// surface (trust page + CA download + healthz; everything else 302s to
	// https). With HTTPS off — every dev run — it serves the full handler
	// exactly as before.
	httpHandler := handler
	var httpsSrv, obsIngestSrv *http.Server
	// The api's HTTPS server leaf, minted under the controlplane CA behind the clock
	// gate. Declared out here because the node listener serves it too, for
	// every collector — while itself starting long before the leaf exists.
	var leaf *apiLeaf
	// The sign-in doors' leaves (geekdojo/geekdojo-brain#983), only with
	// HTTPS and doors both on; nil otherwise.
	var doorL *doorLeaves
	if httpsAddr != "" {
		// Served from memory through GetCertificate rather than from files at
		// ListenAndServeTLS, so a LAN address change re-mints the leaf's IP SAN
		// without a restart (#431).
		// The cluster's own name, from RASPUTIN_CLUSTER_ID rather than the
		// machine hostname, so the leaf carries <cid>.local whatever the
		// hostname is (geekdojo/geekdojo-brain#1039). Read once: firstboot
		// writes it and nothing rewrites it.
		apiClusterName := clusterHostname()
		leaf = &apiLeaf{mint: func(lanIP net.IP) (tlsca.LeafPaths, error) {
			return ensureAPILeaf(cpCA, dataDir, apiClusterName, lanIP)
		}}
		// The api's own HTTPS leaf joins the sweep. Until now nothing renewed
		// it: it was minted at start and re-minted only when the primary LAN
		// address changed, so a controlplane that neither restarted nor moved
		// would have served it past its NotAfter. The reload hook swaps the
		// fresh bytes into the in-memory certificate both TLS listeners read
		// per handshake, so the HTTPS surface and the mTLS ingress pick it up
		// together and neither needs a restart.
		if err := leafSweeper.Register(tlsca.LeafConsumer{
			Name: "api-https",
			Dir:  filepath.Join(dataDir, "tls", "api"),
			Spec: func() (tlsca.LeafSpec, error) {
				hostname, _ := os.Hostname()
				return fittedAPILeafSpec(cpCA, apiClusterName, hostname, lanWatch.PrimaryIP()), nil
			},
			Reload: func(context.Context, tlsca.LeafPaths) error {
				return leaf.refresh(lanWatch.PrimaryIP())
			},
		}); err != nil {
			log.Fatalf("rasputin-api: leaf sweep: %v", err)
		}
		// Registration's network facts (#990), read per request.
		doorNet, err := doorNetwork(lanWatch.Snapshot, invStore)
		if err != nil {
			log.Fatalf("rasputin-api: sign-in door network: %v", err)
		}
		// The sign-in doors (#986): built here and served beside the console
		// on this one listener, chosen by SNI (doors_mount.go).
		homeDoor, appDoorH := mountDoors(ctx, doorMountDeps{
			mode: identityW.mode, table: doorTable, doorsOn: doorsOn, readiness: doorReady,
			throttle: identityState.events.doorThrottle(), version: identityState.events.doorVersion(),
			bindings: identityConv.doorBindings(), appClients: policy.JoinAppClients(appSSOW.clients, outsideW.appClients()), exchanges: appSSOW.clients,
			identityCA: identityCAPEM(identityCA), dataDir: dataDir, upstream: identityW.upstream, themeDir: identityTheme,
			consoleOrigin: "https://" + consoleHost(),
			installName:   func(ctx context.Context) (string, error) { return setupStore.Get(ctx, setup.KeyInstallName) },
			dirty:         identityW.dirty, now: time.Now, ids: cryptorand.Text, log: logger, removed: acct.removed,
			network: doorNet, waiting: acct.doorWaiting(), emails: acct.doorEmails(),
			resetDone: consoleSI.appResetDone(), actions: consoleSI.doorActions(accountSI),
			account: accountHandler(ctx, srv, accountSI, logger),
		})
		if doorM != nil {
			doorM.setDoors(homeDoor, appDoorH, identityState.events.doorThrottle())
		}
		// The coordinator's sign-in and control paths at the console's own
		// address (geekdojo/geekdojo-brain#1039); nil off the appliance path.
		relay, err := meshRelay(mw, consoleHost(), logger)
		if err != nil {
			logger.Log(ctx, logkit.LevelFatal, "rasputin-api: https sites", "err", err.Error())
			os.Exit(1)
		}
		httpsHandler, err := doorSites(handler, doorTable, doorsOn, homeDoor, appDoorH, consoleHost(), relay, logger)
		if err != nil {
			logger.Log(ctx, logkit.LevelFatal, "rasputin-api: https sites", "err", err.Error())
			os.Exit(1)
		}
		httpsSrv = &http.Server{
			Addr:              httpsAddr,
			Handler:           httpsHandler,
			ReadHeaderTimeout: 10 * time.Second,
			// http/1.1 only: with h2 offered, Chrome rides WebSockets on an
			// RFC 8441 extended-CONNECT h2 stream (Go ≥1.25 advertises it),
			// and the SoL console's browser→api leg silently stalled on the
			// bench (2026-07-26) — frames sent, never delivered to the
			// handler. Pin ALPN to the classic Upgrade path until WS-over-h2
			// is deliberately validated; the dashboard loses nothing.
			TLSConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				NextProtos: []string{"http/1.1"},
			},
		}
		httpsSrv.TLSConfig.GetCertificate = leaf.getCertificate
		if doorsOn {
			dl := newDoorLeaves(cpCA, dataDir, doorTable, appDoor)
			if err := dl.register(leafSweeper); err != nil {
				log.Fatalf("rasputin-api: leaf sweep: %v", err)
			}
			doorL = &dl
			httpsSrv.TLSConfig.GetCertificate = sniCertificate(leaf, dl.byHost())
			if doorM != nil {
				doorM.setLeaves(doorL)
			}
		}
		// HTTP demotes to the bootstrap surface right away so the node is
		// reachable immediately; HTTPS comes up asynchronously once the clock
		// is trustworthy (below). Minting the leaf must NOT block main() —
		// this unit is Type=notify with the default ~90s start timeout, and a
		// no-RTC node may wait tens of seconds for NTP.
		httpHandler = srv.BootstrapHandler()
		go func() {
			// Don't mint the API leaf against an untrusted clock. A no-RTC node
			// (e.g. Pi 5) boots to a bogus pre-NTP time; minting then anchors
			// the cert's validity window in the past, so the browser reports an
			// "expired" (or "not yet valid") certificate even though the image
			// is fine. The gate waits — bounded — for systemd-timesyncd to
			// synchronize first, and says so if it gives up, so a genuinely
			// offline node still eventually serves HTTPS, degraded and logged
			// loudly. See provisioning.md "Time sync".
			//
			// It is the SAME gate the controlplane CA hands to every other leaf mint,
			// so this wait is the one the whole process spends, and it happens
			// here — off the startup path, where a wait is affordable — rather
			// than inside whichever mint happens to be first.
			clockGate.ok()
			if ctx.Err() != nil {
				return // shutting down before the clock settled
			}
			if err := leaf.load(lanWatch.PrimaryIP()); err != nil {
				log.Fatalf("rasputin-api: https leaf: %v", err)
			}
			if doorL != nil {
				doorL.load(ctx, logger)
			}
			// Re-mint when the primary LAN address changes. A failure keeps the
			// previous leaf in service and is not retried on a timer; the next
			// address change, or a restart, tries again.
			followLANPrimary(lanWatch, func(ip net.IP) {
				if err := leaf.load(ip); err != nil {
					log.Printf("rasputin-api: https leaf re-mint for LAN address %q: %v (previous leaf still served)", ipString(ip), err)
				}
			})
			log.Printf("rasputin-api: https listening on %s (leaf %s)", httpsAddr, filepath.Join(dataDir, "tls", "api", "leaf.pem"))
			// Listen, then serve, so "bound" is a fact the door-up metric reads.
			httpsLn, err := net.Listen("tcp", httpsAddr)
			if err != nil {
				logger.Log(ctx, logkit.LevelFatal, "rasputin-api: https listen", "addr", httpsAddr, "err", err.Error())
				os.Exit(1)
			}
			if doorM != nil {
				doorM.bound.Store(true)
			}
			if err := httpsSrv.ServeTLS(httpsLn, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("rasputin-api: https: %v", err)
			}
		}()
	}

	// Every controlplane-CA leaf this configuration holds is now either registered with
	// the one renewal driver or it is not, and there is no third state — so say
	// which, here, while the answer is still cheap. See requiredLeafConsumers.
	if err := verifyLeafConsumers(append(append(leafSweeper.RegisteredNames(), storeW.registeredNames()...), identitySweeper.RegisteredNames()...),
		append(append(requiredLeafConsumers(httpsAddr != "", selfHostedMesh, storeW.mode == storeModeOpenBao, doorsOn), identityLeafNames(identityCA != nil)...), radius.LeafConsumerName)); err != nil {
		log.Fatalf("rasputin-api: %v", err)
	}

	// The AppDeleted fact (geekdojo/geekdojo-brain#983): removing the app
	// that withheld the app door mints and loads its leaf and re-projects its
	// MagicDNS record now, rather than at the next sweep or reconcile.
	if doorsOn {
		var appHolder *apiLeaf
		if doorL != nil {
			appHolder = doorL.app.holder
		}
		if _, err := subscribeAppDeleted(busSrv.Conn(), appDeletedHandler(ctx, logger, appHolder, meshSvc.ReconcileAppDNS)); err != nil {
			logger.WarnContext(ctx, "app sign-in address: not subscribed to app removals; the leaf sweep and the mesh reconcile still restore it", "err", err.Error())
		}
	}

	// The node listener. Built and started HERE — outside the httpsAddr block
	// and outside the clock gate — so it is bound from the first start. It
	// serves the api's Mesh leaf for every name (nodeListenerCert) and refuses
	// handshakes until that leaf has loaded; it does not depend on the bus key.
	if obsIngestAddr != "" {
		obsIngestSrv = newNodeListenerServer(obsIngestAddr, srv.ObsIngestHandler(), leaf)
		if err := srv.WireObsIngest(obsIngestSrv, invStore.Registry()); err != nil {
			log.Fatalf("rasputin-api: node listener: %v", err)
		}
		nodeLn, lerr := net.Listen("tcp", obsIngestAddr)
		if lerr != nil {
			log.Fatalf("rasputin-api: node listener: %v", lerr)
		}
		logger.Info("rasputin-api: node listener up", "addr", nodeLn.Addr().String(),
			"serves", "api Mesh leaf", "client_auth", "registered node key")
		go func() {
			if err := obsIngestSrv.ServeTLS(nodeLn, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("rasputin-api: node listener: %v", err)
			}
		}()
	}

	httpSrv := &http.Server{
		Addr:              httpAddr,
		Handler:           httpHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Bind before saying so, and before telling systemd the api is ready: the
	// "listening" line and READY=1 are then facts a client can act on, not a
	// race with the bind.
	httpLn, err := net.Listen("tcp", httpAddr)
	if err != nil {
		log.Fatalf("rasputin-api: http: %v", err)
	}
	logger.Info("rasputin-api: http listening", "addr", httpLn.Addr().String())
	go func() {
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("rasputin-api: http: %v", err)
		}
	}()

	// systemd integration: declare startup complete, then keep the
	// watchdog fed for as long as the liveness probe (a trivial SQLite
	// query) keeps passing. See internal/sdnotify for the war story. The OS
	// outcome records are read first, so the seal-key job is in the ledger
	// before READY=1 (#833, #853), and the empty-store marker is armed on
	// existing store data after them (#765, F-765-01).
	//
	// The store's first-ready coordinator is armed in the same place, after
	// the read, so this boot's provision record is observed before it
	// decides (#1132): it submits the roll-forward, or the reference check
	// (#800) once per process on the first ready reading.
	readyAfterOutcomes(ctx, outcomes, func(ctx context.Context) {
		storeMarker.Arm(ctx, storeDataPresent(storeDataDir))
		storeMig.arm(ctx)
	}, sdnotify.Ready)
	sdnotify.StartWatchdog(ctx, func(pctx context.Context) error {
		_, err := authStore.CountUsers(pctx)
		return err
	})

	<-ctx.Done()
	log.Println("rasputin-api: shutting down")

	// Hard cap: exit within 20s no matter which teardown step wedges, so we never
	// sit at systemd's 90s SIGKILL default (the stop job seen on the n100 console).
	// runner.Wait() below was UNBOUNDED and could block shutdown indefinitely; the
	// deferred subsystem stops (obs/sched/ids/alerts/bus) are best-effort within
	// this window. See #8.
	go func() {
		time.Sleep(20 * time.Second)
		log.Println("rasputin-api: shutdown deadline (20s) exceeded; forcing exit")
		os.Exit(0)
	}()

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	_ = httpSrv.Shutdown(shutCtx)
	if httpsSrv != nil {
		_ = httpsSrv.Shutdown(shutCtx)
	}
	if obsIngestSrv != nil {
		_ = obsIngestSrv.Shutdown(shutCtx)
	}
	// Bound the job-runner drain — a stuck worker must not wedge shutdown (#8).
	runnerDone := make(chan struct{})
	go func() { runner.Wait(); close(runnerDone) }()
	select {
	case <-runnerDone:
	case <-time.After(5 * time.Second):
		log.Println("rasputin-api: job runner did not drain in 5s; proceeding to exit")
	}
}

// clockGateTimeout bounds how long ensureAPILeaf waits for the wall clock to
// NTP-synchronize before minting the HTTPS leaf. Kept under the api unit's
// ~90s Type=notify start timeout headroom — but it runs in the HTTPS
// goroutine, off the readiness path, so it never trips that timeout anyway.
const clockGateTimeout = 90 * time.Second

// ControlPlaneVersion is this api build's release version, stamped at link
// time by scripts/build-release.sh (-X main.ControlPlaneVersion=$VERSION).
// Every backup records it and a restore refuses an archive taken on any other
// version (geekdojo/geekdojo-brain#872). Empty unless stamped, on purpose: an
// unstamped build refuses to back up or restore rather than accepting every
// other build's archives under a shared placeholder.
var ControlPlaneVersion string

// clockSyncDir / clockSyncMarker locate systemd-timesyncd's synchronization
// signal. timesyncd touches the marker on its first successful sync; this is
// the same file time-sync.target / systemd-time-wait-sync key on. Package vars
// (not consts) so tests can point them at a temp dir.
var (
	clockSyncDir    = "/run/systemd/timesync"
	clockSyncMarker = "/run/systemd/timesync/synchronized"
)

// waitForTrustworthyClock blocks until systemd-timesyncd reports the wall clock
// has synchronized (via NTP), ctx is cancelled, or timeout elapses. It returns
// true only when synchronization was observed. On a host without
// systemd-timesyncd (every dev run / CI — no /run/systemd/timesync) it returns
// true immediately: the gate exists solely to stop a no-RTC appliance from
// minting its TLS leaf against a bogus pre-NTP clock (the "expired cert"
// failure). The deadline uses the monotonic clock, so an NTP step mid-wait
// does not distort it.
func waitForTrustworthyClock(ctx context.Context, timeout time.Duration) bool {
	timesyncd, synced, _ := readClockSync()
	if !timesyncd {
		return true // not a systemd-timesyncd system; nothing to wait for
	}
	if synced {
		return true // already synchronized
	}
	log.Printf("rasputin-api: waiting up to %s for the system clock to NTP-synchronize before minting the HTTPS leaf…", timeout)
	deadline := time.Now().Add(timeout)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
			if _, synced, _ := readClockSync(); synced {
				return true
			}
			if !time.Now().Before(deadline) {
				return false
			}
		}
	}
}

// ensureAPILeaf mints (or reuses — MintLeafToDisk is idempotent with
// SAN-drift and <60d re-mint logic) the api's own HTTPS server leaf under
// the controlplane CA. Lives at <dataDir>/tls/api/leaf.{pem,key}, parallel to the
// Headscale leaf at <dataDir>/mesh/headscale/certs/. clusterName is the
// cluster's <cid>.local (clusterHostname), "" on a dev box.
func ensureAPILeaf(cpCA *tlsca.CA, dataDir, clusterName string, lanIP net.IP) (tlsca.LeafPaths, error) {
	hostname, _ := os.Hostname()
	spec := fittedAPILeafSpec(cpCA, clusterName, hostname, lanIP)
	return cpCA.MintLeafToDisk(filepath.Join(dataDir, "tls", "api"), spec)
}

// apiLeafSpec builds the SAN set for the api's HTTPS leaf:
//
//	DNS: rasputin.local (a fixed name every api leaf carries, whatever
//	     the cluster is called), localhost (same-host curl/debug, and
//	     symmetric with the Headscale leaf), the machine hostname, and
//	     <hostname>.local when the hostname is a bare label: the mDNS name
//	     systemd-resolved advertises. The cluster's own <cid>.local is
//	     fittedAPILeafSpec's to add.
//	IP:  127.0.0.1 plus the discovered primary LAN IP, so operators who
//	     browse by address before mDNS resolves still get a clean lock.
//
// MintLeafToDisk's SAN-drift check re-mints automatically when any of
// these change (new hostname, node moved subnets).
func apiLeafSpec(hostname string, lanIP net.IP) tlsca.LeafSpec {
	dns := []string{"rasputin.local", "localhost"}
	seen := map[string]bool{"rasputin.local": true, "localhost": true}
	add := func(name string) {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" && !seen[name] {
			seen[name] = true
			dns = append(dns, name)
		}
	}
	host := strings.ToLower(strings.TrimSpace(hostname))
	add(host)
	if host != "" && !strings.Contains(host, ".") {
		add(host + ".local")
	}
	ips := []net.IP{net.IPv4(127, 0, 0, 1)}
	if lanIP != nil {
		ips = append(ips, lanIP)
	}
	return tlsca.LeafSpec{
		Usage:       tlsca.UsageServer,
		CommonName:  "rasputin.local",
		DNSNames:    dns,
		IPAddresses: ips,
	}
}

// fittedAPILeafSpec is apiLeafSpec plus the cluster's own name, keeping only
// the names ca may sign for (tlsca.CA.Fit).
//
// clusterName is <cid>.local from RASPUTIN_CLUSTER_ID (clusterHostname), ""
// on a dev box. It is added whatever the machine hostname is: whether the
// hostname always equals the cluster id is not proven (DHCP, a failed
// hostname unit, the script's "rasputin" fallbacks), and a device joining at
// https://<cid>.local needs that name on the leaf (geekdojo/geekdojo-brain#1039).
// The cluster CA permits it by construction. Where the hostname is the cid
// the name is already there, so such a cluster's leaf is not re-minted;
// a leaf minted earlier without it is re-minted by the SAN-drift check.
//
// On a cluster whose CA is limited to its own names Fit drops localhost, the
// bare hostname, a public LAN address and another cluster's rasputin.local;
// under an unconstrained CA nothing is dropped.
func fittedAPILeafSpec(ca *tlsca.CA, clusterName, hostname string, lanIP net.IP) tlsca.LeafSpec {
	spec := apiLeafSpec(hostname, lanIP)
	if name := strings.ToLower(strings.TrimSpace(clusterName)); name != "" && !slices.Contains(spec.DNSNames, name) {
		spec.DNSNames = append(spec.DNSNames, name)
	}
	return ca.Fit(spec)
}

// reconcileEntries is the fixed part of the api's schedule: the drift
// reconciles, whose job is to notice divergence nobody announced, and the
// leaf-rotation sweep.
//
// firewall.dns_forward is deliberately absent. It used to tick here every
// fwReconcileEvery, re-deriving the forward from the address on a timer. It is
// now submitted on the facts that change its inputs — the LAN address, the
// firewall agent registering, the mode, an edit to the forward — so a tick would
// only re-check what those already cover (#431). firewall.reconcile keeps its
// own entry and cadence; it compares observed state and never rewrites the
// forward.
// requiredLeafConsumers names the CA leaves this configuration holds and
// is therefore obliged to renew. ONE place that says it, because the Register
// calls themselves are scattered through main() next to whatever dependency
// each one needs, and a reader there cannot tell whether the set is complete.
//
// Both leaves are conditional on real facts, not on preference:
//
//   - api-https exists only when RASPUTIN_HTTPS_ADDR is set. A dev run without
//     it serves plain HTTP and mints no leaf.
//   - headscale exists only for the self-hosted Docker backend. The mock has no
//     container, and an external Headscale brings its own certificate — neither
//     is ours to renew.
//   - the four store-CA leaves (the store's server leaf, the api's client
//     leaf, the store provisioner's leaf, #805, and the api's key leaf,
//     #1084) exist only when
//     RASPUTIN_SECRETSTORE_BACKEND is openbao. They are registered with the
//     store CA's own sweeper, so the caller checks the union of both
//     sweepers' names.
func requiredLeafConsumers(httpsEnabled, selfHostedMesh, storeSelected, doorsOn bool) []string {
	var want []string
	if httpsEnabled {
		want = append(want, "api-https")
	}
	// The door leaves are registered only inside the HTTPS block, so they are
	// required only when HTTPS and doors are both on (F-983-07).
	if httpsEnabled && doorsOn {
		want = append(want, signInHomeLeafName, signInAppLeafName)
	}
	if selfHostedMesh {
		want = append(want, mesh.HeadscaleLeafName)
	}
	if storeSelected {
		want = append(want, storeServerLeafName, storeClientLeafName, storeProvisionerLeafName, storeAppKeysLeafName)
	}
	return want
}

// verifyLeafConsumers reports any leaf this configuration holds that nothing
// will renew.
//
// This exists because every leafSweeper.Register call lives inline in main(),
// where deleting one is invisible: it compiles, the whole suite still passes,
// and that certificate simply stops being renewed until it expires months
// later — which is the exact failure the single renewal driver was built to
// prevent. A check on a FACT (what is registered) turns that into a refusal to
// start, naming the leaf.
//
// Extra registrations are not an error. A consumer that registers itself
// without being listed here is renewed correctly; it is only the missing ones
// that lapse.
func verifyLeafConsumers(registered, required []string) error {
	have := make(map[string]bool, len(registered))
	for _, n := range registered {
		have[n] = true
	}
	var missing []string
	for _, n := range required {
		if !have[n] {
			missing = append(missing, n)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("leaf sweep: nothing will renew %s — this configuration holds "+
		"those leaves and they would expire in service (registered: %s)",
		strings.Join(missing, ", "), strings.Join(registered, ", "))
}

func reconcileEntries(fwReconcileEvery, appsReconcileEvery, meshReconcileEvery, leafSweepEvery time.Duration) []scheduler.Entry {
	return []scheduler.Entry{
		{Kind: "firewall.reconcile", Interval: fwReconcileEvery, InitialDelay: 30 * time.Second},
		{Kind: "apps.reconcile", Interval: appsReconcileEvery, InitialDelay: 60 * time.Second},
		{Kind: "mesh.reconcile", Interval: meshReconcileEvery, InitialDelay: 90 * time.Second},
		// trust.converge keeps the cadence trust re-delivery had inside
		// mesh.reconcile; it re-reads every node's reported fingerprint, so
		// the tick only bounds how long a drift goes unnoticed.
		{Kind: nodetrust.ConvergeKind, Interval: meshReconcileEvery, InitialDelay: 90 * time.Second},
		// roster.converge's refresh re-sends the current cluster roster to
		// every eligible compute, whatever each reports: it SETS the state,
		// which ARCH-FACTS allows (Bryce, 2026-12-30), and repairs a lost
		// event, a freed disk or a hand edit within one tick. Event passes
		// are submitted by the roster's own inventory trigger.
		{Kind: roster.ConvergeKind, Spec: roster.RefreshSpec(), Interval: meshReconcileEvery, InitialDelay: 90 * time.Second},
		// ONE entry for leaf renewal, whatever holds the leaf. apps.leaf_rotate
		// is still a workflow — the sweep submits it, and the PATCH handler
		// still drives one app's leaf directly — but it no longer has a tick of
		// its own, because two ticks renewing certificates is two places to
		// look when one lapses.
		{Kind: tlsca.LeafSweepKind, Interval: leafSweepEvery, InitialDelay: 2 * time.Minute},
	}
}

// backupRunEntry is the scheduler entry for backup.run (§4.1): weekly by
// default, overridable per installation.
//
// The Interval here is a CHECK interval, not the cadence — the cadence lives in
// the settings table and the Due gate reads it on every tick, so an operator
// changing it does not have to restart the api. Hourly is well below the
// one-hour floor an override may set (storage.MinBackupCadence), so no cadence
// can outrun the check.
//
// The spec names its reason explicitly. The scheduler substitutes {} for an
// empty spec, and storage.ParseRunSpec reads anything that is not "scheduled"
// as manual — so an entry without one recorded every scheduled run as a press
// of Back up now, and the run list could not tell the two apart.
func backupRunEntry(checkEvery time.Duration, due func(context.Context) (bool, string)) scheduler.Entry {
	return scheduler.Entry{
		Kind:         storage.RunJobKind,
		Spec:         json.RawMessage(`{"reason":"` + storage.ReasonScheduled + `"}`),
		Interval:     checkEvery,
		InitialDelay: 3 * time.Minute,
		Due:          due,
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// hardwareAddrForIP returns the MAC of the interface holding ip, best-effort
// ("" if not found). Used to recommend a DHCP reservation for the control plane
// (AA-11) so its address survives reboots.
func hardwareAddrForIP(ip net.IP) string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var aip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				aip = v.IP
			case *net.IPAddr:
				aip = v.IP
			}
			if aip != nil && aip.Equal(ip) {
				return iface.HardwareAddr.String()
			}
		}
	}
	return ""
}

// clusterHostname returns the cluster's mDNS name — "<cluster-id>.local" — or
// "" when this process is not running on a provisioned node.
//
// RASPUTIN_CLUSTER_ID is written into node.env by firstboot and by nothing
// else, so its PRESENCE is the signal "I am a provisioned appliance". That is
// what lets the appliance defaults below derive a name while dev keeps its
// localhost defaults untouched — the alternative, deriving unconditionally,
// would rename every developer's origin and break the local passkey flow.
//
// Per ADR-0003 the id defaults to "rasputin", so a node that predates
// per-cluster naming — or any node whose operator never chose a name —
// derives exactly the values the OS image used to hardcode. That is the
// mechanism by which per-cluster naming ships with no migration.
func clusterHostname() string {
	id := strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID"))
	if id == "" {
		return ""
	}
	return id + ".local"
}

// applianceOr returns the appliance value derived from the cluster name, or
// devDefault when there is no cluster id (i.e. a dev box). Callers still let an
// explicit env var win — this only supplies the default.
func applianceOr(appliance func(host string) string, devDefault string) string {
	if h := clusterHostname(); h != "" {
		return appliance(h)
	}
	return devDefault
}

// busPreseedPath is where the controlplane reads its provisioning matched-set
// token preseed (hashes + node bindings). firstboot copies it here from the
// seed FAT. Overridable for tests / non-default layouts.
func busPreseedPath(dataDir string) string {
	return envOr("RASPUTIN_BUS_PRESEED", filepath.Join(dataDir, "bus", "preseed.json"))
}

// loadBusTokenState takes the revocation tombstone file into use (busauth
// tombstones.go), then preloads the matched-set preseed. Tombstones come first:
// they re-apply every revocation this controlplane has made to a database that
// lost or never saw it (a lost database, a restore), and the preload skips
// tombstoned hashes. If the tombstone file cannot be read, the preseed is NOT
// loaded: it may re-admit a token the unreadable file revoked. Nodes it would
// have loaded stay refused until the file is fixed — fail closed. It returns
// how many preseed tokens it loaded.
func loadBusTokenState(ctx context.Context, store *busauth.Store, dataDir string) int {
	added, reapplied, err := store.UseTombstoneFile(ctx, busTombstonePath(dataDir))
	if err != nil {
		log.Printf("rasputin-api: ⚠️  bus token tombstones: %v — NOT loading the preseed this start, and revocations this run are recorded in the database only; fix or move the file aside (after checking it) and restart", err)
		return 0
	}
	if added > 0 || reapplied > 0 {
		log.Printf("rasputin-api: bus token tombstones: %d added to the file from the database, %d revocation(s) re-applied to the database", added, reapplied)
	}
	n, err := loadBusPreseed(ctx, store, busPreseedPath(dataDir))
	if err != nil {
		log.Printf("rasputin-api: bus token preseed: %v (continuing)", err)
		return 0
	}
	if n > 0 {
		log.Printf("rasputin-api: preloaded %d bus token(s) from provisioning seed", n)
	}
	return n
}

// busTombstonePath is the revocation tombstone file: in the bus directory,
// beside the default preseed.json and bus.key, which is the directory the
// identity archive takes it from (storage.IdentitySources.BusDir) and a
// restore merges it back into.
func busTombstonePath(dataDir string) string {
	return filepath.Join(dataDir, "bus", busauth.TombstoneFileName)
}

// loadBusPreseed reads a JSON array of {hash,nodeId,label} and preloads it into
// the token store. A missing file is normal (not every install is a pre-paired
// matched set) and returns (0, nil). Idempotent via Store.PreloadHashes.
func loadBusPreseed(ctx context.Context, store *busauth.Store, path string) (int, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	toks, err := busauth.ParsePreseed(data)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	return store.PreloadHashes(ctx, toks)
}

// logUnboundBusTokens reports live legacy unbound join tokens at startup. Every
// token is bound to one node (geekdojo-brain#423) and the store refuses an
// unbound one at the bus, so a node still seeded with one cannot join; this
// line is how that node is diagnosed. Such a token appears in GET
// /api/bus/tokens with no nodeId and is revoked with DELETE
// /api/bus/tokens/{id}; the node is re-provisioned with a bound token.
func logUnboundBusTokens(ctx context.Context, store *busauth.Store) {
	n, err := store.CountActiveUnbound(ctx)
	if err != nil {
		log.Printf("rasputin-api: counting unbound bus tokens: %v", err)
		return
	}
	if n > 0 {
		log.Printf("rasputin-api: WARNING %d live UNBOUND bus join token(s) — the bus refuses them, so a node seeded with one cannot join; list them with GET /api/bus/tokens (no nodeId), revoke them, and re-provision those nodes with a token bound to their node id", n)
	}
}

// logRolelessBusTokens reports live bound join tokens whose row names no node
// role at startup. Every token is bound to a role (busauth role.go); the store
// fills the role wherever the row says what it is, and refuses the rest at the
// bus, so a node still seeded with one cannot join. Such a token appears in GET
// /api/bus/tokens with no role; the operator revokes it and mints a
// replacement with the node's role.
func logRolelessBusTokens(ctx context.Context, store *busauth.Store) {
	n, err := store.CountActiveRoleless(ctx)
	if err != nil {
		log.Printf("rasputin-api: counting role-less bus tokens: %v", err)
		return
	}
	if n > 0 {
		log.Printf("rasputin-api: WARNING %d live bus join token(s) name no node role — the bus refuses them, so a node seeded with one cannot join; list them with GET /api/bus/tokens (no role), revoke them, and mint replacements with the node's role", n)
	}
}

// ensureSelfAgentToken makes sure the controlplane's own agent has a live join
// token bound to selfNodeID at path (busauth.Store.EnsureAgentToken), and says
// what it did. A dev api with no self node id has no co-located agent to mint
// for and skips it.
//
// A failure is logged, not fatal: a controlplane that will not start cannot be
// used to fix anything (#89). Its own agent then stays off the bus — refused
// for want of a token, and reported offline in the UI — until a restart
// succeeds; every other node is unaffected.
//
// Every outcome is one structured record through the injected logger, at a
// level: INFO for a dev skip, a mint or a live token; WARN for a mint that
// also hit an error; ERROR when the agent cannot join until a restart
// succeeds. The token itself is never logged.
func ensureSelfAgentToken(ctx context.Context, logger *slog.Logger, store *busauth.Store, path, selfNodeID string) {
	if selfNodeID == "" {
		logger.Info("rasputin-api: no RASPUTIN_SELF_NODE_ID, not minting a bus token for a co-located agent (dev)",
			"fix", "a local agent needs its token in a 0600 file named by RASPUTIN_CP_JOIN_TOKEN_FILE, or RASPUTIN_BUS_AUTH=off on this api")
		return
	}
	reason, err := store.EnsureAgentToken(ctx, path, selfNodeID)
	switch {
	case err != nil && reason != "":
		logger.Warn("rasputin-api: minted a bus token for this controlplane's agent, with an error",
			"node_id", selfNodeID, "path", path, "reason", reason, "err", err.Error())
	case err != nil:
		logger.Error("rasputin-api: no bus token for this controlplane's agent; it cannot join the bus until the api starts successfully",
			"node_id", selfNodeID, "path", path, "err", err.Error())
	case reason != "":
		logger.Info("rasputin-api: minted a bus token for this controlplane's agent",
			"node_id", selfNodeID, "path", path, "reason", reason)
	default:
		logger.Info("rasputin-api: bus token for this controlplane's agent is live",
			"node_id", selfNodeID, "path", path)
	}
}

// randomSecret returns a 32-byte hex secret for the bus AuthUser. Generated
// per boot; only ever used by the api's own in-process connection, so it never
// needs to persist.
func randomSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := cryptorand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// logCollectorWiring decides, through collectorsWired, whether the per-node
// collectors are wired, and says so at INFO when they are not: with the node
// listener on, that is a configuration an operator can fix, and the entry
// names the fix; with it off on purpose there is nothing to fix.
func logCollectorWiring(logger *slog.Logger, obsIngestAddr, httpsAddr string) bool {
	wired, reason := collectorsWired(obsIngestAddr, httpsAddr)
	switch {
	case wired:
	case obsIngestAddr != "":
		logger.Info("rasputin-api: obs collectors not wired", "reason", reason,
			"obs_ingest_addr", obsIngestAddr, "fix", "set RASPUTIN_HTTPS_ADDR")
	default:
		logger.Info("rasputin-api: obs collectors not wired", "reason", reason)
	}
	return wired
}

// newNodeListenerServer is the node listener's server: TLS 1.3, any client
// certificate required (admission is a check on the peer's key, wired by
// WireObsIngest), and the api's Mesh leaf served for every name
// (nodeListenerCert). leaf is nil when HTTPS is off.
func newNodeListenerServer(addr string, handler http.Handler, leaf *apiLeaf) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{
			// Every client here is a Go TLS stack or Grafana Alloy, which is
			// one; the bus already requires 1.3 of all of them.
			MinVersion: tls.VersionTLS13,
			// Nothing is verified by the stack: admission is a check on the
			// peer's KEY, made in VerifyConnection against the in-memory
			// registry. RequireAndVerifyClientCert would instead demand a
			// controlplane-CA chain, which a node's own self-signed certificate does
			// not have and is not supposed to have.
			ClientAuth:     tls.RequireAnyClientCert,
			GetCertificate: nodeListenerCert(leaf),
		},
	}
}

// nodeListenerBaseURL is the base URL nodes reach the api's node listener
// at, and the TLS server name they verify it under, derived once at start
// (obs.DeriveIngressEndpoint) for the backup transfer router and the
// collectors. Both are "" when the listener is not wired (collectorsWired), with
// exactly one WARN record, because then no node has a backup transfer route
// and no collector is deployed. A wired listener whose address yields no URL
// is an error: "" there would silently refuse every node's backups and deploy
// no collector, so main exits instead.
func nodeListenerBaseURL(logger *slog.Logger, publicBaseURL, obsIngestAddr, httpsAddr string) (base, serverName string, err error) {
	if wired, _ := collectorsWired(obsIngestAddr, httpsAddr); !wired {
		logger.Warn("no node listener; backup transfer and per-node collectors are unavailable",
			"obs_ingest_addr", obsIngestAddr, "https_addr", httpsAddr)
		return "", "", nil
	}
	base, serverName, err = obs.DeriveIngressEndpoint(publicBaseURL, obsIngestAddr)
	if err != nil {
		return "", "", fmt.Errorf("the node listener at %q has no usable URL: %w", obsIngestAddr, err)
	}
	return base, serverName, nil
}

// collectorsWired reports whether the per-node collector workflows and their
// schedule entry are registered, and when they are not, why. Both settings
// are needed: obsIngestAddr is the node listener a collector writes to, and
// httpsAddr is what gives the api the Mesh leaf that listener serves. With
// HTTPS off there is no leaf, so a collector could verify nothing and every
// handshake would be refused (geekdojo/geekdojo-brain#672).
func collectorsWired(obsIngestAddr, httpsAddr string) (bool, string) {
	switch {
	case obsIngestAddr == "" && httpsAddr == "":
		return false, "RASPUTIN_OBS_INGEST_ADDR is empty, so the node listener is off, and RASPUTIN_HTTPS_ADDR is unset, so there is no Mesh leaf"
	case obsIngestAddr == "":
		return false, "RASPUTIN_OBS_INGEST_ADDR is empty, so the node listener is off and there is nowhere for a collector to write"
	case httpsAddr == "":
		return false, "HTTPS is off (RASPUTIN_HTTPS_ADDR is unset), so the node listener has no Mesh leaf for a collector to verify"
	}
	return true, ""
}

// secureCookies reads RASPUTIN_SECURE_COOKIES, which is retired
// (geekdojo/geekdojo-brain#989; security-resolvers rows R01 and R75): every
// console cookie is now a __Host- cookie, so it is always Secure and no
// setting can change that. The variable is read only so a value left in an
// environment file is reported rather than silently ignored.
//
// ignored is the trimmed value, with the case the operator typed, when one
// is set, and "" when the variable is absent or blank; reason says why it
// was not honoured. main writes one WARN for a non-empty ignored
// (warnSecureCookiesNotHonoured). No value turns anything off.
func secureCookies() (ignored string, reason string) {
	raw, _ := os.LookupEnv("RASPUTIN_SECURE_COOKIES")
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", ""
	}
	return value, reasonRetired
}

// reasonRetired is why secureCookies honours no RASPUTIN_SECURE_COOKIES value.
const reasonRetired = "the setting is retired: console cookies are always __Host- and Secure"

// warnSecureCookiesNotHonoured writes the one WARN entry a set
// RASPUTIN_SECURE_COOKIES earns. Nothing is written when ignored is empty.
// The value is an operator flag, not a secret.
func warnSecureCookiesNotHonoured(logger *slog.Logger, ignored, reason string) {
	if ignored == "" {
		return
	}
	logger.Warn("rasputin-api: RASPUTIN_SECURE_COOKIES is retired; console cookies are always __Host- and Secure",
		"value", ignored, "reason", reason, "fix", "remove RASPUTIN_SECURE_COOKIES from the environment; it changes nothing")
}

// envBoolPtr returns nil when the env var is unset (so the config's own
// default applies) and a non-nil bool when explicitly set. "1"/"true"/"yes"
// → true; anything else → false. The pointer return shape is what the obs
// config uses for tri-state ("not set" vs "explicitly false" vs "true").
func envBoolPtr(key string) *bool {
	v, ok := os.LookupEnv(key)
	if !ok {
		return nil
	}
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		t := true
		return &t
	default:
		f := false
		return &f
	}
}

// updateTrustEnv named the OS-update verifier's mode. The only mode left is
// the required one, so the variable no longer selects anything — it is read
// solely to tell an operator whose start-up scripts still set it that it has
// stopped doing what it used to.
const updateTrustEnv = "RASPUTIN_UPDATE_TRUST"

// wireBundleVerifier builds the OS-update signature verifier on publisherRoot.
//
// There is exactly one posture now: publisherRoot must load, and if it does
// not the verifier is UNAVAILABLE and every artifact is refused.
//
// ⚠️ THERE USED TO BE A SECOND, and before that the missing file selected it by
// itself — the same class of bug as the 2026-09-01 storage incident and the
// mock-mesh fallback #220 removed: an absent prerequisite silently became a
// confident answer. Here the answer was "this OS update bundle is fine to
// install", produced without checking a single signature, on the artifact that
// decides what code a node boots. Making it opt-in by name kept the answer
// available to anyone who typed the name. It is now unreachable: the verifier
// delegates to artifactsig, which has no permissive mode to select. A dev box
// gets a real PKI from scripts/pki-init.sh, whose release leaf carries the
// same purpose OID the release pipeline's does.
//
// NOT log.Fatalf, for the reason #89 settled: an appliance that will not start
// is unreachable and unfixable. The api boots, /healthz answers, every other
// page works; only bundle upload and staging refuse, naming the missing file.
func wireBundleVerifier(logger *slog.Logger, publisherRoot string) *updater.Verifier {
	if mode := strings.ToLower(strings.TrimSpace(os.Getenv(updateTrustEnv))); mode != "" && mode != "require" {
		logger.Warn("setting ignored: OS update artifacts are always verified and no mode skips the check",
			"var", updateTrustEnv, "value", mode, "root", publisherRoot,
			"fix", "remove "+updateTrustEnv+"; on a dev box with no PKI run scripts/pki-init.sh")
	}
	v := updater.NewVerifier(publisherRoot)
	if !v.Available() {
		// No unverified mode is substituted: an update artifact nobody checked
		// decides what code a node boots. The api starts anyway so this control
		// plane stays reachable and fixable; bundle upload and staging refuse
		// until the root is in place.
		logger.Error("OS update verification unavailable", "root", publisherRoot, "err", v.UnavailableReason())
	}
	return v
}

// wireMesh selects, builds, and bootstraps the mesh backend, returning the
// client, the supervisor, and the effective login-server URL agents should
// dial. The choice (RASPUTIN_MESH_BACKEND, default "auto"):
//
//	auto      — external Headscale creds set → real client against them
//	            (noop supervisor); else Docker present → self-hosted (the
//	            supervisor brings up Headscale and mints its own admin key,
//	            real client against it); else → file-backed mock (CI/dev).
//	mock      — force the file-backed mock + noop supervisor.
//	headscale — force real; requires external creds OR Docker (errors if
//	            neither is available, rather than silently mocking).
//
// "Self-hosted" is the production path and needs no operator input: the
// supervisor owns the container so it can mint the very API key the client
// needs (see DockerSupervisor.MintSessionAPIKey). This is why mesh can't be
// provisioned via a seed env var — the Headscale instance doesn't exist
// until first boot — and why autodetect-on-Docker is the right default.
//
// wireMesh is non-blocking: the self-hosted path returns a placeholder client
// plus a `bootstrap` closure that the mesh.Service runs in the BACKGROUND
// (container up → key mint → real client). The api must boot and serve
// /healthz regardless of whether Headscale can start — a control plane gated
// on a container coming up is fragile.
type meshWiring struct {
	client mesh.Client
	sup    mesh.Supervisor
	login  string
	// operatorCA is the operator's own root for an external Headscale
	// (RASPUTIN_HEADSCALE_CA_FILE), read on the external path only; nil on
	// every other. nodeTrustBundle appends it to the controlplane CA.
	operatorCA []byte
	bootstrap  func(context.Context) (mesh.Client, error) // nil for eager (mock/external) modes
	// docker is the self-hosted supervisor, set on that path only: the
	// coordinator data's pre-update copy stops and starts it
	// (geekdojo/geekdojo-brain#1037).
	docker *mesh.DockerSupervisor
	// nodeLogin and selfLogin are where nodes and the control plane enrol
	// (mesh.Config.NodeLoginServer and SelfLoginServer), and relayUpstream
	// and relayTLS are Headscale on loopback for the api's :443 relay
	// (geekdojo/geekdojo-brain#1039). Set on the self-hosted path only; ""
	// and nil on every other, which mounts no relay.
	nodeLogin, selfLogin string
	relayUpstream        string
	relayTLS             *tls.Config
}

func wireMesh(stateDir string, cpCA *tlsca.CA, defaultLogin string, md meshDockerDeps) (meshWiring, error) {
	backend := strings.ToLower(envOr("RASPUTIN_MESH_BACKEND", "auto"))
	extURL := os.Getenv("RASPUTIN_HEADSCALE_URL")
	extKey := os.Getenv("RASPUTIN_HEADSCALE_API_KEY")
	hasExternal := extURL != "" && extKey != ""
	dockerWanted := dockerAvailable() ||
		strings.ToLower(envOr("RASPUTIN_HEADSCALE_SUPERVISOR", "")) == "docker"

	switch backend {
	case "mock":
		return wireMockMesh(stateDir, defaultLogin)
	case "auto", "":
		if hasExternal {
			return wireExternalMesh(stateDir, cpCA, defaultLogin, extURL, extKey, md)
		}
		if dockerWanted {
			return wireSelfHostedMesh(stateDir, cpCA, defaultLogin, md)
		}
		// ⚠️ THIS USED TO FALL THROUGH TO THE MOCK, and that is the same
		// class of bug as the 2026-09-01 storage incident: a missing
		// prerequisite silently became a confident, fabricated answer. The
		// mock mesh mints keys and the enroll saga invents a 100.64.0.x
		// tailnet address per node, which /api/mesh/devices then serves as
		// though the node were really on the tailnet.
		//
		// `auto` means "detect a real backend", so when there is no real
		// backend to detect the honest result is none. The api still boots
		// and serves everything else; mesh verbs fail with this reason.
		// Dev and CI ask for the mock by name.
		return wireUnavailableMesh(defaultLogin,
			"no external Headscale is configured (RASPUTIN_HEADSCALE_URL + "+
				"RASPUTIN_HEADSCALE_API_KEY) and the docker CLI needed for the "+
				"self-hosted one is not on PATH")
	case "headscale":
		if hasExternal {
			return wireExternalMesh(stateDir, cpCA, defaultLogin, extURL, extKey, md)
		}
		if dockerWanted {
			return wireSelfHostedMesh(stateDir, cpCA, defaultLogin, md)
		}
		return meshWiring{}, errors.New("RASPUTIN_MESH_BACKEND=headscale requires either RASPUTIN_HEADSCALE_URL+RASPUTIN_HEADSCALE_API_KEY (external) or the docker CLI on PATH (self-hosted)")
	default:
		return meshWiring{}, errors.New("unknown RASPUTIN_MESH_BACKEND: " + backend)
	}
}

// wireUnavailableMesh is what `auto` returns when it finds no real backend. The
// api boots normally; every mesh verb refuses with reason. See
// mesh.UnavailableClient for why this is not a fallback to the mock.
func wireUnavailableMesh(defaultLogin, reason string) (meshWiring, error) {
	log.Printf("rasputin-api: ⚠️  mesh backend UNAVAILABLE: %s. No mock was substituted — a mock "+
		"mesh reports nodes as enrolled with invented tailnet addresses. The api is starting "+
		"anyway; mesh enroll/list will fail with this reason until a real backend is configured, "+
		"or set RASPUTIN_MESH_BACKEND=mock explicitly if this is a dev box.", reason)
	return meshWiring{
		client: mesh.NewUnavailableClient(reason),
		sup:    mesh.NewNoopSupervisor(),
		login:  defaultLogin,
	}, nil
}

// wireMockMesh is the dev/CI fixture: file-backed client, no supervisor. Only
// ever reached by an explicit RASPUTIN_MESH_BACKEND=mock — never autodetected.
func wireMockMesh(stateDir, defaultLogin string) (meshWiring, error) {
	log.Printf("rasputin-api: mesh backend = mock (file-backed at %s) — EXPLICITLY REQUESTED; "+
		"enrollments and tailnet addresses reported from here are simulated", stateDir)
	c, err := mesh.NewMockClient(stateDir)
	if err != nil {
		return meshWiring{}, err
	}
	return meshWiring{client: c, sup: mesh.NewNoopSupervisor(), login: defaultLogin}, nil
}

// wireExternalMesh talks to a Headscale the operator runs themselves. We
// trust the system pool unless RASPUTIN_HEADSCALE_CA_FILE points at a PEM
// bundle (e.g. their internal CA) — in which case nodes need that CA too, so
// its certificates (tlsca.CertificatesOnly) are APPENDED to the controlplane
// CA in the node trust bundle (nodeTrustBundle; geekdojo/geekdojo-brain#506).
// The controlplane CA goes to every node whoever runs Headscale: it also signs
// the api's own HTTPS leaf and the app leaves. The container lifecycle is
// theirs (noop supervisor) unless they explicitly asked us to drive it. Eager:
// the client is constructed up front (the default user's bring-up still runs
// in the background Start).
func wireExternalMesh(stateDir string, cpCA *tlsca.CA, defaultLogin, url, key string, md meshDockerDeps) (meshWiring, error) {
	cfg := mesh.RealClientConfig{BaseURL: url, APIKey: key}
	var operatorCA []byte
	if caFile := os.Getenv("RASPUTIN_HEADSCALE_CA_FILE"); caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return meshWiring{}, errors.New("read RASPUTIN_HEADSCALE_CA_FILE: " + err.Error())
		}
		// Parsed into its certificates before anything uses it: the nodes are
		// shipped CERTIFICATE blocks only, and a key or a broken block fails
		// the start, naming the file and the block (F-741-18). The error names
		// the block's type and position, never its content.
		certs, err := tlsca.CertificatesOnly(pem)
		if err != nil {
			return meshWiring{}, fmt.Errorf("RASPUTIN_HEADSCALE_CA_FILE=%s: %w", caFile, err)
		}
		// One helper for both backends. Read once: the certificates the api
		// trusts and the CA the nodes are shipped are the same ones, and a
		// file that cannot be read fails the start rather than quietly
		// shipping nodes a CA the api itself does not trust.
		tlsCfg, cerr := proto.CATLSConfig(certs, "RASPUTIN_HEADSCALE_CA_FILE="+caFile)
		if cerr != nil {
			return meshWiring{}, cerr
		}
		cfg.TLSConfig = tlsCfg
		operatorCA = certs
	}
	c, err := mesh.NewRealClient(cfg)
	if err != nil {
		return meshWiring{}, err
	}
	var sup mesh.Supervisor = mesh.NewNoopSupervisor()
	if strings.ToLower(envOr("RASPUTIN_HEADSCALE_SUPERVISOR", "noop")) == "docker" {
		// An external Headscale is the operator's to sign people in to.
		md.signIn = nil
		ds, derr := newDockerSupervisor(stateDir, cpCA, md)
		if derr != nil {
			return meshWiring{}, derr
		}
		sup = ds
	}
	bundle := "mesh-ca"
	if len(operatorCA) > 0 {
		bundle = "mesh-ca+operator-ca"
	}
	// %q on the url: it is this process's own RASPUTIN_HEADSCALE_URL, but
	// quoting it means not even a hand-edited node.env could forge a second
	// log line. bundle is one of two literals.
	log.Printf("rasputin-api: mesh backend = headscale (external, url=%q, node trust bundle=%s)", url, bundle)
	return meshWiring{client: c, sup: sup, login: url, operatorCA: operatorCA}, nil
}

// wireSelfHostedMesh is the production path. It builds the supervisor cheaply
// (no container work) and returns a placeholder client plus a bootstrap
// closure that mesh.Service runs in the background: bring the container up,
// mint this process's in-memory admin key, and point a real client at the local HTTPS
// endpoint trusting the per-installation controlplane CA. Nothing here blocks
// api boot.
func wireSelfHostedMesh(stateDir string, cpCA *tlsca.CA, defaultLogin string, md meshDockerDeps) (meshWiring, error) {
	sup, err := newDockerSupervisor(stateDir, cpCA, md)
	if err != nil {
		return meshWiring{}, err
	}
	// The same helper the external path uses; here the root that signs the
	// Headscale leaf is this installation's controlplane CA (#506).
	tlsCfg, err := proto.CATLSConfig(cpCA.CertPEM, "the controlplane CA")
	if err != nil {
		return meshWiring{}, err
	}
	url := sup.ServerURL() // resolved at construction; no container needed
	bootstrap := func(ctx context.Context) (mesh.Client, error) {
		if err := sup.Start(ctx); err != nil {
			return nil, fmt.Errorf("start headscale container: %w", err)
		}
		// A fresh admin key per api start, held only in memory; minting it
		// expires the one the previous process held. A 401 re-mints.
		key, err := sup.MintSessionAPIKey(ctx)
		if err != nil {
			return nil, fmt.Errorf("bootstrap headscale api key: %w", err)
		}
		return mesh.NewRealClient(selfHostedAdminClientConfig(sup, key, sup.MintSessionAPIKey, tlsCfg))
	}
	log.Printf("rasputin-api: mesh backend = headscale (self-hosted, url=%s, tls=mesh-ca; bringing up in background)", url)
	return meshWiring{
		client:        mesh.NewNotReadyClient("headscale"),
		sup:           sup,
		login:         url,
		bootstrap:     bootstrap,
		docker:        sup,
		nodeLogin:     sup.NodeURL(),
		selfLogin:     sup.LoopbackURL(),
		relayUpstream: sup.LoopbackURL(),
		relayTLS:      tlsCfg,
	}, nil
}

// newDockerSupervisor builds a DockerSupervisor from env overrides + the Mesh
// CA (which switches it into HTTPS mode with a per-installation leaf), with
// md's data gate and logger, which it refuses nil.
func newDockerSupervisor(stateDir string, cpCA *tlsca.CA, md meshDockerDeps) (*mesh.DockerSupervisor, error) {
	cfg := mesh.DockerSupervisorConfig{
		StateDir:   headscaleStateDir(stateDir),
		DataGate:   md.gate,
		Log:        md.log,
		Image:      os.Getenv("RASPUTIN_HEADSCALE_IMAGE"),
		ListenAddr: os.Getenv("RASPUTIN_HEADSCALE_LISTEN_ADDR"),
		// The URL agents dial for `tailscale up --login-server`, and the host
		// the Headscale leaf is minted for. Derived from the cluster name on a
		// provisioned node; "" in dev, where the supervisor falls back to
		// resolveServerHost(ListenAddr) exactly as before.
		//
		// NOTE this is the ONLY place RASPUTIN_HEADSCALE_URL gets a default.
		// Its other read (wireMesh) uses the variable's presence to select an
		// EXTERNAL Headscale, so defaulting it there would make every
		// self-hosted appliance believe it had external creds.
		// Port-less on an appliance (geekdojo/geekdojo-brain#1039, C30):
		// people add a device at the console's address, which the api's :443
		// relays to Headscale; nodes keep Headscale's own listener (NodeURL).
		ServerURL:     envOr("RASPUTIN_HEADSCALE_URL", applianceOr(func(h string) string { return "https://" + h }, "")),
		ContainerName: os.Getenv("RASPUTIN_HEADSCALE_CONTAINER"),
		// Bare cluster id → the MagicDNS base domain "<cluster-id>.internal".
		ClusterID: strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID")),
		MeshCA:    cpCA,
		// Sign-in at the home door (geekdojo/geekdojo-brain#1035), nil
		// outside keycloak or with no accepted cluster id.
		SignIn: md.signIn,
	}
	log.Printf("rasputin-api: mesh supervisor = docker (state=%s, tls=%v)",
		cfg.StateDir, cfg.MeshCA != nil)
	return mesh.NewDockerSupervisor(cfg)
}

// dockerBinAvailable reports whether the named docker CLI is on PATH.
// Split out from dockerAvailable so obs can preflight against its OWN
// configured binary: dockerAvailable keys off RASPUTIN_HEADSCALE_DOCKER_BIN,
// and an obs preflight that consulted a mesh-namespaced variable would be
// quietly wrong for anyone who set only one of them.
func dockerBinAvailable(bin string) bool {
	if bin == "" {
		bin = "docker"
	}
	_, err := exec.LookPath(bin)
	return err == nil
}

// dockerAvailable reports whether a docker CLI is on PATH — mirrors the
// agent's autodetect for its docker/rauc/uci/tailscale backends.
func dockerAvailable() bool {
	return dockerBinAvailable(envOr("RASPUTIN_HEADSCALE_DOCKER_BIN", "docker"))
}

// obsDockerBin is the container runtime obs shells out to. Its own env var,
// defaulted to "docker".
func obsDockerBin() string { return envOr("RASPUTIN_OBS_DOCKER_BIN", "docker") }

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// mustWireObs constructs the Tier 2 observability stack — supervisor +
// VictoriaMetrics fan-out sink + read-only status surface. The supervisor is
// built UNCONDITIONALLY; whether the stack actually runs is the operator's
// stored `obs.enabled` setting, read through the `enabled` closure.
//
// That unconditional construction is the whole point of Slice 1.6. Before
// it, an unset RASPUTIN_OBS_ENABLED returned a nil supervisor — so there was
// no object to Start() later and the only way to turn observability on was
// to restart the process with a different environment. On an appliance
// (read-only rootfs, no shell, no SSH server) that is not a thing an
// operator can do, which meant a complete Tier 2 stack shipped unreachable.
// Constructing always costs a struct; it buys a UI toggle.
//
// Building the supervisor does no I/O beyond an mkdir — no Docker contact,
// no containers — so this is cheap even when the operator never opts in.
//
// Why "must" — the failure modes here (mkdir, supervisor construction) are
// configuration / system issues the operator needs to fix before the api can
// usefully run with obs on. We don't paper over them by silently disabling
// obs; that would mask the real problem. Note the *start* failure path is
// deliberately not fatal: a stack that won't come up must not take the api
// down with it.
//
// Env vars (all now *defaults* — the operator's stored choice wins; see
// seedObsEnabled):
//
//	RASPUTIN_OBS_ENABLED       — seeds obs.enabled on first boot only.
//	RASPUTIN_OBS_DOCKER_BIN    — container runtime binary. Default "docker".
//	RASPUTIN_OBS_STATE_DIR     — host dir for compose + VM data.
//	                              Defaults to <dataDir>/obs.
//	RASPUTIN_OBS_VM_IMAGE      — VictoriaMetrics image override.
//	RASPUTIN_OBS_VM_LISTEN     — host bind for VM's HTTP listener.
//	                              Defaults to 127.0.0.1:8428.
//	RASPUTIN_OBS_VM_RETENTION  — VM -retentionPeriod flag. Default "1y".
//	RASPUTIN_OBS_VM_MIN_FREE_DISK — free space VM reserves on the partition
//	                              before refusing writes. Default "2GB".
//	RASPUTIN_OBS_LOKI_RETENTION — how long logs are kept. Default "720h" (30d).
//
// RASPUTIN_OBS_ALLOY_LISTEN is GONE. Alloy's debug server is no longer
// published to the host at all — nothing read it, and it has no
// authentication (geekdojo-brain#452). RASPUTIN_OBS_GRAFANA_LISTEN survives
// only for non-Linux developer hosts; on Linux Grafana serves on a unix
// socket and has no TCP listener to bind (geekdojo-brain#453).
//
// Side effect: when the stored setting says on, this starts the stack in the
// background and installs the fan-out so every received MetricsEvt goes to VM
// after the SQLite insert.
//
// The fan-out installed is fanout(the VM sink): obsFanout, which adds the
// secret store's health (geekdojo/geekdojo-brain#939). The returned switch
// installs (on) or removes (off) that same value, and is what obs.enable and
// obs.disable call, so boot and the toggle never install different sinks.
func mustWireObs(ctx context.Context, logger *slog.Logger, dataDir, selfNodeID string, metricsSvc sinkSetter, idsLogDir, storeMode string, enabled obs.EnabledFn, fanout func(*obs.VMSink) metrics.Sink) (*obs.DockerComposeSupervisor, obs.SetSinkFn, *obs.Status) {
	stateDir := envOr("RASPUTIN_OBS_STATE_DIR", filepath.Join(dataDir, "obs"))
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		log.Fatalf("rasputin-api: obs state dir: %v", err)
	}
	journalDir := journalStoreDir(dataDir)
	if journalDir == "" {
		// A dev host has no journal store, and an appliance whose store
		// failed already fails its own unit. Neither takes obs down.
		logger.Info("obs journal source off",
			"dir", filepath.Join(dataDir, journalStoreSubdir), "reason", "not a directory")
	}
	auditLog := storeAuditLog(storeMode, dataDir)
	if auditLog == "" {
		// No store, or a store whose audit directory is not there yet: there
		// is nothing to ship, and Docker must not create the directory.
		reason := "not a directory"
		if storeMode != storeModeOpenBao {
			reason = "store_mode=" + storeMode
		}
		logger.Info("obs store audit source off",
			"dir", filepath.Join(dataDir, storeaudit.DirName), "reason", reason)
	}
	sup, err := obs.NewDockerComposeSupervisor(obs.DockerComposeSupervisorConfig{
		Log:                logger,
		StateDir:           stateDir,
		ControlPlaneNodeID: selfNodeID,
		DockerBin:          obsDockerBin(),
		VMImage:            os.Getenv("RASPUTIN_OBS_VM_IMAGE"),
		VMListenAddr:       os.Getenv("RASPUTIN_OBS_VM_LISTEN"),
		VMRetention:        os.Getenv("RASPUTIN_OBS_VM_RETENTION"),
		VMMinFreeDiskSpace: os.Getenv("RASPUTIN_OBS_VM_MIN_FREE_DISK"),
		AlloyImage:         os.Getenv("RASPUTIN_OBS_ALLOY_IMAGE"),
		EnableCadvisor:     envBoolPtr("RASPUTIN_OBS_ALLOY_CADVISOR"),
		LokiImage:          os.Getenv("RASPUTIN_OBS_LOKI_IMAGE"),
		LokiListenAddr:     os.Getenv("RASPUTIN_OBS_LOKI_LISTEN"),
		LokiRetention:      os.Getenv("RASPUTIN_OBS_LOKI_RETENTION"),
		EnableLoki:         envBoolPtr("RASPUTIN_OBS_LOKI"),
		GrafanaImage:       os.Getenv("RASPUTIN_OBS_GRAFANA_IMAGE"),
		// RASPUTIN_OBS_GRAFANA_LISTEN only has an effect on a non-Linux
		// developer host, where Grafana cannot bind a unix socket. On a
		// controlplane there is no Grafana TCP listener to move.
		GrafanaListenAddr: os.Getenv("RASPUTIN_OBS_GRAFANA_LISTEN"),
		EnableGrafana:     envBoolPtr("RASPUTIN_OBS_GRAFANA"),
		VMAlertImage:      os.Getenv("RASPUTIN_OBS_VMALERT_IMAGE"),
		EnableVMAlert:     envBoolPtr("RASPUTIN_OBS_VMALERT"),
		// IDS log dir mounted into Alloy at /var/log/rasputin so
		// loki.source.file can ship the api's alerts.jsonl to Loki.
		// Same path the api's ids.Writer just opened a few lines above
		// — passed through as a string both ends use literally so a
		// rename in one place trips a build error not a runtime miss.
		IDSLogDir:     idsLogDir,
		EnableIDSPipe: envBoolPtr("RASPUTIN_OBS_IDS_PIPE"),
		// The persistent journal, read by Alloy for the first-boot outcome
		// lines only (obs.outcomeJournalIdentifiers).
		JournalDir: journalDir,
		// The secret store's live audit file, shipped to Loki with its values
		// HMAC'd by the store (geekdojo/geekdojo-brain#802).
		StoreAuditLog: auditLog,
	})
	if err != nil {
		log.Fatalf("rasputin-api: obs supervisor: %v", err)
	}
	sink, err := obs.NewVMSink(obs.VMSinkConfig{Supervisor: sup})
	if err != nil {
		log.Fatalf("rasputin-api: obs sink: %v", err)
	}
	// LogsClient wraps the same supervisor — when Loki is on, LokiBaseURL()
	// is non-empty and queries proxy through; when off, the client returns
	// a clean "Loki not configured" error.
	logs, err := obs.NewLogsClient(obs.LogsClientConfig{Supervisor: sup})
	if err != nil {
		log.Fatalf("rasputin-api: obs logs client: %v", err)
	}
	status := obs.NewStatus(sup, sink, logs)
	status.SetEnabled(enabled)
	setSink := obsSinkSwitch(metricsSvc, fanout(sink))

	on, err := enabled(ctx)
	if err != nil {
		log.Fatalf("rasputin-api: read obs setting: %v", err)
	}
	if !on {
		// Constructed but idle. No sink is installed: VMSink.Write errors
		// when the stack is down and metrics.Service logs every failure, so
		// an always-installed sink would spam the log every 10s per node.
		// obs.enable installs it as its last step.
		log.Printf("rasputin-api: obs off (state=%s) — turn it on from Settings", stateDir)
		return sup, setSink, status
	}
	log.Printf("rasputin-api: obs supervisor = docker (state=%s, vm=%s)",
		stateDir, sup.VMBaseURL())
	// Start asynchronously so first-boot doesn't block the api's HTTP
	// listener behind a slow `docker pull`. The supervisor's health
	// probe drives the sink's "is it worth trying to write?" check; if
	// VM never comes up, writes simply fail-fast.
	go func() {
		startCtx, startCancel := context.WithTimeout(ctx, 10*time.Minute)
		defer startCancel()
		if err := sup.Start(startCtx); err != nil {
			log.Printf("rasputin-api: obs supervisor start: %v", err)
		} else {
			log.Printf("rasputin-api: obs supervisor up; VM at %s", sup.VMBaseURL())
		}
	}()
	setSink(true)
	return sup, setSink, status
}

// journalStoreSubdir is the journal store under dataDir:
// /var/lib/rasputin/journal on an appliance (rasputin-os
// rasputin-journal-store.service).
const journalStoreSubdir = "journal"

// journalStoreDir returns the journal store, <dataDir>/journal, when it is a
// directory, and "" otherwise. It is the store and not /var/log/journal
// because /var/log/journal is only a bind of it, made after growfs: a
// container dockerd restarts before that bind lands would keep the empty
// squashfs directory, Docker binds being rprivate. The store is on
// /var/lib/rasputin, which dockerd already needs for its data root.
func journalStoreDir(dataDir string) string {
	p := filepath.Join(dataDir, journalStoreSubdir)
	if fi, err := os.Stat(p); err != nil || !fi.IsDir() {
		return ""
	}
	return p
}

// storeAuditLog returns the store's live audit file,
// <dataDir>/openbao-audit/audit.log, when the store is OpenBao and its audit
// directory is a directory, and "" otherwise. Like journalStoreDir it never
// hands Docker a directory that is not there, which Docker would create as
// root and the store would then find already made.
func storeAuditLog(mode, dataDir string) string {
	if mode != storeModeOpenBao {
		return ""
	}
	dir := filepath.Join(dataDir, storeaudit.DirName)
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return ""
	}
	return filepath.Join(dir, storeaudit.LiveName)
}

// seedObsEnabled captures RASPUTIN_OBS_ENABLED as the initial value of the
// obs.enabled setting — but only when the setting has NEVER been set, so an
// explicit operator choice sticks. Mirrors SeedOperatorSSHKeysFromFile.
//
// This is what keeps the env var from becoming a rival source of truth. A
// dev box that exports RASPUTIN_OBS_ENABLED=1 still comes up with obs on;
// but once anyone uses the UI toggle, the stored choice is authoritative and
// the env var is never consulted again. Without the "only if unset" guard,
// every restart would silently undo the operator's last click.
// seedBMCHostNode writes the env-derived BMC host into settings once —
// only if the operator has never chosen (IsSet). Same recipe as
// seedObsEnabled: env seeds first boot, the Settings choice wins
// permanently (bmc-settings.md S-5).
func seedBMCHostNode(ctx context.Context, store *setup.Store, hostNodeID string) {
	if hostNodeID == "" {
		return
	}
	set, err := store.IsSet(ctx, setup.KeyBMCHostNode)
	if err != nil {
		log.Printf("rasputin-api: read %s: %v", setup.KeyBMCHostNode, err)
		return
	}
	if set {
		return
	}
	if err := store.Set(ctx, setup.KeyBMCHostNode, hostNodeID); err != nil {
		log.Printf("rasputin-api: seed %s: %v", setup.KeyBMCHostNode, err)
		return
	}
	log.Printf("rasputin-api: seeded %s=%s from env (operator choice wins from here on)", setup.KeyBMCHostNode, hostNodeID)
}

func seedObsEnabled(ctx context.Context, store *setup.Store) {
	set, err := store.IsSet(ctx, setup.KeyObsEnabled)
	if err != nil {
		log.Printf("rasputin-api: read obs.enabled: %v", err)
		return
	}
	if set {
		return
	}
	raw, ok := os.LookupEnv("RASPUTIN_OBS_ENABLED")
	if !ok {
		return // stay unset; the default (off) applies and a later boot can seed
	}
	on := setup.ParseBool(raw)
	if err := store.SetBool(ctx, setup.KeyObsEnabled, on); err != nil {
		log.Printf("rasputin-api: seed obs.enabled: %v", err)
		return
	}
	log.Printf("rasputin-api: seeded obs.enabled=%v from RASPUTIN_OBS_ENABLED (operator choice wins from here on)", on)
}

// parseDurationOr parses s as a duration; on parse error or zero/negative,
// returns def. Lets env-var overrides degrade safely.
func parseDurationOr(s string, def time.Duration) time.Duration {
	if s == "" {
		return def
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

// parseIntOr reads a positive integer from an env value, or returns def.
func parseIntOr(v string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return def
	}
	return n
}

// restoreExitCode is what the process exits with after preparing a restore,
// so the unit's Restart= policy — on-failure or always — starts it again onto
// the restored identity. 75 is EX_TEMPFAIL: "try again", which is exactly
// the instruction.
const restoreExitCode = 75

var restoreExitRequested atomic.Bool

// requestRestoreExit marks that this process should exit non-zero once its
// ordinary shutdown has run. Called by the restore handler's restart hook.
func requestRestoreExit() { restoreExitRequested.Store(true) }

// restoreExit is deferred FIRST in main, so it runs LAST — after every store
// has closed and every subsystem has stopped — and turns a clean shutdown
// into the non-zero exit a restart needs. On every other run it does
// nothing.
func restoreExit() {
	if restoreExitRequested.Load() {
		log.Printf("rasputin-api: exiting %d so the unit restarts this api onto the restored identity", restoreExitCode)
		os.Exit(restoreExitCode)
	}
}

// envRetiredBusTLS pinned the bus's old TLS mode ladder. The ladder is gone
// and the bus always requires TLS (geekdojo/geekdojo-brain#517); the variable
// is no longer read, and busTLSEnvWarning says so when it is set.
const envRetiredBusTLS = "RASPUTIN_BUS_TLS"

// busTLSEnvWarning reports whether envRetiredBusTLS is set, and to what, so the
// api can warn once at start that it no longer does anything. It decides
// nothing about the bus: whatever the value, the bus requires TLS. A value that
// is empty or only whitespace is unset.
func busTLSEnvWarning(getenv func(string) string) (value string, set bool) {
	value = strings.TrimSpace(getenv(envRetiredBusTLS))
	return value, value != ""
}

// warnRetiredBusTLS writes the one WARN entry a set envRetiredBusTLS earns.
func warnRetiredBusTLS(logger *slog.Logger, getenv func(string) string) {
	if value, set := busTLSEnvWarning(getenv); set {
		logger.Warn("rasputin-api: "+envRetiredBusTLS+" is set but no longer read; the bus always requires TLS",
			"value", value, "fix", "remove "+envRetiredBusTLS+" from node.env")
	}
}

// applyBusTLS sets the bus's listener from what loadBusTLS found, and from
// nothing else: TLS with cert when there is a key, and no listener at all when
// there is none. No environment variable enters into it.
func applyBusTLS(cfg *bus.Config, key *bustls.Key, cert tls.Certificate) {
	if key != nil {
		cfg.TLS, cfg.NoListen = bustls.ServerTLSConfigFor(cert), false
		return
	}
	cfg.TLS, cfg.NoListen = nil, true
}

// loadBusTLS loads the bus key and its persisted certificate from busDir. It
// returns the api's bus TLS state and, when it is available, the key and the
// certificate to serve. A key or certificate that cannot be used is an ERROR
// entry naming the file, and an unavailable state carrying it; it is never
// fatal (#89).
func loadBusTLS(logger *slog.Logger, busDir string) (bustls.State, *bustls.Key, tls.Certificate) {
	keyPath := filepath.Join(busDir, bustls.KeyFileName)
	certPath := filepath.Join(busDir, bustls.CertFileName)
	key, generated, err := bustls.EnsureKey(busDir)
	if err != nil {
		logger.Error("rasputin-api: bus key did not load; the bus serves no listener",
			"file", keyPath, "err", err.Error(), "alert_id", bustls.AlertID)
		return bustls.Unavailable(keyPath, err), nil, tls.Certificate{}
	}
	// The PERSISTED certificate around the key (geekdojo/geekdojo-brain#508),
	// not a fresh one per start: it carries a fixed DNS SAN for any client that
	// verifies a name. A node verifies the bus by the key's pin, and nothing
	// pins this certificate's bytes; the collectors trust the api's Mesh leaf on
	// the node listener instead (geekdojo/geekdojo-brain#672). EnsureCert
	// returns a usable certificate even when it had to replace the file, so an
	// error beside one is a note, not a failure.
	cert, certGenerated, certErr := bustls.EnsureCert(busDir, key)
	if len(cert.Certificate) == 0 {
		logger.Error("rasputin-api: bus certificate unusable; the bus serves no listener",
			"file", certPath, "err", errText(certErr), "alert_id", bustls.AlertID)
		return bustls.Unavailable(certPath, certErr), nil, tls.Certificate{}
	}
	switch {
	case certErr != nil:
		logger.Warn("rasputin-api: bus certificate re-minted", "file", certPath, "reason", certErr.Error())
	case certGenerated:
		logger.Info("rasputin-api: bus certificate minted and persisted", "file", certPath, "dns", bustls.BusDNSName)
	}
	keyOrigin := "loaded"
	if generated {
		keyOrigin = "generated"
		logger.Warn("rasputin-api: bus key generated; nodes seeded with a different pin cannot join; restore the identity backup if this controlplane was reflashed",
			"file", keyPath, "pin", key.Pin())
	}
	logger.Info("rasputin-api: bus TLS on", "key_origin", keyOrigin, "pin", key.Pin())
	return bustls.Available(key), key, cert
}

// errText renders an error for a log field, "" for none.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// removeAppLeafDir removes one app's leaf directory under root. It refuses an
// id that is not shaped like an app id, and any path that does not clean to a
// direct child of root, so a caller can only ever remove a single app's
// directory, whatever string it was handed.
func removeAppLeafDir(root, appID string) error {
	if !proto.ValidAppID(appID) {
		return fmt.Errorf("remove app leaf: %q is not an app id", appID)
	}
	root = filepath.Clean(root)
	dir := filepath.Join(root, appID)
	if filepath.Dir(dir) != root || filepath.Base(dir) != appID {
		return fmt.Errorf("remove app leaf: %q is not a direct child of %q", dir, root)
	}
	return os.RemoveAll(dir)
}
