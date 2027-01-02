package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/applogout"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/apprelay"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/bmc"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/bus"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/clusterdns"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/configfault"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/console"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/health"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/host"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/hostsync"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/ids"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/metrics"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/nameguard"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/nodekeys"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/nodetrust"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/openwrt"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/proxy"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/quiesce"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/roster"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/sdnotify"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/storage"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/system"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/tailscale"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/updater"
	"github.com/geekdojo/rasputin-control-plane/logkit"
	"github.com/geekdojo/rasputin-control-plane/netlinkwatch"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// rasputin-agent: runs on every Rasputin node (control plane, firewall, compute).
// Dials the control-plane NATS broker outbound; never listens.
//
// Architecture: projects/rasputin/design/control-plane/architecture.md
//   in the geekdojo-brain.

// AgentVersion is the version the agent reports on registration/heartbeat
// (surfaced as the node's control-plane software version). A var, not a const,
// so the release build can stamp the real version via
// `-ldflags -X main.AgentVersion=<version>` (build-release.sh). Unstamped
// local/dev builds report this default.
var AgentVersion = "0.0.1-dev"

const heartbeatInterval = 10 * time.Second

// logoutPostTimeout bounds one back-channel logout post to an app on this
// node's loopback (geekdojo/geekdojo-brain#1029). It only bounds that I/O
// call: an app that has not answered in it is far outside normal, and the
// relay records it as unreachable. It is under the api's bus request bound,
// so the api hears the agent's answer rather than a timeout.
const logoutPostTimeout = 10 * time.Second

func main() {
	// One-shot commands (help, version, verify-artifact) run and exit before
	// any daemon setup. Both shipping units start the agent with no arguments,
	// so this is inert on the boot path. See cli.go.
	exitCLI()

	ctx, cancel := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// The process logger, built here at the composition root and injected
	// into every component that logs through it (logkit, ARCH-COMMON's
	// interim reference). Code this change did not touch still uses the
	// standard log package.
	logger := logkit.New(os.Stderr, logkit.RedactSecrets())

	nodeID := envOr("RASPUTIN_NODE_ID", "node-dev")
	natsURL := envOr("RASPUTIN_NATS_URL", nats.DefaultURL)
	// Operator-configuration mistakes are survived and REPORTED, never fatal.
	// agent/internal/configfault carries the full reasoning; the short version
	// is that Restart=always + a hand-edited node.env + a read-only rootfs turn
	// any startup exit into a permanently unreachable node, and the agent is
	// the only repair path we have. See #89.
	var faults configfault.Set

	roleStr := envOr("RASPUTIN_NODE_ROLE", string(proto.RoleCompute))
	role := proto.NodeRole(roleStr)
	if !proto.ValidRole(role) {
		// ⚠️ THE ONE FALLBACK THAT ASSERTS SOMETHING, and it is forced.
		//
		// Passing the bad value through would be more honest — we would claim
		// no role at all — but the api REJECTS a registration whose role fails
		// proto.ValidRole (inventory/service.go), so the node would never
		// appear and we would be back to an invisible box by another route.
		// Falling back to the default keeps it visible; the fault recorded
		// alongside is what stops that from being a silent lie.
		//
		// Known cost, worth stating plainly: role selects the health battery
		// and the updater backend autodetect, so a mis-roled controlplane is
		// gated on the compute battery. That is a weaker gate than it should
		// have — but it applies to a node whose node.env is already broken and
		// which is now loudly saying so, and it is strictly better than a node
		// nobody can reach at all.
		faults.Reject("RASPUTIN_NODE_ROLE", roleStr, rolesAsStrings(),
			fmt.Sprintf("this node is running as %q instead; its health checks and update backend are chosen for that role", proto.RoleCompute))
		role = proto.RoleCompute
	}

	// All backend subsystems (apps, openwrt, updater, tailscale, bmc) keep
	// state in subdirs of one state dir. Resolve and create it up front so
	// a bad location fails loudly here — on a read-only rootfs with cwd=/
	// the relative dev default fails with EROFS, which used to surface as
	// a confusing mkdir error from whichever backend touched it first.
	// 0700, and an existing install's 0755 is tightened here on every start:
	// this tree holds the node's bus token and pin, its TLS leaf keys, the
	// BMC selection and every app's compose file, and the agent is the only
	// thing that reads any of it. Files inside get their modes from
	// agent/internal/atrest at each write; the two files another daemon reads
	// (the systemd-resolved drop-in, the dnsmasq hosts file) are written
	// outside this tree and are 0644 by design.
	stateDir := agentStateDir(nodeID)
	if err := atrest.EnsureSecretDir(stateDir); err != nil {
		log.Fatalf("rasputin-agent: create state dir %s: %v (set RASPUTIN_AGENT_STATE_DIR to a writable absolute path)", stateDir, err)
	}
	log.Printf("rasputin-agent: state dir %s", stateDir)

	// The node's trust bundle: the one trust root the agent's own HTTPS
	// clients (the OS update download, the backup transfer, the restore
	// fetch) verify the api with, re-read on every call
	// (geekdojo/geekdojo-brain#590), and the file tailscaled is pointed at.
	// Each client gets it by constructor. The tailscale backend is chosen
	// here, ahead of the rest, because the mock keeps its bundle in the
	// agent's own state dir (trustBundlePath).
	tailscaleChoice := tailscaleBackendFromEnv(autodetectTailscaleBackend)
	trustStore := nodetrust.NewStore(trustBundlePath(tailscaleChoice, stateDir))
	// The bundle's directory sits OUTSIDE the state tree (it is per-image:
	// /var/lib/rasputin/mesh on Rasputin OS, /etc/rasputin/... on the
	// firewall), and on a controlplane it is the same directory the api keeps
	// its mesh state in. An older agent created it 0755, and the code that
	// writes into it only runs when the bundle changes — so a node already
	// holding the right one would keep the wide directory forever. Tighten it
	// here instead (geekdojo/geekdojo-brain#144). Not fatal: an image with a
	// read-only path here still runs, and the install that needs the
	// directory reports its own error.
	if dir := filepath.Dir(trustStore.Path()); dir != "" {
		if err := atrest.EnsureSecretDir(dir); err != nil {
			logger.Warn("rasputin-agent: trust bundle directory", "dir", dir, "err", err.Error())
		}
	}

	// The node's own TLS keys: one for the agent, one for the collector,
	// generated once here and never leaving the node
	// (geekdojo/geekdojo-brain#514). Their SPKI hashes ride out in
	// registration metadata, over the bus connection, which is always TLS
	// with the server verified by the bus pin — see publishRegistered. Fatal on failure: a node that cannot hold its own
	// keys would report none and quietly stay on the legacy path forever,
	// which is the kind of silent downgrade this work exists to remove.
	nodeKeySet, freshKeys, err := nodekeys.Ensure(stateDir)
	if err != nil {
		log.Fatalf("rasputin-agent: node keys: %v", err)
	}
	if len(freshKeys) > 0 {
		log.Printf("rasputin-agent: generated node key(s) %v under %s — this node's HTTPS identity; "+
			"a later change to it raises a control-plane alert", freshKeys, nodekeys.Dir(stateDir))
	}
	log.Printf("rasputin-agent: node keys %s", nodeKeySet.Hashes())
	// The agent key as a TLS client certificate, presented by the backup
	// transfer and restore clients (quiesce.New) so the api's node listener
	// admits them by it. Fatal for the same reason as the keys: this agent
	// advertises key-bound transfer (publishRegistered), and a node that says
	// so but cannot present its key would have every backup refused.
	agentCert, err := nodeKeySet.ClientCertificate(proto.NodeKeyAgent)
	if err != nil {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-agent: node agent certificate", "err", err.Error())
		os.Exit(1)
	}

	// Update-path fault injection (updater/fault.go). Resolved once, here.
	// updater.Arm cannot fail and cannot exit — an unrecognised value, or any
	// value at all on a released image, logs loudly and arms nothing. It used
	// to be fatal, which meant a typo in hand-edited node.env crash-looped the
	// agent forever against Restart=always. See updater.Arm.
	updateFault := updater.Arm(host.ImageVersion())
	updateFault.Announce()

	// Bus join token: presented to the api's auth-callout so it can mint a
	// per-node scoped credential, and harmless when the server has no auth
	// enabled. Every node has one, the controlplane's own agent included — the
	// bus trusts nothing for coming from loopback (geekdojo/geekdojo-brain#140).
	// It has one storage form: the 0600 file named by
	// RASPUTIN_CP_JOIN_TOKEN_FILE (on a controlplane, the api-minted default
	// when none is named), re-read on every connect attempt, so a re-minted
	// token reaches a running agent without a restart. The inline
	// RASPUTIN_CP_JOIN_TOKEN is retired (geekdojo/geekdojo-brain#539): only
	// whether it is set is read here, to diagnose it, never its value. See
	// bus.ResolveTokenSource for the order.
	legacyJoinTokenSet := os.Getenv(bus.EnvJoinToken) != ""
	joinToken, joinTokenFrom, noJoinToken := bus.ResolveTokenSource(os.Getenv(bus.EnvJoinTokenFile), legacyJoinTokenSet, role, proto.BusAgentTokenPath)
	logJoinTokenSource(logger, joinTokenFrom, noJoinToken, legacyJoinTokenSet)
	// Bus pin (geekdojo/geekdojo-brain#448): the SHA-256 of the controlplane's
	// bus key, which this node verifies the bus server against over TLS.
	// RASPUTIN_BUS_PIN from the seed, else the pin file saved under this
	// agent's state dir (written by an agent of 2026.09.5 or older when the
	// controlplane delivered the pin to a node enrolled before pins existed).
	// On the controlplane's own agent there is a third source, and a valid one
	// comes FIRST: the file the api writes beside its bus key on every start.
	// A self-initialised controlplane has no seed, so nothing put a pin in its
	// environment (geekdojo/geekdojo-brain#510); and after an identity restore
	// onto another key the seeded env pin names the discarded key, while the
	// file names the restored one (geekdojo/geekdojo-brain#875). Every other
	// role has no such file, and passes "".
	busPinFile := bus.PinFilePath(stateDir)
	cpPinFile := controlplanePinFile(role)
	busPinRes := bus.ResolvePin(os.Getenv(bus.EnvPin), busPinFile, cpPinFile)
	busPin, busPinSource := busPinRes.Pin, busPinRes.Source
	if busPinRes.EnvErr != nil {
		faults.Reject(bus.EnvPin, os.Getenv(bus.EnvPin), []string{"sha256/<44-character base64>"},
			"this node does not verify the bus server by that value; it uses another pin source, if any (on the control plane its own pin file, otherwise the saved pin file), and otherwise refuses to dial the bus at all")
	}
	if busPinRes.FileErr != nil {
		faults.Reject(busPinFile, "", []string{"sha256/<44-character base64>"},
			"the saved bus pin is unusable; this node refuses to dial the bus rather than send its join token without one")
	}
	if busPinRes.CPErr != nil {
		faults.Reject(cpPinFile, "", []string{"sha256/<44-character base64>"},
			"the control plane's own pin file is unusable; this agent uses RASPUTIN_BUS_PIN or the saved pin file instead, if either is usable, and otherwise refuses to dial the bus rather than send its join token without one")
	}
	// FAIL CLOSED. The bus accepts only TLS, and the pin is the only check on
	// the server's key (geekdojo/geekdojo-brain#517), so a node with no usable
	// pin does not dial at all. Exiting rather than idling is deliberate — the
	// unit restarts the agent, every restart re-reads the pin sources and
	// writes this entry to the journal, so the fault is visible on a node that
	// is by definition off the bus and cannot report it through registration
	// metadata.
	if busPin == "" {
		logger.Log(ctx, logkit.LevelFatal, "rasputin-agent: refusing to dial the bus: no usable bus pin",
			"node_id", nodeID,
			"env_pin_fault", faultText(busPinRes.EnvErr),
			"pin_file", busPinFile,
			"pin_file_fault", faultText(busPinRes.FileErr),
			"cp_pin_file", cpPinFile,
			"cp_pin_fault", faultText(busPinRes.CPErr),
			"fix", "set "+bus.EnvPin+" in the node's environment (node.env on Rasputin OS, UCI rasputin.main.bus_pin on the firewall) "+
				"to the pin GET /api/bus/tls shows on the control plane ("+proto.BusPinPrefix+" followed by 44 base64 characters), "+
				"or remove an unusable pin file, then restart the agent")
		os.Exit(1)
	}
	// Storage snapshot paths for the register event: statfs the same
	// filesystem the disk metric measures (the persistent partition — never
	// "/", the read-only squashfs), and read the growpart breadcrumb from the
	// persistent root (stateDir's parent on the appliance layout).
	storageDataPath := envOr("RASPUTIN_DISK_METRIC_PATH", stateDir)
	growpartLogPath := envOr("RASPUTIN_GROWPART_LOG", filepath.Join(filepath.Dir(stateDir), "growpart.log"))
	// BMC host — every agent runs one (bmc-settings.md §4-5). HARD
	// on/off (bmc.md §2a): boot resolves the env pin (RASPUTIN_BMC_BACKEND,
	// the dev/bench path — selecting a backend IS the host opt-in), else
	// the persisted settings-pushed selection, else off: nothing
	// registers or advertises until Settings pushes a selection.
	// Constructed before the bus connects so the first registration can
	// advertise bmc-targets; the configure handler attaches after.
	bmcKind := bmcBackendFromEnv()
	// A box configured through the env path with the RETIRED BMC TLS settings
	// — a cert-DER fingerprint, or the switch that turned verification off —
	// is not silently reconfigured and is not taken down either. The env pin
	// is rejected, the node comes up BMC-off with the reason on its
	// registration, and the operator detects the board again to get a pin.
	// That is the env-path form of the "re-detect needed" a stored selection
	// gets (geekdojo/geekdojo-brain#548).
	bmcCfg := bmcConfigFromEnv(filepath.Join(stateDir, "bmc"))
	if reason := retiredBMCEnvInUse(bmcKind, bmcCfg.TuringPiPin); reason != "" {
		faults.Reject("RASPUTIN_BMC_BACKEND", bmcKind, []string{bmc.BackendNone},
			reason+" — BMC is OFF on this node until the board is detected again (no power control, no serial console)")
		bmcKind = bmc.BackendNone
	}
	bmcHost, err := bmc.NewHost(nodeID, filepath.Join(stateDir, "bmc"), bmcKind, bmcCfg, logger)
	if err != nil {
		// THE SITE THAT WAS PROVEN ON HARDWARE (tp-cp1, 2026-07-28): an env pin
		// naming a backend this image doesn't carry used to be fatal, and took
		// metrics, updates, mesh and docker down with it — on the controlplane,
		// whose api kept serving a UI for a node that no longer had an agent.
		//
		// Only an unknown NAME degrades: hard-off is already the documented
		// safe default state (bmc.md §2a) and the persisted-selection path next
		// door has always come up off on a bad read. A backend that exists but
		// fails to CONSTRUCT is a real environment problem and stays fatal —
		// that is a different bug with a different fix.
		if errors.Is(err, bmc.ErrUnknownBackend) {
			faults.Reject("RASPUTIN_BMC_BACKEND", bmcKind, append([]string{bmc.BackendNone}, bmc.Names()...),
				"BMC is OFF on this node — no power control, no serial console")
			bmcHost, err = bmc.NewHost(nodeID, filepath.Join(stateDir, "bmc"), bmc.BackendNone, bmcCfg, logger)
		}
		if err != nil {
			log.Fatalf("rasputin-agent: bmc host: %v", err)
		}
	}
	// Every command handler the agent serves is collected here and
	// subscribed by subscribeAll on EVERY bus connection the agent makes —
	// not once, inline, on a conn assumed to live forever. nats.go closes a
	// conn for good when it decides a failure is permanent, and the bus
	// Client then dials a new one on which nothing is subscribed (e3bench
	// 2026-09-04: five nodes off the bus for 17 hours after a controlplane
	// wipe; see agent/internal/bus). Registration follows subscription on
	// each conn, so the api never acts on a registration whose handlers are
	// not up yet — the BMC status seed's first sweep once raced exactly that
	// and got "no responders" (dev bench 2026-07-26).
	//
	// The backends the handlers serve are constructed ONCE, below, before
	// the first dial; only the subscriptions are per-conn.
	var subscribers []func(*nats.Conn) error
	subscribe := func(fn func(*nats.Conn) error) { subscribers = append(subscribers, fn) }
	subscribeAll := func(c *nats.Conn) error {
		for _, fn := range subscribers {
			if err := fn(c); err != nil {
				return err
			}
		}
		return nil
	}
	// How this node answers "which address do others reach me on". The default
	// is the default-route heuristic, which is right everywhere EXCEPT the
	// router — see the openwrt override below and
	// geekdojo/geekdojo-brain#193. Assigned before the first registration:
	// registration is gated on handlersReady, which flips after the backend
	// selection that may replace this.
	lanAddr := func() (ip, cidr string) { return host.PrimaryLANIP(), host.PrimaryLanCIDR() }
	// The mesh backend, chosen below. nil when mesh join is disabled on this
	// node; the trust this node reports comes from its trust bundle either
	// way (trustHandler, below), not from the backend.
	var tsBackend tailscale.Backend
	// trustHandler answers trust.install; built once the backend (its one
	// Reloader) is known. Every registration asks it what this node reports.
	var trustHandler *nodetrust.Handler
	trustFingerprint := func() string {
		if trustHandler == nil {
			return trustStore.Fingerprint()
		}
		return trustHandler.ReportedFingerprint()
	}
	// rosterHandler answers roster.install on a compute (nil on every other
	// role), and hostAddrs collects this node's interface addresses on every
	// role (geekdojo/geekdojo-brain#1299). Both are built once rereg exists,
	// below, and before the first dial; every registration reads them.
	var rosterHandler *roster.Handler
	var hostAddrs *roster.HostAddrs
	// runnerWorkerOn is set below, before the first dial, when this node
	// answers the runner-worker verbs (geekdojo/geekdojo-brain#1217).
	var runnerWorkerOn bool
	reregister := func(c *nats.Conn) {
		facts := registrationFacts{
			TrustFingerprint: trustFingerprint,
			NodeKeys:         nodeKeySet.Hashes(),
			RunnerWorker:     runnerWorkerOn,
		}
		if rosterHandler != nil {
			facts.Roster = rosterHandler.Report
		}
		if hostAddrs != nil {
			facts.HostAddrs = hostAddrs.Report
		}
		publishRegistered(c, nodeID, role, host.Storage(storageDataPath, growpartLogPath), bmcHost.Advertisement(), &faults, lanAddr, facts)
	}
	// The cluster-DNS pin follows the bus connection: every successful
	// connect — first dial, nats reconnect, re-dial — fires this right after
	// the registration goes out, and clusterdns pins the address the bus is
	// now connected to; every loss fires it too (client.OnLost, below), and
	// clusterdns re-verifies the pin it already holds. Before this the pin
	// waited for clusterdns's own five-minute tick, and every agent restart
	// cost the node up to five minutes off the mesh
	// (geekdojo/geekdojo-brain#403). Harmless on roles that do not run
	// clusterdns: a fire with no listener is dropped.
	dnsPin := clusterdns.NewTrigger()
	onConnected := func(c *nats.Conn) {
		reregister(c)
		dnsPin.Fire()
	}
	// The bus connection, for the life of the process. Not dialed yet: the
	// handlers below are collected first and subscribed on each conn by
	// subscribeAll, then the registration goes out. Everything that
	// publishes on a timer takes the client rather than a conn, so a
	// publish lands on whichever connection is current. The pin source
	// re-reads the controlplane's own pin file on every handshake, so a
	// restored bus key reaches this running agent; every other source is
	// fixed for the life of the process (bus.PinSourceFor,
	// geekdojo/geekdojo-brain#669).
	client, err := bus.New(bus.Config{
		URL:         natsURL,
		NodeID:      nodeID,
		Pin:         bus.PinSourceFor(busPinRes, cpPinFile),
		Token:       joinToken,
		OnConn:      subscribeAll,
		OnConnected: onConnected,
		OnLost:      dnsPin.Lost,
		Log:         logger,
	})
	if err != nil {
		// ResolvePin already validated the pin, so this is a bug, and a node
		// that cannot build its bus client cannot do anything else.
		logger.Log(ctx, logkit.LevelFatal, "rasputin-agent: bus client", "node_id", nodeID, "err", err.Error())
		os.Exit(1)
	}
	logger.Info("rasputin-agent: bus pin; the bus is dialed over TLS and the server's key must match",
		"node_id", nodeID, "pin", busPin, "source", busPinSource, "pin_file", pinSourcePath(busPinSource, busPinFile, cpPinFile))
	defer client.Close()
	// For hooks that re-register outside a bus event (a simulated reboot, a
	// mesh enroll, a BMC swap): always the current conn, never a captured one.
	rereg := func() { reregister(client.Conn()) }

	// The SSH guard's cluster roster (geekdojo/geekdojo-brain#1299). On
	// Rasputin OS the state dir is /var/lib/rasputin/agent-state, so the file
	// is proto.RosterFilePath, where the guard reads it.
	hostAddrs = roster.NewHostAddrs(roster.SystemInterfaces, rereg, logger)
	if roster.ServesRole(role) {
		h, err := roster.New(roster.Options{
			FilePath:       filepath.Join(stateDir, filepath.Base(proto.RosterFilePath)),
			UnitFile:       roster.GuardUnitFile,
			RecordPath:     roster.GuardRecordPath,
			Runner:         roster.Systemctl{Run: roster.ExecRun},
			RestartTimeout: roster.DefaultRestartTimeout,
			Write:          atrest.WriteSecretFile,
			Reregister:     rereg,
			Log:            logger,
		})
		if err != nil {
			logger.Log(ctx, logkit.LevelFatal, "rasputin-agent: roster.install handler", "err", err.Error())
			os.Exit(1)
		}
		rosterHandler = h
		subscribe(func(c *nats.Conn) error {
			_, err := rosterHandler.Subscribe(c, nodeID)
			return err
		})
	}

	pingSubj := proto.NodeCmdSubject(nodeID, "diag.ping")
	subscribe(func(c *nats.Conn) error {
		if _, err := c.Subscribe(pingSubj, func(m *nats.Msg) { handlePing(nodeID, m) }); err != nil {
			return fmt.Errorf("subscribe %s: %w", pingSubj, err)
		}
		log.Printf("rasputin-agent: subscribed to %s", pingSubj)
		return nil
	})

	// diag.health — role-aware health probe the node.update saga uses as its
	// post-reboot commit/rollback gate (richer than diag.ping's liveness).
	healthSubj := proto.NodeCmdSubject(nodeID, "diag.health")
	subscribe(func(c *nats.Conn) error {
		_, err := c.Subscribe(healthSubj, func(m *nats.Msg) {
			handleHealth(ctx, nodeID, role, m, updateFault == updater.FaultFailHealth)
		})
		if err != nil {
			return fmt.Errorf("subscribe %s: %w", healthSubj, err)
		}
		log.Printf("rasputin-agent: subscribed to %s", healthSubj)
		return nil
	})

	// console.root_hash — the console root password the control plane's
	// first-run wizard set, delivered as a HASH over this node's own lane
	// (geekdojo/geekdojo-brain#587). No image ships a console password, so
	// until this lands the node's console holds whatever its image was
	// built with; a node that cannot apply it REFUSES and says why rather
	// than letting the control plane count it as done.
	subscribe(console.NewHandler(nodeID, console.ShadowPathFromEnv(), console.HelperPathFromEnv()).Subscriber())

	// THE reboot function. One Rebooter, shared by the system.reboot command
	// and every update backend, so a reboot is announced, muted and logged the
	// same way whoever asked for it (geekdojo/geekdojo-brain#616).
	//
	// It performs REAL reboots unless the dev mock was asked for by name —
	// RASPUTIN_UPDATE_BACKEND=mock, which autodetect never answers — and even
	// then EnableSimulation refuses on a released image. There is no path by
	// which a production node fakes a reboot: it reboots, or the command fails.
	updateBackendChoice := updateBackendFromEnv(func() string { return autodetectUpdaterBackend(role) })
	rebooter := newRebooter(nodeID, client, updateBackendChoice, host.ImageVersion(), rereg)
	// ctx is cancelled by the SIGTERM a unit stop sends. A reboot command
	// that ends while it is cancelled ended because this agent is going down,
	// not because the reboot failed (geekdojo/geekdojo-brain#616).
	rebooter.StopsWith(ctx)

	subscribe(func(c *nats.Conn) error {
		if _, err := system.RegisterRebootHandler(c, nodeID, rebooter); err != nil {
			return fmt.Errorf("register reboot handler: %w", err)
		}
		log.Printf("rasputin-agent: subscribed to %s", proto.NodeCmdSubject(nodeID, "system.reboot"))
		return nil
	})

	// Docker handlers — on compute and controlplane agents (the latter hosts
	// the api's own sidecars in Tier 2). Picks `docker` if the CLI is on PATH;
	// if it isn't, apps are DISABLED and reported, never pretend-served by the
	// mock. Force via RASPUTIN_DOCKER_BACKEND=mock|docker.
	if role == proto.RoleCompute || role == proto.RoleControlPlane {
		appsDir := filepath.Join(stateDir, "apps")
		// Best effort, logged and not returned: an older agent's 0755/0644 app
		// state is brought to 0700/0600 here, and every write path re-tightens
		// its own app's directory and files anyway (compose.go and mock.go run
		// EnsureSecretDir before each WriteSecretFile), so a failure leaves at
		// worst one stale mode until that app is next written, never a broken
		// app subsystem.
		if err := docker.TightenAppState(appsDir); err != nil {
			logger.Warn("rasputin-agent: docker: could not tighten existing app state", "dir", appsDir, "err", err.Error())
		}
		backendChoice := dockerBackendFromEnv(autodetectDockerBackend)

		// The app relay (geekdojo/geekdojo-brain#1081): one TLS Unix socket per
		// app granted a runtime identity. Built once; the sockets an earlier
		// process opened are reopened before any handler is subscribed, so a
		// relayed app's redeploy finds its socket open. On every bus
		// connection the relay is attached (its calls go out on it) and the
		// app.relay verb is subscribed.
		appRelay, appRelayMgr, err := newAppRelay(stateDir, nodeID, logger)
		if err != nil {
			log.Fatalf("rasputin-agent: app relay: %v", err)
		}
		appRelayMgr.Restore()
		subscribe(func(c *nats.Conn) error {
			appRelay.Attach(c)
			if _, err := apprelay.RegisterHandlers(c, nodeID, appRelayMgr); err != nil {
				return fmt.Errorf("register app relay handler: %w", err)
			}
			log.Printf("rasputin-agent: subscribed to %s", proto.AppRelaySubject(nodeID))
			return nil
		})
		// The back-channel logout relay (geekdojo/geekdojo-brain#1029): the
		// api sends a verified logout token for an app on this node, and the
		// agent posts it unchanged to the app's loopback port.
		logoutClient := proto.NewLogoutClient(logoutPostTimeout)
		subscribe(func(c *nats.Conn) error {
			if _, err := applogout.RegisterHandlers(c, nodeID, logoutClient, logger); err != nil {
				return fmt.Errorf("register app logout handler: %w", err)
			}
			log.Printf("rasputin-agent: subscribed to %s", proto.AppLogoutSubject(nodeID))
			return nil
		})

		var dockerBackend docker.Backend
		switch backendChoice {
		case "docker":
			cb, err := docker.NewComposeBackend(appsDir)
			if err != nil {
				log.Fatalf("rasputin-agent: docker compose backend: %v", err)
			}
			dockerBackend = cb
		case "mock":
			mb, err := docker.NewMockBackend(appsDir)
			if err != nil {
				log.Fatalf("rasputin-agent: docker mock backend: %v", err)
			}
			dockerBackend = mb
		case backendUnavailable:
			faults.Unavailable("RASPUTIN_DOCKER_BACKEND", []string{"docker"}, dockerMissingPrereq(),
				"app deploy/start/stop is disabled on this node — no container runtime is present")
		default:
			faults.Reject("RASPUTIN_DOCKER_BACKEND", backendChoice, []string{"docker", "mock"},
				"app deploy/start/stop is disabled on this node")
		}

		if dockerBackend != nil {
			subscribe(func(c *nats.Conn) error {
				if _, err := docker.RegisterHandlers(c, nodeID, dockerBackend, appRelayMgr); err != nil {
					return fmt.Errorf("register docker handlers: %w", err)
				}
				return nil
			})
			runnerWorkerOn = wireRunnerWorker(ctx, role, backendChoice, runnerWorkerPolicy(ctx, role, backendChoice, stateDir, nodeID, logger), dockerBackend, stateDir, nodeID, subscribe, logger)

			// The app-volume staging verbs (design/storage.md §4.3 / §4.7)
			// go wherever apps are hosted, on the SAME staging root the
			// backup write verb reads — one derivation, storage.StagingRoot,
			// so there is one directory to budget, sweep and exclude. Both
			// docker backends satisfy quiesce.Runtime; the mock is the same
			// explicit-only mock as above and is never inferred.
			//
			// Two §4.7 disciplines run BEFORE the verbs are exposed:
			//   1. the boot sweep of orphaned staged files (a crash mid-copy
			//      leaves a `.partial-*` under the root; on a controlplane the
			//      storage block below sweeps the same root again, harmlessly);
			//   2. the restart of any app a previous agent process stopped
			//      for a backup and did not live to start — the watchdog
			//      surviving the death of the process that armed it.
			rt, ok := dockerBackend.(quiesce.Runtime)
			if !ok {
				log.Fatalf("rasputin-agent: docker backend %s does not implement the quiesce runtime", dockerBackend.Name())
			}
			stagingRoot := storage.StagingRoot(stateDir)
			if err := os.MkdirAll(stagingRoot, 0o700); err != nil {
				log.Printf("rasputin-agent: backup staging dir %s: %v", stagingRoot, err)
			}
			if n, freed := storage.CleanStaging(stagingRoot); n > 0 {
				log.Printf("rasputin-agent: swept %d orphaned staged file(s) from %s (%d bytes)", n, stagingRoot, freed)
			}
			// The transfer verb uploads sealed volumes to the api's ingest
			// endpoint over the api's controlplane-CA HTTPS leaf; the same trust the
			// updater's download client has. It presents the node's agent
			// key, which the api's node listener admits it by.
			stager := quiesce.New(rt, stagingRoot, quiesce.MarkerDir(stateDir), trustStore.ClientTLSConfig, agentCert, diskFree)
			// The restore verb (#291 phase 2) stages beside each volume and
			// records where, so a tree a dying process left is swept here —
			// the previous contents a restore keeps aside are never touched.
			stager.SetRestoreRecordDir(quiesce.RestoreRecordDir(stateDir))
			// A completed swap is recorded under its RestoreID so a repeat
			// of the command — the api settling a reply it never received
			// (geekdojo-brain#396) — is answered from the record, not run
			// again. Never swept: the next restore of the volume supersedes it.
			stager.SetRestoreOutcomeDir(quiesce.RestoreOutcomeDir(stateDir))
			if n := stager.SweepArmedStops(); n > 0 {
				log.Printf("rasputin-agent: quiesce: restarted %d app(s) a previous agent left stopped for a backup", n)
			}
			if n := stager.SweepRestoreStaging(); n > 0 {
				log.Printf("rasputin-agent: restore: removed %d staging tree(s) a previous agent left beside app volumes", n)
			}
			subscribe(func(c *nats.Conn) error {
				if _, err := quiesce.RegisterHandlers(c, nodeID, stager); err != nil {
					return fmt.Errorf("register quiesce handlers: %w", err)
				}
				return nil
			})
		}

		// Node-local reverse proxy (ADR-0004 §1/§6/§9): it runs where apps are
		// accepted, which is compute (proto.AcceptsApps). On a controlplane
		// rasputin-api owns :443, and StartNodeProxy starts nothing there, so
		// the api has no competitor for the port in either start order
		// (geekdojo/geekdojo-brain#831). Best-effort: a proxy failure never
		// blocks the agent.
		proxy.StartNodeProxy(ctx, role, proxy.NodeProxyConfig{
			NodeID:         nodeID,
			StateDir:       stateDir,
			AdminSocket:    proxy.DefaultAdminSocket,
			CaddyBin:       caddyBinary(),
			TailnetIP:      proxy.InterfaceIPv4(tailnetInterface),
			LANIP:          host.PrimaryLANIP,
			AddressWatcher: proxy.NewNetlinkAddressWatcher(logger),
			Subscribe:      subscribe,
			Logger:         logger,
			Probe:          proxy.ProbeUpstreamTLS,
		})
	}

	// Firewall handlers — only on firewall-role agents. Picks the real uci
	// backend when the agent is actually on OpenWrt (uci on PATH AND
	// /etc/config/firewall present); if it isn't, firewall configuration is
	// DISABLED and reported. The file-backed mock is dev-only and must be
	// asked for: RASPUTIN_UCI_BACKEND=uci|mock.
	if role == proto.RoleFirewall {
		backendChoice := uciBackendFromEnv(autodetectUCIBackend)
		var uciClient openwrt.UCIClient
		switch backendChoice {
		case "uci":
			real, err := openwrt.NewRealClient(filepath.Join(stateDir, "openwrt"))
			if err != nil {
				log.Fatalf("rasputin-agent: openwrt uci backend: %v", err)
			}
			uciClient = real
			lanAddr = uciLANAddr(real.LANAddress, lanAddr)
		case "mock":
			mock, err := openwrt.NewMockClient(filepath.Join(stateDir, "openwrt"))
			if err != nil {
				log.Fatalf("rasputin-agent: openwrt mock: %v", err)
			}
			uciClient = mock
		case backendUnavailable:
			faults.Unavailable("RASPUTIN_UCI_BACKEND", []string{"uci"}, uciMissingPrereq(),
				"firewall configuration is disabled on this node — rules cannot be read or applied, "+
					"and none are being silently simulated")
		default:
			faults.Reject("RASPUTIN_UCI_BACKEND", backendChoice, []string{"uci", "mock"},
				"firewall configuration is disabled on this node")
		}
		if uciClient != nil {
			log.Printf("rasputin-agent: uci backend=%s", backendChoice)
			subscribe(func(c *nats.Conn) error {
				if _, err := openwrt.RegisterHandlers(c, nodeID, uciClient); err != nil {
					return fmt.Errorf("register firewall handlers: %w", err)
				}
				return nil
			})
		}
	}

	// Publish <cluster>.local into a local resolver dir (a dnsmasq hostsdir) so
	// clients on this box that can't do mDNS themselves can still resolve the
	// control plane. The firewall sets RASPUTIN_CP_HOSTS_DIR for exactly this:
	// musl has no nss-mdns, so tailscaled couldn't otherwise reach the mesh
	// login server at https://<cluster>.local. Env-gated — unset on rasputin-os
	// (systemd-resolved does mDNS natively) → no-op.
	//
	// The address comes off the live bus socket, the same source clusterdns
	// uses, and never from resolving the name. mDNS is unauthenticated: the
	// earlier version republished whatever answered on the LAN into dnsmasq,
	// which handed one host's unverified claim the authority of the network's
	// own resolver, for every client on that LAN and for this box's own
	// tailscaled (geekdojo/geekdojo-brain#547). mDNS is still how the bus is
	// DIALLED; the pin is what authenticates the result.
	if hostsDir := os.Getenv("RASPUTIN_CP_HOSTS_DIR"); hostsDir != "" {
		// RASPUTIN_CP_HOSTS_RELOAD_CMD re-reads the resolver after a change —
		// dnsmasq doesn't auto-watch addn-hosts files. The firewall sets it to
		// "/etc/init.d/dnsmasq reload".
		go hostsync.Run(ctx, hostsync.Config{
			Names:     hostsyncNames(),
			Dir:       hostsDir,
			Interval:  30 * time.Second,
			ReloadCmd: os.Getenv("RASPUTIN_CP_HOSTS_RELOAD_CMD"),
			ServerIP:  func() string { return hostOf(client.ConnectedAddr()) },
			Logger:    logger,
		})
	}

	// Keep our own mDNS name published, and say so loudly when another cluster
	// has taken it. systemd-resolved backs off permanently if it loses the
	// boot-time probe — it neither renames nor reports — so a control plane
	// that came up beside another Rasputin is unreachable by name for its
	// entire uptime, and the operator's only clue is a downstream certificate
	// error. See internal/nameguard for the full failure signature.
	//
	// Controlplane-only: it is the role that publishes the shared name (every
	// other role takes its node id as hostname). RASPUTIN_MDNS_RECOVER_CMD is
	// unset anywhere without systemd — the OpenWrt firewall, dev, CI — which
	// degrades the guard to detect-and-report, the correct behaviour there.
	if role == proto.RoleControlPlane {
		go nameguard.Run(ctx, nameguard.Config{
			Name:       envOr("RASPUTIN_CP_MDNS_NAME", clusterName()),
			RecoverCmd: os.Getenv("RASPUTIN_MDNS_RECOVER_CMD"),
		})
	}

	// Keep the cluster's own names resolvable without depending on the DNS the
	// DHCP lease handed out. A node otherwise resolves <cluster>.local by mDNS,
	// where the AAAA query times out on an IPv4-only cluster; tailscaled reads
	// that as a failed lookup of its control URL, falls back to Tailscale's
	// public bootstrap DNS (which cannot resolve a .local name), and never
	// rejoins the mesh. See internal/clusterdns for the full signature.
	//
	// The address comes off the live bus socket, never from a name lookup —
	// resolving a name is precisely what we are here to repair.
	//
	// The control plane is excluded, and NOT for the reason first given here
	// ("it is the nameserver"). That reasoning was wrong: the CP's own
	// tailscaled does have to resolve <cluster>.local to reach Headscale on
	// :18080, and on e3bench it failed doing so — mDNS answered the CP's own
	// name with six addresses including docker-bridge and link-local ones, and
	// dialling fe80:: without a zone index errors outright.
	//
	// It is excluded because THIS MECHANISM CANNOT FIX IT. systemd-resolved
	// short-circuits its own hostname and answers from its interface list,
	// ignoring routing domains entirely. Measured on e3bench 2026-08-30 with
	// the drop-in applied, querying the stub the way Go does:
	//
	//	A    e3bench.local -> 100.64.0.1, 172.17.0.1     (not the LAN IP)
	//	AAAA e3bench.local -> fe80::..., fe80::..., fe80::...
	//
	// Identical with and without the drop-in. Do not "fix" the control plane by
	// deleting this exclusion — it was tried, it changes nothing, and the test
	// that would have caught the mistake is a live resolver, not a unit test.
	//
	// The fault it leaves is real but transient: the CP retried into a usable
	// address on its own after 2m20s. A genuine fix has to remove the name from
	// the CP's control URL altogether (the mesh leaf already covers 127.0.0.1),
	// which is an enrolment change with migration consequences and out of
	// proportion to minutes of downtime per CP reboot. Tracked on
	// geekdojo/geekdojo-brain#202.
	if role != proto.RoleControlPlane {
		// Read the peer off the socket EVERY time rather than capturing it
		// once. nats reconnects when the control plane reboots, so this
		// follows the CP to its new address; a captured string does not, and a
		// captured string is what pinned five nodes to a dead server the
		// moment the control plane took a new lease.
		//
		// This starts BEFORE the first dial, so its first look finds no
		// address. That is a startup, not a loss: clusterdns probes whatever
		// pin the previous process left under /run and keeps it while its
		// server answers, and the trigger fired from onConnected confirms or
		// replaces it seconds later.
		go clusterdns.Run(ctx, clusterdns.Config{
			ClusterID: clusterID(),
			ServerIP:  func() string { return hostOf(client.ConnectedAddr()) },
			Dir:       resolvedDropinDirFromEnv(),
			Trigger:   dnsPin,
		})
	}

	// OS update handlers — every node that can actually take an image gets
	// them. The firewall (OpenWrt, no RAUC) uses the custom A/B backend;
	// compute/controlplane use `rauc` when the CLI is on PATH. A node with
	// neither has OS updates DISABLED and reported — it does not get the mock,
	// which would report a successful install of an image never written. Force
	// via RASPUTIN_UPDATE_BACKEND=rauc|openwrt-ab|mock.
	{
		updaterDir := updaterStateDir(stateDir)
		backendChoice := updateBackendChoice

		var upBackend updater.Backend
		switch backendChoice {
		case "rauc":
			// Bundles are pulled from the api over its controlplane-CA HTTPS leaf.
			rb, err := updater.NewRAUCBackend(updaterDir, trustStore.ClientTLSConfig, diskFree, logger)
			if err != nil {
				log.Fatalf("rasputin-agent: rauc backend: %v", err)
			}
			rb.SetRebooter(rebooter)
			upBackend = rb
		case "openwrt-ab":
			media, err := updater.NewOpenWrtBootMedia(logger)
			if err != nil {
				log.Fatalf("rasputin-agent: openwrt-ab boot media: %v", err)
			}
			ab, err := updater.NewOpenWrtABBackend(updaterDir, trustStore.ClientTLSConfig, diskFree, media,
				updater.UnixModuleLoader{}, updater.ProcFilesystems{}, logger)
			if err != nil {
				log.Fatalf("rasputin-agent: openwrt-ab backend: %v", err)
			}
			ab.SetRebooter(rebooter)
			upBackend = ab
		case "mock":
			mb, err := updater.NewMockBackend(updaterDir)
			if err != nil {
				log.Fatalf("rasputin-agent: updater mock: %v", err)
			}
			// The mock reboots through the same Rebooter as everything else.
			// On a dev image that Rebooter simulates and re-registers
			// afterwards; on a released image it refused to simulate, so a
			// mock update's reboot restarts the node for real.
			mb.SetRebooter(rebooter)
			upBackend = mb
		case backendUnavailable:
			faults.Unavailable("RASPUTIN_UPDATE_BACKEND", updaterExpectedFor(role), updaterMissingPrereq(role),
				"OS updates are disabled on this node — it will not accept a new image, and it will "+
					"NOT report a fake successful install")
		default:
			faults.Reject("RASPUTIN_UPDATE_BACKEND", backendChoice, []string{"rauc", "openwrt-ab", "mock"},
				"OS updates are disabled on this node — it will not accept a new image")
		}
		if upBackend != nil {
			subscribe(func(c *nats.Conn) error {
				if _, err := updater.RegisterHandlersWithFault(c, nodeID, upBackend, updateFault, rebooter); err != nil {
					return fmt.Errorf("register update handlers: %w", err)
				}
				return nil
			})
			log.Printf("rasputin-agent: update backend=%s", upBackend.Name())
		}

		// On the firewall (openwrt-ab), reset the running slot's GRUB boot-counter
		// now that the agent is up — the firewall's equivalent of compute's
		// rasputin-mark-good.service. REQUIRED: grub.cfg consumes one TRY per boot,
		// so without this a second ordinary reboot would skip the (already-tried)
		// running slot and fall through to the stale other slot. Backgrounded +
		// best-effort; an error (e.g. ESP not mounted) is logged, never fatal.
		if ab, ok := upBackend.(*updater.OpenWrtABBackend); ok && ab != nil {
			go func() {
				if err := ab.MarkGoodOnBoot(ctx); err != nil {
					log.Printf("rasputin-agent: openwrt-ab boot mark-good: %v", err)
				}
			}()
		}
	}

	// Backup-target storage handlers (design/storage.md §4.8) — enumerate
	// candidate disks, claim one, format it, mount it. Real backend when
	// util-linux is on PATH; if any required tool is missing the subsystem is
	// DISABLED and the missing tool named. It must never fall back to the mock:
	// that is the 2026-09-01 e3bench incident, where fixture disks were offered
	// for a destructive format on real hardware. Force via
	// RASPUTIN_STORAGE_BACKEND=blockdev|mock.
	//
	// Registered on the controlplane and on storage-role nodes only, and
	// deliberately not on every node the way the updater is. `storage.claim` is
	// the one agent verb that force-formats a disk; a compute node or the
	// firewall has nothing that uses it today (#302's data-disk contract is
	// where a storage node will), so arming them would be surface with no
	// consumer. Widen this when something consumes it, not before.
	if role == proto.RoleControlPlane || role == proto.RoleStorage {
		backendChoice := storageBackendFromEnv(autodetectStorageBackend)

		var stBackend storage.Backend
		switch backendChoice {
		case "blockdev":
			bd, err := storage.NewBlockDevBackend(stateDir)
			if err != nil {
				log.Fatalf("rasputin-agent: storage blockdev backend: %v", err)
			}
			stBackend = bd
		case "mock":
			mb, err := storage.NewMockBackend(stateDir)
			if err != nil {
				log.Fatalf("rasputin-agent: storage mock: %v", err)
			}
			stBackend = mb
		case backendUnavailable:
			// The 2026-09-01 e3bench incident lands here now instead of on the
			// mock. Everything else the agent does keeps working — this node
			// still heartbeats, holds the mesh and serves updates; it just
			// cannot enumerate or claim disks, and says so.
			faults.Unavailable("RASPUTIN_STORAGE_BACKEND", []string{"blockdev"}, storageMissingPrereq(),
				"backup-target selection is disabled on this node — no disk can be enumerated or "+
					"claimed, and NO fixture disks are being reported in their place")
		default:
			faults.Reject("RASPUTIN_STORAGE_BACKEND", backendChoice, []string{"blockdev", "mock"},
				"backup-target selection is disabled on this node — no disk can be claimed as a backup target")
		}
		if stBackend != nil {
			// §4.7's staging path, and §4.7's third discipline with it: an
			// orphaned staged archive after a crash or a power cut is a
			// permanent disk leak with no owner and no alert, on the one
			// partition §5's budget table is about. Swept at start, before the
			// write verb is exposed, so a run that died mid-seal cannot leave
			// its bytes there indefinitely.
			//
			// The api writes into this same directory — both halves read
			// RASPUTIN_BACKUP_STAGING_DIR — and it is the ONLY directory the
			// backup write verb will read a file from.
			stagingRoot := storage.StagingRoot(stateDir)
			if err := os.MkdirAll(stagingRoot, 0o700); err != nil {
				log.Printf("rasputin-agent: backup staging dir %s: %v", stagingRoot, err)
			}
			if n, freed := storage.CleanStaging(stagingRoot); n > 0 {
				log.Printf("rasputin-agent: swept %d orphaned staged backup archive(s) from %s (%d bytes)", n, stagingRoot, freed)
			}

			// §6.5: the agent mounts the data disk itself. The rootfs is
			// read-only squashfs, so there is no /etc/systemd/system to write
			// a mount unit into, and a generator baked into the image would
			// mean an `os` change this contract keeps out — the agent already
			// runs as a service and already owns the mount primitive.
			//
			// NOTHING here is fatal, and that is §6.3's first bullet rather
			// than laziness: a data disk that is absent, unreadable, unclaimed
			// or protected must never make a node unbootable. It costs the
			// converse guarantee, which §6.5 records — the mount is only as
			// early as the agent, and nothing mounts the disk if the agent
			// does not start.
			//
			// No api round-trip either: the marker on the platter is the
			// record, the DB row is a cache, so this resolves against local
			// hardware and works with the controlplane unreachable.
			//
			// It runs in its own goroutine, under a deadline, and BOTH are
			// about not wedging startup. A mount(8) against a failing disk
			// blocks in the kernel — uninterruptibly, so the deadline alone
			// would not save a synchronous sweep — and the rest of this
			// agent's startup, the NATS subscriptions included, must not sit
			// behind it. The deadline bounds the I/O rather than driving any
			// state: when it fires, the sweep gives up and says so.
			//
			// The cost is that a deploy arriving in the same second as boot
			// can outrun the mount. What protects an app from that is
			// storage.VerifyDataMarker in the deploy path (§6.3), not this
			// ordering — and nothing places an app on the data disk today,
			// because the per-app placement field §6.4 calls for does not
			// exist yet.
			go func() {
				sweepCtx, cancel := context.WithTimeout(ctx, proto.StorageEnumerateWork+proto.StorageMountWork)
				defer cancel()
				mounts, err := stBackend.MountClaimedData(sweepCtx)
				if err != nil {
					log.Printf("rasputin-agent: storage: could not look for claimed data disks (none were mounted): %v", err)
					return
				}
				storage.LogDataMounts(mounts)
			}()

			subscribe(func(c *nats.Conn) error {
				if _, err := storage.RegisterHandlers(c, nodeID, stBackend, stagingRoot); err != nil {
					return fmt.Errorf("register storage handlers: %w", err)
				}
				return nil
			})
			log.Printf("rasputin-agent: storage backend=%s", stBackend.Name())
		}
	}

	// Tailscale handlers — every node joins the tailnet (per
	// design/control-plane/mesh.md §5). Picks the real backend if the tailscale
	// binary is on PATH; without it mesh join/leave is DISABLED and reported,
	// rather than mocked into looking joined. Force via
	// RASPUTIN_TAILSCALE_BACKEND=mock|tailscale.
	{
		backendChoice := tailscaleChoice
		switch backendChoice {
		case "tailscale":
			rb, err := tailscale.NewRealBackend(trustStore, logger)
			if err != nil {
				log.Fatalf("rasputin-agent: tailscale real backend: %v", err)
			}
			tsBackend = rb
		case "mock":
			mb, err := tailscale.NewMockBackend(filepath.Join(stateDir, "tailscale"), trustStore)
			if err != nil {
				log.Fatalf("rasputin-agent: tailscale mock backend: %v", err)
			}
			tsBackend = mb
		case backendUnavailable:
			faults.Unavailable("RASPUTIN_TAILSCALE_BACKEND", []string{"tailscale"}, tailscaleMissingPrereq(),
				"mesh join/leave is disabled on this node — it will not report itself as meshed "+
					"when it is not")
		default:
			faults.Reject("RASPUTIN_TAILSCALE_BACKEND", backendChoice, []string{"tailscale", "mock"},
				"mesh join/leave is disabled on this node")
		}
		if tsBackend != nil {
			// Re-register after every successful enroll: the registration
			// carries the CA fingerprint this node now trusts, and the api's
			// converge_trust reads it from inventory — without this the api
			// would see the pre-delivery fingerprint until the next reconnect.
			subscribe(func(c *nats.Conn) error {
				if _, err := tailscale.RegisterHandlers(c, nodeID, tsBackend, rereg); err != nil {
					return fmt.Errorf("register tailscale handlers: %w", err)
				}
				return nil
			})
			log.Printf("rasputin-agent: tailscale backend=%s", tsBackend.Name())
		}
	}

	// trust.install, on every node whatever its mesh backend: the bundle is
	// what the agent's HTTPS clients trust, so a node with mesh join disabled
	// still takes it. tailscaled is the one consumer that must be told.
	{
		var reloaders []nodetrust.Reloader
		if tsBackend != nil {
			reloaders = append(reloaders, tsBackend)
		}
		h, err := nodetrust.NewHandler(trustStore, reloaders, rereg, logger)
		if err != nil {
			logger.Log(ctx, logkit.LevelFatal, "rasputin-agent: trust.install handler", "err", err.Error())
			os.Exit(1)
		}
		trustHandler = h
		subscribe(func(c *nats.Conn) error {
			if _, err := trustHandler.Subscribe(c, nodeID); err != nil {
				return err
			}
			return nil
		})
		logger.Info("rasputin-agent: trust bundle", "bundle", trustStore.Path(), "reports", trustHandler.ReportedFingerprint())
	}

	// BMC handlers — the backend itself was constructed before the bus
	// connect (see above) so registration could advertise bmc-targets.
	// Attach subscribes bmc.configure on every agent (a Settings push can
	// turn BMC on) and the power/SoL handlers when a backend is active; it
	// is re-callable, and re-attaches on every new conn.
	subscribe(func(c *nats.Conn) error {
		if err := bmcHost.Attach(c, rereg); err != nil {
			return fmt.Errorf("bmc host attach: %w", err)
		}
		return nil
	})
	defer bmcHost.Shutdown()
	// The BMC endpoint watch (geekdojo/geekdojo-brain#1300): resolved at
	// start, on a swap, and every bmcRecheckInterval (EXCEPTIONS.md EX-5).
	bmcRecheck := make(chan struct{}, 1)
	bmcTicker := time.NewTicker(bmcRecheckInterval)
	defer bmcTicker.Stop()
	go forwardTicks(ctx, bmcTicker.C, bmcRecheck)
	go bmcHost.WatchEndpoint(ctx, bmc.NewResolver(logger), bmcRecheck, logger)
	if bmcHost.Active() {
		adv := bmcHost.Advertisement()
		log.Printf("rasputin-agent: bmc backend=%s (host, targets=%d, pinned=%t)", bmcHost.Name(), len(adv.Targets), adv.Pinned)
	}

	// The guard ran at boot; repair any drift between the roster file and
	// what it applied before the first registration reports it (F-1299-16).
	if rosterHandler != nil {
		rosterHandler.Start(ctx)
	}

	// Every backend is built and every handler is collected — dial. The
	// client subscribes them all on the new conn and then publishes the
	// registration, and keeps doing both for the life of the process.
	//
	// Retry the first connect instead of exiting on failure. On real hardware
	// the firewall can boot before the control plane (it IS the network), so
	// rasputin.local may not resolve yet at startup. Exiting let procd exhaust
	// its respawn budget and the agent never recovered (bench 2026-06-18).
	// Loop here with capped backoff until the control plane appears; only a
	// shutdown signal aborts. After the first success the client re-dials on
	// its own — see agent/internal/bus.
	for attempt := 1; ; attempt++ {
		cerr := client.Dial()
		if cerr == nil {
			break
		}
		wait := min(time.Duration(attempt)*2*time.Second, 30*time.Second)
		log.Printf("rasputin-agent: NATS connect to %s failed (%v); retry %d in %s (control plane may still be coming up)", natsURL, cerr, attempt, wait)
		select {
		case <-ctx.Done():
			log.Fatalf("rasputin-agent: aborted waiting for NATS: %v", ctx.Err())
		case <-time.After(wait):
		}
	}
	if faults.Any() {
		log.Printf("rasputin-agent: ⚠️  started WITH %s — this node is reachable but degraded; "+
			"the control plane has been told, and the detail is above.", faults.Summary())
	}

	// IDS alert tailer — tails snort3's alert_fast log (path comes from the
	// firewall image's /etc/config/snort log_dir UCI option; 99-rasputin
	// seeds it to /var/log/snort) and publishes one event per parsed alert
	// on rasputin.node.<id>.evt.ids.alert. Only firewall-role agents start
	// this loop (compute/controlplane agents don't run snort and have no log
	// to tail). The path override is honored via RASPUTIN_IDS_ALERT_LOG for
	// dev/test; blank means use the default in the ids package.
	if role == proto.RoleFirewall {
		go ids.Run(ctx, client, nodeID, os.Getenv("RASPUTIN_IDS_ALERT_LOG"))
	}

	go runHeartbeats(ctx, client, nodeID)
	// hostAddrs re-registers when an address change alters the set.
	go hostAddrs.Run(ctx, func(ctx context.Context) (<-chan struct{}, error) {
		return netlinkwatch.Subscribe(ctx, netlinkwatch.Config{
			Groups: netlinkwatch.GroupIPv4IfAddr | roster.GroupIPv6IfAddr,
			OnStop: func(err error) {
				logger.Error("rasputin-agent: address subscription ended; hostAddrs changes are sent on the next registration only", "err", err.Error())
			},
		})
	})
	// Disk metric measures the persistent data partition, not "/" (the
	// read-only squashfs rootfs, ~100% by design on the appliance). Default to
	// the agent's own state dir — on the appliance that's
	// /var/lib/rasputin/agent-state, the same partition as Docker + obs data —
	// and statfs is filesystem-level. Overridable if a node's layout differs.
	go metrics.Run(ctx, client, nodeID, storageDataPath, host.Uptime)

	// systemd integration (Buildroot nodes; procd on OpenWrt has no
	// NOTIFY_SOCKET so both calls no-op there). The liveness probe is
	// deliberately scheduling-only: a down NATS connection means the api
	// is restarting and the agent's reconnect loop IS healthy behavior —
	// it must not stop the watchdog pets. See internal/sdnotify.
	sdnotify.Ready()
	sdnotify.StartWatchdog(ctx, func(context.Context) error { return nil })

	<-ctx.Done()
	log.Println("rasputin-agent: shutting down")
}

// uciLANAddr wraps a UCI-backed LAN lookup with the heuristic as a fallback.
//
// ⚠️ On the firewall the default route leaves via WAN, so the generic heuristic
// reports the WAN address as this node's lanIP — which the control plane
// publishes as the node's cluster-DNS answer and as the mesh advertise-routes
// suggestion. Both then point at an interface whose own WAN input policy
// rejects everything but DHCP-renew, ping and IGMP. The box knows the real
// answer, so ask it rather than infer. geekdojo/geekdojo-brain#193.
//
// It NEVER returns empty when the fallback can answer: an absent lanIP wipes
// the node out of cluster DNS entirely, which is worse than the
// wrong-interface answer this exists to fix. Named rather than inlined so that
// guarantee is testable — it is the kind of promise that silently stops being
// true.
func uciLANAddr(lookup func(context.Context) (string, string, error), fallback func() (ip, cidr string)) func() (string, string) {
	return func() (string, string) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ip, cidr, err := lookup(ctx)
		if err != nil || ip == "" {
			log.Printf("rasputin-agent: could not read the LAN address from uci (err=%v, ip=%q); "+
				"falling back to the default-route heuristic, which on a router reports the WAN address", err, ip)
			return fallback()
		}
		return ip, cidr
	}
}

// registrationFacts is everything this node REPORTS about itself on a
// registration, as opposed to what it is (id, role, hardware).
//
// It is a struct rather than more parameters because the list changes: the
// migration plan adds one fact per cutover it wants to wait on (§7 4.0), and
// removes it with the cutover (tokenSource went with
// geekdojo/geekdojo-brain#539). Each new one is a field and one line in
// publishRegistered's metadata block — never a second reporting site, which is
// how two facts about the same node start disagreeing.
type registrationFacts struct {
	// TrustFingerprint reports which trust bundle this node holds (or that a
	// reload is pending), or nil when it cannot say.
	TrustFingerprint func() string
	// NodeKeys are this node's registered key SPKI hashes.
	NodeKeys proto.NodeKeys
	// Roster reports the roster the SSH guard applied and the guard's state
	// (roster.Handler.Report), or nil on a node without the handler.
	Roster func() (clusterRoster, sshGuard string)
	// HostAddrs reports this node's interface addresses, or nil.
	HostAddrs func() []string
	// RunnerWorker is whether this node answers the runner-worker verbs
	// (wireRunnerWorker), and so advertises proto.CapabilityRunnerWorker.
	RunnerWorker bool
}

func publishRegistered(nc *nats.Conn, nodeID string, role proto.NodeRole, storage *proto.StorageInfo, bmcAdv *bmc.Advertisement, faults *configfault.Set, lanAddr func() (ip, cidr string), facts registrationFacts) {
	meta := map[string]any{}
	// This node's registered key SPKIs (geekdojo/geekdojo-brain#514) — the
	// public half only, never the key. Every connection this agent makes is
	// TLS with the server verified by the bus pin (bus.New refuses to build a
	// client without one), so the report never crosses an unauthenticated
	// wire (geekdojo/geekdojo-brain#517).
	if len(facts.NodeKeys) > 0 {
		meta[proto.MetadataNodeKeys] = facts.NodeKeys
	}
	// Which controlplane CA this node trusts, as a fingerprint — never the PEM. The
	// api compares it with its own on every mesh.reconcile and re-delivers
	// the CA when they differ (converge_trust; e3bench 2026-09-04, where an
	// identity restore changed the api's CA under an enrolled node).
	if facts.TrustFingerprint != nil {
		if fp := facts.TrustFingerprint(); fp != "" {
			meta[proto.MetadataTrustFingerprint] = fp
		}
	}
	// The SSH guard's report and the host addresses
	// (geekdojo/geekdojo-brain#1299). Absent when empty, so an api reads a
	// node that holds no roster as reporting none.
	if facts.Roster != nil {
		cr, guard := facts.Roster()
		if cr != "" {
			meta[proto.MetadataClusterRoster] = cr
		}
		if guard != "" {
			meta[proto.MetadataSSHGuard] = guard
		}
	}
	if facts.HostAddrs != nil {
		if addrs := facts.HostAddrs(); addrs != nil {
			meta[proto.MetadataHostAddrs] = addrs
		}
	}
	lanIP, lanCIDR := lanAddr()
	if cidr := lanCIDR; cidr != "" {
		// Carried in Metadata rather than as a top-level field so the
		// shared proto.NodeRegisteredEvt stays small / additive: anything
		// that needs the value reads metadata["primaryLanCidr"]. The api's
		// mesh enroll-defaults endpoint surfaces it to the UI as the
		// suggested advertise route, so it is the NETWORK (192.168.1.0/24),
		// never this node's address with a mask — the top-level LANIP
		// carries the address.
		meta["primaryLanCidr"] = cidr
	}
	// Configuration faults ride along on every registration, so a node that
	// survived a bad node.env says so to the control plane rather than only to
	// a journal nobody is tailing. Absent entirely on a healthy node. See
	// agent/internal/configfault and proto.MetadataConfigFaults (#89).
	if faults != nil {
		if fs := faults.Metadata(); fs != nil {
			meta[proto.MetadataConfigFaults] = fs
		}
	}
	// Every agent of this build presents its agent key on backup transfer
	// (quiesce.New), on every role: the api routes such a node to its node
	// listener, and refuses a node without the capability by name
	// (storage.TransferRouter).
	caps := []string{proto.CapabilityKeyBoundTransfer}
	if facts.RunnerWorker {
		caps = append(caps, proto.CapabilityRunnerWorker)
	}
	if bmcAdv != nil {
		// This node hosts an active BMC backend: advertise the reachable
		// targets so the api/UI gate power + console per-node (bmc.md
		// §2a), the applied settings-config hash so the api can re-push
		// after a miss or reflash, and the env-pin marker so Settings
		// renders read-only (bmc-settings.md §4-5). BMC-off nodes
		// advertise nothing — hard off.
		caps = append(caps, proto.CapabilityBMCTargets)
		meta[proto.MetadataBMCTargets] = bmcAdv.Targets
		meta[proto.MetadataBMCCapabilities] = bmcAdv.Capabilities
		if bmcAdv.ConfigHash != "" {
			meta[proto.MetadataBMCConfigHash] = bmcAdv.ConfigHash
		}
		if bmcAdv.Pinned {
			meta[proto.MetadataBMCConfigPinned] = true
		}
		if len(bmcAdv.EndpointAddrs) > 0 {
			meta[proto.MetadataBMCEndpointAddrs] = bmcAdv.EndpointAddrs
		}
	}
	ev := proto.NodeRegisteredEvt{
		NodeID:       nodeID,
		Role:         role,
		Hostname:     host.Hostname(),
		AgentVersion: AgentVersion,
		ImageVersion: host.ImageVersion(),
		// The agent ships per-arch (one binary per OS image arch), so the
		// compile-time GOARCH is the node's CPU arch.
		Architecture: runtime.GOARCH,
		// The node's LAN IPv4, re-detected here so every (re)connect carries the
		// current address — the reboot-time IP churn from making no DHCP
		// reservations lands as a fresh registration (ADR-0004 §8).
		LANIP:        lanIP,
		Capabilities: caps,
		Metadata:     meta,
		Storage:      storage,
		// The kernel's identity for this boot, so the update saga can tell a
		// post-reboot registration from the pre-reboot agent still answering
		// (ADR-0005 Decision 1). Read per publish rather than cached at
		// startup: the file cannot change under a running process, and
		// re-reading keeps this consistent with the precheck handler.
		BootID: host.BootID(),
		Ts:     time.Now().UTC(),
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		log.Printf("rasputin-agent: marshal registered: %v", err)
		return
	}
	if err := nc.Publish(proto.NodeRegisteredSubject(nodeID), payload); err != nil {
		log.Printf("rasputin-agent: publish registered: %v", err)
		return
	}
	log.Printf("rasputin-agent: registered as %s (role=%s)", nodeID, role)
}

// runHeartbeats publishes a heartbeat every heartbeatInterval on the current
// bus connection. A run of publish failures — the bus is down, the client is
// re-dialing — logs once and is counted, not written every 10s (bus.Squelch).
func runHeartbeats(ctx context.Context, pub bus.Publisher, nodeID string) {
	t := time.NewTicker(heartbeatInterval)
	defer t.Stop()
	subj := proto.NodeHeartbeatSubject(nodeID)
	publishLog := bus.Squelch{What: "publish heartbeat"}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if system.IsMuted() {
				continue
			}
			hb := proto.HeartbeatEvt{
				NodeID:       nodeID,
				Uptime:       host.Uptime().String(),
				AgentVersion: AgentVersion,
				Ts:           time.Now().UTC(),
			}
			payload, err := json.Marshal(hb)
			if err != nil {
				log.Printf("rasputin-agent: marshal heartbeat: %v", err)
				continue
			}
			publishLog.Report(pub.Publish(subj, payload))
		}
	}
}

func handlePing(nodeID string, m *nats.Msg) {
	var cmd proto.DiagPingCmd
	if err := json.Unmarshal(m.Data, &cmd); err != nil {
		log.Printf("rasputin-agent: ping: bad cmd: %v", err)
		return
	}
	pong := proto.DiagPongEvt{
		JobID:    cmd.JobID,
		NodeID:   nodeID,
		Hostname: host.Hostname(),
		Uptime:   host.Uptime().String(),
		// Which boot is answering. diag.ping is the one command every agent
		// answers, so this is how the control plane verifies a reboot or a
		// BMC reset of a node whatever its role or update backend.
		BootID: host.BootID(),
		Ts:     time.Now().UTC(),
	}
	payload, err := json.Marshal(pong)
	if err != nil {
		log.Printf("rasputin-agent: ping: marshal pong: %v", err)
		return
	}
	if err := m.Respond(payload); err != nil {
		log.Printf("rasputin-agent: ping: respond: %v", err)
	}
}

func handleHealth(ctx context.Context, nodeID string, role proto.NodeRole, m *nats.Msg, injectFailure bool) {
	var cmd proto.DiagHealthCmd
	_ = json.Unmarshal(m.Data, &cmd) // JobID is optional; ignore decode errors
	// Bound the checks so a hung command can't hold the reply past the saga's
	// health-check timeout.
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ack := health.Check(cctx, role)
	// FaultFailHealth: answer unhealthy AFTER running the real battery, so the
	// reply is shaped exactly like a genuine failure rather than a special case
	// the api might treat differently. Drives the mark-bad branch — the one that
	// unconfirms inventory instead of recording a version, because the node is
	// on the new slot but about to revert away from it.
	if injectFailure {
		log.Printf("rasputin-agent: ⚠️  FAULT %s: reporting UNHEALTHY (real result was ok=%v)",
			updater.FaultFailHealth, ack.OK)
		ack.OK = false
		ack.Detail = "fault injection: " + string(updater.FaultFailHealth)
	}
	ack.JobID = cmd.JobID
	ack.NodeID = nodeID
	payload, err := json.Marshal(ack)
	if err != nil {
		log.Printf("rasputin-agent: health: marshal ack: %v", err)
		return
	}
	if err := m.Respond(payload); err != nil {
		log.Printf("rasputin-agent: health: respond: %v", err)
	}
}

// clusterName returns the cluster's mDNS name — "<cluster-id>.local".
//
// Both places the agent needs it mean the SAME name: on the controlplane the
// name guard defends the node's own, and on the firewall hostsync republishes
// the control plane's into dnsmasq. One cluster, one name.
//
// RASPUTIN_CLUSTER_ID reaches the agent from node.env on rasputin-os, and from
// the seed via UCI + procd on the firewall. It defaults to "rasputin" per
// ADR-0003, so a node that predates per-cluster naming — or one whose operator
// never chose a name — derives exactly "rasputin.local", the literal both call
// sites used to hardcode.
func clusterName() string {
	return clusterID() + ".local"
}

// hostsyncNames is every name the firewall publishes at the control plane's
// address: the console's <cid>.local and the home sign-in door's
// sso-<cid>.local (Identity 4.15), both built by their one constructor.
// clusterName() stays first because hostsync names its file after element 0,
// the file an upgraded firewall already holds.
func hostsyncNames() []string {
	return []string{clusterName(), proto.SignInHomeFQDN(clusterID())}
}

// hostOf strips the port from a host:port, returning "" for anything it cannot
// parse. Extracted from the clusterdns wiring so the parse is testable: it
// returns "" on failure, which reads as "we do not know where the control plane
// is" — an existing DNS pin is then probed rather than confirmed off the bus —
// a silent path worth having a test on.
func hostOf(addr string) string {
	if addr == "" {
		return ""
	}
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	return h
}

// clusterID is the bare cluster id, without the .local suffix clusterName
// appends. clusterdns needs it raw because it derives two domains from it —
// the mDNS name and the internal zone apex.
func clusterID() string {
	id := strings.TrimSpace(os.Getenv("RASPUTIN_CLUSTER_ID"))
	if id == "" {
		id = "rasputin"
	}
	return id
}

// rolesAsStrings renders proto.AllRoles for an operator-facing message. The
// valid options belong in the error: a typo should be self-correcting without
// anyone reading the source.
func rolesAsStrings() []string {
	out := make([]string, 0, len(proto.AllRoles))
	for _, r := range proto.AllRoles {
		out = append(out, string(r))
	}
	return out
}

// pinSourcePath is the file a resolved pin came from, "" for the environment.
func pinSourcePath(source, pinFile, cpPinFile string) string {
	switch source {
	case "file":
		return pinFile
	case "controlplane":
		return cpPinFile
	}
	return ""
}

// faultText renders one pin-source fault for the log, "" for none.
func faultText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// bmcConfigFromEnv reads every RASPUTIN_BMC_* driver setting into the
// registry's Config. It is a named function purely so a test can hold it
// against bmc.Config's field set: the turingpi driver shipped with its
// six env vars documented in registry.go and read by NOBODY (CP #46), so
// RASPUTIN_BMC_BACKEND=turingpi died at construction and took the agent
// down with it. Every backend unit test builds Config directly, so no
// test could see the gap. TestBMCConfigFromEnvCoversEveryField closes it
// for the next driver too.
func bmcConfigFromEnv(bmcStateDir string) bmc.Config {
	return bmc.Config{
		StateDir:       bmcStateDir,
		BitScopeDev:    os.Getenv("RASPUTIN_BMC_BITSCOPE_DEV"),
		BitScopeUnlock: os.Getenv("RASPUTIN_BMC_BITSCOPE_UNLOCK"),
		BitScopeMap:    os.Getenv("RASPUTIN_BMC_BITSCOPE_MAP"),
		MockTargets:    splitCSV(os.Getenv("RASPUTIN_BMC_MOCK_TARGETS")),

		TuringPiEndpoint: os.Getenv("RASPUTIN_BMC_TURINGPI_ENDPOINT"),
		TuringPiUser:     os.Getenv("RASPUTIN_BMC_TURINGPI_USER"),
		TuringPiPass:     os.Getenv("RASPUTIN_BMC_TURINGPI_PASS"),
		TuringPiMap:      os.Getenv("RASPUTIN_BMC_TURINGPI_MAP"),
		TuringPiPin:      os.Getenv("RASPUTIN_BMC_TURINGPI_PIN"),
	}
}

// retiredBMCEnv are the env vars that used to configure BMC TLS: a cert-DER
// fingerprint, and a switch that turned verification off entirely
// (geekdojo/geekdojo-brain#548). They are not read any more. A box still
// carrying one is told so at start rather than being silently reconfigured:
// with no RASPUTIN_BMC_TURINGPI_PIN the backend refuses to construct, the
// agent comes up BMC-off, and this line says which value to replace. That is
// the env-path equivalent of the "re-detect needed" a stored selection gets.
var retiredBMCEnv = []string{
	"RASPUTIN_BMC_TURINGPI_FINGERPRINT",
	"RASPUTIN_BMC_TURINGPI_INSECURE",
}

// retiredBMCEnvInUse reports why a turingpi env selection cannot be honoured,
// or "" when it can. Two cases, and they read differently to an operator: a
// retired variable is still set (their configuration says something this agent
// no longer does), or no pin was resolved at all (it says nothing about trust).
//
// pin comes from bmcConfigFromEnv, the declared resolver
// (.github/security-resolvers.tsv R15) — this function does not read the pin
// variable itself, so there is exactly one place that does and exactly one
// place whose fail-closed behaviour has to be table-tested.
//
// Only the turingpi backend is affected; every other kind is left alone.
func retiredBMCEnvInUse(kind, pin string) string {
	if kind != "turingpi" {
		return ""
	}
	for _, key := range retiredBMCEnv {
		if strings.TrimSpace(os.Getenv(key)) != "" {
			return key + " is set, and BMC TLS is not configured that way any more: the board is trusted by one pin (RASPUTIN_BMC_TURINGPI_PIN, the same form as the bus pin)"
		}
	}
	if strings.TrimSpace(pin) == "" {
		return "RASPUTIN_BMC_TURINGPI_PIN is not set, and there is no unpinned mode"
	}
	return ""
}

// splitCSV splits a comma-separated env value, trimming whitespace and
// dropping empty entries; "" yields nil.
func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// agentStateDir resolves the agent's state directory.
// $RASPUTIN_AGENT_STATE_DIR is used verbatim when set — deployed images
// set it to an absolute path on persistent storage (one agent per host,
// so no per-node suffix). The dev default is ./agent-state/<nodeID>
// relative to cwd; the nodeID suffix keeps multiple dev agents started
// from the same repo checkout apart.
// updaterStateDir is the one place the updater's state directory is derived.
// The fault marker lives here and must be looked for here — deriving it twice
// is what let the arm and consume sites disagree (bench 2026-08-13).
func updaterStateDir(stateDir string) string { return filepath.Join(stateDir, "updater") }

// EnvControlplanePinFile overrides where the CONTROLPLANE's own agent reads
// the pin its api writes. It exists for a dev box whose api runs on a data dir
// that is not /var/lib/rasputin.
const EnvControlplanePinFile = "RASPUTIN_BUS_PIN_FILE"

// controlplanePinFile resolves the controlplane's own pin source: the file the
// api writes beside the join token it mints for its own agent
// (proto.BusAgentPinPath). When it holds a valid pin it wins over
// RASPUTIN_BUS_PIN and the saved pin file. See bus.ResolvePin.
//
// It is a resolver, not an inline read, because it decides whether a pin
// source exists at all (.github/security-resolvers.tsv). Two rules, and both
// are fail-closed in the direction that matters:
//
//   - Only the controlplane role gets a path. Every other role gets "", so no
//     compute or firewall node can be pointed at a file the api wrote for a
//     different machine, whatever the environment says.
//   - A controlplane ALWAYS gets a path: an unset or blank override falls back
//     to the appliance location rather than to "". Returning "" would silently
//     drop the source, and a self-initialised controlplane — which has no
//     seeded pin — would be left with no pin at all, and so off the bus.
//
// What the file CONTAINS is not this function's business: a path that does not
// exist contributes nothing, and one that exists with an unusable pin is a
// fault; a node that ends up with no pin refuses to dial (bus.ResolvePin).
func controlplanePinFile(role proto.NodeRole) string {
	if role != proto.RoleControlPlane {
		return ""
	}
	if v := strings.TrimSpace(os.Getenv(EnvControlplanePinFile)); v != "" {
		return v
	}
	return proto.BusAgentPinPath
}

func agentStateDir(nodeID string) string {
	if v := os.Getenv("RASPUTIN_AGENT_STATE_DIR"); v != "" {
		return v
	}
	return filepath.Join("agent-state", nodeID)
}

// backendUnavailable is what every autodetect below returns when no REAL
// backend's prerequisites are met on this node.
//
// ⚠️ It is NOT "mock". Autodetecting to mock is the 2026-09-01 e3bench
// incident: a missing `wipefs` in the OS image made storage.ToolingAvailable()
// false, the storage autodetect answered "mock", and a real n100 controlplane
// reported three fixture disks that do not exist in it — with ok:true — into
// the backup-target picker, one confirmation away from formatting a device that
// was not there. Mock is opt-in and never inferred; see agent/internal/
// configfault for the full argument.
//
// Empty string rather than a sentinel word so it can never collide with a
// backend name an operator might type, and so the `case backendUnavailable`
// arms below also catch RASPUTIN_*_BACKEND="" (set-but-empty in node.env).
const backendUnavailable = ""

// autodetectDockerBackend returns "docker" if the docker CLI is on PATH, and
// backendUnavailable otherwise — app deploy/start/stop is then disabled rather
// than pretend-served by the mock, whose Deploy reports AppStatusRunning and
// "pretend-deployed" for a container that does not exist.
//
// On a dev box without Docker, ask for the mock explicitly:
// RASPUTIN_DOCKER_BACKEND=mock.
func autodetectDockerBackend() string {
	if _, err := exec.LookPath("docker"); err == nil {
		return "docker"
	}
	return backendUnavailable
}

// dockerMissingPrereq names what autodetectDockerBackend could not find.
func dockerMissingPrereq() string { return "the docker CLI is not on PATH" }

// caddyBinary returns the caddy binary path (RASPUTIN_CADDY_BIN override, else
// `caddy` on PATH), or "" when absent — the node-local proxy then stays off and
// leaves are still delivered/stored for when it appears.
func caddyBinary() string {
	if p := strings.TrimSpace(os.Getenv("RASPUTIN_CADDY_BIN")); p != "" {
		return p
	}
	if p, err := exec.LookPath("caddy"); err == nil {
		return p
	}
	return ""
}

// tailnetInterface is tailscaled's interface. Its IPv4 address is the node's
// tailnet address, read from the kernel on every reconcile, so the proxy's
// tailnet server appears once enrollment completes and follows the address.
const tailnetInterface = "tailscale0"

// newRebooter builds the agent's one Rebooter. It simulates only when the
// update backend choice is exactly "mock" — a value autodetectUpdaterBackend
// never returns, so it can only have been asked for by name — and the running
// image is a dev build. Every other combination, including a choice that is
// unavailable, unrecognised or empty, reboots for real.
func newRebooter(nodeID string, pub system.Publisher, updateBackendChoice, imageVersion string, reregister func()) *system.Rebooter {
	rb := system.NewRebooter(nodeID, pub)
	if updateBackendChoice == "mock" {
		rb.EnableSimulation(imageVersion, reregister)
	}
	return rb
}

// autodetectUpdaterBackend picks the OS-update backend. The firewall runs
// OpenWrt (no RAUC package exists for it) and updates via the custom A/B
// backend — selected when the node is firewall-role AND actually on OpenWrt
// (/etc/config/firewall present, same signal autodetectUCIBackend uses). Every
// other node uses `rauc` when the CLI is on PATH, else backendUnavailable. The
// env override (RASPUTIN_UPDATE_BACKEND) forces any of rauc|openwrt-ab|mock.
//
// ROLE MATTERS HERE, and it was the one place worth checking before making
// absence disabling: a firewall node legitimately has no `rauc`, and this
// function already accounts for that — firewall-role nodes are never asked for
// it. What each role needs is therefore what each role actually has, and a
// missing prerequisite means the node genuinely cannot take an image:
//
//   - firewall WITHOUT /etc/config/firewall is not on OpenWrt at all, so
//     openwrt-ab's ESP/GRUB-counter machinery has nothing to drive;
//   - compute/controlplane/storage WITHOUT rauc has no A/B updater.
//
// Neither may fall back to the mock. The mock's Install reports success and
// SetReregisterHook fakes the post-reboot re-registration, so the node.update
// saga COMMITS: the fleet run goes green, the canary gate passes, and the
// failure budget is never charged — for an image that was never written. A
// disabled updater fails the saga honestly instead (ErrNoResponders, the same
// shape as a node that is down), which is a result an operator can act on.
func autodetectUpdaterBackend(role proto.NodeRole) string {
	if role == proto.RoleFirewall {
		if _, err := os.Stat("/etc/config/firewall"); err == nil {
			return "openwrt-ab"
		}
		return backendUnavailable
	}
	if _, err := exec.LookPath("rauc"); err == nil {
		return "rauc"
	}
	return backendUnavailable
}

// updaterExpectedFor names the real backend this role would have used, so the
// fault says "openwrt-ab" on the firewall and "rauc" everywhere else rather
// than listing a backend the node could never have run.
func updaterExpectedFor(role proto.NodeRole) []string {
	if role == proto.RoleFirewall {
		return []string{"openwrt-ab"}
	}
	return []string{"rauc"}
}

// updaterMissingPrereq names what autodetectUpdaterBackend could not find, in
// the terms that role actually needs.
func updaterMissingPrereq(role proto.NodeRole) string {
	if role == proto.RoleFirewall {
		return "/etc/config/firewall is not present, so this firewall-role node is not running OpenWrt"
	}
	return "the rauc CLI is not on PATH"
}

// autodetectUCIBackend returns "uci" when the agent is running on a real
// OpenWrt system — the uci CLI on PATH AND /etc/config/firewall present —
// "mock" otherwise. Mirrors autodetectTailscaleBackend; the env-var
// override (RASPUTIN_UCI_BACKEND) lets the user force one or the other.
// The config-file check matters: a dev box could have a stray `uci`
// binary installed, but only a real OpenWrt root has /etc/config/firewall.
// autodetectStorageBackend picks the backup-target backend: the real one when
// every util-linux tool it shells out to is on PATH, else backendUnavailable —
// a backend that discovers a missing tool halfway through a repartition is
// worse than one that never started.
//
// ⚠️ THIS IS THE FUNCTION FROM THE 2026-09-01 INCIDENT. It used to return
// "mock" here. On e3bench — a real n100 controlplane — `wipefs` was absent from
// the OS image, so this returned "mock" and storage.enumerate answered:
//
//	{"backend":"mock","ok":true,"candidates":[
//	  {"model":"CT500P3SSD8"},{"model":"CT2000P3SSD8"},
//	  {"model":"SanDisk Ultra","partitions":[{"fsType":"exfat","label":"MYSTUFF"}]}]}
//
// None of those disks exist in that machine. The operator would have seen them
// in Storage → Backups and could have confirmed a destructive format against a
// device that was not there — and `storage.claim` is the one agent verb that
// force-formats a disk. The mock's own doc explains why it is so convincing: it
// models disks, partitions and live mounts precisely so the safety rules can be
// tested against it. That fidelity is exactly what makes it dangerous to infer.
//
// Disabling storage is safe to do this way: the handlers simply do not
// register, so the controlplane still heartbeats, holds the mesh and serves
// updates, and only the disk verbs are gone.
func autodetectStorageBackend() string {
	if storage.ToolingAvailable() {
		return "blockdev"
	}
	return backendUnavailable
}

// storageMissingPrereq names the util-linux tools that are not on PATH — the
// sentence the incident needed. Never called when tooling is complete.
func storageMissingPrereq() string {
	missing := storage.MissingTools()
	if len(missing) == 0 {
		return "the block tooling is incomplete"
	}
	return "not on PATH: " + strings.Join(missing, ", ")
}

func autodetectUCIBackend() string {
	return autodetectUCIBackendAt(defaultFirewallConfig)
}

// defaultFirewallConfig is the OpenWrt firewall config whose presence proves
// this is a real OpenWrt root rather than a dev box with a stray `uci`.
const defaultFirewallConfig = "/etc/config/firewall"

// autodetectUCIBackendAt is the testable core — the firewall config path
// is a parameter so tests don't need a real /etc/config/firewall.
//
// Returns backendUnavailable rather than "mock" when this is not a real
// OpenWrt root. The mock here is the sharpest lie of the five after storage:
// it is file-backed, so an operator who adds a deny rule gets an applied-looking
// ack and a rule list that reads back correctly, while the actual firewall has
// no such rule. A security control believed to be enforced and absent is worse
// than one visibly disabled.
func autodetectUCIBackendAt(firewallConfig string) string {
	if _, err := exec.LookPath("uci"); err != nil {
		return backendUnavailable
	}
	if _, err := os.Stat(firewallConfig); err != nil {
		return backendUnavailable
	}
	return "uci"
}

// uciMissingPrereq names which of the two OpenWrt signals is absent.
func uciMissingPrereq() string { return uciMissingPrereqAt(defaultFirewallConfig) }

func uciMissingPrereqAt(firewallConfig string) string {
	if _, err := exec.LookPath("uci"); err != nil {
		return "the uci CLI is not on PATH, so this is not a real OpenWrt root"
	}
	return firewallConfig + " is not present, so this is not a real OpenWrt root " +
		"(a stray uci binary on a dev box is not enough)"
}

// trustBundlePath is where this agent keeps its trust bundle: the per-image
// path (nodetrust.BundlePath) on every backend but the mock, which keeps it
// in the agent's own state dir as it always has, so a dev agent run as an
// ordinary user can install one (it cannot write /var/lib/rasputin/mesh).
func trustBundlePath(tailscaleBackend, stateDir string) string {
	if tailscaleBackend == "mock" {
		return filepath.Join(stateDir, "tailscale", "tailscaled-ca.pem")
	}
	return nodetrust.BundlePath()
}

// autodetectTailscaleBackend returns "tailscale" if the tailscale CLI is
// on PATH, backendUnavailable otherwise. v0 only checks for the binary —
// `tailscale status` would prove tailscaled is alive but adds 1-2s to startup;
// we let the first enroll fail loudly if the daemon isn't running.
//
// Not mock: the mock's Enroll writes file-backed state and reports a joined
// tailnet, so the control plane would record the node as meshed and route to a
// tailnet IP it never obtained. "Mesh join is disabled" is a fact an operator
// can fix; "joined" when it did not is a fact they will act on wrongly.
func autodetectTailscaleBackend() string {
	if _, err := exec.LookPath("tailscale"); err == nil {
		return "tailscale"
	}
	return backendUnavailable
}

// tailscaleMissingPrereq names what autodetectTailscaleBackend could not find.
func tailscaleMissingPrereq() string { return "the tailscale CLI is not on PATH" }
