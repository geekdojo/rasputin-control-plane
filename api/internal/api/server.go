package api

import (
	"context"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"os"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/alerts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/bmc"
	"github.com/geekdojo/rasputin-control-plane/api/internal/breakglass"
	"github.com/geekdojo/rasputin-control-plane/api/internal/busauth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalog"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalogsync"
	"github.com/geekdojo/rasputin-control-plane/api/internal/console"
	"github.com/geekdojo/rasputin-control-plane/api/internal/firewall"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/outside"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/metrics"
	"github.com/geekdojo/rasputin-control-plane/api/internal/obs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/releases"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
	"github.com/geekdojo/rasputin-control-plane/api/internal/updater"
	"github.com/geekdojo/rasputin-control-plane/backupxfer"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// Server bundles the HTTP handlers for the api.
type Server struct {
	// operatorSecrets serves GET/PUT /api/apps/{id}/secrets
	// (geekdojo/geekdojo-brain#604).
	operatorSecrets operatorSecretsService
	// poolCredentials serves PUT/DELETE /api/apps/{id}/runner-pool/github-app
	// (geekdojo/geekdojo-brain#1223); nil answers 503. Set by
	// SetPoolCredentials.
	poolCredentials poolCredentials
	// runnerPools serves GET /api/apps/{id}/runner-pool
	// (geekdojo/geekdojo-brain#1228); nil answers 503. Set by
	// SetRunnerPools.
	runnerPools runnerPoolViewer
	// nodeClaims are the runner-pool holds (geekdojo/geekdojo-brain#1229);
	// nil reads nothing. Set by SetNodeClaims.
	nodeClaims nodeClaims
	// nodeApps removes a removed node's apps and their secrets
	// (geekdojo/geekdojo-brain#783).
	nodeApps nodeAppRemover
	// bmcCSR signs a Super4C BMC's certificate request for POST
	// /api/bmc/csr (geekdojo/geekdojo-brain#1065).
	bmcCSR          bmcCSRSigner
	store           *jobs.Store
	runner          *jobs.Runner
	inv             *inventory.Store
	invSvc          *inventory.Service
	fw              *firewall.Store
	fwState         firewallState
	fwIntents       intentWriter
	apps            *apps.Store
	catalog         *catalog.Catalog
	catalogStore    *catalogsync.Store
	catalogPoller   *catalogsync.Poller
	metrics         *metrics.Store
	updater         *updater.Store
	updaterVerifier *updater.Verifier
	backup          *storage.Store
	backupIngest    *backupxfer.Ingest
	// restore is the first-run restore surface (design/storage.md §4.5,
	// #291); nil keeps its routes at 503. restoreRestart is what a prepared
	// restore calls to have the process exit and come back on the restored
	// identity — main.go's shutdown, so the unit restarts it.
	restore        *storage.RestoreConfig
	restoreRestart func()
	// appRestore and restoreEgress are the app-volume restore surface
	// (design/storage.md §4.5 phase 2, #291); nil keeps their routes at 503.
	appRestore    *storage.RestoreAppConfig
	restoreEgress *storage.RestoreEgress
	bundleDir     string
	trustDir      string
	mesh          *mesh.Service
	// nodeTrust is the api's node trust bundle, for the devices view's
	// trust reading (SetNodeTrust); nil reads every node as current.
	nodeTrust   trustFingerprinter
	bmc         *bmc.Service
	bmcSessions *bmc.SessionManager
	setup       *setup.Service
	// console is the console root password store (#587). nil keeps its
	// routes at 503.
	console *console.Store
	alerts  *alerts.Service
	// backupStates is the per-app backup derivation the /api/apps rows carry
	// as `backup` (design/storage.md §4.4, #298); nil omits the field.
	backupStates *storage.BackupStates
	auth         *auth.Service
	// resetter decides an administrator's password reset
	// (geekdojo/geekdojo-brain#992); nil answers 503 identity_not_ready.
	resetter resetChecker
	// resetAcks decides the reset's acknowledgement
	// (geekdojo/geekdojo-brain#1020); nil answers 503 identity_not_ready.
	resetAcks AccountAcker
	// accountsDirectory, accountGroups, accountsStatus and accountsNotifier
	// are the Accounts page's reads and its socket
	// (geekdojo/geekdojo-brain#1020), set under keycloak only.
	accountsDirectory AccountsDirectory
	accountGroups     AccountGroups
	accountsStatus    *AccountsStatusDeps
	accountsNotifier  AccountsNotifier
	// accountsDefs are the roles, policy and claims reads
	// (geekdojo/geekdojo-brain#1021), set under keycloak only.
	accountsDefs *AccountsDefsDeps
	// roles is the role table GET /api/roles answers from
	// (geekdojo/geekdojo-brain#1286); nil answers 503 roles_unavailable.
	roles RoleTables
	// accountRequests decides every account change
	// (geekdojo/geekdojo-brain#994); nil answers 503 identity_not_ready.
	accountRequests AccountRequester
	// netCreds are a person's own network credentials
	// (geekdojo/geekdojo-brain#1044); nil answers 503 identity_not_ready.
	netCreds NetworkCredentials
	// signingKey decides the signing key's compromise rotation
	// (geekdojo/geekdojo-brain#1033); nil answers 503 identity_not_ready.
	signingKey SigningKeyRotation
	// outsideApps, reimports, signingCert and modeReader answer the outside
	// apps' routes (geekdojo/geekdojo-brain#1032), under keycloak only.
	outsideApps OutsideApps
	reimports   Reimports
	signingCert SigningCert
	modeReader  ModeReader
	// appSSOIssuer is the issuer GET /api/apps/{id}/sso shows a manual
	// app's owner (geekdojo/geekdojo-brain#1027).
	appSSOIssuer appSSOIssuer
	// signInApps answers GET /api/me/apps (SetSignInApps,
	// geekdojo/geekdojo-brain#1029).
	signInApps SignInAppsReader
	// profileReader and profileChanges are Profile's reads and changes
	// (geekdojo/geekdojo-brain#319); nil answers 503 identity_not_ready.
	profileReader  ProfileReader
	profileChanges ProfileChanges
	// personDevices and deviceRequests are a person's own private-network
	// devices and their removal (geekdojo/geekdojo-brain#1036), set under
	// keycloak only; nil answers 503 identity_not_ready.
	personDevices  PersonDevices
	deviceRequests DeviceRequester
	// waiting counts the accounts waiting for access
	// (geekdojo/geekdojo-brain#990), set under keycloak only.
	waiting   WaitingCounter
	obs       *obs.Status
	busTokens *busauth.Store
	nc        *nats.Conn
	uiDir     string
	// releaseSource discovers the latest releases from the public channel
	// (Check for Updates). nil when not configured — the endpoints then
	// return 503. releaseChannel is the default channel ("stable" | "dev").
	releaseSource  releases.Source
	releaseChannel string
	// releaseDownloadBase is the asset host (https://github.com) used to resolve
	// the public flashable node image for GET /api/cluster/node-image (the
	// one-command flasher); overridable for tests. The OS source repo itself
	// comes from the releases registry (ADR-0002).
	releaseDownloadBase string
	// applyDNSForwarding reconciles the CP nameserver's AA-11 forwarding stub
	// from the persisted setting and returns the effective upstream. nil when the
	// nameserver isn't running (RASPUTIN_DNS=off). Wired by main after NewServer.
	applyDNSForwarding func(context.Context) (effectiveUpstream string, fellBack bool, err error)
	// hostLANInfo returns the control plane's LAN IP + MAC for the DHCP-reservation
	// guidance surfaced in the DNS-forwarding view (AA-11). nil until main wires it.
	hostLANInfo func() (ip string, mac string)
	// rotateAppLeaf re-mints an app's TLS leaf when its SANs drift, so a LAN
	// exposure change (#197) takes effect immediately instead of waiting for
	// the rotation sweep. nil when there is no controlplane CA (dev, or a cluster that
	// never enrolled) — the exposure flip still persists and still changes DNS;
	// only the proxy half waits.
	rotateAppLeaf apps.LeafRotator
	// composeStash holds custom composes submitted to PUT
	// /api/apps/{id}/compose until their app.edit job ends (#410).
	composeStash *apps.ComposeStash
	// selfNodeID is the node hosting this api. Read from the same env the saga's
	// SystemUpdateConfig is built from, so the plan preview excludes the
	// controlplane exactly as the real cascade does. Empty off-appliance.
	selfNodeID string
	// bus is the bus TLS state: the live pin, or which file failed and why
	// (geekdojo/geekdojo-brain#517). Never nil: NewServer refuses one.
	bus BusState
	// log is the injected structured logger the handlers this change wrote
	// log through (writeCodedError). Never nil.
	log *slog.Logger
	// newCorrelationID yields the id a coded error carries in its body and
	// its log entry. Never nil.
	newCorrelationID func() string
	// nodeGate is the node listener's admission gate, set by WireObsIngest.
	// It decides the caller's identity and admission at the handshake and
	// again on every request, from memory (obs_ingest_conns.go). nil means
	// the listener was never wired, and the handlers refuse everything:
	// fail closed.
	nodeGate *ingestConns
	// repair is the break-glass service (SetRepair,
	// geekdojo/geekdojo-brain#321); nil keeps the repair routes at 401 and
	// 503.
	repair repairService
	// rec is the audit record the route gate writes, and history what its
	// read routes read (geekdojo/geekdojo-brain#322). Never nil: NewServer
	// refuses one.
	rec     AuditRecorder
	history AuditReader
	// radius decides the RADIUS bridge's requests (SetRadiusBridge,
	// geekdojo/geekdojo-brain#1043); nil keeps its routes at 503.
	radius RadiusBridge
	// radiusDevices is the RADIUS device registry's writes
	// (SetRadiusDevices, geekdojo/geekdojo-brain#1045); nil keeps its
	// routes at 503.
	radiusDevices RadiusDevices
	// radiusStatus is the RADIUS tab's read (SetRadiusStatus), and netReads
	// the network views (SetNetworkReads, under keycloak only)
	// (geekdojo/geekdojo-brain#1047); nil keeps their routes at 503.
	radiusStatus RadiusStatus
	netReads     NetworkReads
}

// SetReleaseSource wires the update-channel source used by
// POST /api/updates/check and /api/updates/pull. channel is the default
// release channel. main.go calls this at startup.
func (s *Server) SetReleaseSource(src releases.Source, channel string) {
	s.releaseSource = src
	if channel != "" {
		s.releaseChannel = channel
	}
}

// SetReleaseDownloadBase wires the asset host used to resolve a new node's
// flashable image (GET /api/cluster/node-image); the OS source repo itself
// comes from the releases registry. main.go calls this at startup; tests point
// it at a fake asset server.
func (s *Server) SetReleaseDownloadBase(downloadBase string) {
	s.releaseDownloadBase = downloadBase
}

// SetAppLeafRotator wires the per-app TLS-leaf rotator so PATCH /api/apps/{id}
// can apply a LAN-exposure change to the proxy immediately. main.go calls this
// with the same closure the rotation workflow uses, so the two cannot drift.
func (s *Server) SetAppLeafRotator(rotate apps.LeafRotator) { s.rotateAppLeaf = rotate }

// SetComposeStash wires where PUT /api/apps/{id}/compose holds a submitted
// compose for its app.edit job. It must be the stash apps.EditWorkflow was
// registered with, or the job finds nothing to install. Unset, custom compose
// edits answer 503.
func (s *Server) SetComposeStash(stash *apps.ComposeStash) { s.composeStash = stash }

// SetBackupStore wires the backup_targets ledger (design/storage.md §4.8) so
// the /api/backup routes can read it. Wired by main after NewServer rather than
// as a twentieth constructor argument, the same way the alerts service and the
// release source are. Leaving it nil is a supported state: the target routes
// then answer 503, which is the honest answer for an api built without the
// store.
func (s *Server) SetBackupStore(st *storage.Store) { s.backup = st }

// SetBackupIngest mounts the backup transport's ingest endpoint — the SAME
// *Ingest the backup.run workflow mints credentials through, so a credential
// is verifiable by exactly the endpoint that receives it.
func (s *Server) SetBackupIngest(in *backupxfer.Ingest) { s.backupIngest = in }

// SetBackupStates wires the per-app backup derivation so every /api/apps row
// says where the app stands against its backup cadence. Wired by main beside
// the alerts service that reads the same derivation.
func (s *Server) SetBackupStates(b *storage.BackupStates) { s.backupStates = b }

// SetRadiusBridge wires the RADIUS decider behind the node listener's
// /radius/v1 routes. Unset, they answer 503.
func (s *Server) SetRadiusBridge(b RadiusBridge) { s.radius = b }

// SetAlertsService overrides the default aggregator-only alerts service
// with one that has a persistence store + nats conn wired. main.go
// calls this when RASPUTIN_OBS_ENABLED=1 and the persisted store opens
// successfully.
func (s *Server) SetAlertsService(svc *alerts.Service) { s.alerts = svc }

// BMCSessions exposes the SoL session manager so main can wire the
// bmc.configure workflow to the same instance the WS handler uses.
func (s *Server) BMCSessions() *bmc.SessionManager { return s.bmcSessions }

// SetDNSForwardingApplier wires the AA-11 reconcile hook (main → nameserver),
// kept plain-typed so this package doesn't import nameserver.
func (s *Server) SetDNSForwardingApplier(fn func(context.Context) (string, bool, error)) {
	s.applyDNSForwarding = fn
}

// SetHostLANInfo wires the control plane's LAN IP + MAC provider (main →
// interface lookup), surfaced in the DNS-forwarding view for the reservation
// recommendation.
func (s *Server) SetHostLANInfo(fn func() (ip string, mac string)) {
	s.hostLANInfo = fn
}

// NewServer constructs an api Server. The auth service is mandatory; if you
// want the api to run without auth (e.g. for early dev), pass a Service
// configured with an "allow-all" middleware in a future refactor — for v0
// auth is always on.
//
// fwState, bus, operatorSecrets, nodeApps, bmcCSR, logger and newCorrelationID are required,
// and NewServer returns an error rather than a Server that would fail on its
// first use: fwState is the firewall service the state route reads, bus is
// the bus TLS state (bustls.Available or bustls.Unavailable), operatorSecrets
// the business service behind the operator secret routes
// (geekdojo/geekdojo-brain#604), nodeApps what removes a removed node's apps
// and their secrets (geekdojo/geekdojo-brain#783), bmcCSR what signs a Super4C
// BMC's certificate request (geekdojo/geekdojo-brain#1065), logger the process logger,
// newCorrelationID the source of the id a coded error carries, rec the audit
// record the route gate writes and history what its read routes read
// (geekdojo/geekdojo-brain#322).
func NewServer(
	store *jobs.Store,
	runner *jobs.Runner,
	inv *inventory.Store,
	invSvc *inventory.Service,
	fw *firewall.Store,
	fwState firewallService,
	appsStore *apps.Store,
	mtr *metrics.Store,
	updaterStore *updater.Store,
	updaterVerifier *updater.Verifier,
	bundleDir string,
	trustDir string,
	meshSvc *mesh.Service,
	bmcSvc *bmc.Service,
	setupSvc *setup.Service,
	authSvc *auth.Service,
	obsStatus *obs.Status,
	busTokens *busauth.Store,
	nc *nats.Conn,
	bus BusState,
	operatorSecrets operatorSecretsService,
	nodeApps nodeAppRemover,
	bmcCSR bmcCSRSigner,
	logger *slog.Logger,
	newCorrelationID func() string,
	rec AuditRecorder,
	history AuditReader,
) (*Server, error) {
	switch {
	case fwState == nil:
		return nil, errors.New("api: NewServer: a firewall state service is required")
	case bus == nil:
		return nil, errors.New("api: NewServer: a BusState is required")
	case operatorSecrets == nil:
		return nil, errors.New("api: NewServer: an operator secrets service is required")
	case nodeApps == nil:
		return nil, errors.New("api: NewServer: a node app remover is required")
	case bmcCSR == nil:
		return nil, errors.New("api: NewServer: a BMC certificate request signer is required")
	case logger == nil:
		return nil, errors.New("api: NewServer: a logger is required")
	case newCorrelationID == nil:
		return nil, errors.New("api: NewServer: a correlation id generator is required")
	case rec == nil:
		return nil, errors.New("api: NewServer: an audit recorder is required")
	case history == nil:
		return nil, errors.New("api: NewServer: an audit reader is required")
	}
	if obsStatus == nil {
		// Always-non-nil so handler can call Snapshot without guarding.
		// A nil-input Status returns Enabled=false snapshots — exactly
		// the right "obs is off" semantics.
		obsStatus = obs.NewStatus(nil, nil, nil)
	}
	return &Server{
		store: store, runner: runner, inv: inv, invSvc: invSvc, fw: fw, fwState: fwState, fwIntents: fwState, apps: appsStore,
		// The catalog is embedded, read-only content — MustLoad panics on an
		// invalid tile (a build defect in our own content), the same contract
		// as template.Must. catalog_test.go gates this in CI.
		catalog: catalog.MustLoad(),
		metrics: mtr, updater: updaterStore, updaterVerifier: updaterVerifier,
		bundleDir: bundleDir, trustDir: trustDir, mesh: meshSvc,
		bmc: bmcSvc, bmcSessions: bmc.NewSessionManager(bmcSvc),
		setup: setupSvc,
		// alerts aggregates the subsystem stores AND, when an alerts
		// store + nats.Conn are wired, merges in the vmalert-driven
		// persisted alerts. Dev wiring passes nil for both; production
		// passes them through main.go.
		alerts: alerts.New(inv, store, appsStore, setupSvc, nil, nc, false),
		auth:   authSvc, obs: obsStatus, busTokens: busTokens, nc: nc,
		// Mirrors the saga's SystemUpdateConfig.SelfNodeID (main.go reads the
		// same env). Threading it as a 19th constructor arg would touch every
		// caller for a process-wide constant; reading it here keeps the one
		// source without disturbing the signature.
		selfNodeID: os.Getenv("RASPUTIN_SELF_NODE_ID"),
		bus:        bus, operatorSecrets: operatorSecrets, nodeApps: nodeApps, bmcCSR: bmcCSR, log: logger, newCorrelationID: newCorrelationID,
		rec: rec, history: history,
	}, nil
}

// Handler returns the root http.Handler with all routes wired.
//
// Route protection:
//   - /healthz, /api/auth/*, GET /api/setup/state and the CA-download
//     endpoints (GET /mesh-ca.pem, GET /mesh-ca.crt, GET /api/mesh/ios-profile)
//     are open.
//   - everything else requires a valid session cookie.
//   - WebSocket endpoints (/ws/*) receive the cookie on upgrade and are
//     gated by the same middleware.
//
// Origin policy: one allowlist, s.auth.Origins() (the WebAuthn RP origins),
// decides CORS (withCORS), cross-origin protection for unsafe methods
// (http.CrossOriginProtection), the WebSocket upgrade (wsAcceptOptions) and
// the Origin check in auth.RequireSession.
//
// Every response also carries the security headers (securityHeaders): the
// outermost wrapper, so a CORS preflight, a refusal or a 401 gets them too.
func (s *Server) Handler() http.Handler {
	origins := s.auth.Origins()
	return securityHeaders(withCORS(origins, crossOriginProtection(origins, s.routes())))
}

// routes registers every route Handler serves on a recording mux. It is split
// from Handler so the route-enumeration auth test can read the patterns off
// the same mux the server routes with — there is no second list to keep in
// sync.
func (s *Server) routes() *routeMux {
	mux := newRouteMux()

	// Open
	mux.HandleFunc("GET /healthz", s.handleHealth)
	// The sign-in routes: each is an open route or a pinned sign-in session
	// route (routes_matrix_test.go, signinSessionRoutes).
	s.auth.RegisterRoutes(signinRegistrar{mux})
	// GET /api/setup/state is intentionally unauthenticated — the wizard
	// runs before any passkey exists and needs to read step state to know
	// which form to show first. The response carries no secrets.
	mux.HandleFunc("GET /api/setup/state", s.handleSetupState)
	// CA-download endpoints are intentionally unauthenticated: the controlplane CA
	// public cert is not a secret, and first-run has no users yet — the
	// operator must be able to install the CA before the first passkey
	// ceremony can happen over HTTPS. See the handlers' comments.
	mux.HandleFunc("GET /api/mesh/ios-profile", s.handleMeshIOSProfile)
	mux.HandleFunc("GET /mesh-ca.pem", s.handleMeshCAPEM)
	// Same bytes, Windows-installable envelope — see handleMeshCACRT.
	mux.HandleFunc("GET /mesh-ca.crt", s.handleMeshCACRT)
	// The one-command node flasher runs on a laptop (no session) and is
	// secret-free; these endpoints are intentionally open. flash.sh is a static
	// script; the *-image endpoints return only the public image URL + checksum
	// (node-image = the cluster's OS image; firewall-image = the latest firewall
	// image, which enrolls over SSH rather than via flash.sh).
	mux.HandleFunc("GET /flash.sh", s.handleGetFlashScript)
	mux.HandleFunc("GET /api/cluster/node-image", s.handleClusterNodeImage)
	mux.HandleFunc("GET /api/cluster/firewall-image", s.handleClusterFirewallImage)
	// Restore-before-first-boot (design/storage.md §4.5, #291) is open by
	// necessity — a re-flashed controlplane has no users to authenticate —
	// and gated by the fact that defines first-run: both routes answer 409
	// the moment an operator exists. See restore_handlers.go.
	mux.HandleFunc("GET /api/restore/candidates", s.handleListRestoreCandidates)
	mux.HandleFunc("POST /api/restore", s.handleRestore)
	// Break-glass (geekdojo/geekdojo-brain#321; repair_handlers.go): the
	// repair code is the authentication of its redemption, and the ways to
	// make one carry no secret. Both are open by necessity: sign-in is what
	// is broken.
	mux.HandleFunc("POST /api/auth/break-glass", s.handleBreakGlass)
	mux.HandleFunc("GET /api/repair/ways", s.handleRepairWays)

	// Authenticated. Every session route is registered through gate with the
	// operation it declares (routeclass.go, geekdojo/geekdojo-brain#1002,
	// #1285): one read, change or self operation, or the floor of the Job
	// kinds it submits. The router refuses a person who lacks it before the
	// handler runs, and routes_matrix_test.go holds the table every
	// declaration here is checked against.
	gate := func(pattern string, rule routeRule, h http.HandlerFunc) { s.gate(mux, pattern, rule, h) }

	// The break-glass repair session's routes (geekdojo/geekdojo-brain#321):
	// its own session, and what it may do. Every route below them refuses
	// it.
	gate("GET /api/repair/state", repairNeeds(), s.handleRepairState)
	gate("POST /api/repair/end", repairNeeds().selfRecorded(), s.handleRepairEnd)
	gate("POST /api/repair/restart", repairJob(breakglass.RestartKind), s.handleRepairRestart)
	gate("POST /api/repair/reset", repairJob(accounts.RepairResetKind), s.handleRepairReset)

	gate("POST /api/jobs", anyJob(), s.handleCreateJob)
	// The audit record (#322): a route whose only change is the Job it
	// submits is self-recorded, so the runner records it once.
	gate("POST /api/accounts/{id}/reset-password", needs("accounts.reset_password").selfRecorded(), s.handleResetPassword)
	// A person adds a sign-in method to their own account (#1150).
	gate("POST /api/me/sign-in-methods", needs("me.add_sign_in_method"), s.handleAddSignInMethod)
	// Profile: a person's own account, read and changed (#319). Each route
	// takes no account id; the caller's principal is the account.
	gate("GET /api/me", needs("me.read"), s.handleProfileAccount)
	gate("PATCH /api/me", needs("me.edit").selfRecorded(), s.handleProfileName)
	gate("GET /api/me/credentials", needs("me.read"), s.handleProfileCredentials)
	gate("GET /api/me/apps", needs("me.read"), s.handleMyApps)
	gate("PATCH /api/me/credentials/{id}", needs("accounts.rename_credential").selfRecorded(), s.handleProfileRename)
	gate("DELETE /api/me/credentials/{id}", needs("accounts.remove_credential").selfRecorded(), s.handleProfileRemove)
	gate("PUT /api/me/require-mfa", needs("accounts.set_require_mfa").selfRecorded(), s.handleProfileRequireMFA)
	gate("POST /api/me/sessions/end-others", needs("me.edit").selfRecorded(), s.handleProfileEndOthers)
	// A person's own network credentials (geekdojo/geekdojo-brain#1044). The
	// password and certificate requests change nothing but the Job their
	// fresh sign-in submits, which records itself; the download hands out a
	// key, so the gate records it (F-1044-04).
	gate("POST /api/me/network/password", needs("accounts.set_network_password").selfRecorded(), s.handleNetworkPassword)
	gate("POST /api/me/network/certificates", needs("accounts.issue_device_certificate").selfRecorded(), s.handleNetworkCertificate)
	gate("POST /api/me/network/certificates/{jobId}/download", needs("me.read"), s.handleNetworkDownload)
	// A person's own private-network devices, and how to add one; an
	// administrator reads and removes anyone's (#1036). A removal's
	// only change is the Job it submits.
	gate("GET /api/me/devices", needs("me.read"), s.handleMyDevices)
	gate("DELETE /api/me/devices/{id}", needs("me.edit").selfRecorded(), s.handleRemoveMyDevice)
	gate("GET /api/mesh/client", needs("me.read"), s.handleMeshClient)
	gate("GET /api/accounts/{id}/devices", needs("accounts.read"), s.handlePersonDevices)
	gate("DELETE /api/accounts/{id}/devices/{deviceId}", needs("accounts.remove_mesh_device").selfRecorded(), s.handleRemovePersonDevice)
	// A person's own access changed: read me again (#1022). me.read carries
	// the self flag, so it passes the control lock.
	gate("GET /ws/me", needs("me.read"), s.handleMeWS)
	// Every account change (#994): the request names its kind, so the
	// router checks jobs.submit and the runner decides the kind.
	gate("POST /api/accounts/jobs", anyJob(), s.handleAccountJob)
	// The signing key's compromise rotation (#1033).
	gate("POST /api/identity/signing-key/rotate", job(signingkey.RotateKind), s.handleRotateSigningKey)
	// The outside apps and devices (#1032): the reads declare
	// identity.clients.read, each write submits its Job, which the runner
	// records.
	gate("GET /api/identity/clients", needs("identity.clients.read"), s.handleIdentityClients)
	gate("GET /api/identity/signing-key/certificate", needs("identity.clients.read"), s.handleSigningCertificate)
	gate("POST /api/identity/clients", job(outside.KindAdd), s.handleOutsideAdd)
	gate("PATCH /api/identity/clients/{id}", job(outside.KindEdit), s.handleOutsideEdit)
	gate("DELETE /api/identity/clients/{id}", job(outside.KindRemove), s.handleOutsideRemove)
	gate("POST /api/identity/signing-key/reimported", job(signingkey.AcknowledgeKind), s.handleReimported)
	// The RADIUS device registry's writes (#1045): each submits its Job,
	// which the runner records; the remove goes through POST /api/jobs.
	gate("POST /api/radius/devices", job(radius.KindDeviceAdd), s.handleRadiusDeviceAdd)
	gate("POST /api/radius/devices/{id}", job(radius.KindDeviceEdit), s.handleRadiusDeviceEdit)
	// A RadSec device's gear file hands out a key, so the gate records it.
	gate("POST /api/radius/devices/{jobId}/certificate", needs("radius.device_add"), s.handleRadiusDeviceCertificate)
	gate("GET /api/accounts/waiting", needs("accounts.read"), s.handleWaiting)
	// The audit record's reads (#322): everyone's under audit.read, one's
	// own under me.read.
	gate("GET /api/audit-records", needs("audit.read"), s.handleAuditRecords)
	gate("GET /api/me/audit-records", needs("me.read"), s.handleMyAuditRecords)
	// The Accounts page's reads and its socket (#1020).
	gate("GET /api/accounts", needs("accounts.read"), s.handleAccountsList)
	gate("GET /api/accounts/status", needs("accounts.read"), s.handleAccountsStatus)
	gate("GET /api/accounts/groups", needs("accounts.read"), s.handleAccountsGroups)
	gate("GET /ws/accounts", needs("accounts.read"), s.handleAccountsWS)
	// The definitions' reads (#1021).
	gate("GET /api/accounts/policy", needs("accounts.read"), s.handleAccountsPolicy)
	gate("GET /api/accounts/claims", needs("accounts.read"), s.handleAccountsClaims)
	// The roles and the operation table (#1286).
	gate("GET /api/roles", needs("accounts.read_roles"), s.handleRoles)
	gate("GET /api/roles/operations", needs("accounts.read_roles"), s.handleRoleOperations)
	// The RADIUS tab's read and a person's network view (#1047).
	gate("GET /api/radius", needs("accounts.read"), s.handleRadius)
	gate("GET /api/accounts/{id}/network", needs("accounts.read"), s.handleAccountNetwork)
	// A person's own network view and certificate revocation
	// (geekdojo/geekdojo-brain#1047); the revocation is its Job, which the
	// runner records.
	gate("GET /api/me/network", needs("me.read"), s.handleMyNetwork)
	gate("DELETE /api/me/network/certificates/{id}", needs("me.edit").selfRecorded(), s.handleRevokeMyCertificate)
	gate("GET /api/jobs", needs("jobs.read"), s.handleListJobs)
	gate("GET /api/jobs/{id}", needs("jobs.read"), s.handleGetJob)
	gate("GET /api/jobs/{id}/steps", needs("jobs.read"), s.handleListSteps)
	gate("GET /api/jobs/{id}/events", needs("jobs.read"), s.handleListEvents)

	gate("GET /api/nodes", needs("nodes.read"), s.handleListNodes)
	gate("GET /api/nodes/{id}", needs("nodes.read"), s.handleGetNode)
	gate("GET /api/nodes/{id}/removal-impact", needs("nodes.read"), s.handleGetNodeRemovalImpact)
	gate("DELETE /api/nodes/{id}", needs("node.remove"), s.handleDeleteNode)

	gate("GET /api/metrics/{id}", needs("metrics.read"), s.handleGetMetrics)

	gate("GET /api/firewall/intents", needs("firewall.read"), s.handleListIntents)
	gate("POST /api/firewall/intents", needs("firewall.intent_add").selfRecorded(), s.handleCreateIntent)
	gate("PATCH /api/firewall/intents/{id}", needs("firewall.intent_edit").selfRecorded(), s.handleUpdateIntent)
	gate("DELETE /api/firewall/intents/{id}", needs("firewall.intent_remove").selfRecorded(), s.handleDeleteIntent)
	gate("GET /api/firewall/state", needs("firewall.read"), s.handleGetFirewallState)
	gate("POST /api/firewall/apply", job("firewall.apply"), s.handleApplyFirewall)
	gate("POST /api/firewall/reconcile", job("firewall.reconcile"), s.handleReconcileFirewall)

	gate("GET /api/apps", needs("apps.read"), s.handleListApps)
	gate("POST /api/apps", needs("app.create_custom"), s.handleCreateApp)
	gate("GET /api/apps/{id}", needs("apps.read"), s.handleGetApp)
	gate("PATCH /api/apps/{id}", needs("app.set_lan_exposure"), s.handleUpdateApp)
	gate("DELETE /api/apps/{id}", job("app.delete"), s.handleDeleteApp)
	gate("POST /api/apps/{id}/deploy", job("app.deploy"), s.handleDeployApp)
	gate("POST /api/apps/{id}/stop", job("app.stop"), s.handleStopApp)
	// The app's compose, as a resource: upgrade, custom edit and re-apply by
	// hash (geekdojo/geekdojo-brain#410). It replaced POST .../upgrade and
	// POST .../revert, which no release ever carried.
	gate("PUT /api/apps/{id}/compose", job("app.upgrade", "app.edit", "app.revert"), s.handlePutAppCompose)
	// geekdojo/geekdojo-brain#399: the uninstall prompt's facts, and the path
	// for volumes earlier uninstalls left behind.
	gate("GET /api/apps/{id}/volumes", needs("apps.read"), s.handleAppVolumes)
	// geekdojo/geekdojo-brain#291 phase 2: restore one app's data from a
	// backup generation. Explicit, per app, operator-initiated.
	gate("GET /api/apps/{id}/restore-sources", needs("apps.read"), s.handleAppRestoreSources)
	gate("POST /api/apps/{id}/restore", job(storage.RestoreAppJobKind), s.handleAppRestore)
	// geekdojo/geekdojo-brain#604: the app's owner-supplied secrets,
	// write-only. GET reports which are set; PUT sets one.
	gate("GET /api/apps/{id}/secrets", needs("apps.read"), s.handleListOperatorSecrets)
	gate("PUT /api/apps/{id}/secrets/{name}", needs("app.set_secret"), s.handlePutOperatorSecret)
	// geekdojo/geekdojo-brain#1223: the runner pool coordinator's GitHub App
	// binding, write-only.
	gate("GET /api/apps/{id}/runner-pool", needs("apps.read"), s.handleGetRunnerPool)
	gate("PUT /api/apps/{id}/runner-pool/github-app", needs("app.set_secret"), s.handlePutRunnerPoolGitHubApp)
	gate("DELETE /api/apps/{id}/runner-pool/github-app", needs("app.set_secret"), s.handleDeleteRunnerPoolGitHubApp)
	gate("POST /api/apps/{id}/runner-pool/github-app/discover", needs("app.set_secret"), s.handlePostRunnerPoolGitHubAppDiscover)
	gate("GET /api/apps/{id}/runner-pool/github-app", needs("app.set_secret"), s.handleGetRunnerPoolGitHubApp)
	gate("GET /api/apps/{id}/runner-pool/candidates", needs("nodes.read"), s.handleGetRunnerPoolCandidates)
	gate("GET /api/runner-pool/candidates", needs("nodes.read"), s.handleGetNewRunnerPoolCandidates)
	// geekdojo/geekdojo-brain#1027: the app's sign-in, read and switched.
	gate("GET /api/apps/{id}/sso", needs("apps.read"), s.handleGetAppSSO)
	gate("POST /api/apps/{id}/sso", job(apps.SSOSwitchKind), s.handlePostAppSSO)
	gate("GET /api/volumes/orphans", needs("apps.read"), s.handleListOrphanVolumes)
	gate("POST /api/volumes/orphans/reclaim", needs("volumes.reclaim_orphans"), s.handleReclaimOrphanVolumes)
	gate("GET /api/catalog", needs("catalog.read"), s.handleListCatalog)
	// Registered BEFORE the {id} route for readability; Go's mux prefers the
	// more specific pattern regardless, and "_status" cannot be a tile id.
	gate("GET /api/catalog/_status", needs("catalog.read"), s.handleCatalogStatus)
	gate("POST /api/catalog/_refresh", needs("catalog.refresh"), s.handleCatalogRefresh)
	gate("GET /api/catalog/{id}", needs("catalog.read"), s.handleGetCatalogTile)
	gate("POST /api/catalog/{id}/install", needs("catalog.install"), s.handleInstallCatalogTile)
	gate("POST /api/catalog/{id}/runner-pool/github-app/discover", needs("app.set_secret"), s.handlePostCatalogRunnerPoolDiscover)

	// Bundle bytes are content-addressed: the SHA-256 in the path is the
	// capability. Agents have no session cookie in v0; the tailnet is
	// the network boundary. List / upload / delete still require auth
	// because they read or mutate the bundle catalog. (v1 adds per-node
	// mTLS so the agent can authenticate; see updates.md.)
	gate("GET /api/bundles", needs("updates.read"), s.handleListBundles)
	gate("POST /api/bundles", needs("bundles.upload"), s.handleUploadBundle)
	mux.HandleFunc("GET /api/bundles/{sha}", s.handleGetBundle)        // unauthenticated
	mux.HandleFunc("GET /api/bundles/{sha}/sig", s.handleGetBundleSig) // unauthenticated
	gate("DELETE /api/bundles/{sha}", needs("bundles.delete"), s.handleDeleteBundle)
	gate("POST /api/updates", job("node.update"), s.handleCreateUpdate)
	gate("POST /api/updates/system", job("system.update"), s.handleCreateSystemUpdate)
	gate("POST /api/updates/system/plan", needs("updates.plan_system"), s.handleSystemUpdatePlan)
	gate("GET /api/updates/system/{id}/waiting", needs("updates.read"), s.handleFleetWaiting)
	gate("POST /api/updates/system/{id}/nodes/{nodeId}/update-now", needs("system.update"), s.handleUpdateNow)
	gate("GET /api/updates", needs("updates.read"), s.handleListUpdates)
	gate("POST /api/updates/check", needs("updates.check"), s.handleCheckUpdates)
	gate("POST /api/updates/pull", needs("updates.pull"), s.handlePullUpdate)

	// Backup targets (design/storage.md §4.8). GET candidates is a read-only
	// agent RPC the picker calls before any job exists; POST targets submits
	// the backup.target.claim saga, which is the only path that formats a disk.
	gate("GET /api/backup/candidates", needs("backup.read"), s.handleListBackupCandidates)
	gate("GET /api/backup/targets", needs("backup.read"), s.handleListBackupTargets)
	gate("POST /api/backup/targets", job(storage.ClaimJobKind), s.handleClaimBackupTarget)

	// Backup RUNS (design/storage.md §4.1). GET runs is the ledger, failures
	// included — §4.4 wants a failed backup visible, not absent. POST runs is
	// the on-demand "Back up now", which submits the same saga with the same
	// refusals as the weekly schedule. The schedule routes are §4.1's
	// "overridable per installation".
	// The backup INGEST and restore EGRESS endpoints are not on this
	// listener: a node moves members only on the node listener, by its
	// registered agent key (obsIngestRoutes).
	gate("GET /api/backup/runs", needs("backup.read"), s.handleListBackupRuns)
	gate("POST /api/backup/runs", job(storage.RunJobKind), s.handleStartBackupRun)
	gate("GET /api/backup/restores", needs("backup.read"), s.handleListRestores)
	gate("GET /api/backup/schedule", needs("backup.read"), s.handleGetBackupSchedule)
	gate("PUT /api/backup/schedule", needs("backup.set_schedule"), s.handleSetBackupSchedule)

	gate("GET /api/mesh/state", needs("mesh.read"), s.handleMeshState)
	gate("GET /api/mesh/devices", needs("mesh.read"), s.handleListMeshDevices)
	gate("DELETE /api/mesh/devices/{hsId}", needs("mesh.device_remove"), s.handleDeleteMeshDevice)
	// A recorded read: it reveals the private network's pre-auth keys (#322).
	gate("GET /api/mesh/keys", needs("mesh.keys.read").recordedRead(), s.handleListMeshKeys)
	gate("POST /api/mesh/keys", needs("mesh.key_add"), s.handleCreateMeshKey)
	gate("PATCH /api/mesh/keys/{id}", needs("mesh.key_edit"), s.handleUpdateMeshKey)
	gate("DELETE /api/mesh/keys/{id}", needs("mesh.key_remove"), s.handleDeleteMeshKey)
	gate("GET /api/mesh/routes", needs("mesh.read"), s.handleListMeshRoutes)
	gate("POST /api/mesh/routes", needs("mesh.route_add"), s.handleCreateMeshRoute)
	gate("PATCH /api/mesh/routes/{id}", needs("mesh.route_edit"), s.handleUpdateMeshRoute)
	gate("DELETE /api/mesh/routes/{id}", needs("mesh.route_remove"), s.handleDeleteMeshRoute)
	gate("POST /api/mesh/apply", job("mesh.apply"), s.handleMeshApply)
	gate("POST /api/mesh/reconcile", job("mesh.reconcile"), s.handleMeshReconcile)
	gate("POST /api/mesh/enroll/{nodeId}", job("mesh.enroll_node"), s.handleMeshEnrollNode)
	gate("GET /api/mesh/enroll-defaults/{nodeId}", needs("mesh.read"), s.handleMeshEnrollDefaults)

	// Bus join tokens — the per-node credential agents present to the
	// auth-callout. Authed (an operator mints/revokes them).
	gate("GET /api/bus/tokens", needs("bus.read"), s.handleListBusTokens)
	gate("POST /api/bus/tokens", needs("bus.token_add"), s.handleMintBusToken)
	gate("DELETE /api/bus/tokens/{id}", needs("bus.token_remove"), s.handleRevokeBusToken)
	// Bus TLS: read-only status of the automatic mode ladder and the pin (#448).
	gate("GET /api/bus/tls", needs("bus.read"), s.handleGetBusTLS)

	gate("POST /api/setup/install-name", needs("setup.set_install_name"), s.handleSetupInstallName)
	gate("POST /api/setup/mode", needs("setup.set_mode"), s.handleSetupMode)
	gate("POST /api/setup/mesh", job("mesh.enroll_node"), s.handleSetupMesh)
	gate("POST /api/setup/complete", needs("setup.complete"), s.handleSetupComplete)
	gate("POST /api/setup/install-report", needs("setup.install_report"), s.handleSetupInstallReport)

	gate("GET /api/settings/dns-forwarding", needs("settings.read"), s.handleGetDNSForwarding)
	gate("POST /api/settings/dns-forwarding", needs("settings.set_dns_forwarding"), s.handleSetDNSForwarding)

	// Operator SSH key — the one key the Add-node wizard prefills (public-key
	// material; authed because it's operator configuration).
	gate("GET /api/enroll/operator-key", needs("settings.read"), s.handleGetOperatorKey)
	gate("PUT /api/enroll/operator-key", needs("enroll.set_operator_key"), s.handlePutOperatorKey)

	// Console root password (#587): chosen in the first-run wizard, changed
	// from Settings, applied to every node by console.root_push. Authed —
	// the wizard registers the operator's passkey before this step. The GET
	// never returns the hash; see console_handlers.go.
	gate("GET /api/console/root-password", needs("settings.read"), s.handleGetConsoleRootPassword)
	gate("PUT /api/console/root-password", needs("console.set_root_password"), s.handlePutConsoleRootPassword)
	gate("POST /api/console/root-password/push", job(console.PushKind), s.handlePushConsoleRootPassword)

	gate("GET /api/bmc", needs("bmc.read"), s.handleListBMCStates)
	gate("GET /api/bmc/backends", needs("bmc.read"), s.handleBMCBackends)
	gate("GET /api/bmc/config", needs("bmc.read"), s.handleBMCGetConfig)
	gate("POST /api/bmc/config", needs("bmc.configure"), s.handleBMCSetConfig)
	gate("POST /api/bmc/probe", needs("bmc.probe"), s.handleBMCProbe)
	gate("POST /api/bmc/csr", needs("bmc.sign_csr"), s.handleBMCSignCSR)
	gate("GET /api/bmc/{nodeId}/status", needs("bmc.read"), s.handleBMCStatus)
	gate("POST /api/bmc/{nodeId}/power/{verb}", job("bmc.power"), s.handleBMCPower)
	// A recorded read: the SoL console's opened and closed (#322).
	gate("GET /ws/bmc/{nodeId}/sol", needs("bmc.sol").recordedRead(), s.handleBMCSOL)

	gate("GET /api/alerts", needs("alerts.read"), s.handleListAlerts)
	gate("POST /api/alerts/{id}/ack", needs("alerts.ack"), s.handleAlertAck)
	gate("POST /api/alerts/{id}/dismiss", needs("alerts.dismiss"), s.handleAlertDismiss)

	gate("GET /api/obs/status", needs("obs.read"), s.handleObsStatus)
	gate("GET /api/obs/logs", needs("obs.read"), s.handleObsLogs)
	gate("GET /api/obs/series", needs("obs.read"), s.handleObsSeries)
	gate("GET /api/obs/containers", needs("obs.read"), s.handleObsContainers)
	// The write half of the obs surface. Both are async (they return a
	// job) — a cold enable pulls ~500 MB. See obs/jobs.go.
	gate("POST /api/obs/enable", job("obs.enable"), s.handleObsEnable)
	gate("POST /api/obs/disable", job("obs.disable"), s.handleObsDisable)

	// /observability/* is the auth-proxy in front of Grafana. The
	// trailing slash matters — Go's ServeMux uses it as the prefix
	// match marker. Method-less because Grafana speaks GET/POST/PUT
	// (panel saves) and we forward all of them.
	// sameOriginFraming is the one relaxation of the frame-ancestors 'none'
	// every other response carries; see its comment.
	gate("/observability/", needs("obs.read"), sameOriginFraming(http.HandlerFunc(s.handleObservabilityProxy)).ServeHTTP)

	gate("GET /ws/jobs", needs("jobs.read"), s.bridgeSubject(proto.AllJobsFilter))
	gate("GET /ws/inventory", needs("nodes.read"), s.bridgeSubject(proto.AllInventoryFilter))
	gate("GET /ws/firewall", needs("firewall.read"), s.bridgeSubject(proto.AllFirewallChangesFilter))
	gate("GET /ws/apps", needs("apps.read"), s.bridgeSubject(proto.AllAppsFilter))
	gate("GET /ws/updates", needs("updates.read"), s.bridgeSubject(proto.AllUpdatesFilter))
	gate("GET /ws/updates/system", needs("updates.read"), s.bridgeSubject(proto.AllSystemUpdatesFilter))
	gate("GET /ws/mesh", needs("mesh.read"), s.bridgeSubject(proto.AllMeshChangesFilter))
	gate("GET /ws/bmc", needs("bmc.read"), s.bridgeSubject(proto.AllBMCChangesFilter))
	gate("GET /ws/alerts", needs("alerts.read"), s.bridgeSubject(proto.AlertsChangesSubject))

	// Web UI: the mux fallback. "/" is the least-specific pattern, so every
	// /api, /ws, /healthz and /observability route above wins; only paths
	// nothing else claims reach the static export. Method-less on purpose:
	// "GET /" would *conflict* with the method-less "/observability/"
	// prefix route (Go 1.22 ServeMux rules) — the handler enforces
	// GET/HEAD itself. See SetUIDir.
	if s.uiDir != "" {
		mux.Handle("/", uiHandler{fsys: os.DirFS(s.uiDir)})
	}

	return mux
}

// withCORS answers CORS for the origins on the allowlist and for no others.
// On an appliance the allowlist is the cluster's own origin, so nothing is
// allowed cross-origin; a dev run's allowlist carries the Next dev server
// (:3000), which calls the api on :8080 with credentials. With cookies in
// play the allowed Origin is echoed explicitly (the wildcard "*" is
// incompatible with credentials).
//
// A preflight from an origin not on the list is refused outright; any other
// request from one is served without CORS headers, so the browser withholds
// the response from the calling page. What the request may change is decided
// further in: crossOriginProtection for unsafe methods, RequireSession for
// every gated route.
func withCORS(origins *auth.OriginAllowlist, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		allowed := origin != "" && origins.Allows(origin)
		if origin != "" {
			w.Header().Add("Vary", "Origin")
		}
		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		}
		if r.Method == http.MethodOptions {
			if origin != "" && !allowed {
				writeError(w, http.StatusForbidden, "origin not allowed")
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// crossOriginProtection refuses a cross-origin request with an unsafe method
// (anything but GET, HEAD and OPTIONS) unless it comes from an origin on the
// allowlist. It covers the routes RequireSession does not gate — the auth
// ceremonies, first-run restore — as well as the gated ones. Requests from
// non-browser clients carry neither Origin nor Sec-Fetch-Site and pass.
func crossOriginProtection(origins *auth.OriginAllowlist, h http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	for _, o := range origins.Origins() {
		// Normalized origins are exactly the scheme://host[:port] form this
		// takes, so an error here is a bug; the origin then stays untrusted,
		// which is the closed direction.
		if err := cop.AddTrustedOrigin(o); err != nil {
			log.Printf("api: cross-origin protection: trusted origin %q refused: %v", o, err)
		}
	}
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusForbidden, "cross-origin request refused")
	}))
	return cop.Handler(h)
}
