package obs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"text/template"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/execrun"
)

// Supervisor owns the observability sidecar stack's lifecycle on the
// controlplane node. Tier 2 (per design/control-plane/observability-stack.md)
// runs VictoriaMetrics, Loki, Grafana, and Alloy as Docker containers; this
// supervisor brings them up via `docker compose up -d`, waits for VM to
// answer /health, and tears them down on shutdown.
//
// Why compose (not per-container `docker run` like mesh/supervisor_docker.go):
// the obs stack is multi-container by definition — VM, Loki, Grafana, Alloy.
// `docker compose` handles the shared network, named volumes, restart
// policies, and dependency ordering uniformly. The supervisor still shells
// out to the CLI (not the SDK) for the same portability reasons the mesh
// supervisor does — Docker Desktop, Rancher Desktop, OrbStack, Colima all
// ship a compatible `docker compose` subcommand.
//
// Slice 1.1 scope: VictoriaMetrics only. Loki/Grafana/Alloy land in
// subsequent slices; the compose template adds services without changing
// the supervisor's surface.
type Supervisor interface {
	// Start brings the stack up. Idempotent: a running stack is a no-op
	// (still re-checks health), a stopped stack is started, a missing
	// stack is pulled + created + started. Returns once VM answers /health
	// or HealthTimeout fires.
	Start(ctx context.Context) error
	// Stop issues `docker compose stop` but deliberately leaves volumes
	// in place so VM's on-disk samples survive across restarts. Re-Start
	// re-attaches.
	Stop(ctx context.Context) error
	// Healthy is true when the VM container is running AND /health
	// answers 2xx. This is VICTORIAMETRICS-ONLY on purpose: it gates the
	// metrics fan-out ("is it worth trying to remote-write?"), and metrics
	// must keep flowing to VM even when Loki or Grafana are down — they're
	// independent stores. Do NOT widen this to the whole stack; use
	// StackReady for "is everything up?".
	Healthy(ctx context.Context) (bool, error)

	// StackReady is a one-shot check that EVERY enabled service is ready
	// (VM /health + Loki /ready if enabled + Grafana /api/health if
	// enabled). Unlike Healthy it reflects the whole stack, and unlike
	// waitHealthy it doesn't poll — it answers "right now, is the operator's
	// obs actually working end to end?" for /api/obs/status. A partial
	// failure (VM up, Loki dead) returns false here while Healthy stays
	// true, which is exactly the distinction that keeps the UI from showing
	// a green "recording" while a sidecar is crash-looping.
	StackReady(ctx context.Context) (bool, error)
	// VMBaseURL is the host-side base URL the api uses for remote-write
	// (POST /api/v1/import/prometheus) and queries (GET /api/v1/query).
	// Empty until Start has succeeded at least once.
	VMBaseURL() string
	// LokiBaseURL is the host-side base URL for Loki's HTTP API.
	// Empty when Loki is disabled OR Start hasn't succeeded yet.
	// Used by the api's /api/obs/logs handler to proxy LogQL queries.
	LokiBaseURL() string
	// GrafanaBaseURL is the host-side base URL for Grafana. Empty
	// when Grafana is disabled. The api's /observability/* reverse
	// proxy uses it.
	//
	// In socket mode (the default on Linux) Grafana has no TCP listener
	// at all, and this returns a fixed pseudo-URL whose host is only
	// there to make a syntactically valid URL — the connection is made
	// by GrafanaTransport, not by resolving that host. Callers that dial
	// this URL MUST use GrafanaTransport when it is non-nil.
	GrafanaBaseURL() string
	// GrafanaTransport is the RoundTripper that reaches Grafana, or nil
	// when the default TCP transport is correct. Non-nil in socket mode:
	// it dials the unix socket and ignores the URL's host.
	GrafanaTransport() http.RoundTripper
}

// NoopSupervisor is the default when obs is disabled. Healthy always
// reports false; VMBaseURL is empty. Start/Stop are no-ops. Lets callers
// unconditionally hold a Supervisor reference without nil-guarding every
// call site.
type NoopSupervisor struct{}

// NewNoopSupervisor returns a supervisor that does nothing. Use this when
// RASPUTIN_OBS_ENABLED is unset — the rest of the api keeps working
// (Tier 1 SQLite metrics, alerts aggregator, etc.) and the fan-out sink
// stays inert.
func NewNoopSupervisor() Supervisor                             { return NoopSupervisor{} }
func (NoopSupervisor) Start(context.Context) error              { return nil }
func (NoopSupervisor) Stop(context.Context) error               { return nil }
func (NoopSupervisor) Healthy(context.Context) (bool, error)    { return false, nil }
func (NoopSupervisor) StackReady(context.Context) (bool, error) { return false, nil }
func (NoopSupervisor) VMBaseURL() string                        { return "" }
func (NoopSupervisor) LokiBaseURL() string                      { return "" }
func (NoopSupervisor) GrafanaBaseURL() string                   { return "" }
func (NoopSupervisor) GrafanaTransport() http.RoundTripper      { return nil }

// CmdRunner runs a binary and returns its combined output. Injected so
// tests can drive lifecycle decisions without a real Docker daemon.
// Identical signature to mesh.CmdRunner; duplicated here to keep the
// packages decoupled.
type CmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// DockerComposeSupervisorConfig is the constructor input.
type DockerComposeSupervisorConfig struct {
	// StateDir is the host directory that holds the rendered
	// docker-compose.yml plus per-service config and data subdirectories.
	// The supervisor creates <StateDir>/{compose.yaml,vm-data} on Start.
	StateDir string

	// ProjectName becomes `docker compose -p <name>`. Defaults to
	// "rasputin-obs". Docker uses it to namespace networks and volumes,
	// which is what keeps a co-tenanted compose stack on the same host
	// (e.g. someone else's `obs` project) from colliding.
	ProjectName string

	// VMImage overrides the VictoriaMetrics image reference. Defaults to
	// the pinned upstream tag — bump deliberately, not via @latest.
	VMImage string

	// VMListenAddr is the host bind for VM's HTTP listener. Defaults to
	// "127.0.0.1:8428" — VM doesn't need to be LAN-reachable in Tier 2
	// (the api fans out from inside the same host); we'll open it up if
	// a future slice demands cross-node scrape. The container listens on
	// 8428 internally; we publish that to VMListenAddr on the host.
	VMListenAddr string

	// VMRetention is the `-retentionPeriod` flag passed to VM. Defaults
	// to "1y" — sparse homelab metrics + VM's compression ratio means a
	// year of 10s samples is still small.
	VMRetention string

	// VMMinFreeDiskSpace is the `-storage.minFreeDiskSpaceBytes` flag.
	// Once free space on the partition drops below it, VM stops accepting
	// new samples rather than filling the disk. Defaults to "2GB"; accepts
	// VM's size suffixes (KB/MB/GB/TB, KiB/MiB/GiB/TiB).
	//
	// This is *back-pressure, not eviction* — old samples are kept and new
	// ones are refused. That's the deliberate trade: a blind metrics store
	// is recoverable, a wedged SQLite DB is an outage.
	//
	// Note this is NOT the size-cap storage.md §5 originally specified. That
	// policy called for `-retentionSize`, which does not exist in
	// VictoriaMetrics OSS at any version (it's Prometheus's
	// --storage.tsdb.retention.size). Free-space reservation turns out to be
	// the better fit anyway: a per-directory cap would only bound VM's own
	// footprint, whereas this watches the whole shared partition — so
	// bundles, app volumes and Docker images all count toward the headroom
	// it defends.
	VMMinFreeDiskSpace string

	// AlloyImage overrides the Grafana Alloy image reference. Defaults
	// to the pinned upstream tag. Alloy lives in the same compose stack
	// as VM (Slice 1.2 onward) and remote-writes container + self
	// metrics to victoriametrics over the project network.
	AlloyImage string

	// Alloy's UI / debug listener is NOT published to the host.
	//
	// It used to be, on 127.0.0.1:12345 (RASPUTIN_OBS_ALLOY_LISTEN).
	// Nothing in the api ever read it — it was an operator debug
	// affordance — while any local user and any host-network container
	// could read the rendered pipeline config and component state and
	// POST /-/reload. Alloy v1.4.2 has no authentication for that server
	// and no way to turn it off (`--server.http.listen-addr` is TCP-only;
	// there is no unix-socket or disable flag), so the only control
	// available is not to publish it. geekdojo-brain#452.
	//
	// The container still listens on 12345 inside the compose network,
	// where only the stack's own services can reach it.

	// EnableCadvisor toggles the prometheus.exporter.cadvisor component
	// inside Alloy. Default true. cAdvisor scrapes per-container CPU /
	// mem / network / disk. Off lets dev / CI runs skip the privileged
	// mounts cAdvisor needs (Docker socket, host /sys, host /); turn
	// off if those mounts aren't permitted in your environment.
	EnableCadvisor *bool

	// ControlPlaneNodeID stamps the controlplane's own Alloy remote-write
	// with external_labels{node_id} so its container metrics carry the same
	// node_id the per-node collectors emit (Slice 1.2b §3.10 piece 5) — that's
	// what makes the Containers tab's node filter work uniformly across every
	// node, controlplane included. Empty (dev / no self-id) omits the label.
	ControlPlaneNodeID string

	// LokiImage overrides the Loki image reference. Defaults to the
	// pinned upstream tag. Loki joins the compose stack at Slice 1.3
	// and receives container-log pushes from Alloy's loki.source.docker
	// component.
	LokiImage string

	// LokiListenAddr is the host bind for Loki's HTTP listener
	// (push + query). Defaults to "127.0.0.1:3100"; container listens
	// on 3100 internally.
	LokiListenAddr string

	// LokiRetention is how long log lines are kept — rendered into
	// limits_config.retention_period and enforced by the compactor.
	// Defaults to "720h" (30d). Must be a Go duration in hours or larger;
	// Loki rejects retention below 24h.
	//
	// Before this existed Loki ran with no retention at all and kept every
	// line forever, which made it the largest unbounded tenant on the
	// controlplane's shared partition. Loki has no free-space guard (no
	// equivalent of VM's -storage.minFreeDiskSpaceBytes), so this plus the
	// 85% DiskAlmostFull alert is the entire defense — see storage.md §5.
	LokiRetention string

	// EnableLoki toggles the Loki service + Alloy's log-shipping
	// components. Default true. Off lets operators run a metrics-only
	// obs stack — useful when an external log aggregator is already
	// in play.
	EnableLoki *bool

	// IDSLogDir is the host directory containing the api's IDS-alert
	// JSONL (api/internal/ids.Writer's parent dir). The Alloy container
	// mounts it read-only at /var/log/rasputin/ so loki.source.file can
	// tail the alert stream and ship to Loki with labels {job=rasputin-ids,
	// node_id=...}. Empty (default) disables the IDS pipe.
	//
	// Convention: <dataDir>/obs/ids-alerts. The api wires it; the
	// supervisor just mounts it.
	IDSLogDir string

	// EnableIDSPipe toggles Alloy's loki.source.file → loki.process →
	// loki.write chain for the IDS-alert JSONL. Implicitly requires
	// EnableLoki. Default true when both EnableLoki=true AND IDSLogDir
	// is non-empty — operators get the IDS pipe automatically as soon
	// as they wire the api side. Forced off by setting *EnableIDSPipe=false
	// or leaving IDSLogDir empty.
	EnableIDSPipe *bool

	// JournalDir is the host directory holding the control plane's
	// persistent systemd journal (the journal store, /var/lib/rasputin/journal
	// on an appliance). The Alloy container mounts it read-only at
	// /var/log/journal so loki.source.journal can ship the first-boot outcome
	// lines of outcomeJournalIdentifiers, and nothing else, to Loki with
	// labels {job=rasputin-outcome, node_id=...}. Empty (default) disables
	// the source, and with Loki off it is neither mounted nor read
	// (journalSourceEnabled).
	//
	// The api wires it (journalStoreDir in main.go); the supervisor just
	// mounts it.
	JournalDir string

	// StoreAuditLog is the host path of the secret store's live audit file
	// (<dataDir>/openbao-audit/audit.log on an appliance). Its parent
	// directory is mounted read-only into Alloy at storeAuditContainerDir, so
	// a rotation's unlink-and-recreate is followed, and local.file_match →
	// loki.source.file ships that one file, and never a rotated copy, to Loki
	// with labels {job=rasputin-store-audit, node_id=...}
	// (geekdojo/geekdojo-brain#802). Empty (default) disables the source, and
	// with Loki off it is neither mounted nor read (storeAuditSourceEnabled).
	//
	// The api wires it (storeAuditLog in main.go); the supervisor just mounts
	// it.
	StoreAuditLog string

	// GrafanaImage overrides the Grafana image reference. Defaults to
	// the pinned upstream tag. Grafana joins the stack at Slice 1.4
	// and is reached via the api's auth-proxy at /observability/*.
	GrafanaImage string

	// GrafanaListenAddr is the host bind for Grafana's HTTP listener,
	// used ONLY when UseGrafanaSocket is false (see there). Defaults to
	// "127.0.0.1:13000".
	//
	// Loopback is not a privilege boundary, which is the whole of
	// geekdojo-brain#453: Grafana runs in auth-proxy mode, so anything
	// that could open a TCP connection to this address was authenticated
	// as whatever user it named. On Linux this address is not used at all
	// — Grafana serves on a unix socket instead.
	GrafanaListenAddr string

	// UseGrafanaSocket makes Grafana serve on a unix socket in
	// GrafanaSocketDir instead of a published TCP port, so nothing that
	// cannot open that socket file can reach it (geekdojo-brain#453).
	// Nil defaults to true on Linux and false everywhere else.
	//
	// Why the platform default and not simply "always": Grafana chmods
	// its socket right after bind, and a macOS Docker bind mount rejects
	// chmod on a socket —
	//
	//	failed to change socket mode 384: chmod /var/run/grafana/grafana.sock: invalid argument
	//
	// — so Grafana exits at startup and there is no dashboard at all
	// (reproduced against grafana/grafana:11.5.1 on Rancher Desktop,
	// 2026-09-17). Every controlplane is Linux; the fallback exists so a
	// developer on a Mac still gets dashboards, and Start logs loudly
	// that the TCP listener carries the bypass.
	UseGrafanaSocket *bool

	// GrafanaSocketDir is the host directory holding Grafana's listening
	// socket. Defaults to <StateDir>/grafana-socket. It is bind-mounted
	// into the container at /var/run/grafana, created 0700, and re-checked
	// on every Start: a symlink, a non-directory, or the wrong owner is a
	// hard error rather than something to fix up silently.
	GrafanaSocketDir string

	// EnableGrafana toggles the Grafana service. Default true. Off
	// gives a metrics + logs stack without the dashboard UI — useful
	// for operators using an existing Grafana elsewhere.
	EnableGrafana *bool

	// VMAlertImage overrides the vmalert image reference. Defaults to
	// the pinned upstream tag. vmalert evaluates the Slice 1.5
	// starter-rules YAML against VM and writes each alert's state back
	// to VM as ALERTS series, which the api reads (rule_alerts.go). It
	// sends no notifications.
	VMAlertImage string

	// EnableVMAlert toggles the vmalert service. Default true. Off
	// gives a metrics + logs + dashboards stack without alerting —
	// useful while operators are tuning rules.
	EnableVMAlert *bool

	// DockerBin overrides the docker binary path; useful when the runtime's
	// CLI lives somewhere unexpected. Defaults to "docker".
	DockerBin string

	// Runner overrides the command runner. Defaults to execrun.CombinedOutput.
	Runner CmdRunner

	// HTTPClient is used to probe VM's /health endpoint. Tests inject a
	// stub; production gets a 2s-timeout client.
	HTTPClient *http.Client

	// HealthTimeout caps how long Start waits for VM to answer /health
	// after the stack starts. Defaults to 30s.
	HealthTimeout time.Duration

	// PullTimeout caps how long `docker compose pull` is allowed to run.
	// Defaults to 5 minutes.
	PullTimeout time.Duration

	// Log receives the supervisor's structured records: today, the one
	// INFO record Start's Grafana user cleanup writes when it deletes rows
	// (geekdojo/geekdojo-brain#1003). Required: the composition root wires
	// it, and NewDockerComposeSupervisor refuses a nil Log.
	Log *slog.Logger
}

// EVERY image reference below is digest-pinned, name:tag@sha256:... . The tag
// is kept for readability -- an operator reading `docker ps` should not have to
// look a digest up to learn the version -- but the digest is what resolves.
//
// A tag alone, however specific it looks, is a registry-side pointer that can
// be repointed at any time. These five containers run on the controlplane, two
// of them with access to the host's container runtime, so "whatever that tag
// means today" is not an acceptable description of what runs there. Bumping a
// version means changing BOTH halves; a mismatched pair does not resolve and
// the pull fails loudly rather than quietly running the tag.
//
// .github/image-sources.tsv records every place in this tree that produces an
// image reference and the rule it is held to; a new one fails the parity test
// until it is listed.
const (
	defaultProjectName  = "rasputin-obs"
	defaultVMImage      = "victoriametrics/victoria-metrics:v1.103.0@sha256:4d7f1b98e9a73431a0c4ff156bf86fdf23679fc7cc06a4b3cbb042e5d03c101c"
	defaultVMListenAddr = "127.0.0.1:8428"
	defaultVMRetention  = "1y"
	// defaultVMMinFreeDiskSpace reserves 2 GB of the controlplane's single
	// writable partition. VM refuses new samples once free space drops below
	// this, which is what keeps a growing metrics store from taking the
	// SQLite DB down with it — see storage.md §5. VM's own default is 10 MB,
	// i.e. effectively no protection at all on a shared partition.
	//
	// 2 GB against the documented 64 GB floor (~3%) is enough headroom for
	// SQLite to keep committing, a job ledger to keep writing, and the
	// operator to delete a staged bundle. It sits far below the 85%
	// DiskAlmostFull alert, so the alert always fires first and this is a
	// backstop, not the primary signal.
	defaultVMMinFreeDiskSpace = "2GB"
	defaultAlloyImage         = "grafana/alloy:v1.4.2@sha256:625174f60ee3287a4ec9de7e818805f117376f1375169bc73482b41540697376"
	defaultLokiImage          = "grafana/loki:3.4.1@sha256:1d0c5ddc7644b88956aa0bd775ad796d9635180258a225d6ab3552751d5e2a66"
	defaultLokiListenAddr     = "127.0.0.1:3100"
	// defaultLokiRetention bounds how far back logs are kept. Loki shipped
	// with NO retention configured at all — no compactor, no
	// retention_period — so it kept every log line forever. On the
	// controlplane's shared partition that is the single largest unbounded
	// tenant: log volume dwarfs metrics.
	//
	// 30d (720h) covers "what happened last month" without unbounded growth.
	// Unlike VM there is no free-space guard available — Loki has no
	// equivalent of -storage.minFreeDiskSpaceBytes — so time retention plus
	// the 85% alert is the whole defense. See storage.md §5.
	defaultLokiRetention = "720h"
	// defaultGrafanaImage is past both cross-site scripting advisories the
	// previous pin, 11.5.1, sat inside (geekdojo/geekdojo-brain#999):
	//
	//   - CVE-2025-4123, fixed in 11.5.4+security-01 and 12.0.0+security-01;
	//   - CVE-2025-6023, fixed in 11.5.6+security-01 and 12.0.2+security-01,
	//     with a bypass of that fix closed in 12.1.2.
	//
	// 13.3.1 is the newest release of the latest line and not an x.y.0. The
	// 13.3 line is supported until 2027-07-20 (Grafana's support table,
	// checked 2026-11-23). The digest is the multi-arch index (amd64, arm64,
	// arm/v7); the image runs as uid 472 on both amd64 and arm64.
	defaultGrafanaImage = "grafana/grafana:13.3.1@sha256:0615ec4fbd4072004b7d86b46ded63013a74b7d6eb1119273dd89e8fa25c13cf"
	// Used ONLY by the non-Linux developer fallback — on Linux Grafana
	// has no TCP listener (UseGrafanaSocket). 3000 is the most contended
	// port on a dev box — every common JS framework defaults to it — so
	// the host bind is 13000; Grafana's own port inside the container
	// stays 3000.
	defaultGrafanaListenAddr = "127.0.0.1:13000"
	defaultVMAlertImage      = "victoriametrics/vmalert:v1.103.0@sha256:ec4990f7b00e6cc640529f06616ee25a385b87c719ef9b0952f71054c71be731"
	defaultDockerBin         = "docker"
	// defaultDockerDataRoot is Docker's stock data-root. A Rasputin appliance
	// moves it onto the persistent partition (/var/lib/rasputin/docker) — this
	// is only the fallback when `docker info` can't be reached (tests, or a
	// daemon that's momentarily down).
	defaultDockerDataRoot = "/var/lib/docker"

	// 90s covers Loki's cold-start window. VM alone is up in <5s;
	// Loki's TSDB schema bootstrap on a fresh data dir can take 30-60s.
	// Operators who run VM-only (EnableLoki=false) won't notice the
	// difference because waitHealthy short-circuits the moment VM is
	// ready in that mode.
	defaultHealthTimeout = 90 * time.Second
	defaultPullTimeout   = 5 * time.Minute

	composeFileName   = "docker-compose.yaml"
	vmDataDir         = "vm-data"
	alloyConfigSubdir = "alloy-config"
	alloyConfigFile   = "config.alloy"
	lokiConfigSubdir  = "loki-config"
	lokiConfigFile    = "loki-config.yaml"
	lokiDataDir       = "loki-data"
	// alloyDataDir holds Alloy's --storage.path: component state, including
	// the read positions of loki.source.file and loki.source.journal. Without
	// it the positions live in the container's own filesystem and die with
	// every recreate, so the journal source would re-read its whole max_age
	// window each time the config changes.
	alloyDataDir          = "alloy-data"
	alloyContainerDataDir = "/var/lib/alloy/data"
	// storeAuditContainerDir is where the store's audit directory is mounted
	// inside Alloy (StoreAuditLog).
	storeAuditContainerDir = "/var/log/openbao-audit"

	// lokiRejectOldSamplesMaxAge is the oldest entry Loki accepts
	// (reject_old_samples_max_age) AND how far back the journal source reads
	// (max_age). One value for both, so Alloy never reads a line Loki would
	// refuse: a refused entry fails its whole push batch, good lines included.
	lokiRejectOldSamplesMaxAge = "168h"

	grafanaConfigSubdir = "grafana-config"
	grafanaIniFile      = "grafana.ini"
	grafanaDataDir      = "grafana-data"

	// grafanaSocketSubdir is the default GrafanaSocketDir, relative to
	// StateDir. 0700, and the socket inside it is 0600 — see
	// prepareGrafanaSocketDir.
	grafanaSocketSubdir = "grafana-socket"
	grafanaSocketFile   = "grafana.sock"
	// grafanaContainerSocketDir is where GrafanaSocketDir is mounted
	// inside the container. Fixed, like every other in-container path in
	// this stack, so grafana.ini never has to know the host layout.
	grafanaContainerSocketDir  = "/var/run/grafana"
	grafanaContainerSocketPath = grafanaContainerSocketDir + "/" + grafanaSocketFile
	// grafanaImageUID is the uid grafana/grafana runs as. The socket
	// directory is chowned to it so Grafana can bind, and to nothing else
	// so no other uid can enter. Fixed by the image since Grafana 7.3;
	// verified against grafana/grafana:11.5.1.
	grafanaImageUID = 472
	// grafanaSocketHost is the pseudo-host in GrafanaBaseURL when Grafana
	// is on a socket. net/http needs *a* host to build a request; the
	// socket dialer ignores it. Grafana does not check Host (root_url +
	// serve_from_sub_path is what it routes on).
	//
	// It is under .invalid (RFC 2606: reserved, guaranteed never to
	// resolve) ON PURPOSE. A caller that forgets GrafanaTransport must fail
	// closed with a DNS error — not resolve a real name. The first draft
	// used a bare "grafana", and a probe that missed the transport resolved
	// it through a search domain to a host on the internet and sent it a
	// request; with the api's proxy that request would have carried
	// X-Webauth-User. Found by the functional test, 2026-09-17.
	grafanaSocketHost = "grafana.invalid"

	vmalertConfigSubdir = "vmalert-config"
	vmalertRulesFile    = "rules.yml"
)

// DockerComposeSupervisor manages the obs stack via `docker compose`.
type DockerComposeSupervisor struct {
	cfg    DockerComposeSupervisorConfig
	runner CmdRunner
	httpc  *http.Client

	// grafanaTransport dials Grafana's unix socket. Nil when Grafana is
	// on a TCP port, or when the caller injected its own HTTPClient
	// (tests), in which case that client is used for every probe.
	grafanaTransport http.RoundTripper
	// grafanaHTTPC probes Grafana over grafanaTransport.
	grafanaHTTPC *http.Client

	// dockerDataRoot is the daemon's real data-root, discovered at Start.
	// Empty until then; renderCompose falls back to defaultDockerDataRoot so
	// tests that render without a live daemon still produce valid compose.
	dockerDataRoot string

	// grafanaProvisioning is what writeGrafanaConfig lays down besides
	// grafana.ini. Always defaultGrafanaProvisioning in production; a
	// functional test swaps in the pre-fix files to prove an existing
	// cluster converges.
	grafanaProvisioning []grafanaFile
}

// NewDockerComposeSupervisor constructs the supervisor. StateDir is
// required; everything else has sensible defaults.
func NewDockerComposeSupervisor(cfg DockerComposeSupervisorConfig) (*DockerComposeSupervisor, error) {
	if cfg.StateDir == "" {
		return nil, errors.New("obs supervisor: StateDir required")
	}
	if cfg.Log == nil {
		return nil, errors.New("obs supervisor: Log required")
	}
	if cfg.ProjectName == "" {
		cfg.ProjectName = defaultProjectName
	}
	if cfg.VMImage == "" {
		cfg.VMImage = defaultVMImage
	}
	if cfg.VMListenAddr == "" {
		cfg.VMListenAddr = defaultVMListenAddr
	}
	if cfg.VMRetention == "" {
		cfg.VMRetention = defaultVMRetention
	}
	if cfg.VMMinFreeDiskSpace == "" {
		cfg.VMMinFreeDiskSpace = defaultVMMinFreeDiskSpace
	}
	if cfg.AlloyImage == "" {
		cfg.AlloyImage = defaultAlloyImage
	}
	if cfg.EnableCadvisor == nil {
		t := true
		cfg.EnableCadvisor = &t
	}
	if cfg.LokiImage == "" {
		cfg.LokiImage = defaultLokiImage
	}
	if cfg.LokiListenAddr == "" {
		cfg.LokiListenAddr = defaultLokiListenAddr
	}
	if cfg.LokiRetention == "" {
		cfg.LokiRetention = defaultLokiRetention
	}
	if cfg.EnableLoki == nil {
		t := true
		cfg.EnableLoki = &t
	}
	// Compose only reads a volume source as a BIND MOUNT when it's an
	// absolute path (or starts with ./ — which then resolves against the
	// project dir, not our cwd, so it'd be wrong here anyway). A bare
	// relative source like "data/obs/ids-alerts" is parsed as a *named
	// volume* and the whole project is rejected:
	//
	//   service "alloy" refers to undefined volume data/obs/ids-alerts
	//
	// dataDir is relative in dev (./data) and absolute on an appliance
	// (/var/lib/rasputin), so this only ever bit dev — and dev couldn't
	// reach obs at all until it became UI-toggleable. Normalize here
	// rather than trusting every caller to pass an absolute path.
	for _, d := range []struct {
		name string
		p    *string
	}{{"IDSLogDir", &cfg.IDSLogDir}, {"JournalDir", &cfg.JournalDir}, {"StoreAuditLog", &cfg.StoreAuditLog}} {
		if *d.p == "" {
			continue
		}
		abs, err := filepath.Abs(*d.p)
		if err != nil {
			return nil, fmt.Errorf("obs supervisor: resolve %s: %w", d.name, err)
		}
		*d.p = abs
	}
	if cfg.EnableIDSPipe == nil {
		// Implicit-on when both Loki and an IDS log dir are configured.
		// Off otherwise — there's nothing to ship.
		on := *cfg.EnableLoki && cfg.IDSLogDir != ""
		cfg.EnableIDSPipe = &on
	}
	if cfg.GrafanaImage == "" {
		cfg.GrafanaImage = defaultGrafanaImage
	}
	if cfg.GrafanaListenAddr == "" {
		cfg.GrafanaListenAddr = defaultGrafanaListenAddr
	}
	if cfg.UseGrafanaSocket == nil {
		// Linux is every controlplane. See UseGrafanaSocket for why this
		// is not unconditional.
		on := runtime.GOOS == "linux"
		cfg.UseGrafanaSocket = &on
	}
	if cfg.GrafanaSocketDir == "" {
		cfg.GrafanaSocketDir = filepath.Join(cfg.StateDir, grafanaSocketSubdir)
	}
	// Compose reads a relative volume source as a NAMED VOLUME, and
	// StateDir is relative in dev (./data) — same trap IDSLogDir hit.
	// Normalize once here so the rendered bind mount is always a path.
	if abs, err := filepath.Abs(cfg.GrafanaSocketDir); err == nil {
		cfg.GrafanaSocketDir = abs
	} else {
		return nil, fmt.Errorf("obs supervisor: resolve GrafanaSocketDir: %w", err)
	}
	if cfg.EnableGrafana == nil {
		t := true
		cfg.EnableGrafana = &t
	}
	if cfg.VMAlertImage == "" {
		cfg.VMAlertImage = defaultVMAlertImage
	}
	if cfg.EnableVMAlert == nil {
		t := true
		cfg.EnableVMAlert = &t
	}
	if cfg.DockerBin == "" {
		cfg.DockerBin = defaultDockerBin
	}
	if cfg.HealthTimeout == 0 {
		cfg.HealthTimeout = defaultHealthTimeout
	}
	if cfg.PullTimeout == 0 {
		cfg.PullTimeout = defaultPullTimeout
	}
	// Every effective reference -- default or environment override -- must be
	// digest-pinned, and a bad one refuses construction rather than being
	// discovered at `compose up`. An override that skipped this would be a
	// second, weaker rule for the same kind of value: a tile out of a signed
	// catalog has been held to ValidateImagePin since ADR-0006, while these
	// carried tag defaults that nothing checked at all
	// (geekdojo/geekdojo-brain#534, .github/image-sources.tsv).
	if err := validateImages(map[string]string{
		"RASPUTIN_OBS_VM_IMAGE":      cfg.VMImage,
		"RASPUTIN_OBS_ALLOY_IMAGE":   cfg.AlloyImage,
		"RASPUTIN_OBS_LOKI_IMAGE":    cfg.LokiImage,
		"RASPUTIN_OBS_GRAFANA_IMAGE": cfg.GrafanaImage,
		"RASPUTIN_OBS_VMALERT_IMAGE": cfg.VMAlertImage,
	}); err != nil {
		return nil, err
	}
	runner := cfg.Runner
	if runner == nil {
		runner = execrun.CombinedOutput
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
	s := &DockerComposeSupervisor{cfg: cfg, runner: runner, httpc: client}
	// A caller-supplied HTTPClient is a test stub for every probe,
	// including Grafana's — leave it alone. Otherwise, when Grafana is on
	// a socket, its probes need a transport that dials that socket.
	if cfg.HTTPClient == nil && s.grafanaSocketEnabled() {
		s.grafanaTransport = newUnixTransport(s.GrafanaSocketPath())
		s.grafanaHTTPC = &http.Client{
			Transport: s.grafanaTransport,
			Timeout:   2 * time.Second,
		}
	}
	return s, nil
}

// newUnixTransport returns a transport that ignores the request URL's host
// and dials sockPath instead. Same shape as the agent's Caddy admin client
// (agent/internal/proxy/admin.go).
func newUnixTransport(sockPath string) http.RoundTripper {
	d := &net.Dialer{Timeout: 2 * time.Second}
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "unix", sockPath)
		},
		// One connection is plenty for a single local peer, and it keeps
		// the socket's fd count predictable.
		MaxIdleConns:          4,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
}

// ----- Lifecycle ----------------------------------------------------------

// Start brings the obs stack up. Order of operations:
//
//  1. Render compose.yaml + ensure data subdirs exist.
//  2. `docker compose pull` to bring images down (idempotent — no-op if
//     local cache satisfies).
//  3. `docker compose up -d` to create + start every service.
//  4. Poll VM's /health until 2xx or HealthTimeout.
func (s *DockerComposeSupervisor) Start(ctx context.Context) error {
	if err := s.prepareHostDirs(); err != nil {
		return err
	}
	// Discover Docker's real data-root before rendering compose. cAdvisor
	// builds its per-container layer-metadata lookups from the path the daemon
	// reports (DockerRootDir), so the Alloy sidecar must bind-mount THAT path
	// 1:1 — see discoverDockerDataRoot. Only matters when cAdvisor is on.
	if s.cadvisorEnabled() {
		s.dockerDataRoot = s.discoverDockerDataRoot(ctx)
	}
	if err := s.writeAlloyConfig(); err != nil {
		return err
	}
	if s.lokiEnabled() {
		if err := s.writeLokiConfig(); err != nil {
			return err
		}
	}
	if s.grafanaEnabled() {
		if s.grafanaSocketEnabled() {
			// Before compose, every time: the directory is the control,
			// so it is re-checked rather than trusted from last boot.
			if err := s.prepareGrafanaSocketDir(); err != nil {
				return err
			}
		} else {
			log.Printf("obs supervisor: WARNING Grafana is published on %s instead of a "+
				"unix socket — any local caller can authenticate to it with an "+
				"X-Webauth-User header (geekdojo-brain#453). This is the non-Linux "+
				"developer fallback and must never be a controlplane.",
				s.cfg.GrafanaListenAddr)
		}
		if err := s.writeGrafanaConfig(); err != nil {
			return err
		}
		grafanaDB := filepath.Join(s.cfg.StateDir, grafanaDataDir, "grafana.db")
		if err := carryDatasourceUIDs(ctx, grafanaDB); err != nil {
			return err
		}
		if _, _, err := removeNameKeyedGrafanaUsers(ctx, s.cfg.Log, grafanaDB); err != nil {
			return err
		}
	}
	if s.vmalertEnabled() {
		if err := s.writeVMAlertConfig(); err != nil {
			return err
		}
	}
	if err := s.writeCompose(); err != nil {
		return err
	}
	pullCtx, pullCancel := context.WithTimeout(ctx, s.cfg.PullTimeout)
	_, pullErr := s.compose(pullCtx, "pull")
	pullCancel()
	if pullErr != nil {
		// A pull failure on an offline host IS recoverable when every image is
		// already in the local store -- and an offline first boot is a case
		// this stack has to survive. What is not acceptable is the previous
		// behaviour: log it and carry on regardless, so "the registry was
		// unreachable" and "the image is not here and never was" produced the
		// same outcome, and a `compose up` that then found a STALE image of the
		// right name started it without comment.
		//
		// So the error is only survivable if the images are provably present,
		// by digest. Ask the daemon, and if any is missing, fail here with the
		// pull error -- which names the real cause -- rather than letting `up`
		// fail later with something less useful, or worse, succeed.
		if missing, err := s.missingImages(ctx); err != nil {
			return fmt.Errorf("docker compose pull: %w (and the local image store could not be read: %v)", pullErr, err)
		} else if len(missing) > 0 {
			return fmt.Errorf("docker compose pull: %w (not in the local image store either: %s)",
				pullErr, strings.Join(missing, ", "))
		}
		log.Printf("obs supervisor: compose pull failed (%v) but every pinned image is already in the local store; continuing", pullErr)
	}
	if _, err := s.compose(ctx, "up", "-d", "--remove-orphans"); err != nil {
		return fmt.Errorf("docker compose up: %w", err)
	}
	if err := s.waitHealthy(ctx); err != nil {
		return err
	}
	if s.grafanaSocketEnabled() {
		s.checkGrafanaSocket()
	}
	return nil
}

// Stop issues `docker compose stop`. Volumes / data persist.
func (s *DockerComposeSupervisor) Stop(ctx context.Context) error {
	if _, err := s.compose(ctx, "stop"); err != nil {
		return fmt.Errorf("docker compose stop: %w", err)
	}
	return nil
}

// discoverDockerDataRoot asks the daemon where it actually stores data.
//
// A Rasputin appliance roots Docker's state on the persistent partition
// (`/var/lib/rasputin/docker`), not the default `/var/lib/docker`. cAdvisor
// (embedded in Alloy) reads the daemon's reported DockerRootDir to resolve
// each container's read-write layer — e.g.
// `<root>/image/overlay2/layerdb/mounts/<id>/mount-id` — so if the Alloy
// sidecar bind-mounts the wrong path, cAdvisor can't map cgroups to
// containers, falls back to the root cgroup only, and the Containers tab is
// empty for every node. Mounting the daemon-reported root 1:1 fixes it.
//
// This bit only on real hardware: Docker/Rancher Desktop keep the default
// data-root, so dev/CI never saw it — the same appliance-only blind spot as
// the Loki data-dir permission bug. On failure it falls back to the default
// path, which is exactly the previous behavior.
func (s *DockerComposeSupervisor) discoverDockerDataRoot(ctx context.Context) string {
	out, err := s.runner(ctx, s.cfg.DockerBin, "info", "--format", "{{.DockerRootDir}}")
	if err != nil {
		log.Printf("obs supervisor: docker info data-root failed (%v); assuming %s", err, defaultDockerDataRoot)
		return defaultDockerDataRoot
	}
	root := strings.TrimSpace(string(out))
	if root == "" {
		log.Printf("obs supervisor: docker reported empty data-root; assuming %s", defaultDockerDataRoot)
		return defaultDockerDataRoot
	}
	return root
}

// dockerDataRootOrDefault returns the discovered data-root, or the default
// when Start hasn't run (tests render compose without a live daemon).
func (s *DockerComposeSupervisor) dockerDataRootOrDefault() string {
	if s.dockerDataRoot != "" {
		return s.dockerDataRoot
	}
	return defaultDockerDataRoot
}

// Healthy probes VM's /health. Returns (false, nil) — not an error — when
// VM is unreachable or unhealthy, so callers can treat "not healthy" as a
// data state rather than a failure mode.
func (s *DockerComposeSupervisor) Healthy(ctx context.Context) (bool, error) {
	ok, err := s.vmHealth(ctx)
	if err != nil {
		return false, nil
	}
	return ok, nil
}

// StackReady checks every enabled service once (no polling) and reports
// whether all are ready. It's the one-shot sibling of waitHealthy — same
// per-service probes (vmHealth / lokiReady / grafanaReady), gated on the same
// enable flags — used by /api/obs/status to answer "is obs actually working
// right now?". A probe error is treated as not-ready (false, nil), never a
// hard error, so the status handler renders a data state rather than a 500.
func (s *DockerComposeSupervisor) StackReady(ctx context.Context) (bool, error) {
	if ok, err := s.vmHealth(ctx); err != nil || !ok {
		return false, nil
	}
	if s.lokiEnabled() {
		if ok, err := s.lokiReady(ctx); err != nil || !ok {
			return false, nil
		}
	}
	if s.grafanaEnabled() {
		if ok, err := s.grafanaReady(ctx); err != nil || !ok {
			return false, nil
		}
	}
	return true, nil
}

// VMBaseURL returns the host-side base URL VM is reachable at — e.g.
// "http://127.0.0.1:8428". Used by the metrics fan-out sink to construct
// the remote-write URL.
func (s *DockerComposeSupervisor) VMBaseURL() string {
	return "http://" + s.cfg.VMListenAddr
}

// LokiBaseURL returns the host-side base URL Loki is reachable at, or
// "" when Loki is disabled. Used by /api/obs/logs to proxy LogQL.
func (s *DockerComposeSupervisor) LokiBaseURL() string {
	if !s.lokiEnabled() {
		return ""
	}
	return "http://" + s.cfg.LokiListenAddr
}

// GrafanaBaseURL returns the base URL Grafana is reachable at, or "" when
// Grafana is disabled. Used by the api's /observability/* reverse proxy.
//
// In socket mode the host part is a placeholder — see grafanaSocketHost —
// and the caller must pair it with GrafanaTransport.
func (s *DockerComposeSupervisor) GrafanaBaseURL() string {
	if !s.grafanaEnabled() {
		return ""
	}
	if s.grafanaSocketEnabled() {
		return "http://" + grafanaSocketHost
	}
	return "http://" + s.cfg.GrafanaListenAddr
}

// GrafanaTransport is the RoundTripper that reaches Grafana over its unix
// socket, or nil when Grafana is on TCP (or disabled).
func (s *DockerComposeSupervisor) GrafanaTransport() http.RoundTripper {
	if !s.grafanaEnabled() {
		return nil
	}
	return s.grafanaTransport
}

// GrafanaSocketPath is the host path of Grafana's listening socket. Empty
// unless socket mode is on.
func (s *DockerComposeSupervisor) GrafanaSocketPath() string {
	if !s.grafanaSocketEnabled() {
		return ""
	}
	return filepath.Join(s.cfg.GrafanaSocketDir, grafanaSocketFile)
}

// grafanaSocketEnabled — single-source-of-truth for "is Grafana on a unix
// socket rather than a published TCP port?".
func (s *DockerComposeSupervisor) grafanaSocketEnabled() bool {
	return s.grafanaEnabled() &&
		s.cfg.UseGrafanaSocket != nil && *s.cfg.UseGrafanaSocket
}

// grafanaSocketOwnerUID is the uid that must own GrafanaSocketDir, and the
// uid the Grafana container runs as.
//
// When the api is root — every appliance — the container keeps the image's
// own unprivileged user (472) and the directory is chowned to it. When the
// api is NOT root (a developer's Linux box) it cannot chown to 472, so the
// directory stays the api's own uid and the container is rendered with
// `user: <uid>:<gid>` to match. Either way exactly one uid can enter the
// directory, and that uid is the api's or the image's — never "anyone
// local".
func (s *DockerComposeSupervisor) grafanaSocketOwnerUID() int {
	if os.Geteuid() == 0 {
		return grafanaImageUID
	}
	return os.Geteuid()
}

// ----- Compose invocations ------------------------------------------------

// compose invokes `docker compose -p <project> -f <file> <args...>`.
// Centralised so the project + file flags are consistent everywhere.
func (s *DockerComposeSupervisor) compose(ctx context.Context, args ...string) ([]byte, error) {
	composePath := filepath.Join(s.cfg.StateDir, composeFileName)
	full := append([]string{"compose", "-p", s.cfg.ProjectName, "-f", composePath}, args...)
	return s.runner(ctx, s.cfg.DockerBin, full...)
}

// ----- Host state + config ------------------------------------------------

func (s *DockerComposeSupervisor) prepareHostDirs() error {
	subs := []string{vmDataDir, alloyConfigSubdir, alloyDataDir}
	if s.lokiEnabled() {
		subs = append(subs, lokiConfigSubdir, lokiDataDir)
	}
	if s.grafanaEnabled() {
		subs = append(subs,
			grafanaConfigSubdir,
			filepath.Join(grafanaConfigSubdir, "provisioning", "datasources"),
			filepath.Join(grafanaConfigSubdir, "provisioning", "dashboards"),
			filepath.Join(grafanaConfigSubdir, "dashboards"),
			grafanaDataDir,
		)
	}
	if s.vmalertEnabled() {
		subs = append(subs, vmalertConfigSubdir)
	}
	for _, sub := range subs {
		p := filepath.Join(s.cfg.StateDir, sub)
		if err := os.MkdirAll(p, 0o755); err != nil {
			return fmt.Errorf("obs supervisor: mkdir %s: %w", p, err)
		}
	}
	// Data dirs a NON-ROOT container user must write to.
	//
	// Docker bind-mounts preserve host ownership. The api creates these dirs
	// as its own user (root on the appliance) at 0755, but these images run
	// as fixed non-root uids — grafana=472, loki=10001 — so a root-owned 0755
	// dir denies them write and the container crashes at boot. Loki's failure
	// mode is a bare "connection refused" on :3100 because it dies before
	// binding.
	//
	// This only bites on a REAL appliance: Docker/Rancher Desktop mask it via
	// the VM's uid remapping, so a dev box (and CI) never sees it. It cost a
	// bench cycle 2026-07-17 — Loki was the one obs service that had never run
	// on real hardware until the UI toggle made obs reachable, and it went
	// straight into this. Grafana had the workaround since Slice 1.4; Loki
	// (Slice 1.3) was missed because nothing exercised it on native Docker.
	//
	// chmod 0o777 rather than chown to a specific uid: chown would break tests
	// and differ per platform, and this is a homelab-scope local dir that's
	// never on a shared filesystem. Any future sidecar with a writable data
	// dir and a non-root user belongs in this list.
	nonRootDataDirs := []string{}
	if s.grafanaEnabled() {
		nonRootDataDirs = append(nonRootDataDirs, grafanaDataDir)
	}
	if s.lokiEnabled() {
		nonRootDataDirs = append(nonRootDataDirs, lokiDataDir)
	}
	for _, d := range nonRootDataDirs {
		if err := os.Chmod(filepath.Join(s.cfg.StateDir, d), 0o777); err != nil {
			return fmt.Errorf("obs supervisor: chmod %s writable for non-root container: %w", d, err)
		}
	}
	return nil
}

// outcomeJournalIdentifiers is the allowlist of journal SYSLOG_IDENTIFIERs
// the control plane's Alloy ships to Loki: the first-boot outcome lines of
// the four rasputin-os scripts rasputin-seal-key.sh, rasputin-store-init.sh,
// rasputin-store-provision.sh and rasputin-store-rollback.sh (each logs
// through outcome.sh's outcome_log). A stdout line's identifier is the basename of the script
// systemd runs, so renaming one of those scripts silently stops it shipping.
//
// Nothing else in the host journal reaches Loki. That is a security
// property, not a convenience: the #686 leak inventory's "cannot reach"
// verdicts rest on host-process logs staying out of Loki. Add an identifier
// only for a script whose every journal line has been audited for secrets.
var outcomeJournalIdentifiers = []string{
	"rasputin-seal-key.sh",
	"rasputin-store-init.sh",
	"rasputin-store-provision.sh",
	"rasputin-store-rollback.sh",
}

// outcomeJournalMatches renders ids as loki.source.journal's matches string.
// sd-journal ORs terms on the same field, so this selects any one of them.
func outcomeJournalMatches(ids []string) string {
	terms := make([]string, len(ids))
	for i, id := range ids {
		terms[i] = "SYSLOG_IDENTIFIER=" + id
	}
	return strings.Join(terms, " ")
}

// lokiEnabled is a small accessor so the rest of the package doesn't
// have to chase the (nil-vs-pointer)? shape of EnableLoki everywhere.
func (s *DockerComposeSupervisor) lokiEnabled() bool {
	return s.cfg.EnableLoki != nil && *s.cfg.EnableLoki
}

// idsPipeEnabled reports whether Alloy should tail+ship the IDS-alert
// JSONL. Requires Loki on AND a non-empty IDSLogDir — the dir is what
// gets mounted into Alloy at /var/log/rasputin.
func (s *DockerComposeSupervisor) idsPipeEnabled() bool {
	if s.cfg.EnableIDSPipe == nil || !*s.cfg.EnableIDSPipe {
		return false
	}
	return s.lokiEnabled() && s.cfg.IDSLogDir != ""
}

// journalSourceEnabled reports whether Alloy should read the host journal.
// Requires Loki on AND a non-empty JournalDir. The one accessor gates both
// the config block and the compose mount, so the journal is never mounted
// into a container that has nothing to send it to.
func (s *DockerComposeSupervisor) journalSourceEnabled() bool {
	return s.lokiEnabled() && s.cfg.JournalDir != ""
}

// JournalDir is the host journal directory the supervisor was configured
// with, or "" when it has none. Loki off still disables the source.
func (s *DockerComposeSupervisor) JournalDir() string { return s.cfg.JournalDir }

// storeAuditSourceEnabled reports whether Alloy should ship the store's audit
// file. Requires Loki on AND a non-empty StoreAuditLog. The one accessor gates
// both the config block and the compose mount, so the audit directory is never
// mounted into a container that has nothing to send it to.
func (s *DockerComposeSupervisor) storeAuditSourceEnabled() bool {
	return s.lokiEnabled() && s.cfg.StoreAuditLog != ""
}

// StoreAuditLog is the host path of the store's audit file the supervisor was
// configured with, or "" when it has none. Loki off still disables the source.
func (s *DockerComposeSupervisor) StoreAuditLog() string { return s.cfg.StoreAuditLog }

// cadvisorEnabled mirrors lokiEnabled — single-source-of-truth for the
// "is this optional component on" question.
func (s *DockerComposeSupervisor) cadvisorEnabled() bool {
	return s.cfg.EnableCadvisor != nil && *s.cfg.EnableCadvisor
}

// grafanaEnabled — single-source-of-truth for the dashboard service.
func (s *DockerComposeSupervisor) grafanaEnabled() bool {
	return s.cfg.EnableGrafana != nil && *s.cfg.EnableGrafana
}

// vmalertEnabled — single-source-of-truth for the alerting service.
func (s *DockerComposeSupervisor) vmalertEnabled() bool {
	return s.cfg.EnableVMAlert != nil && *s.cfg.EnableVMAlert
}

// writeLokiConfig renders Loki's YAML config into <StateDir>/loki-config/.
// Loki picks up config-file changes on reload (SIGHUP) only; the simpler
// path is to let `docker compose up -d` recreate the container when the
// file content changes, which the next Start does for free.
func (s *DockerComposeSupervisor) writeLokiConfig() error {
	var buf bytes.Buffer
	if err := lokiConfigTmpl.Execute(&buf, struct{ Retention, MaxAge string }{
		Retention: s.cfg.LokiRetention,
		MaxAge:    lokiRejectOldSamplesMaxAge,
	}); err != nil {
		return fmt.Errorf("obs supervisor: render loki config: %w", err)
	}
	out := filepath.Join(s.cfg.StateDir, lokiConfigSubdir, lokiConfigFile)
	// Public by design: Loki runs as uid 10001 and must read it; it holds no
	// secret. 0644 is set explicitly, whatever the umask.
	if err := atrest.WritePublicFile(out, buf.Bytes()); err != nil {
		return fmt.Errorf("obs supervisor: %w", err)
	}
	return nil
}

// lokiConfigTmpl is a minimal single-instance Loki config — filesystem
// storage, no replication, no auth, TSDB index. Fine for homelab scale
// (think MB/day, not TB/day); when a real Loki cluster is needed, the
// shape switches to k3s + the Loki distributed chart and this file
// goes away.
//
// This was a static string until retention landed — the old comment here
// said it would "become a template" if custom retention ever arrived. It
// did, so it is.
// writeGrafanaConfig lays down grafana.ini, datasource provisioning,
// dashboard provisioning, and the starter dashboard JSON.
//
// Grafana's "provisioning" feature reads YAML/JSON at startup; the api
// owning the lifecycle of these files (regenerating on Start) keeps
// Grafana stateless from the operator's perspective — no point-and-click
// setup the first time obs is enabled.
func (s *DockerComposeSupervisor) writeGrafanaConfig() error {
	ini, err := s.renderGrafanaIni()
	if err != nil {
		return err
	}
	pairs := append([]grafanaFile{{grafanaIniPath, ini}}, s.grafanaProvisioningFiles()...)
	for _, p := range pairs {
		full := filepath.Join(s.cfg.StateDir, p.path)
		// Public by design: Grafana runs as uid 472 and must read these; they
		// hold no secret. 0644 is set explicitly, whatever the umask.
		if err := atrest.WritePublicFile(full, []byte(p.body)); err != nil {
			return fmt.Errorf("obs supervisor: %w", err)
		}
	}
	return nil
}

// grafanaFile is one rendered Grafana config file: its path under StateDir
// and its contents.
type grafanaFile struct {
	path string
	body string
}

var (
	grafanaIniPath              = filepath.Join(grafanaConfigSubdir, grafanaIniFile)
	grafanaDatasourcesPath      = filepath.Join(grafanaConfigSubdir, "provisioning", "datasources", "all.yaml")
	grafanaDashboardsPath       = filepath.Join(grafanaConfigSubdir, "provisioning", "dashboards", "all.yaml")
	grafanaStarterDashboardPath = filepath.Join(grafanaConfigSubdir, "dashboards", "cluster-overview.json")
	grafanaSecretStoreDashPath  = filepath.Join(grafanaConfigSubdir, "dashboards", "secret-store.json")
)

// defaultGrafanaProvisioning is every provisioned datasource and dashboard
// file. A new dashboard goes here, and TestProvisionedDashboards_* then
// checks each of its datasource references against the datasources file.
var defaultGrafanaProvisioning = []grafanaFile{
	{grafanaDatasourcesPath, grafanaDatasourcesYAML},
	{grafanaDashboardsPath, grafanaDashboardsYAML},
	{grafanaStarterDashboardPath, starterDashboardJSON},
	{grafanaSecretStoreDashPath, secretStoreDashboardJSON},
	{grafanaAccountsDashPath, accountsDashboardJSON},
}

func (s *DockerComposeSupervisor) grafanaProvisioningFiles() []grafanaFile {
	if s.grafanaProvisioning != nil {
		return s.grafanaProvisioning
	}
	return defaultGrafanaProvisioning
}

// grafanaConfigPaths is every file Grafana reads from the api, absolute —
// the input to Grafana's config digest.
func (s *DockerComposeSupervisor) grafanaConfigPaths() []string {
	out := []string{filepath.Join(s.cfg.StateDir, grafanaIniPath)}
	for _, f := range s.grafanaProvisioningFiles() {
		out = append(out, filepath.Join(s.cfg.StateDir, f.path))
	}
	return out
}

// renderGrafanaIni renders grafana.ini for this supervisor's listener mode.
// A method, not an inline Execute, so the tests in grafana_socket_test.go
// assert on the rendered bytes rather than on the template.
func (s *DockerComposeSupervisor) renderGrafanaIni() (string, error) {
	var buf bytes.Buffer
	err := grafanaIniTmpl.Execute(&buf, struct {
		UseSocket   bool
		SocketPath  string
		CSPTemplate string
	}{
		UseSocket:   s.grafanaSocketEnabled(),
		SocketPath:  grafanaContainerSocketPath,
		CSPTemplate: GrafanaCSPTemplate,
	})
	if err != nil {
		return "", fmt.Errorf("obs supervisor: render grafana.ini: %w", err)
	}
	return buf.String(), nil
}

// GrafanaCSPTemplate is the script policy Grafana renders onto every response
// that passes its CSP middleware (geekdojo/geekdojo-brain#999). Grafana
// replaces $NONCE with a fresh 'nonce-…' per request, and $ROOT_PATH with
// root_url minus its scheme (localhost/observability/).
//
//   - script-src 'strict-dynamic' $NONCE: only the shell's own nonced scripts
//     run, plus what they load. No 'unsafe-inline' and no 'unsafe-eval', which
//     Grafana's default template carries.
//   - connect-src 'self' wss://$ROOT_PATH: 'self' already covers Grafana Live
//     through the api's proxy. The wss:// source is kept because the issue
//     mandates the template exactly; it names the viewer's own machine.
//   - base-uri 'self', not the issue's 'none': Grafana's shell carries its own
//     <base href="/observability/">, and 'none' blocks it, so no dashboard
//     loads (measured on 13.3.1). 'self' admits a base address on the
//     console's own origin only, and script-src still needs the nonce.
//   - style-src 'unsafe-inline': Grafana's frontend sets inline styles.
//
// Grafana serves its static public/ files before that middleware, so those
// files carry only the api's frame-ancestors 'self' (sameOriginFraming).
// Exported for the api package's header check on /observability/ responses.
const GrafanaCSPTemplate = "script-src 'strict-dynamic' $NONCE; object-src 'none'; base-uri 'self'; " +
	"frame-ancestors 'self'; form-action 'self'; connect-src 'self' wss://$ROOT_PATH; " +
	"img-src 'self' data: blob:; font-src 'self'; style-src 'self' 'unsafe-inline' blob:; " +
	"manifest-src 'self'; media-src 'none'"

// grafanaIniTmpl — main Grafana config. The non-default knobs:
//
//   - [server] serve_from_sub_path = true + root_url path so the
//     api's /observability/* reverse proxy mounts cleanly.
//   - [server] protocol = socket, so Grafana has no TCP listener for
//     anything to reach without the socket file. See grafana_socket.go
//     for the whole argument (geekdojo-brain#453). The HTTP form is the
//     non-Linux developer fallback.
//   - [auth.proxy] enabled = true + header_name = X-Webauth-User.
//     The api validates the operator's session cookie, then forwards
//     the request to Grafana with the account's opaque subject in this
//     header, and the Grafana organisation role authz maps the console
//     roles to (Viewer) in X-Webauth-Role, which `headers = Role:…`
//     syncs on every login (geekdojo/geekdojo-brain#1003). No name or
//     email is sent. auto_sign_up creates the Grafana user on first sight.
//
// Three things deliberately NOT here, which a reader of #453 will look for:
//
//   - `admin_user` / `admin_password`. There is no initial admin account
//     at all now — `disable_initial_admin_creation = true`. It removed a
//     hardcoded credential from a public repo AND the worst case in #453:
//     the header value `admin` used to bind to a guaranteed account with
//     `isGrafanaAdmin: true`. With no such account it is just another
//     auto-signed-up Viewer (measured: /api/admin/settings 403, was 200).
//     Nothing needed the account: datasources and dashboards are
//     provisioned from files, and every other login path is off.
//   - `auth.proxy.whitelist`. It is a source-IP allowlist and a unix
//     socket has no source IP: any non-empty value 401s every request
//     (measured against 11.5.1). The socket, not an IP list, is what says
//     who may call.
//   - `auto_sign_up = false`. Operators are passkey users of the api, not
//     of Grafana, so Grafana has never seen them before their first
//     dashboard; turning this off would refuse every new operator. With
//     the socket, the only caller that can assert a user is the api, and
//     the api asserts the session's subject — so auto_sign_up is no longer
//     reachable by anyone else.
//
// allow_sign_up = false — no sneak path past the api's auth via Grafana's
// own login form.
var grafanaIniTmpl = template.Must(template.New("grafana-ini").Parse(
	`# Generated by rasputin-api obs.DockerComposeSupervisor — do not hand-edit.
# Edits get clobbered on the next supervisor Start.

[server]
{{- if .UseSocket }}
# No TCP listener at all: Grafana is reachable only through this socket,
# which lives in a 0700 directory. geekdojo-brain#453.
protocol = socket
socket = {{.SocketPath}}
socket_mode = 0600
{{- else }}
# DEVELOPER FALLBACK (non-Linux hosts only): a Docker bind mount on macOS
# cannot chmod a socket, so Grafana cannot bind one there. Any local caller
# can authenticate to this listener with an X-Webauth-User header.
http_port = 3000
{{- end }}
domain = localhost
# NOT %(protocol)s: with protocol = socket that expands to "socket://", and
# Grafana hands root_url to the frontend as appUrl (share links, redirects).
# Pinned to the value it always had over TCP.
root_url = http://%(domain)s/observability/
serve_from_sub_path = true

[security]
# No built-in admin account — see the comment on grafanaIniTmpl.
disable_initial_admin_creation = true
# allow_embedding stops Grafana sending its own X-Frame-Options: deny, which
# would break Grafana's own panel embeds. The web UI does not frame Grafana;
# it links to /observability/. The api's proxy sets the framing policy the
# browser sees: framing by the api's own origin only (sameOriginFraming in
# api/internal/api/security_headers.go).
allow_embedding = true
# Grafana's own script policy, rendered on every response that passes its
# CSP middleware, with a fresh nonce each time. See obs.GrafanaCSPTemplate.
content_security_policy = true
content_security_policy_template = """{{.CSPTemplate}}"""

[plugins]
# Grafana runs only the plugins bundled in the pinned image. From Grafana 13
# the default is to download its default plugin set from grafana.com in the
# background on every start (preinstall, with preinstall_auto_update), and to
# swap each one in over the bundled copy. That runs plugin code the image
# digest does not pin, needs grafana.com reachable, and while prometheus is
# swapped Grafana drops the VictoriaMetrics datasource from what it serves,
# so panels have no datasource (measured on 13.3.1: bundled prometheus
# 13.2.5 replaced by a downloaded 13.2.7 about six seconds after start, with
# /api/plugins/prometheus/settings answering 404 in between).
preinstall_disabled = true

[users]
allow_sign_up = false
auto_assign_org = true
auto_assign_org_role = Viewer

[auth]
disable_login_form = true
disable_signout_menu = true

[auth.anonymous]
enabled = false

[auth.basic]
enabled = false

[auth.proxy]
enabled = true
header_name = X-Webauth-User
header_property = username
auto_sign_up = true
sync_ttl = 60
# Deliberately empty — a unix socket has no source IP to match. See the
# comment on grafanaIniTmpl.
whitelist =
headers = Role:X-Webauth-Role
enable_login_token = false

[log]
mode = console
level = warn
`))

// Fixed datasource uids. Every provisioned dashboard references its
// datasource by one of these.
//
// Before 2026-09-18 the datasources had no uid, so Grafana derived one from
// the name (VictoriaMetrics -> P4169E866C3094E38 on every cluster), while the
// starter dashboard hard-coded PBFA97CFB590B2093 — the uid Grafana derives
// for a datasource named "Prometheus" (measured on 11.5.1), which Rasputin
// never provisioned.
// Every panel failed with "Datasource PBFA97CFB590B2093 was not found" from
// 2026-06-02 on. Pinning the uid here makes the reference a contract the
// unit tests can check, instead of a value copied out of some other Grafana.
//
// On an existing cluster whose Grafana database still holds a datasource
// under its derived uid, Grafana 11.5.1 matched the provisioned datasource to
// the stored row by NAME and rewrote the uid in place. Grafana 13.3.1 refuses
// to start on that database instead, so the supervisor rewrites the uid in
// place itself before Grafana starts (carryDatasourceUIDs; same row id,
// nothing deleted). TestGrafanaDatasourceUID_TransitionFromAutoUID proves the
// transition against the real pinned image.
const (
	vmDatasourceUID   = "rasputin-victoriametrics"
	lokiDatasourceUID = "rasputin-loki"
)

// vmNodeLabel is the label VMSink (encodePromText) puts on every rasputin_*
// series: the node id bound to the bus subject. dashboardNodeVar is the
// starter dashboard's node variable — and so the var-<name> URL parameter
// the UI's "in Grafana" links send. Both are "nodeId"; the tests hold them
// to the sink's real output and to the UI's links.
const (
	vmNodeLabel      = "nodeId"
	dashboardNodeVar = "nodeId"
)

const grafanaDatasourcesYAML = `# Generated by rasputin-api obs.DockerComposeSupervisor — do not hand-edit.
apiVersion: 1
datasources:
  - name: VictoriaMetrics
    uid: ` + vmDatasourceUID + `
    type: prometheus
    access: proxy
    url: http://victoriametrics:8428
    isDefault: true
    editable: false
  - name: Loki
    uid: ` + lokiDatasourceUID + `
    type: loki
    access: proxy
    url: http://loki:3100
    editable: false
`

const grafanaDashboardsYAML = `# Generated by rasputin-api obs.DockerComposeSupervisor — do not hand-edit.
apiVersion: 1
providers:
  - name: rasputin
    orgId: 1
    folder: Rasputin
    type: file
    disableDeletion: false
    editable: true
    allowUiUpdates: true
    options:
      path: /var/lib/grafana/dashboards
`

// starterDashboardJSON is the "Cluster Overview" dashboard — four
// panels backed by the rasputin_* metrics that VMSink writes.
// Intentionally minimal: the goal is "operator sees something useful
// the first time they open /observability", not "comprehensive
// dashboard suite". The folder-provisioning hook (allowUiUpdates =
// true) lets them edit and save without our overwriting their changes.
//
// The nodeId variable filters every panel to the chosen nodes. Its name is
// the URL parameter the UI's "in Grafana" links send (var-nodeId=<node id>),
// and it is also the label VMSink puts on every series (encodePromText), so
// one node id selects exactly that node. Opened directly the variable is
// "All" (allValue .+, i.e. every nodeId), so the whole cluster shows.
// Multi-value, so Grafana regex-escapes the value and the panels match it
// with =~, which PromQL anchors: cp-compute1 never matches cp-compute10.
//
// Every panel declares a unit, so no axis shows raw numbers: bytes is
// Grafana's IEC unit (1024), matching the UI's humanBytes. "Memory % per
// node" is the expression the UI's own chart uses (obs.promExpr,
// SeriesMemPercent), filtered like every other panel.
//
// "Nodes reporting" counts the SELECTED nodes that have a current sample:
// an instant query, so the answer is "now" and not the last point of a
// range. It reads 1 for one reporting node, and noValue shows 0 (not
// "No data") when the selection has none. Not "count(...) or vector(0)"
// over a range: the newest step of a range query can have no sample yet,
// and vector(0) turns that gap into a last value of 0 while every node is
// reporting (measured on VictoriaMetrics v1.103.0 through Grafana 11.5.1).
const starterDashboardJSON = `{
  "title": "Cluster Overview",
  "uid": "rasputin-cluster-overview",
  "schemaVersion": 39,
  "version": 2,
  "refresh": "30s",
  "tags": ["rasputin"],
  "templating": {
    "list": [
      {
        "name": "` + dashboardNodeVar + `",
        "label": "Node",
        "type": "query",
        "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
        "definition": "label_values(rasputin_cpu_percent, ` + vmNodeLabel + `)",
        "query": {"query": "label_values(rasputin_cpu_percent, ` + vmNodeLabel + `)", "refId": "PrometheusVariableQueryEditor-VariableQuery"},
        "refresh": 2,
        "sort": 1,
        "multi": true,
        "includeAll": true,
        "allValue": ".+",
        "current": {"selected": true, "text": ["All"], "value": ["$__all"]},
        "options": []
      }
    ]
  },
  "panels": [
    {
      "type": "timeseries",
      "title": "CPU % per node",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [{"refId": "A", "expr": "rasputin_cpu_percent{` + vmNodeLabel + `=~\"$` + dashboardNodeVar + `\"}", "legendFormat": "{{` + vmNodeLabel + `}}"}],
      "fieldConfig": {"defaults": {"unit": "percent"}, "overrides": []},
      "gridPos": {"x": 0, "y": 0, "w": 12, "h": 8}
    },
    {
      "type": "timeseries",
      "title": "Memory used (bytes) per node",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [{"refId": "A", "expr": "rasputin_mem_used_bytes{` + vmNodeLabel + `=~\"$` + dashboardNodeVar + `\"}", "legendFormat": "{{` + vmNodeLabel + `}}"}],
      "fieldConfig": {"defaults": {"unit": "bytes"}, "overrides": []},
      "gridPos": {"x": 12, "y": 0, "w": 12, "h": 8}
    },
    {
      "type": "stat",
      "title": "Nodes reporting",
      "description": "How many of the selected nodes have a current CPU sample. All: the whole cluster. One node: 1 while it reports, 0 once it has gone silent.",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [{"refId": "A", "instant": true, "range": false, "expr": "count(rasputin_cpu_percent{` + vmNodeLabel + `=~\"$` + dashboardNodeVar + `\"})"}],
      "fieldConfig": {"defaults": {"unit": "none", "noValue": "0"}, "overrides": []},
      "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": false}},
      "gridPos": {"x": 0, "y": 8, "w": 6, "h": 4}
    },
    {
      "type": "timeseries",
      "title": "Memory % per node",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [{"refId": "A", "expr": "100 * rasputin_mem_used_bytes{` + vmNodeLabel + `=~\"$` + dashboardNodeVar + `\"} / ignoring(__name__) rasputin_mem_total_bytes{` + vmNodeLabel + `=~\"$` + dashboardNodeVar + `\"}", "legendFormat": "{{` + vmNodeLabel + `}}"}],
      "fieldConfig": {"defaults": {"unit": "percent", "min": 0, "max": 100}, "overrides": []},
      "gridPos": {"x": 6, "y": 8, "w": 18, "h": 8}
    }
  ]
}
`

// secretStoreDashboardUID is the "Secret store" dashboard's fixed uid.
const secretStoreDashboardUID = "rasputin-secret-store"

// secretStoreDashboardJSON is the "Secret store" dashboard: the store-health
// series StoreHealthSink writes for the control plane
// (geekdojo/geekdojo-brain#939). Its copy says "secret store" and never names
// the vendor. Every panel declares a unit. The store runs only on the control
// plane, so there is no node variable; max() and sum() keep each panel to one
// series even if the control plane's node id ever changes.
//
// Sealed has no value while the store's state is unknown (not set up, not
// answering, paused): the sample leaves it out rather than plot a made-up 0.
const secretStoreDashboardJSON = `{
  "title": "Secret store",
  "uid": "` + secretStoreDashboardUID + `",
  "schemaVersion": 39,
  "version": 1,
  "refresh": "30s",
  "tags": ["rasputin"],
  "panels": [
    {
      "type": "state-timeline",
      "title": "Sealed",
      "description": "Whether the secret store is sealed. No value while the control plane cannot tell: the store is not set up, not answering, or paused.",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [{"refId": "A", "expr": "max(rasputin_` + MetricSecretStoreSealed + `)", "legendFormat": "Secret store"}],
      "fieldConfig": {"defaults": {"unit": "none", "noValue": "No data from the secret store",
        "mappings": [{"type": "value", "options": {"0": {"text": "Unsealed", "color": "green", "index": 0}, "1": {"text": "Sealed", "color": "red", "index": 1}}}]}, "overrides": []},
      "gridPos": {"x": 0, "y": 0, "w": 24, "h": 4}
    },
    {
      "type": "timeseries",
      "title": "Requests per second",
      "description": "Requests the control plane sent to the secret store.",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [{"refId": "A", "expr": "sum(rate(rasputin_` + MetricSecretStoreRequestsTotal + `[$__rate_interval]))", "legendFormat": "Requests"}],
      "fieldConfig": {"defaults": {"unit": "reqps", "noValue": "No data from the secret store"}, "overrides": []},
      "gridPos": {"x": 0, "y": 4, "w": 12, "h": 8}
    },
    {
      "type": "timeseries",
      "title": "Errors per second",
      "description": "Requests to the secret store that failed. The api log names the cause of each.",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [{"refId": "A", "expr": "sum(rate(rasputin_` + MetricSecretStoreErrorsTotal + `[$__rate_interval]))", "legendFormat": "Errors"}],
      "fieldConfig": {"defaults": {"unit": "reqps", "noValue": "No data from the secret store"}, "overrides": []},
      "gridPos": {"x": 12, "y": 4, "w": 12, "h": 8}
    },
    {
      "type": "timeseries",
      "title": "Storage used",
      "description": "The size of the secret store's data on the control plane's disk.",
      "datasource": {"type": "prometheus", "uid": "` + vmDatasourceUID + `"},
      "targets": [{"refId": "A", "expr": "max(rasputin_` + MetricSecretStoreStorageBytes + `)", "legendFormat": "Storage used"}],
      "fieldConfig": {"defaults": {"unit": "bytes", "noValue": "No data from the secret store"}, "overrides": []},
      "gridPos": {"x": 0, "y": 12, "w": 24, "h": 8}
    }
  ]
}
`

// writeVMAlertConfig lays down the rules YAML into
// <StateDir>/vmalert-config/. vmalert reloads on SIGHUP; the simpler
// path (matching every other config we manage) is to re-deploy on
// supervisor Start.
func (s *DockerComposeSupervisor) writeVMAlertConfig() error {
	out := filepath.Join(s.cfg.StateDir, vmalertConfigSubdir, vmalertRulesFile)
	// Public by design: read by the vmalert container; a fixed rule set with no
	// secret. 0644 is set explicitly, whatever the umask.
	if err := atrest.WritePublicFile(out, []byte(vmalertRulesYAML)); err != nil {
		return fmt.Errorf("obs supervisor: %w", err)
	}
	return nil
}

// vmalertRulesYAML is the Slice 1.5 starter rule set. Three rules,
// each scoped to homelab thresholds:
//
//   - NodeDown — node hasn't reported metrics in 5m. absent_over_time
//     fires when the series goes silent, which matches the agent's
//     "stale > 2m, offline > 30s" heartbeat semantics.
//   - HighCPU  — sustained CPU > 90% for 5m. Tuned for a homelab
//     where short spikes (apt-get update, docker pull) are normal
//     but a sustained burn means something's wrong.
//   - DiskAlmostFull — root disk > 85%. Below the 90% mark Linux
//     starts losing performance on ext4, gives the operator time to
//     clean up.
//
// All three carry severity: warning except NodeDown which is
// critical. The aggregator-derived "node-offline" alert and the
// rule's NodeDown will both fire for the same condition — Slice 1.5
// ships dedup as a future item; the wire shape carries enough labels
// for the UI to dedup client-side if needed.
//
// The rules carry no annotations: vmalert has no notifier, so
// annotations would never leave it. The operator-facing text for each
// alert is RuleAlertSummary, rendered by the api.
var vmalertRulesYAML = `# Generated by rasputin-api obs.DockerComposeSupervisor — do not hand-edit.
groups:
  - name: rasputin-default
    interval: ` + VMAlertEvaluationInterval.String() + `
    rules:
      - alert: NodeDown
        expr: absent_over_time(rasputin_cpu_percent[5m])
        for: 5m
        labels:
          severity: critical
          source: vmalert

      - alert: HighCPU
        expr: rasputin_cpu_percent > 90
        for: 5m
        labels:
          severity: warning
          source: vmalert

      - alert: DiskAlmostFull
        expr: (rasputin_disk_used_bytes / rasputin_disk_total_bytes) > 0.85
        for: 5m
        labels:
          severity: warning
          source: vmalert
`

var lokiConfigTmpl = template.Must(template.New("loki-config").Parse(`# Generated by rasputin-api obs.DockerComposeSupervisor — do not hand-edit.
# Edits get clobbered on the next supervisor Start.

auth_enabled: false

server:
  http_listen_port: 3100
  log_level: warn

common:
  path_prefix: /loki
  storage:
    filesystem:
      chunks_directory: /loki/chunks
      rules_directory: /loki/rules
  replication_factor: 1
  ring:
    instance_addr: 127.0.0.1
    kvstore:
      store: inmemory

schema_config:
  configs:
    - from: 2024-01-01
      store: tsdb
      object_store: filesystem
      schema: v13
      index:
        prefix: index_
        period: 24h

limits_config:
  allow_structured_metadata: true
  reject_old_samples: true
  reject_old_samples_max_age: {{.MaxAge}}
  # How far back logs are kept. Enforced by the compactor below; without
  # BOTH of these Loki keeps every line forever, which is how it shipped.
  retention_period: {{.Retention}}

compactor:
  working_directory: /loki/compactor
  # retention_enabled is the switch that makes retention_period real. It is
  # off by default, and a retention_period set without it is silently
  # ignored — the trap that let logs accumulate unbounded.
  retention_enabled: true
  # Required once retention is on: where deletion requests are journaled.
  # Loki refuses to start with retention_enabled and no store configured.
  delete_request_store: filesystem
  compaction_interval: 10m
  # Grace window between a chunk falling out of retention and its deletion,
  # so an in-flight query doesn't lose its chunks mid-read.
  retention_delete_delay: 2h
  retention_delete_worker_count: 50
`))

// writeAlloyConfig renders config.alloy into <StateDir>/alloy-config/.
// Alloy auto-reloads on file change (no SIGHUP needed) so subsequent
// supervisor Starts pick up template changes without container restarts.
func (s *DockerComposeSupervisor) writeAlloyConfig() error {
	rendered, err := s.renderAlloyConfig()
	if err != nil {
		return err
	}
	out := filepath.Join(s.cfg.StateDir, alloyConfigSubdir, alloyConfigFile)
	// Public by design: read by the Alloy container; it holds no secret. 0644
	// is set explicitly, whatever the umask.
	if err := atrest.WritePublicFile(out, rendered); err != nil {
		return fmt.Errorf("obs supervisor: %w", err)
	}
	return nil
}

func (s *DockerComposeSupervisor) renderAlloyConfig() ([]byte, error) {
	data := alloyConfigData{
		EnableCadvisor: s.cadvisorEnabled(),
		EnableLoki:     s.lokiEnabled(),
		EnableIDSPipe:  s.idsPipeEnabled(),
		EnableJournal:  s.journalSourceEnabled(),
		JournalMatches: outcomeJournalMatches(outcomeJournalIdentifiers),
		JournalMaxAge:  lokiRejectOldSamplesMaxAge,
		NodeID:         s.cfg.ControlPlaneNodeID,
		MeshContainer:  meshContainerName,
		MeshLineShape:  meshLineShape,
		MeshLineFields: meshLineFields,
		MeshWithheld:   meshFieldsWithheld,
	}
	if s.storeAuditSourceEnabled() {
		data.EnableStoreAudit = true
		data.StoreAuditPath = path.Join(storeAuditContainerDir, filepath.Base(s.cfg.StoreAuditLog))
	}
	var buf bytes.Buffer
	if err := alloyConfigTmpl.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("render alloy config: %w", err)
	}
	return buf.Bytes(), nil
}

type alloyConfigData struct {
	EnableCadvisor bool
	EnableLoki     bool
	EnableIDSPipe  bool
	EnableJournal  bool
	JournalMatches string
	JournalMaxAge  string
	// EnableStoreAudit renders the store-audit source; StoreAuditPath is the
	// live file's path inside the Alloy container, exact (no glob), so a
	// rotated copy is never read.
	EnableStoreAudit bool
	StoreAuditPath   string
	// NodeID, when set, tags every sample this controlplane Alloy writes with
	// external_labels{node_id} so its containers filter uniformly with the
	// per-node collectors (§3.10 piece 5).
	NodeID string
	// The Headscale container's lines ship without their fields; see
	// meshlog.go.
	MeshContainer  string
	MeshLineShape  string
	MeshLineFields string
	MeshWithheld   string
}

// alloyConfigTmpl is the Slice 1.2 Alloy config in River syntax. It does
// two things in production:
//
//  1. Scrapes its own /metrics so Alloy's health (memory, components in
//     error state, samples in/out) lives in VM next to everything else.
//  2. Runs the prometheus.exporter.cadvisor component (embedded inside
//     Alloy — no extra container) and scrapes its targets. cAdvisor's
//     output is the per-container CPU / mem / network / disk that Slice
//     1.2 promises. Off when EnableCadvisor=false (env: RASPUTIN_OBS_ALLOY_CADVISOR=0).
//
// Slice 1.3 adds Loki components (loki.source.docker, loki.write); the
// template will grow in place rather than fork into a second file.
//
// Remote-write target is the in-network DNS name `victoriametrics` from
// the compose project network — works across runtimes without resolving
// the host's IP from inside the container.
var alloyConfigTmpl = template.Must(template.New("alloy-config").Parse(`// Generated by rasputin-api obs.DockerComposeSupervisor — do not hand-edit.
// Edits get clobbered on the next supervisor Start.

prometheus.remote_write "vm" {
{{- if .NodeID }}
  external_labels = {
    node_id = "{{.NodeID}}",
  }
{{- end }}
  endpoint {
    url = "http://victoriametrics:8428/api/v1/write"
  }
}

prometheus.exporter.self "alloy" {}

prometheus.scrape "alloy_self" {
  targets    = prometheus.exporter.self.alloy.targets
  forward_to = [prometheus.remote_write.vm.receiver]
  scrape_interval = "15s"
}
{{- if .EnableCadvisor }}

prometheus.exporter.cadvisor "containers" {
  docker_only = true
}

prometheus.scrape "cadvisor" {
  targets    = prometheus.exporter.cadvisor.containers.targets
  forward_to = [prometheus.remote_write.vm.receiver]
  scrape_interval = "15s"
}
{{- end }}
{{- if .EnableLoki }}

// ----- Loki log shipping (Slice 1.3) -----
// loki.write hands every entry to Loki over the compose network. URL
// is the in-network DNS name so the operator's host-port mapping
// stays invisible to Alloy.
loki.write "local" {
{{- if .NodeID }}
  external_labels = {
    node_id = "{{.NodeID}}",
  }
{{- end }}
  endpoint {
    url = "http://loki:3100/loki/api/v1/push"
  }
}

// Discover every running Docker container on the host. The result is a
// dynamic target list — new containers get tailed automatically, gone
// ones drop out. refresh_interval controls how often the discovery
// re-scans; 30s matches the agent's own poll cadence.
discovery.docker "containers" {
  host             = "unix:///var/run/docker.sock"
  refresh_interval = "30s"
}

// Relabel the discovery targets so each log stream carries useful
// labels in Loki: container name, image, and the project's compose
// service name. Keeps log search ergonomic ("{container=...}" instead
// of looking up container IDs).
discovery.relabel "containers" {
  targets = discovery.docker.containers.targets
  rule {
    source_labels = ["__meta_docker_container_name"]
    regex         = "/(.*)"
    target_label  = "container"
  }
  rule {
    source_labels = ["__meta_docker_container_log_stream"]
    target_label  = "stream"
  }
  rule {
    source_labels = ["__meta_docker_container_label_com_docker_compose_service"]
    target_label  = "compose_service"
  }
}

loki.source.docker "containers" {
  host       = "unix:///var/run/docker.sock"
  targets    = discovery.relabel.containers.output
  forward_to = [loki.process.containers.receiver]
}

// Headscale's lines name people and their devices in their key=value fields,
// and personal data never goes in the log store (LOG-SECRETS,
// geekdojo/geekdojo-brain#1052). So a Headscale line ships without its
// fields, and one that is not in the expected shape is dropped. Every other
// container's lines pass through unchanged.
loki.process "containers" {
  forward_to = [loki.write.local.receiver]

  stage.match {
    selector            = "{container=\"{{.MeshContainer}}\"} !~ \"{{.MeshLineShape}}\""
    action              = "drop"
    drop_counter_reason = "mesh_line_unshaped"
  }

  stage.match {
    selector = "{container=\"{{.MeshContainer}}\"}"

    stage.replace {
      expression = "{{.MeshLineFields}}"
      replace    = "{{.MeshWithheld}}"
    }
  }
}
{{- if .EnableIDSPipe }}

// ----- IDS alert pipe (snort3 → bus → api JSONL → here → Loki) -----
// The api's ids.Writer appends one JSON line per snort alert to
// /var/log/rasputin/alerts.jsonl (the supervisor mounts the host dir
// read-only). loki.process pulls nodeId out of the JSON so the UI
// can query {job="rasputin-ids", node_id="fw-1"} without scanning
// every node's alerts.
loki.source.file "ids_alerts" {
  targets = [
    {"__path__" = "/var/log/rasputin/alerts.jsonl", "job" = "rasputin-ids"},
  ]
  forward_to = [loki.process.ids_alerts.receiver]
}

loki.process "ids_alerts" {
  forward_to = [loki.write.local.receiver]

  stage.json {
    expressions = {nodeId = "nodeId", sid = "sid", priority = "priority"}
  }

  stage.labels {
    values = {node_id = "nodeId"}
  }
}
{{- end }}
{{- if .EnableJournal }}

// ----- First-boot outcome lines (host journal → here → Loki) -----
// Reads the host's persistent journal, mounted read-only, and ships ONLY the
// outcomeJournalIdentifiers allowlist. MESSAGE only (no format_as_json), so
// no other journal field leaves the host. max_age is Loki's own
// reject_old_samples_max_age. node_id comes from loki.write.local.
loki.relabel "outcome_journal" {
  forward_to = []

  rule {
    source_labels = ["__journal__systemd_unit"]
    target_label  = "unit"
  }

  rule {
    source_labels = ["__journal_syslog_identifier"]
    target_label  = "syslog_identifier"
  }
}

loki.source.journal "outcomes" {
  path          = "/var/log/journal"
  matches       = "{{.JournalMatches}}"
  max_age       = "{{.JournalMaxAge}}"
  relabel_rules = loki.relabel.outcome_journal.rules
  labels        = {job = "rasputin-outcome"}
  forward_to    = [loki.write.local.receiver]
}
{{- end }}
{{- if .EnableStoreAudit }}

// ----- Secret store audit (OpenBao audit file → here → Loki) -----
// The store's live audit file, by its exact path: never a glob, because a
// rotated copy (audit.log.N) would be read again from its start. The store
// HMACs every value before it writes the line, so nothing secret is in it.
// local.file_match re-exports the target when the file comes and goes, which
// a rotation's unlink-and-recreate does. Each entry keeps the time the store
// wrote it; node_id comes from loki.write.local. The controlplane's Logs tab
// shows these lines in its unfiltered view, as it does the IDS stream.
local.file_match "store_audit" {
  path_targets = [
    {"__path__" = "{{.StoreAuditPath}}", "job" = "rasputin-store-audit"},
  ]
}

loki.source.file "store_audit" {
  targets    = local.file_match.store_audit.targets
  forward_to = [loki.process.store_audit.receiver]
}

loki.process "store_audit" {
  forward_to = [loki.write.local.receiver]

  stage.json {
    expressions = {ts = "time"}
  }

  stage.timestamp {
    source = "ts"
    format = "RFC3339Nano"
  }
}
{{- end }}
{{- end }}
`))

// writeCompose renders the compose YAML and writes it atomically. Re-runs
// overwrite — VM picks up flag changes on the next `compose up`.
func (s *DockerComposeSupervisor) writeCompose() error {
	rendered, err := s.renderCompose()
	if err != nil {
		return err
	}
	out := filepath.Join(s.cfg.StateDir, composeFileName)
	// Owner-only: only the docker CLI, run by this process, reads the compose
	// file, and a compose file can carry a credential in a service's command
	// or environment.
	if err := atrest.WriteSecretFile(out, rendered); err != nil {
		return fmt.Errorf("obs supervisor: %w", err)
	}
	return nil
}

// configHash returns a short digest of the given rendered config files, or ""
// if none are readable. It exists to force `docker compose up -d` to actually
// recreate a container when its config changes.
//
// Compose decides whether to recreate a service by hashing its *definition*
// (image, command, env, volume declarations) — NOT the contents of the files
// those volumes bind-mount. So editing loki-config.yaml and re-running
// `compose up -d` leaves the old container running with the old config, and
// the change silently does nothing. Verified 2026-07-16 on Rancher Desktop:
// same container id, uptime uninterrupted, live /config still serving the
// previous retention while the file on disk said otherwise.
//
// The api normally papers over this because a graceful shutdown stops the
// stack, so the next Start's `up` boots a fresh process that re-reads the
// file. But that's luck, not mechanism: kill the api ungracefully (crash,
// OOM, SIGKILL) and the containers keep running, so the next Start silently
// keeps the stale config. Feeding this digest into each service's
// environment makes the definition change with the file, which is what
// Kubernetes does with checksum/config annotations for the same reason.
func configHash(paths ...string) string {
	h := sha256.New()
	any := false
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue // not rendered (service disabled) — contributes nothing
		}
		any = true
		_, _ = h.Write([]byte(p))
		_, _ = h.Write(b)
	}
	if !any {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func (s *DockerComposeSupervisor) renderCompose() ([]byte, error) {
	vmHost, vmPort, err := net.SplitHostPort(s.cfg.VMListenAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid VMListenAddr %q: %w", s.cfg.VMListenAddr, err)
	}
	if vmPort == "" {
		return nil, fmt.Errorf("invalid VMListenAddr %q: port required", s.cfg.VMListenAddr)
	}
	lokiHost, lokiPort, err := net.SplitHostPort(s.cfg.LokiListenAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid LokiListenAddr %q: %w", s.cfg.LokiListenAddr, err)
	}
	if lokiPort == "" {
		return nil, fmt.Errorf("invalid LokiListenAddr %q: port required", s.cfg.LokiListenAddr)
	}
	grafanaHost, grafanaPort, err := net.SplitHostPort(s.cfg.GrafanaListenAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid GrafanaListenAddr %q: %w", s.cfg.GrafanaListenAddr, err)
	}
	if grafanaPort == "" {
		return nil, fmt.Errorf("invalid GrafanaListenAddr %q: port required", s.cfg.GrafanaListenAddr)
	}
	data := composeData{
		VMImage:            s.cfg.VMImage,
		VMHost:             vmHost,
		VMPort:             vmPort,
		VMRetention:        s.cfg.VMRetention,
		VMMinFreeDiskSpace: s.cfg.VMMinFreeDiskSpace,
		VMDataDir:          "./" + vmDataDir,
		// Digests of the configs each service bind-mounts. Start renders every
		// config file before calling renderCompose, so these read back what was
		// just written. VictoriaMetrics needs none — all of its knobs are
		// command-line flags, which compose already hashes as part of the
		// service definition.
		AlloyConfigHash: configHash(
			filepath.Join(s.cfg.StateDir, alloyConfigSubdir, alloyConfigFile)),
		LokiConfigHash: configHash(
			filepath.Join(s.cfg.StateDir, lokiConfigSubdir, lokiConfigFile)),
		// Every Grafana file, not just grafana.ini: Grafana reads datasource
		// provisioning only at startup, so a changed datasources file that
		// does not recreate the container never applies.
		GrafanaConfigHash: configHash(s.grafanaConfigPaths()...),
		VMAlertConfigHash: configHash(
			filepath.Join(s.cfg.StateDir, vmalertConfigSubdir, vmalertRulesFile)),
		AlloyImage:           s.cfg.AlloyImage,
		AlloyConfigDir:       "./" + alloyConfigSubdir,
		AlloyConfigFile:      alloyConfigFile,
		EnableCadvisor:       s.cadvisorEnabled(),
		DockerDataRoot:       s.dockerDataRootOrDefault(),
		EnableLoki:           s.lokiEnabled(),
		EnableIDSPipe:        s.idsPipeEnabled(),
		IDSLogHostDir:        s.cfg.IDSLogDir,
		AlloyDataDir:         "./" + alloyDataDir,
		EnableJournal:        s.journalSourceEnabled(),
		JournalHostDir:       s.cfg.JournalDir,
		EnableStoreAudit:     s.storeAuditSourceEnabled(),
		StoreAuditHostDir:    filepath.Dir(s.cfg.StoreAuditLog),
		LokiImage:            s.cfg.LokiImage,
		LokiHost:             lokiHost,
		LokiPort:             lokiPort,
		LokiConfigDir:        "./" + lokiConfigSubdir,
		LokiConfigFile:       lokiConfigFile,
		LokiDataDir:          "./" + lokiDataDir,
		EnableGrafana:        s.grafanaEnabled(),
		GrafanaImage:         s.cfg.GrafanaImage,
		GrafanaHost:          grafanaHost,
		GrafanaPort:          grafanaPort,
		GrafanaUseSocket:     s.grafanaSocketEnabled(),
		GrafanaSocketDir:     s.cfg.GrafanaSocketDir,
		GrafanaContainerUser: s.grafanaContainerUser(),
		GrafanaConfigDir:     "./" + grafanaConfigSubdir,
		GrafanaDataDir:       "./" + grafanaDataDir,
		EnableVMAlert:        s.vmalertEnabled(),
		VMAlertImage:         s.cfg.VMAlertImage,
		VMAlertConfigDir:     "./" + vmalertConfigSubdir,
		VMAlertRulesFile:     vmalertRulesFile,
		VMAlertInterval:      VMAlertEvaluationInterval.String(),
		VMAlertEvalDelay:     VMAlertEvalDelay.String(),
	}
	var buf bytes.Buffer
	if err := composeTmpl.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("render compose: %w", err)
	}
	return buf.Bytes(), nil
}

type composeData struct {
	VMImage            string
	VMHost             string
	VMPort             string
	VMRetention        string
	VMMinFreeDiskSpace string
	AlloyConfigHash    string
	LokiConfigHash     string
	GrafanaConfigHash  string
	VMAlertConfigHash  string
	VMDataDir          string
	AlloyImage         string
	AlloyConfigDir     string
	AlloyConfigFile    string
	EnableCadvisor     bool
	DockerDataRoot     string
	EnableLoki         bool
	EnableIDSPipe      bool
	IDSLogHostDir      string // absolute host path, mounted into Alloy at /var/log/rasputin
	AlloyDataDir       string
	EnableJournal      bool
	JournalHostDir     string // absolute host path, mounted into Alloy at /var/log/journal
	EnableStoreAudit   bool
	StoreAuditHostDir  string // absolute host path, mounted into Alloy at storeAuditContainerDir
	LokiImage          string
	LokiHost           string
	LokiPort           string
	LokiConfigDir      string
	LokiConfigFile     string
	LokiDataDir        string
	EnableGrafana      bool
	GrafanaImage       string
	GrafanaHost        string
	GrafanaPort        string
	// GrafanaUseSocket renders the socket form of the grafana service:
	// no host publish, the socket directory bind-mounted in.
	GrafanaUseSocket bool
	// GrafanaSocketDir is the absolute HOST path of the socket directory.
	GrafanaSocketDir string
	// GrafanaContainerUser is "uid:gid" when the container must be pinned
	// to the api's own uid, "" to keep the image's user.
	GrafanaContainerUser string
	GrafanaConfigDir     string
	GrafanaDataDir       string
	EnableVMAlert        bool
	VMAlertImage         string
	VMAlertConfigDir     string
	VMAlertRulesFile     string
	// VMAlertInterval and VMAlertEvalDelay render VMAlertEvaluationInterval
	// and VMAlertEvalDelay: the api's staleness bound on the ALERTS it reads
	// back (RuleAlertFreshness) is derived from them.
	VMAlertInterval  string
	VMAlertEvalDelay string
}

// composeTmpl is the Slice 1.1 compose YAML — VictoriaMetrics only.
// Subsequent slices add `loki`, `grafana`, and `alloy` services to this
// template under the same `services:` key. The shared bridge network is
// implicit (compose creates `<project>_default`).
//
// VM's flag set:
//   - storageDataPath: where the time-series live inside the container.
//   - retentionPeriod: how long to keep samples.
//   - httpListenAddr: bind inside the container. Always 0.0.0.0:port so
//     the host port mapping reaches it regardless of which interface the
//     daemon's bridge ends up using.
//   - search.latencyOffset=0s: VM defaults this to 30s to hide samples
//     mid-flight on scrape-style ingestion (Prometheus scrape windows can
//     produce partial reads inside their cycle). Rasputin pushes single
//     samples on the agent's 10s tick — each is fully committed at POST
//     time, so the offset only hurts: a `time=now()` query right after a
//     write returns empty for 30 seconds. Setting it to 0 makes PromQL
//     return data as soon as it's stored.
//
// `restart: unless-stopped` lets the Docker daemon (not us) handle crash
// recovery — simpler than reinventing it.
// VM listens on a FIXED internal port (8428) and Alloy listens on a
// FIXED internal port (12345). Only VM's host-side bind (VMListenAddr)
// varies per install — so peers inside the compose network can hard-code
// `victoriametrics:8428` and `alloy:12345` in their config without seeing
// the operator's host-port choice. Alloy is not published to the host at
// all, and on Linux neither is Grafana (geekdojo-brain#452, #453). Mirrors
// Headscale's "container always listens on 8080 internally" pattern in
// mesh/supervisor_docker.go.
var composeTmpl = template.Must(template.New("obs-compose").Parse(`# Generated by rasputin-api obs.DockerComposeSupervisor — do not hand-edit.
# Edits get clobbered on the next supervisor Start.
services:
  victoriametrics:
    image: {{.VMImage}}
    container_name: rasputin-victoriametrics
    restart: unless-stopped
    command:
      - "-storageDataPath=/storage"
      - "-retentionPeriod={{.VMRetention}}"
      # Stop accepting samples once the partition has less than this free,
      # rather than filling it and taking the SQLite DB down too. VM has no
      # size-based retention (see DockerComposeSupervisorConfig), so this
      # reservation is the actual guard. storage.md §5.
      - "-storage.minFreeDiskSpaceBytes={{.VMMinFreeDiskSpace}}"
      - "-httpListenAddr=0.0.0.0:8428"
      - "-search.latencyOffset=0s"
    ports:
      - "{{.VMHost}}:{{.VMPort}}:8428"
    volumes:
      - {{.VMDataDir}}:/storage

  alloy:
    image: {{.AlloyImage}}
    container_name: rasputin-alloy
    restart: unless-stopped
    # Digest of the rendered config. Compose only recreates a container when
    # its *definition* changes, never when a bind-mounted file's contents do —
    # so without this an edited config silently keeps the old one running.
    environment:
      RASPUTIN_OBS_CONFIG_DIGEST: "{{.AlloyConfigHash}}"
    command:
      - run
      - --server.http.listen-addr=0.0.0.0:12345
      # No pprof: it is a debug surface nothing here uses, and the server
      # it hangs off has no authentication of any kind. geekdojo-brain#452.
      - --server.http.enable-pprof=false
      # On the host, so read positions survive a recreate (see alloyDataDir).
      - --storage.path=` + alloyContainerDataDir + `
      - /etc/alloy/{{.AlloyConfigFile}}
    # NO ports: stanza — Alloy's HTTP server is NOT published to the host. See
    # DockerComposeSupervisorConfig. It stays on the compose network, where
    # only this stack's own services can reach it.
    volumes:
      - {{.AlloyConfigDir}}:/etc/alloy:ro
      - {{.AlloyDataDir}}:` + alloyContainerDataDir + `
{{- if .EnableCadvisor }}
      # cAdvisor needs read access to the host's cgroup tree and the
      # Docker socket to enumerate containers. These are Linux paths;
      # Docker Desktop / OrbStack / Rancher Desktop expose the VM's
      # equivalents transparently on macOS / Windows.
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - /sys:/sys:ro
      # Docker's data-root, mounted at its own path so cAdvisor's
      # layer-metadata lookups (built from the daemon-reported DockerRootDir)
      # resolve. On the appliance this is /var/lib/rasputin/docker, NOT the
      # default — see discoverDockerDataRoot.
      - {{.DockerDataRoot}}:{{.DockerDataRoot}}:ro
{{- end }}
{{- if .EnableIDSPipe }}
      # IDS alert JSONL the api writes — Alloy tails it via
      # loki.source.file (see alloyConfigTmpl). Read-only because the
      # api owns the file lifecycle (open/rotate/close); Alloy just
      # follows it.
      - {{.IDSLogHostDir}}:/var/log/rasputin:ro
{{- end }}
{{- if .EnableJournal }}
      # The host's persistent journal, for loki.source.journal (see
      # alloyConfigTmpl). Read-only: journald owns it.
      - {{.JournalHostDir}}:/var/log/journal:ro
{{- end }}
{{- if .EnableStoreAudit }}
      # The secret store's audit directory, for the store_audit source (see
      # alloyConfigTmpl). The directory, not the file: a bind of the file would
      # keep the old inode after a rotation. Read-only: the store owns it.
      - {{.StoreAuditHostDir}}:` + storeAuditContainerDir + `:ro
{{- end }}
    depends_on:
      - victoriametrics
{{- if .EnableLoki }}
      - loki

  loki:
    image: {{.LokiImage}}
    container_name: rasputin-loki
    restart: unless-stopped
    # See the alloy service — compose ignores bind-mounted file contents, so
    # the retention window would otherwise never take effect on a restart.
    environment:
      RASPUTIN_OBS_CONFIG_DIGEST: "{{.LokiConfigHash}}"
    command:
      - "-config.file=/etc/loki/{{.LokiConfigFile}}"
    ports:
      - "{{.LokiHost}}:{{.LokiPort}}:3100"
    volumes:
      - {{.LokiConfigDir}}:/etc/loki:ro
      - {{.LokiDataDir}}:/loki
{{- end }}
{{- if .EnableGrafana }}

  grafana:
    image: {{.GrafanaImage}}
    container_name: rasputin-grafana
    restart: unless-stopped
    # See the alloy service. Covers grafana.ini + the provisioned datasources
    # and dashboards, so a re-provision actually reaches the container.
    environment:
      RASPUTIN_OBS_CONFIG_DIGEST: "{{.GrafanaConfigHash}}"
{{- if .GrafanaUseSocket }}
    # NO ports: stanza — Grafana has no TCP listener at all. It serves on the
    # unix socket mounted below, in a 0700 host directory only the api's
    # uid can enter. geekdojo-brain#453.
{{- if .GrafanaContainerUser }}
    # The api is not root here, so it cannot chown the socket directory to
    # the image's uid; the container runs as the api's uid instead.
    user: "{{.GrafanaContainerUser}}"
{{- end }}
{{- else }}
    # DEVELOPER FALLBACK (non-Linux hosts): see grafanaIniTmpl.
    ports:
      - "{{.GrafanaHost}}:{{.GrafanaPort}}:3000"
{{- end }}
    volumes:
      - {{.GrafanaConfigDir}}/grafana.ini:/etc/grafana/grafana.ini:ro
      - {{.GrafanaConfigDir}}/provisioning:/etc/grafana/provisioning:ro
      - {{.GrafanaConfigDir}}/dashboards:/var/lib/grafana/dashboards:ro
      - {{.GrafanaDataDir}}:/var/lib/grafana
{{- if .GrafanaUseSocket }}
      - {{.GrafanaSocketDir}}:` + grafanaContainerSocketDir + `
{{- end }}
    depends_on:
      - victoriametrics
{{- if .EnableLoki }}
      - loki
{{- end }}
{{- end }}
{{- if .EnableVMAlert }}

  vmalert:
    image: {{.VMAlertImage}}
    container_name: rasputin-vmalert
    restart: unless-stopped
    # See the alloy service. This one covers the alerting RULES file — without
    # it an edited rule set silently never loads, which would be a quiet way to
    # stop alerting.
    environment:
      RASPUTIN_OBS_CONFIG_DIGEST: "{{.VMAlertConfigHash}}"
    command:
      - "-rule=/etc/vmalert/{{.VMAlertRulesFile}}"
      - "-datasource.url=http://victoriametrics:8428"
      - "-remoteWrite.url=http://victoriametrics:8428"
      - "-remoteRead.url=http://victoriametrics:8428"
      # No notifier: vmalert only evaluates and writes ALERTS series to VM,
      # which the api reads (rule_alerts.go). vmalert refuses to start with
      # alerting rules and no notifier flag, so blackhole is set explicitly.
      - "-notifier.blackhole"
      - "-evaluationInterval={{.VMAlertInterval}}"
      - "-rule.evalDelay={{.VMAlertEvalDelay}}"
    volumes:
      - {{.VMAlertConfigDir}}:/etc/vmalert:ro
    depends_on:
      - victoriametrics
{{- end }}
`))

// ----- Health -------------------------------------------------------------

// waitHealthy polls VM's /health (and Loki's /ready when enabled) every
// 500 ms until both are healthy or HealthTimeout fires. Loki added
// here so the supervisor doesn't claim "ready" while Loki is still
// booting — log-side consumers (Alloy's loki.write, /api/obs/logs)
// would otherwise see connection refused.
func (s *DockerComposeSupervisor) waitHealthy(ctx context.Context) error {
	deadline := time.Now().Add(s.cfg.HealthTimeout)
	var lastErr error
	for {
		vmOK, vmErr := s.vmHealth(ctx)
		lokiOK := true
		var lokiErr error
		if s.lokiEnabled() {
			lokiOK, lokiErr = s.lokiReady(ctx)
		}
		grafanaOK := true
		var grafanaErr error
		if s.grafanaEnabled() {
			grafanaOK, grafanaErr = s.grafanaReady(ctx)
		}
		if vmOK && lokiOK && grafanaOK {
			return nil
		}
		switch {
		case !vmOK && vmErr != nil:
			lastErr = vmErr
		case !vmOK:
			lastErr = errors.New("vm /health returned non-2xx")
		case !lokiOK && lokiErr != nil:
			lastErr = fmt.Errorf("loki: %w", lokiErr)
		case !lokiOK:
			lastErr = errors.New("loki /ready returned non-2xx")
		case !grafanaOK && grafanaErr != nil:
			lastErr = fmt.Errorf("grafana: %w", grafanaErr)
		case !grafanaOK:
			lastErr = errors.New("grafana /api/health returned non-2xx")
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("obs supervisor: stack not healthy after %s (last error: %w)",
				s.cfg.HealthTimeout, lastErr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// vmHealth does a single GET on VM's /health. VM answers 200 + plaintext
// "OK" once it's ready to accept queries / writes. A non-2xx is a "not
// ready yet" signal, not an error.
func (s *DockerComposeSupervisor) vmHealth(ctx context.Context) (bool, error) {
	return httpGet2xx(ctx, s.httpc, s.VMBaseURL()+"/health")
}

// lokiReady polls Loki's /ready endpoint, which returns 200 when the
// ingester is ready to accept writes. /ready is the canonical Loki
// readiness gate; /metrics responds even when the ingester isn't ready
// yet (so it's a worse choice).
func (s *DockerComposeSupervisor) lokiReady(ctx context.Context) (bool, error) {
	return httpGet2xx(ctx, s.httpc, s.LokiBaseURL()+"/ready")
}

// grafanaReady polls Grafana's /api/health. Returns 200 + JSON body
// {"database":"ok","version":"..."} once it's accepting requests.
func (s *DockerComposeSupervisor) grafanaReady(ctx context.Context) (bool, error) {
	// In socket mode the base URL's host does not resolve (by design — see
	// grafanaSocketHost); only the socket client can reach Grafana.
	client := s.httpc
	if s.grafanaHTTPC != nil {
		client = s.grafanaHTTPC
	}
	return httpGet2xx(ctx, client, s.GrafanaBaseURL()+"/api/health")
}

func httpGet2xx(ctx context.Context, client *http.Client, url string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300, nil
}
