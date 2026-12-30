# Rasputin — System Architecture

> **Status: beta.** Rasputin is in its commodity-hardware proof phase.
> Starting with 2026.12.1, you can update to newer stable releases without
> reflashing. Read the release notes before you update: if a release requires
> installing another one first, they will say so.
> Everything described here is under active development, and APIs, wire
> formats, and image layouts can still change between releases.

This document is the system-level overview for the Rasputin open-source repos.
It describes how the pieces fit together; each repo's README covers its own
build and layout.

## What Rasputin is

Rasputin is a modular, node-based homelab system: a small cluster of compute
nodes plus a dedicated firewall node, managed from one web UI. It targets
intermediate homelab enthusiasts — people who live in Docker Compose, are
comfortable with SSH but would rather not need it, and know what a VLAN is.

The design principle throughout is **opinionated-but-open**: strong defaults
that work in the first hour (firewall, updates, observability, app catalog),
with documented escape hatches everywhere (root shell, the firewall's own LuCI
over an SSH tunnel, the whole OS image build is reproducible from these repos).

The name is a nod to Grigori Rasputin — the machine that wouldn't die.
Atomic A/B updates with automatic rollback are the load-bearing feature, not
an afterthought.

## Node roles

Role is **runtime configuration, not a separate image**. A freshly flashed
node reads a small seed file on first boot and becomes whatever the seed says.

| Role | Architectures | What it runs |
|---|---|---|
| `controlplane` | amd64 (Intel N100 class) or arm64 (Raspberry Pi 5 / CM5), 4 GB RAM or more | `rasputin-api` (web UI, job engine, embedded NATS) + `rasputin-agent` + mesh coordinator |
| `compute` | amd64 or arm64 | `rasputin-agent` + Docker (the app substrate) |
| `firewall` | **amd64 only** (N100 + dual Intel i226-V) | OpenWrt + `rasputin-agent` |

The firewall is deliberately x86-only: a Raspberry Pi can't be the firewall
node (one PCIe lane, a 5 W PCIe budget, single 1GbE PHY). The compute and
controlplane roles run on either architecture. Cortex-A72 boards (Raspberry Pi 4,
Pi 400, CM4, CM4S) are compute-only since 2026-11-08; nothing in the image or the
provisioning tools enforces that yet.

## The repos

| Repo | Produces |
|---|---|
| [`rasputin-control-plane`](https://github.com/geekdojo/rasputin-control-plane) | `rasputin-api` (Go), `rasputin-agent` (Go), `rasputin-ui` (Next.js static export) |
| [`rasputin-os`](https://github.com/geekdojo/rasputin-os) | Buildroot-based OS images for compute/controlplane nodes (one per arch) |
| [`rasputin-openwrt-firewall`](https://github.com/geekdojo/rasputin-openwrt-firewall) | OpenWrt-based firewall image (A/B disk + OTA rootfs artifact) |

The image repos don't build the Go code — they vendor the statically-linked
release binaries published by this repo's CI. Pure Go (`modernc.org/sqlite`,
embedded NATS, no cgo) means one `CGO_ENABLED=0` binary per arch runs on both
the glibc-based Buildroot OS and the musl-based OpenWrt firewall.

This repo also produces the runner pool's two images, `rasputin-runner-pool-coordinator`
and `rasputin-runner-pool-runner`, from `runnerpool/`: a standalone Go module outside
`go.work`, built and published by `.github/workflows/runner-pool.yml` (see
[`runnerpool/README.md`](runnerpool/README.md)).

## api + agent split

- **`rasputin-api`** runs only on the controlplane node. Single Go binary: it
  embeds the NATS server, the SQLite job ledger, the workflow engine, and
  serves the web UI (a baked Next.js static export) on one origin. No
  external broker, no Postgres, no Redis, no reverse proxy.
- **`rasputin-agent`** runs on every node, including the controlplane itself.
  It dials the bus **outbound-only** — agents never listen on a port — and
  executes commands: Docker Compose operations, OS update installs, firewall
  config application (on OpenWrt, via ubus/UCI), health probes, heartbeats.

Auth to the UI is **WebAuthn/passkey only** — there is no password login.

## The bus: NATS + JetStream, node-bound join tokens

All control traffic is NATS, on a server embedded in the api process with
JetStream enabled. Subjects are human-readable (`rasputin.node.<id>.cmd.…`,
`rasputin.node.<id>.evt.…`, `rasputin.job.<id>.…`), so `nats sub '>'` gives a
live view of everything the system is doing.

Agents authenticate with a **join token bound to their node id**. The api
validates the token against a hashed store and mints a short-lived user JWT
scoped to that node's own subject subtree — a compromised compute node cannot
impersonate the firewall or read another node's command stream. Within that
subtree the two directions stay apart: the credential may publish the node's
events, heartbeats and logs and subscribe to `rasputin.node.<id>.cmd.>`, but
publishing there is **denied**, because that lane is the api's direction of
travel. Replies to commands ride the reply subject, not a command subject. A
token also holds **one live session**: a second connection presenting it is
admitted and the older session is disconnected, so a node's own reconnect
always wins; each takeover is logged, and two presenters taking the session
from each other in turn raise an alert on the alerts page. Revocation is
a store delete; the next reconnect fails. No connection is trusted for where it
comes from: the controlplane's own co-located agent presents a token bound to
its node id too, which the api mints into `/var/lib/rasputin/bus/agent.token`
at every start (and re-mints when it stops validating, as after an identity
restore), and the agent reads that file on every connect. Nobody provisions
it — and nobody can revoke it: the api only mints at start, so revoking that
one token would take the controlplane's own agent off the bus until a restart,
and every route that could is refused with a 409.

The bus server accepts **only TLS, with a dedicated bus key**, and nodes trust
it by **pin**: the SHA-256 of that key, carried in their seed as
`RASPUTIN_BUS_PIN`, in a pin file saved on a node migrated in place, or — for
the controlplane's own agent — in `bus/agent.pin`, which the api writes at
every start. An agent with no pin does not dial. The check is the
key and nothing else — no CA chain, no hostname, no validity dates — so a node
with a wrong clock still joins, and a controlplane CA change cannot lock the fleet out.
The certificate that key is served in is **persisted** as `bus/bus.crt` and
carries one fixed DNS name, `rasputin-bus`. A node ignores it; it is there for
clients that do verify a name, which is every stock TLS client — Go matches the
SAN and never the Common Name. Nothing pins its bytes. The node listener
(`:8443`) does not serve it: it serves the api's controlplane-CA-signed HTTPS leaf, and
every observability collector verifies that leaf by chain to the controlplane CA under
the cluster name (geekdojo/geekdojo-brain#672).
The node listener also carries backup transfer, and is its only route: an
agent uploads backup members and fetches restore streams there, admitted by
its registered **agent** key, on a grant the api honours only from that
node's key (geekdojo/geekdojo-brain#514). The public listener serves no
transfer route. A node whose agent does not advertise `key-bound-transfer` is
refused by name before any of its apps is stopped, and must be updated
(geekdojo/geekdojo-brain#516). The listener admits a registered key and
nothing else; the api mints no collector client certificate.
A bus key or certificate that will not load leaves the api running with no bus
listener at all and a standing crit alert naming the file. The plaintext
migration ladder that took existing clusters to TLS was deleted once every
cluster had climbed it (geekdojo/geekdojo-brain#517). The seed/file contract is
[`docs/bus-tls-contract.md`](docs/bus-tls-contract.md).

A node id is a lowercase DNS label — the first label of the node's FQDN:
`a-z`, `0-9` and `-`, at most 63 characters, no leading or trailing hyphen.
The api refuses any other id when it mints or preloads a
bound token and when a connection authenticates. Ids are rejected, never
rewritten, so the id a node presents is byte-for-byte the id its token is
bound to.

### What the bus does *not* give you

There is **no work-queue delivery and no dedup**, and reading the bus as if
there were is the single most expensive mistake to make about this system.

JetStream is used, but for one thing only: the `JOBS` stream
(`rasputin.job.>`, `LimitsPolicy`, 30-day max age) is a passive archive of
job events. It has **no consumer** — nothing drains it, nothing replays it,
and node command subjects are not in it at all.

Commands are plain core-NATS request/reply. The api calls `Request` on
`rasputin.node.<id>.cmd.…` and waits for a reply until the context deadline.
An agent that is offline has nothing queued for it and receives nothing on
reconnect; the request simply times out. `Nats-Msg-Id` is set nowhere in the
tree, so there are no dedup keys, and there is no agent-side idempotency
ledger. The consequence that matters: **a lost reply is
indistinguishable from work that never happened.** The api cannot tell
whether the command ran.

The discipline that exists instead is declarative, not mechanical. A step
whose effect cannot be undone declares `WorkflowStep.Irreversible` (merged
in #198); the runner then never auto-retries it, and refuses to run it at
all once the job ledger already records an attempt for it, failing it with
`ErrIrreversibleReplay` so a human decides. That is a *refusal*, not
idempotency — it stops a double `dd`, it does not make one safe.

This matters because the fiction has already cost design time: the E12
backup-target-selection saga was drafted around a rollback-and-dedup model
that does not exist, where the step being rolled back was a disk format.
Building the real mechanism — an agent operation ledger for irreversible
RPCs — is tracked as geekdojo/geekdojo-brain#396.

## The Job model

**Every state-changing operation is a Job.** UI buttons, scheduled
reconciles, event handlers — all of them create a Job row in SQLite and drive
a linear saga whose progress streams to the UI's Tasks panel over NATS. There
is no hidden background magic: if the system is doing something, it's visible
as a job. Read-only operations are plain HTTP.

Steps have retries; the saga has **no compensation**. A step's failure
terminates the job and leaves the steps before it as they are. A step whose
side effect cannot be undone therefore declares `Irreversible: true`, and the
runner never auto-retries it and refuses to run it at all once the ledger
records an attempt for it.

Periodic reconcile jobs (firewall, apps, mesh) compare declared intent
against observed reality and surface drift instead of silently clobbering it.

## OS and updates: Buildroot + RAUC A/B

Compute and controlplane nodes boot **Rasputin OS**: a Buildroot-built,
read-only squashfs image with two rootfs slots (A/B) and a persistent data
partition. Updates are **RAUC signed bundles**: the update saga stages the
bundle to the inactive slot, reboots into it, runs a role-aware health check,
and **commits on success or rolls back to the previous slot on failure**.
Bundles are verified against a CA baked into every image; fleet updates roll
node-by-node, never in parallel, with the firewall last.

The **firewall** does not run RAUC (it isn't packaged for OpenWrt), so it
installs a bare rootfs squashfs itself and verifies the publisher signature
itself: the release pipeline publishes a detached CMS `.sig` beside the
artifact, the control plane stages it with the bundle, and the node checks it
against the same baked root before writing a byte to the inactive slot. It
fails closed — a missing or unverifiable signature aborts the update rather
than falling back to the checksum, which authenticates the transport and not
the publisher. `rasputin-agent verify-artifact` runs the same check by hand for
the manual `sysupgrade` path.

Bootloader integration differs per arch, honestly:

- **amd64:** GRUB with a real boot counter — bootloader-level rollback even
  for a slot that was already committed.
- **arm64 (Raspberry Pi):** the Pi firmware's one-shot `tryboot` flag via a
  custom RAUC backend. The firmware cannot count boot attempts and will not
  auto-fall-back from a *committed* slot, so the Pi relies on
  defense-in-depth: the one-shot bootloader trial, a systemd watchdog on the
  agent, and the saga's post-reboot health check.

Provisioning is a laptop-editable seed file on a FAT partition (role, bus
URL, join token). The first controlplane self-initializes with no token.

## Firewall: OpenWrt with a declarative intent API

The firewall node runs an OpenWrt-based image. The control plane owns
**intent** (port forwards, firewall rules, VPN peers), compiles it to UCI
deltas, and ships them to the firewall agent as jobs. The agent applies them
and reports a hash of resulting state; periodic reconciliation detects
out-of-band edits and asks the operator to adopt or revert — SSH and LuCI
remain first-class escape hatches, not violations. LuCI is bound to the
firewall's loopback interface rather than served to the LAN, so it is reached
by forwarding a local port to it over SSH (`ssh -L`); the UI's Advanced tab
builds that command.

Firewall updates don't use RAUC (it isn't in the OpenWrt package feeds).
Instead the image reproduces the same contract with OpenWrt parts: an A/B
GPT disk with the identical GRUB boot-counter config as the amd64 OS image, a
rootfs-only OTA artifact, and an agent backend that flips GRUB environment
variables the way RAUC would. The same update saga drives both node types;
only the agent-side backend differs.

**IDS is honest about hardware limits:** snort3 runs in **tap mode,
detection-only** (alerts, never inline blocking), because an N100 cannot do
inline IPS at 1 Gbps line rate. Claiming otherwise would be marketing;
alerts flow into the observability stack and the UI instead.

## Mesh: Headscale

Every node joins a self-hosted WireGuard mesh (Headscale) at bootstrap;
inter-node traffic and remote UI access ride the tailnet. The coordinator
runs as a container on the controlplane, with its image baked into the OS so
the mesh forms with zero internet — important because the controlplane
usually gets its internet *through* the firewall it's bootstrapping.

The api holds two TLS CAs, both created by one code path (`api/internal/tlsca`)
and kept in `trust/`. The **controlplane CA** signs every HTTPS leaf the
controlplane serves (the api, Headscale, the app leaves); operator devices
install it once, and every node is given it. It also signs a Super4C BMC's
server leaf over the board's own key: `POST /api/bmc/csr` takes the board's
certificate request, and `api/internal/bmccert` checks it before the CA signs. The **store CA** is trusted by the
secret store's listener alone and enters no node, browser or collector trust.
It signs the store's server leaf and the api's client leaf at the store, which
the api's store client (`api/internal/secretstore`, selected by
`RASPUTIN_SECRETSTORE_BACKEND`) presents over TLS 1.3 to a loopback address.
The api boots whatever state the store is in: `api/internal/secretstore/storestate`
reads its readiness from `sys/health` when asked, raises a `secret-store:*` alert
while it cannot serve secrets, and refuses a secret-bearing deploy with
`secret_store_not_ready` until it can. Above them, `api/internal/secrets` is the
secrets service and its KV repository: typed `apps/<app ID>/<name>` and
`devices/<kind>/<name>` references, authorized in the service before any store call.
Every leaf carries exactly one explicit EKU. A node's trust bundle (the
controlplane CA, plus the certificates parsed from the operator's CA file on an
external Headscale) reaches it on
its own verb, `trust.install`, and `trust.converge` re-sends it to every online
node whose reported fingerprint differs (`api/internal/nodetrust`,
`agent/internal/nodetrust`); `mesh.enroll` carries it only for an agent too old
for the verb.

The stack is deliberately **IPv4-only** for now; IPv6 is disabled across the
OS, firewall, and APIs. (One inert exception: Headscale currently requires a
v6 prefix in its config; the addresses it records are unreachable by design.)

## Observability

Grafana + **VictoriaMetrics** + Loki, with Grafana Alloy as the per-node
collector. VictoriaMetrics over Prometheus is a deliberate default — 5–10×
lower RAM at homelab scale, PromQL-compatible. Tier 1 (agent-native metrics,
ring buffer, UI sparklines) is implemented; the full sidecar stack runs as
containers on the controlplane, managed like any other app. The firewall is
the one node without a local collector (OpenWrt, no Docker); its logs and
IDS alerts ship over the bus.

## Apps

The user-facing primitive is **Docker Compose behind a catalog UI** — not
Kubernetes. A curated first-party catalog plus user-defined Compose stacks,
deployed through the agent. k3s as an opt-in advanced mode and Incus for VMs
are on the roadmap, not shipped.

## What works today, what doesn't

Working end-to-end on bench hardware: two-arch signed image pipeline, seed
provisioning, bus auth with node-bound tokens, the job/saga engine, A/B OS
updates with health-check rollback (both bootloader backends,
hardware-validated), firewall intent apply + drift detection, IDS alert
pipeline, mesh bootstrap, Tier 1 observability, app deploys, and the web UI.

Not there yet (non-exhaustive): dm-verity rootfs integrity, a general
resumable-saga engine, k3s/Incus advanced modes, HA control plane. Expect sharp
edges everywhere.
