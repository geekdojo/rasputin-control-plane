# runnerpool — the runner pool images

The runner pool runs GitHub Actions jobs on Rasputin hardware, one job per container. This
module builds its two images:

- **`rasputin-runner-pool-coordinator`**: the coordinator (`cmd/coordinator`). It loads the
  worker image policy baked into its image and logs it. With the app relay mounted it connects to
  its scale sets and runs one message session per set under the pool's one running-job limit
  (geekdojo/geekdojo-brain#1224 and #1225); without it, it waits in "setup required". It reserves,
  starts, releases and retires workers through the api's pool operations on the same relay
  (geekdojo/geekdojo-brain#1230), and retires idle workers when demand falls or the limit is cut.
  If the api later answers for a different pool, it logs one warning that the pool changed, and
  every set advertises 0 and starts nothing new until restart (restart the runner pool app);
  workers already running finish and their boards are released.
- **`rasputin-runner-pool-runner`**: the GitHub Actions runner and the job tool set
  ([`images/runner/TOOLS.md`](images/runner/TOOLS.md)).

Both are built for linux/amd64 and linux/arm64. They are unsigned: their digests are pinned in the
signed catalog bundle (geekdojo/geekdojo-brain#1227).

## Why `GOWORK=off`

`runnerpool` is a standalone Go module and is **not** in the repo's `go.work`. It links the
preview scale set client (`github.com/actions/scaleset` v0.5.0, which needs Go 1.27.3, hence
`go 1.27.3` in `go.mod`), and putting that in the workspace would put it in every core gate. So
every Go command here runs with `GOWORK=off`; without it, the go command refuses the module,
because the workspace does not list it. It still builds on the workspace's one Go pin: `build.sh`
reads `scripts/go-toolchain.sh`, and CI's setup-go reads `go.work`. `logkit` and `secret` come
from this repo through `replace` lines.

```sh
cd runnerpool
GOWORK=off go test -race ./...
```

Its gates run in [`.github/workflows/runner-pool.yml`](../.github/workflows/runner-pool.yml), not
`ci.yml`.

## The worker image policy

`internal/workerimage` decides which runner image digest a worker may run, per architecture. Its
package doc is the contract the JIT path (#1225) follows: `Admit(arch, digest)` before any JIT
configuration, refused on any error. `cmd/workerpolicy` generates the policy and checks a digest
against it:

```sh
GOWORK=off go run ./cmd/workerpolicy check --policy dist/worker-images.json --arch arm64 --digest sha256:…
```

It exits 0 when admitted, 1 when refused (the reason on stderr) and 2 for a usage error.
`worker-images.retired.json` lists superseded digests; a digest someone forgets to add there is
still refused, as `worker_image.unknown`.

## Building locally

You need Docker with buildx, QEMU binfmt for the foreign platform, Go and python3. Start a local
registry and a builder that can reach it, then build:

```sh
docker run -d --name rp-registry -p 5000:5000 registry:3
docker buildx create --name rp-builder --driver-opt network=host --use
runnerpool/scripts/build.sh --registry localhost:5000/geekdojo --version 0.0.0-local
```

`build.sh` cross-builds the Go binaries, builds and pushes the runner, generates the policy from
the runner's per-arch digests, checks the policy admits them, collects the licence notices, builds
and pushes the coordinator, and writes `dist/runner-pool-images.json`, the record of both images.
Remove the registry and builder when you are done (`docker rm -f rp-registry`,
`docker buildx rm rp-builder`).

## The functional test

[`test/functional.sh`](test/functional.sh) runs in CI against what `build.sh` pushed, on both
platforms. Its header lists what it proves (the tool set, the coordinator's start, stop and
fail-closed paths, the licence notices, the build's refusal of a policy that does not admit its
runner, and admission moving from one runner to the next on an update) and what it does not
(GitHub accepting the runner, JIT registration, the network). Run it after a local build:

```sh
runnerpool/test/functional.sh runnerpool/dist/runner-pool-images.json
```

It also runs the board check's hook case (TC-1224-50): the runner image's hook variables, the
hook admitting and refusing fixture events against the image's real command under `--read-only`
(TC-1219-51, through the Go harness in `agent/internal/runnerworker`), and the files' owner and mode.

The coordinator's scale set connection has its own functional test, run by `go test` in the `go`
job: `TestCoordinator_Functional_TC1224_35` in
[`internal/poolscope/functional_test.go`](internal/poolscope/functional_test.go). It drives the
real scaleset client, built through `ghclient.NewClient` per target, against a GitHub Enterprise
Server fake with runner group and scale set endpoints, and the real relay token source and
`RelayLedger` over a TLS 1.3 Unix socket. It shows a two-group scope creating `<name>` and
`<name>-public` in their groups, a second connect and a fresh process reusing them, a foreign set
of the same name refused and left unchanged, an api refusal refusing an admission without a
latch, and a member or pin change latching.

The demand engine has its own functional test in the same job: `TestDemand_Functional_TC1225` in
[`internal/demand/functional_test.go`](internal/demand/functional_test.go). It drives the real
scaleset client, built through `ghclient.NewClient`, and the real listener, one per set, under one
running scheduler, against a TLS Actions fake for N sets, an in-memory pool that starts workers
asynchronously, and a fake clock. It shows each poll carrying the set's current advertised figure,
acknowledgments after the message is recorded, redelivery without a second launch, empty replies,
a held session, a lost session and throttling, one limit on reservations across every set, zero and
paused capacity, a restart with no duplicate, no relaunch for a killed worker, freed boards
alternating between waiting sets, and no call to acquire a job.

The script tests (`test/test-*.sh`, and `scripts/test-raise-alarm.sh` at the repo root) need only
bash and python3, use a stub `gh`, and run in the `go` job.

## Releasing

An image reaches GHCR only through the `publish` job in `runner-pool.yml`, and only Bryce can
start it:

1. Bryce pushes a `runner-pool-v<YYYY.MM.N>` tag on a commit on `main`. Agents never push it.
2. The job waits for his approval of the `runner-pool-publish` environment. It refuses to run
   unless that environment has a required-reviewers rule, the commit is on `main`, and neither the
   GHCR tags nor the release exist yet, so a re-run never moves a published tag.
3. It builds, tests and scans both images again, copies the tested indexes to
   `ghcr.io/geekdojo` by digest, checks the GHCR digests equal the tested ones, and creates the
   release `runner-pool-v<version>` (not marked latest) with the record, SBOMs, provenance and
   scan results attached.

## The runner update model

- **Updates are disabled** (`ghclient.RunnerSetting`). The runner moves only by a reviewed image
  bump.
- **GitHub stops assigning jobs** to a runner 63 days after the first runner release newer than
  it, and at once when it marks a release a critical security update.
- **The alarm.** The weekly `runner-version` job opens one `runner-pool-runner-bump` issue at the
  **first weekly run after a newer stable release is published**, titled with that release and
  the window end. At 30 days it is retitled URGENT and the job fails.
- The weekly `rescan` job rebuilds the current pins and rescans them. A red result opens or
  updates one `runner-pool-rescan` issue. The usual fix is a snapshot bump.

### Bumping the runner

The session working this repo does this, from the open alarm issue:

1. `runnerpool/scripts/bump-pins.sh <runner-version> <gh-version>` rewrites the Ubuntu snapshot,
   the runner version and its sha256s, the runner LICENSE sha256, and the gh version and sha256s
   in `images/runner/Dockerfile`, and nothing else. A runner release that moves the bundled .NET
   runtime also needs the `DOTNET_*` pins; the build says so.
2. Open a PR, get a fresh review and merge on green CI (the `images` job builds, tests and scans
   the bumped images).
3. Bryce publishes it (above).
4. A follow-up PR adds the old runner digests to `worker-images.retired.json` as `deprecated`.
