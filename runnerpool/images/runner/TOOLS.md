# The runner image's job tool set

The runner pool's runner image (`rasputin-runner-pool-runner`) runs one GitHub Actions job per
container, as user `runner` (uid 1001). This page says what is in it, why, and which jobs it can
run. `tools.list` is the machine-readable list: the Dockerfile installs from it and `toolcheck.sh`
proves it.

## What is installed

| Tool | Source | Jobs that need it |
|---|---|---|
| Actions runner 2.339.1 | `actions/runner` release tarball, sha256-pinned | every job |
| Node 24 (`node` only), in `externals/node24` | inside the runner tarball; npm, npx and corepack removed | the runner itself, to run JavaScript actions (`actions/checkout`, `actions/github-script`, …) |
| .NET 8 runtime dependencies | the base, `mcr.microsoft.com/dotnet/runtime-deps:8.0-noble`, by digest | the runner itself |
| `ca-certificates`, `curl` | apt | every job that fetches anything |
| `git` | apt | `actions/checkout` and every job that commits or reads history |
| `jq` | apt | hs `ci / detect` and `ci-ok`, brain `wiki-health / lint` |
| `unzip`, `xz-utils`, `zstd` | apt | the `setup-*` actions unpacking toolchains; `actions/cache` (zstd) |
| `lsb-release` | apt | `setup-python` and `setup-dotnet`, which read the distribution |
| `libatomic1` | apt | `setup-node` 26 (Node needs it on arm64) |
| `python3` 3.12 | apt | hs `release / prepare`, brain scripts run on system python |
| `make`, `gcc`, `libc6-dev` | apt | hs `make` targets; `go test -race` (cgo) |
| `sqlite3` | apt | hs `ci / sqlite` |
| `gh` 2.108.0 | `cli/cli` release tarball, sha256-pinned, in `/usr/local/bin` | brain jobs that call `gh api` |
| `jobgate` and `job-started.sh`, root-owned 0555 in `/usr/local/lib/rasputin-runner-pool` | built from `runnerpool/cmd/jobgate` by `build.sh`; the runner's job-started hook (`ACTIONS_RUNNER_HOOK_JOB_STARTED`) | every job: the board check (geekdojo/geekdojo-brain#1224). Before any step runs, it ends the container unless the job is a private repository's, or a public repository's `push` or `workflow_dispatch` on the default branch or `schedule` |
| `job-completed.sh`, root-owned 0555 in `/usr/local/lib/rasputin-runner-pool`, and `PIPELINE_JOB_OOMSCOREADJ=1000` | `images/runner/hooks/job-completed.sh`; the runner's job-completed hook (`ACTIONS_RUNNER_HOOK_JOB_COMPLETED`) and its own step priority setting | every job: the out-of-memory order and report (geekdojo/geekdojo-brain#1230). The runner raises every step process to OOM score 1000, above `Runner.Worker`, the listener and `rrp-shim` at the worker's 900. After the job, the hook prints one error annotation naming the job's memory limit when the job's cgroup counts an out-of-memory kill; it never changes the job's result |
| `rrp-shim`, root-owned 0555 in `/usr/local/bin`, the image's `CMD` | `images/runner/rrp-shim` | every job: PID 1 (geekdojo/geekdojo-brain#1219). It reads the runner's single-use registration from stdin into `/rrp/cred`, runs the listener from `/opt/runner` (root-owned, read only to the job) as its child, and exits with the listener's own code, never restarting it |

Ubuntu's own `gh` (2.45.0) is not used: it carries a stale Go standard library. Every apt package
comes from one Ubuntu snapshot (`UBUNTU_SNAPSHOT` in the Dockerfile), and the base is upgraded
from the same snapshot.

## What jobs fetch at run time

The image carries no language toolchains. Jobs fetch them, as they do on GitHub-hosted runners,
and the pool's network (geekdojo/geekdojo-brain#1218) must allow that egress. The hosts below are
the download sources the actions document; #1218 confirms them against a bench run.

| Fetched | From |
|---|---|
| Go (`setup-go`) | `go.dev`, `dl.google.com`, `storage.googleapis.com` |
| Go modules | `proxy.golang.org`, `sum.golang.org` |
| Node (`setup-node`), npm packages | `nodejs.org`, `registry.npmjs.org` |
| Python (`setup-python`), pip packages | `github.com` (actions/python-versions), `pypi.org`, `files.pythonhosted.org` |
| .NET SDK (`setup-dotnet`), docfx | `builds.dotnet.microsoft.com`, `api.nuget.org` |
| Actions, release assets | `github.com`, `api.github.com`, `codeload.github.com`, `objects.githubusercontent.com` |
| The job itself | `*.actions.githubusercontent.com`, `results-receiver.actions.githubusercontent.com` |

Node and npm for a job's own steps come from `actions/setup-node`, which fetches both. The
runner's bundled Node is for the runner, and has no npm (see below).

## Removed from the runner

- **npm, npx and corepack.** The runner tarball bundles them with its Node in
  `externals/node24`. The runner never uses them: it runs JavaScript actions with
  `externals/node24/bin/node` alone, and v2.339.1's source (`src/**/*.cs`,
  `src/Misc/externals.sh`) names none of them. They carried fixed High advisories, in npm's own
  bundled `tar`, that the image scan gate refuses. So `strip-node-tools.sh` removes them in the
  build stage that unpacks the runner, before anything is copied into the image, and fails the
  build if a runner bump changes that layout or brings npm back. `toolcheck.sh` proves they are
  absent and that the bundled `node` runs. Node's own licence notice is kept.

## Excluded

- **sudo.** A pool job runs unprivileged. GitHub's own `ghcr.io/actions/actions-runner` image
  installs passwordless sudo, which is why it is not the base.
- **Docker.** There is no Docker CLI, no `docker` group and no socket. A job that builds or runs
  containers cannot run in the pool (see the inventory).

## Job inventory

The listed geekdojo-brain (brain) and human-system (hs) jobs, as test copies on ARM64. The bench
skill `rasputin-runner-pool-test` in geekdojo-brain runs them and records the results.

| Repo / workflow / job | Verdict | Needs, or why not |
|---|---|---|
| brain backlog-render / render | runs | git, gh, setup-python 3.12, setup-dotnet 8, docfx 2.78.5. It commits in the copy only. The copy has no backlog issues, so this proves the tools, not the render. |
| brain grok-bot-skill-index / check | runs | bash, awk, coreutils |
| brain rasputin-growth / observe | **cannot** | A repository guard skips it in a copy, and it needs live GoatCounter and Search Console secrets. |
| brain signal-poll / poll | **cannot (poll step)** | Needs live Reddit, Bluesky, Mastodon and Lemmy credentials, and pushes state. Only its unit-test step runs. |
| brain threat-model-sync / self-test, sync | runs | setup-python 3.12. `sync` reads the copy's own issues. |
| brain wiki-health / lint | runs, with an expected exception | python 3.12, bash, dash, git, gh, jq. The tracked-bullet and issue-graph lints read geekdojo-brain's private issues, which the copy's token cannot see. |
| brain wiki-health / docfx-build | runs | setup-dotnet 8, docfx |
| hs ci / detect, live-guard, release-guard, ci-ok | runs | bash, jq, git, make. ci-ok reports the excluded jobs as failed. |
| hs ci / go, go-pool, tile, sqlite; govulncheck | runs | setup-go 1.27.5, golangci-lint v2.16.0, make; `gcc` and `libc6-dev` for `-race`; sqlite3; sqlc v1.31.1. Peak memory on the 4 GB board is recorded. |
| hs ci / web | runs | setup-node 26 (needs `libatomic1`), npm |
| hs ci / python (per tool) | runs | setup-python 3.14 arm64, pip, ruff, pytest |
| hs ci / docker, blob-upgrade, e2e | **cannot** | Each needs a Docker daemon. e2e also runs `npx playwright install --with-deps chromium`, which installs system packages and so needs root; the image has no sudo. The pool gives no socket and no elevation. |
| hs ci / msix; release / package | **cannot** | `windows-latest` |
| hs ci / ios-core | **cannot** | `macos-latest` |
| hs codeql / analyze (go, js-ts, python) | **decided by the bench run** | Runs with `upload: never`. The bench recording holds the result, and this row is updated from it (TC-1222-37). |
| hs dependabot-automerge | **cannot** | Runs only on a Dependabot PR |
| hs release / prepare | runs | git and system python3, with tags pushed to the copy |
| hs release / image, publish | **cannot** | Docker buildx and QEMU, and it publishes |

## The runner update model

- **Updates are disabled.** Every scale set the pool creates carries `DisableUpdate: true`
  (`ghclient.RunnerSetting` in `runnerpool/internal/ghclient`), so a worker never runs runner
  code that no image build scanned and no worker image policy admitted. The runner moves only by
  a reviewed image bump.
- **GitHub stops assigning jobs** to a runner **63 days after the first runner release newer than
  it**, and **at once** when it marks a release a critical security update. In that case the pool
  stops until the image is bumped.
- **The alarm.** The weekly `runner-version` job in `.github/workflows/runner-pool.yml` opens one
  `runner-pool-runner-bump` issue at the **first weekly run after a newer stable release is
  published**, not at 30 days. Its title names that first newer release and the window end
  (its date plus 63 days). At 30 days the issue is retitled URGENT and the job fails. A job that
  cannot read the releases fails too: the alarm is blind, not clear.
- **The bump** is `runnerpool/scripts/bump-pins.sh`, then a reviewed PR, then Bryce's
  `runner-pool-v*` tag; [`runnerpool/README.md`](../../README.md#bumping-the-runner) has the
  procedure.
