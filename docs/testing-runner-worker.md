# Testing runner-worker admission and start against a real Docker daemon

`TestRunnerWorkerFunctional`, in `agent/internal/runnerworker/admit_functional_test.go` and
`start_functional_test.go`, drives the agent's runner-worker verbs
([geekdojo-brain#1217](https://github.com/geekdojo/geekdojo-brain/issues/1217) for preload and
admit, [geekdojo-brain#1219](https://github.com/geekdojo/geekdojo-brain/issues/1219) for start)
against a real
Docker daemon of the version Rasputin OS ships, 28.5.2. It uses the real `Service`, the real
`docker.WorkerRuntime`, the real `ComposeBackend.Pull` and the real `FileGenerationStore`.
Commands go in as handler bytes, exactly as they arrive on the bus.

The daemon is its own: the test starts a uniquely named
`docker:28.5.2-dind@sha256:2a232a42256f70d78e3cc5d2b5d6b3276710a0de0596c145f627ecfae90282ac`
container and points the docker CLI at it. Admission refuses when any other workload runs on
the node, and other suites in the same `go test` run start `rasp_<id>` compose projects on the
host daemon, so the test could not run there.

It is an **enforced gate**. The required `backend (vet + test + build)` CI job sets
`RASPUTIN_RUNNERWORKER_FUNCTIONAL=required` on its `test (remaining modules)` step, so on
every PR into `main` the test must run and pass. It cannot pass by skipping.

## The switch

`RASPUTIN_RUNNERWORKER_FUNCTIONAL` decides what happens when Docker is missing. With Docker
present, the test always runs.

| `RASPUTIN_RUNNERWORKER_FUNCTIONAL` | Docker, its daemon or Compose missing | Docker present |
|---|---|---|
| `required` (exactly) | Fails, naming the variable and the reason | Runs; its assertions decide |
| unset, or any other value | Skips, giving the reason | Runs; its assertions decide |

## What it proves

Against Docker 28.5.2. The preload pulls busybox 1.36.1 by its per-architecture digest. Every
later command names a worker image the test derives from it: busybox with the runner image's
hook environment, which `verify` requires, and a small shell script standing in for `rrp-shim`
as its command. The test pushes that image to a registry inside the fixture, so it has a
repository digest, and then removes the registry.

- A preload whose disk floor is above the free space refuses `insufficient_disk` and pulls
  nothing. A valid preload pulls the image, and a repeat preload changes nothing
  (TC-1217-25).
- An admission creates a worker that is `created`, not running, with every limit read back:
  `Config.User` `1001:1001`, memory equal to swap, CPU, pids, the five tmpfs mounts with their
  options, uid and mode, `CapDrop` `ALL`, `no-new-privileges`, a read-only root, the core
  ulimit and IPv6 sysctl, restart `no`, stdin open, network `none`, the 10 MB log bound, the
  pinned image, and no binds, mounts or devices (TC-1217-26).
- A command of another version, or one with a `binds` or `privileged` field, refuses and
  creates nothing (TC-1217-27).
- A replay returns the same worker after verifying it against the network the policy
  reports, and refuses when the policy expects another network (TC-1217-29).
- An older generation, or the same generation for another attempt, refuses
  `stale_generation` with the node's current generation, including from a fresh `Service`
  and store on the same directory (TC-1217-28).
- Memory, CPU or disk the node does not have refuses and creates nothing (TC-1217-30).
- A stopped app container, a `rasp_` project off the allowlist, another worker or an
  unlabelled container blocks admission. The observability collector's project alone does
  not (TC-1217-31).
- A repository other than the pinned one, or a tagged one, refuses and neither creates a
  container nor pulls (TC-1217-32).
- The fixture's server version is 28.5.2 (TC-1217-33).
- A start delivers the registration on the worker's stdin. The stand-in shim decodes its
  `.runner` into `/rrp/cred`, and `docker exec` reads it back. The worker is still running
  after the agent kills its `docker start` child (TC-1219-33).
- When the network policy's `Verify` fails, the start refuses `network_policy_unavailable`.
  The worker stays `created`, and the registration is not on the daemon's disk (TC-1219-34).
- A worker is started once. A second start, also from a new `Service` over the same state
  directory, answers `already_started`, and the daemon records one start event (TC-1219-35).
- The registration's marker appears nowhere this side of the bus. The test checks for it
  plain, in base64 at three alignments, and in base64 of each of those. It searches:
  - every container's `docker inspect` and `docker logs`;
  - the daemon's process list and every `/proc/*/cmdline` and `environ`;
  - the daemon's files under `/var/lib/docker` and containerd's;
  - on Linux, the test process's and the `docker start` child's `/proc` entries, sampled
    during the start;
  - the agent's log, every ack, and the agent's state directory.

  It searches while the worker runs, after it exits, and after `docker rm`. Two positive
  controls run first: the marker is found in `/rrp/cred`, and in a decoy container labelled
  with it (TC-1219-36).
- A worker that exits before its ready line, or never prints one within the start's bound,
  is `start_failed`. The `docker start` child is gone, and no needle is in the logs or the
  ack (TC-1219-37).

## What it does not prove

- Network isolation, the egress proxy and its memory and environment. The network policy is
  a fake that answers `none`. The real one runs as root in `agent/internal/runnernet`'s
  functional test, which CI's `test (runner network policy, root)` step runs.
- The real runner image and `rrp-shim`. `TestRunnerImageContract`, below, covers them.
- `limit_not_enforced` from a real daemon: Docker applies every flag, so only the unit tests
  reach that path.
- Free space on the fixture's real Docker root: `DiskFree` reads the test's temp dir.
- Rasputin OS's own kernel and Docker. That is the bench's.
- The other architecture: CI runs amd64, and a Mac runs arm64. No code here is
  architecture-specific.

## How to run it

Run from the repo root. You need Go and Docker with the Compose plugin; the test needs to
start a privileged container. Check with `docker compose version`.

**Positive: real Docker, switch set.** This is what CI runs.

```sh
RASPUTIN_RUNNERWORKER_FUNCTIONAL=required go test -count=1 -v -run TestRunnerWorkerFunctional ./agent/internal/runnerworker
```

Expect `--- PASS: TestRunnerWorkerFunctional` with a `PASS` line for each of TC-1217-25 to
-32 and TC-1219-33 to -37, and exit status 0. The first run pulls the dind image, up to three attempts. The test
stops its own fixture container by name when it ends, and `--rm` removes it with everything
inside it.

- `-count=1` turns off Go's test cache, so the test really runs.
- `-v` prints the `PASS`, `SKIP` or `FAIL` line; without it a skip shows only `ok`.

**Negative: Docker unreachable, switch set.** This proves the switch turns a missing Docker
into a failure.

```sh
DOCKER_HOST=tcp://127.0.0.1:1 RASPUTIN_RUNNERWORKER_FUNCTIONAL=required go test -count=1 -v -run TestRunnerWorkerFunctional ./agent/internal/runnerworker
```

Expect exit status 1 and the line
`RASPUTIN_RUNNERWORKER_FUNCTIONAL=required but docker daemon unreachable: ...`.

**Negative: Docker unreachable, switch unset.**

```sh
DOCKER_HOST=tcp://127.0.0.1:1 go test -count=1 -v -run TestRunnerWorkerFunctional ./agent/internal/runnerworker
```

Expect exit status 0 and `--- SKIP: TestRunnerWorkerFunctional`.

## The real runner image

`TestRunnerImageContract`, in `agent/internal/runnerworker/image_functional_test.go`, runs the
real runner image ([geekdojo-brain#1219](https://github.com/geekdojo/geekdojo-brain/issues/1219),
TC-1219-41 and TC-1219-51). It creates the worker with the agent's own `buildSpec` and
`createArgs`, so no flag is written out twice. The worker gets a read-only root and the image's
real command, on an `--internal` network.

It proves that:

- the worker passes `verify`;
- `rrp-shim` reads a synthetic registration from stdin and prints the ready line. The
  registration's server is under `.invalid`, so the listener stays in its connect-retry loop;
- `rrp-shim` is PID 1, with the listener as its child;
- `/opt/runner` belongs to root, has mode 755, and uid 1001 cannot write to it. It holds no
  `run.sh`;
- the registration's three files are root-owned links into `/rrp/cred`, holding the decoded
  values;
- `docker diff` is empty;
- `docker stop` ends the worker with the listener's own exit code, not 137, and the listener logs
  that it was cancelled. With its server unreachable the listener finishes its connect retries
  before it exits, about three and a half minutes, so the test allows 540 seconds;
- the marker is not in `docker inspect` or `docker logs`;
- the job-started hook from
  [geekdojo-brain#1224](https://github.com/geekdojo/geekdojo-brain/issues/1224), run through
  `docker exec`, admits and refuses that issue's event fixtures.
- the out-of-memory order and report from
  [geekdojo-brain#1230](https://github.com/geekdojo/geekdojo-brain/issues/1230) (TC-1230-36):
  `rrp-shim` and the listener run at OOM score 900, and a step raised to 1000 is killed by the
  worker's own limit while they live. The job-completed hook then prints one error naming the
  limit in MiB, and prints nothing on a worker with no kill. The job cannot write the cgroup's
  memory files or the hooks.

It does not prove that GitHub accepts the runner or runs a job on it. The bench checks that.

It needs the image built from the branch. `runnerpool/test/functional.sh` runs it once for
each platform in the image record, after `build.sh`, in the runner-pool images job. The
variables:

| Variable | Value |
|---|---|
| `RASPUTIN_RUNNER_IMAGE` | One platform's image, as `repo@sha256:...` |
| `RASPUTIN_RUNNER_ARCH` | That platform's architecture, `amd64` or `arm64` |
| `RASPUTIN_RUNNER_EVENTS` | The `proto/testdata/events` directory |
| `RASPUTIN_RUNNER_IMAGE_FUNCTIONAL` | `required` makes a missing image fail rather than skip |

Without the image variables, the test skips:

```sh
go test -count=1 -v -run TestRunnerImageContract ./agent/internal/runnerworker
```

Expect `--- SKIP: TestRunnerImageContract`. With the switch set and no image, it fails:

```sh
RASPUTIN_RUNNER_IMAGE_FUNCTIONAL=required go test -count=1 -v -run TestRunnerImageContract ./agent/internal/runnerworker
```

Expect exit status 1 and the line
`RASPUTIN_RUNNER_IMAGE_FUNCTIONAL=required, but RASPUTIN_RUNNER_IMAGE or RASPUTIN_RUNNER_ARCH is not set`.

## Against real GitHub

`TestLiveStart`, in `api/internal/runnerstart/live_test.go`, runs `Start` against real GitHub
([geekdojo-brain#1219](https://github.com/geekdojo/geekdojo-brain/issues/1219), TC-1219-42). It
uses the fixture App on `geekdojo-runner-fixture/rasputin-runner-fixture`: it creates a scale set,
starts a runner on it, checks what GitHub shows, removes the runner twice to record GitHub's real
statuses, and removes the set. It logs the status of every admin-connection call it makes.

| Variable | Value |
|---|---|
| `RASPUTIN_RUNNERSTART_LIVE` | `required` runs it; unset skips it; any other value fails |
| `RASPUTIN_RUNNERSTART_LIVE_CLIENT_ID` | The fixture App's Client ID |

The App's private key comes from the macOS keychain item `rrp1219-live`, account `pem`, which holds
the PEM in base64. The test reads it from the `security` tool's output, never from an argument.

Without the switch, the test skips:

```sh
go test -count=1 -v -run '^TestLiveStart$' ./api/internal/runnerstart
```

Expect `--- SKIP: TestLiveStart`. With the switch set and no Client ID, it fails:

```sh
RASPUTIN_RUNNERSTART_LIVE=required go test -count=1 -v -run '^TestLiveStart$' ./api/internal/runnerstart
```

Expect exit status 1 and the line
`RASPUTIN_RUNNERSTART_LIVE=required, but RASPUTIN_RUNNERSTART_LIVE_CLIENT_ID is not set`.
