# Testing runner-worker admission against a real Docker daemon

`TestRunnerWorkerFunctional`, in `agent/internal/runnerworker/admit_functional_test.go`,
drives the agent's runner-worker verbs
([geekdojo-brain#1217](https://github.com/geekdojo/geekdojo-brain/issues/1217)) against a real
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

Against Docker 28.5.2, with busybox 1.36.1 by its per-architecture digest standing in for the
runner image:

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

## What it does not prove

- Network isolation, the egress proxy and its memory and environment. The network policy is
  a fake that answers `none`; the real one is
  [geekdojo-brain#1218](https://github.com/geekdojo/geekdojo-brain/issues/1218).
- The runner image's layout, the JIT on stdin and the start
  ([geekdojo-brain#1219](https://github.com/geekdojo/geekdojo-brain/issues/1219)).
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
-32, and exit status 0. The first run pulls the dind image, up to three attempts. The test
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
