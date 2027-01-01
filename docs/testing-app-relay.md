# Testing the app relay

A first-party app granted a runtime identity reaches its own secrets through a TLS Unix
socket its node's agent opens for it, never the secret store itself
([geekdojo-brain#1081](https://github.com/geekdojo/geekdojo-brain/issues/1081)). The agent
mounts the socket's directory into that app's containers, stamps the app's id on every call
that arrives on it, and carries the call over the bus to the api. The api authorizes the call
and calls the store with its own login. The same socket carries the app's own Transit keys
([geekdojo-brain#1084](https://github.com/geekdojo/geekdojo-brain/issues/1084)): it creates,
encrypts and decrypts under, and destroys keys named `app-<its id>-<name>`, which the api
reaches with a second store identity, `rasputin-app-keys`. A runner pool coordinator also asks it
for a GitHub installation token, which the api mints from the owner's GitHub App binding
([geekdojo-brain#1223](https://github.com/geekdojo/geekdojo-brain/issues/1223)), after checking
the binding's runner scope against GitHub
([geekdojo-brain#1224](https://github.com/geekdojo/geekdojo-brain/issues/1224)). The same
coordinator makes its pool calls on the socket: capacity, reserve, start, release, retire and
the reservation list
([geekdojo-brain#1228](https://github.com/geekdojo/geekdojo-brain/issues/1228)). Nine
functional tests cover the parts that unit tests cannot show.

| Test | File | Real dependencies |
|---|---|---|
| `TestAppRelay_ScopeRuleAgainstTheRealStore` | `api/internal/apprelay/functional_test.go` | OpenBao, NATS with the auth callout enforcing, the delete saga |
| `TestAppRelay_KeysOnAPreviousReleaseStore` | `api/internal/apprelay/functional_test.go` | OpenBao, NATS with the auth callout enforcing |
| `TestAppRelay_GitHubTokenAgainstTheRealStore` | `api/internal/apprelay/github_functional_test.go` | OpenBao, NATS with the auth callout enforcing, a fake GitHub |
| `TestAppRelay_RunnerScope_TC1224_34` | `api/internal/apprelay/github_functional_test.go` | OpenBao, NATS with the auth callout enforcing, a fake GitHub with runner groups |
| `TestAppRelay_PoolOps` | `api/internal/apprelay/pool_functional_test.go` | NATS with the auth callout enforcing, the job runner, the audit record, a fake GitHub |
| `TestAppRelay_PoolKindsAudit_TC1228_18` | `api/internal/apprelay/pool_functional_test.go` | The job runner, the kind policy, the audit record |
| `TestAppRelay_PoolMembershipAndLimit_TC1228_31` | `api/internal/apprelay/pool_functional_test.go` | The job runner, the kind policy, the runner pool's store |
| `TestRelaySocket_Functional` | `agent/internal/apprelay/functional_test.go` | Unix socket, TLS 1.3, NATS |
| `TestRelayOverrideFunctional_MountStatusAndRemoval` | `agent/internal/docker/relayoverride_functional_test.go` | Docker Compose and the Docker daemon |

All nine run in the required `backend (vet + test + build)` CI job on every PR into `main`.
The seven api tests run in the `test (api with coverage)` step, which sets
`RASPUTIN_SECRETSTORE_BIN` and `RASPUTIN_SECRETSTORE_FUNCTIONAL=required`. The two agent tests
run in the `test (remaining modules)` step, which sets `RASPUTIN_APPSECRET_FUNCTIONAL=required`.
The three pool tests need no store, so they have no switch and always run. None of them can
pass by skipping.

## The switches

- The api tests use the secret store's switch, described in
  [testing-secret-store.md](testing-secret-store.md): `RASPUTIN_SECRETSTORE_BIN` names the
  pinned `bao` binary. With `RASPUTIN_SECRETSTORE_FUNCTIONAL=required` a missing binary fails
  the test. Without that setting, a missing binary skips it.
- The Compose test uses the Compose switch, described in
  [testing-appsecret-compose.md](testing-appsecret-compose.md). With
  `RASPUTIN_APPSECRET_FUNCTIONAL=required`, a missing `docker`, Compose plugin or daemon fails
  the test. Without that setting, it skips.
- The socket test has no switch. Everything it needs is in-process, so it always runs.

## What each proves

**`TestAppRelay_ScopeRuleAgainstTheRealStore`** runs the api's relay endpoint and service, as
`main` wires them, over the real secrets service and the real store chain (client, readiness
monitor, login session and repository) for kv, and a second client and login session, over the
api's key leaf (CommonName `rasputin-app-keys`), for keys. The store is the pinned OpenBao
bootstrapped as the image's self-init makes it, with the shipped `rasputin-api`,
`rasputin-seal-rotate`, `rasputin-provisioner`, `rasputin-bindable` and `rasputin-author`
policies. Before the api logs in, the test does what the store provisioner does on such a
store: logged in as `rasputin-author` with a provisioner leaf, it mounts Transit at
`rasputin-app-keys`, writes the shipped `rasputin-app-keys` policy and creates its role. The bus is the embedded NATS server with the auth callout enforcing, and
nodes N and M connect with join tokens bound to them. App A is granted and runs on N. App B is
granted and runs on M.

- A, calling from N, creates, reads, replaces and deletes its own entries under
  `apps/<A>/_runtime/`. A second create answers `exists`, and a read after the delete answers
  `not_found`.
- A runtime read of the name of a value pushed at deploy (`db-password`) answers `not_found`,
  and the pushed value is untouched. A name that tries to climb into B's tree answers
  `invalid`.
- N acting as B, which runs on M, answers `forbidden`. M acting as A, which runs on N, also
  answers `forbidden`.
- The broker refuses M a publish on N's relay subject, and a subscribe to N's reply lane.
- Keys (TC-1084-24). A and B each create a key named `wrap` and encrypt the same plaintext,
  and each decrypts its own back. A decrypting B's ciphertext answers `invalid` and never
  returns B's plaintext. A's key operations under the names of its kv entries answer
  `not_found` (encrypt, decrypt) or succeed with nothing to destroy, and no kv entry's version
  changes. After A destroys and re-creates `wrap`, its old ciphertext answers `invalid`.
- After A's real `app.delete` saga runs (stop, leaf teardown, relay teardown, remove,
  `destroy_secrets`), a call naming A answers `forbidden`, each of A's runtime entries
  reads 404 at the store's metadata endpoint, A's key rows are gone, A's key is gone from the
  store, and B's key still decrypts.
- Every reply carries a code, a message and a correlation id. No written value, plaintext or
  ciphertext appears in any api log record, job log event or step result.

**`TestAppRelay_KeysOnAPreviousReleaseStore`** (TC-1084-06) runs the same wiring on a store
bootstrapped as the previous release's self-init makes it: no `rasputin-author`, no Transit
mount and no `rasputin-app-keys` role, so the api's key login is refused.

- A key create answers `unavailable`, with one ERROR `apprelay.store_failed` record whose `err`
  names the refused `rasputin-app-keys` login. The key's index row stays.
- An encrypt or decrypt under a name never created answers `not_found` at WARN, and neither
  logs in nor calls the store.
- An encrypt and a destroy under the recorded name answer `unavailable`.
- The app's runtime secret reads back with the same value and version, the readiness monitor
  still reads ready, and it raises no `secret-store:` alert: the key session reports to no
  readiness observer.

**`TestAppRelay_GitHubTokenAgainstTheRealStore`** (TC-1223-27 to -32 and -41) runs the same
wiring with the GitHub token service over a fake GitHub that checks each App JWT by RS256 under
the fixture App's public key. A's tile is granted GitHub tokens; C's tile has a relay identity
only.

- An import stores the binding at generation 1, and A's `github.token` call answers the token,
  after exactly one installation list, one mint whose body names A's repository and the
  scope's permissions, and one read of the repositories the minted token reaches.
- B (granted, not bound) answers `not_found`; C and N acting as B answer `forbidden`; a call that
  carries claims answers `invalid`.
- No runtime read reaches `_github-app`, and neither the operator nor a deploy actor can read
  it.
- A widened permission on the installation answers `unavailable` naming the extra key, with no
  mint; restoring it answers the token again.
- A rotation with a key GitHub refuses leaves the binding suspended, and a token call answers
  `unavailable`; a rotation with the App's new key writes generation 2, and the old key's JWT is
  refused.
- Revoking deletes every version (the metadata read answers not found), a token call answers
  `not_found`, and a new import succeeds.
- With the store sealed, a token call answers `unavailable` and an import is a store refusal.
  No slice of either key, no JWT and no token appears in the api log or any refusal.

**`TestAppRelay_RunnerScope_TC1224_34`** runs the same wiring with an organization binding over a
fake GitHub that also serves runner groups, their members and the installation's repositories,
under the minted token. The rig wires the service twice: as the api ships it, with the
public-repository release switch off, and, for this test only, with it on.

- With the switch off, a private group alone answers a token whose scope holds that one group,
  and binding a public group is refused as `repository_public`.
- With the switch on, both groups answer a token carrying both, with their kinds and the public
  group's pin.
- A private repository added to the public group, public access turned on in the private group,
  the public group's workflow list emptied, or a pin changed to `@main` each make the next token
  `unavailable`, for the private group too; restoring each answers the token again.
- GitHub sees no write except the mint.

**`TestAppRelay_PoolOps`** runs the api's pool endpoint and the runner pool service as `main`
wires them, over one `rasputin.db` holding the apps, inventory, catalog record, runner pool,
job and audit tables. The bus is the embedded NATS server with the auth callout enforcing,
and the nodes connect with join tokens bound to them. The runner pool store is the catalog
store's recorder, so a coordinator is granted only after the catalog that carries its tile is
in effect. The reservation ledger is an in-memory stand-in, because the real one is
[geekdojo-brain#1229](https://github.com/geekdojo/geekdojo-brain/issues/1229)'s.

- An operator's `set_members` is refused, and an administrator's `set_members` and
  `set_limit` jobs succeed.
- The coordinator, calling from its own node, gets `ok` for capacity. Node M cannot publish
  on node N's subject: the broker refuses it. M naming N's app is answered `forbidden`, and
  so is an app not installed from the catalog.
- One start submits one `runner_pool.start` job, and its reply carries the job id. A second
  start for the same target answers `starting`.
- After the catalog moves to a new version, the coordinator's capacity is still `ok`, and its
  `github.token` mints a token through the fake GitHub. Once the app is upgraded to a compose
  with no pool block, capacity answers `forbidden`, and so does `github.token`. The
  reservation list still answers, because releasing what a coordinator holds needs no grant.
- The audit record holds the refused and started rows for the target app, and the start
  job's outcome row.

**`TestAppRelay_PoolKindsAudit_TC1228_18`** submits the pool job kinds through the real
runner and kind policy. An administrator's `runner_pool.start`, which only the system may
submit, is refused. An operator's `set_network` is refused, and an administrator's succeeds.
The audit record holds the refused, started and succeeded rows, each for the target app.

**`TestAppRelay_PoolMembershipAndLimit_TC1228_31`** sets one board of the pool's
architecture and a running limit of 1 through the owner jobs alone. The view that
`GET /api/apps/{id}/runner-pool` serves shows exactly that board and that limit, and the
coordinator's capacity call over the relay reports a limit of 1.

**`TestRelaySocket_Functional`** opens a real socket under the agent's `Manager`, with a
certificate from a test CA over the key the Manager generated. A real NATS server and a stub
api answer on the relay subject.

- A client that trusts only the `ca.pem` in the socket's mount directory, with server name
  `relay.rasputin.internal`, creates a secret and reads it back through the agent and the bus.
- The handshake fails for another server name, for a client that offers only TLS 1.2, and for
  a client that trusts the system roots instead of `ca.pem`.
- After a re-install with a new certificate, the next handshake presents the new certificate,
  with no restart.
- A new `Manager` that runs `Restore` serves the same app again.
- Each pool route reaches the api over the socket and the bus, with the app's id stamped on
  it. With nothing subscribed to the pool subject, as with an api from before the pool
  endpoint, a pool route answers 503 within the call bound.

The runner pool's reach entries are parsed once, in `proto/runnerreach.go`, and the agent's
firewall parser calls it. The agent's own runnernet functional tests,
`agent/internal/runnernet/functional_linux_test.go`, are unchanged, and they still run and
pass in CI on Linux.

**`TestRelayOverrideFunctional_MountStatusAndRemoval`** drives the real `ComposeBackend`. It
deploys a two-service compose, once with no secrets and once with a secret reference, each with
a relay directory that holds `ca.pem` and a listening socket.

- Every container mounts the directory read-only at `/run/rasputin/relay`, and `ls -l` inside
  each container shows `ca.pem` and `relay.sock`.
- `Status` reads the app running, and no service is outdated. This shows that
  `config --hash`, run with the override, equals the label `up` stamped.
- A `stop` and `start` keep the mount.
- Deploying again without the relay removes the mount and the override file, and `Status` is
  still not outdated.

## What they do not prove

- **Hardware, and the image's dockerd.** None of these tests proves that a non-root container
  user can reach the socket under the OS image's daemon, or that a real first-party app
  completes a round trip. That is the bench case,
  [geekdojo-brain#1082](https://github.com/geekdojo/geekdojo-brain/issues/1082).
- **The image's own provisioning of keys.** The api tests do the author's three writes
  themselves. That the OS image's `init.json` and store provisioner make the same store is
  rasputin-os's test, and the bench case for geekdojo-brain#1084.
- **arm64.** CI runs linux/amd64. No code here is specific to one architecture.
- **The socket inside a container on macOS.** Docker Desktop shares files with its VM, but not
  Unix sockets. On macOS the Compose test checks `ca.pem` and the read-only mount, logs that it
  skipped the `relay.sock` listing, and still checks everything else. CI and every node run
  dockerd on Linux, where the socket is checked.
- **The runner pool's reservation ledger and a real coordinator.** The pool tests use an
  in-memory ledger in place of geekdojo-brain#1229's, and a stub for the runner start. A real
  coordinator image calling a real GitHub is the bench case.
- **The agent and the api together.** The api test stands in for the agent with a NATS client
  bound to N. The socket test stands in for the api with a stub. Each side's half of the wire
  contract is in `proto/apprelay.go`.

## How to run them

Run these from the repo root. `-count=1` turns off Go's test cache, so each test really runs.
`-v` prints each test's `PASS`, `SKIP` or `FAIL` line; without it, a skipped test shows only
`ok`.

You need Go. The api test also needs the pinned OpenBao binary. To install it, follow step 1
of "Local secret store" in [AGENTS.md](../AGENTS.md), or run `scripts/install-openbao.sh`. The
Compose test needs `docker` on your `PATH`, with the Compose plugin and a running daemon. To
check, run `docker compose version` and `docker info`.

**The api tests**, with the binary installed at `$HOME/.cache/openbao/bao`:

```sh
RASPUTIN_SECRETSTORE_BIN="$HOME/.cache/openbao/bao" RASPUTIN_SECRETSTORE_FUNCTIONAL=required \
  go test -count=1 -v -run 'TestAppRelay_' ./api/internal/apprelay
```

Expect `--- PASS: TestAppRelay_ScopeRuleAgainstTheRealStore` with four passing subtests,
`--- PASS: TestAppRelay_KeysOnAPreviousReleaseStore`, a `--- PASS` line for each of the three
`TestAppRelay_Pool` tests, and exit status 0. The pool tests alone need no binary:

```sh
go test -count=1 -v -run 'TestAppRelay_Pool' ./api/internal/apprelay
```

What the store does with the `rasputin-author` and `rasputin-app-keys` policies on their own,
including the replay of the attack chain against the author, is
`TestAppKeys_AgainstTheRealStore` in `api/internal/secretstore/storepolicy`, run the same way
with `-run TestAppKeys_ ./api/internal/secretstore/storepolicy`.

**The socket test:**

```sh
go test -count=1 -v -run TestRelaySocket_Functional ./agent/internal/apprelay
```

Expect `--- PASS: TestRelaySocket_Functional` with four passing subtests. The test creates a
short-lived directory under `/tmp`, because a Unix socket path must fit in 104 bytes on macOS,
and removes it when it ends.

**The Compose test:**

```sh
RASPUTIN_APPSECRET_FUNCTIONAL=required \
  go test -count=1 -v -run TestRelayOverrideFunctional_ ./agent/internal/docker
```

Expect `--- PASS: TestRelayOverrideFunctional_MountStatusAndRemoval` with two passing subtests,
`plain` and `secret-bearing`. The test pulls `busybox:1.36.1` once. It starts containers in
compose projects named `rasp_<random id>` and deletes them, with their volumes, when it ends.
