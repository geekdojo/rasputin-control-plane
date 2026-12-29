# Testing RADIUS against the real RADIUS server

`api/internal/identitytest` runs a RADIUS rig for RADIUS's CI cases
([geekdojo-brain#1041](https://github.com/geekdojo/geekdojo-brain/issues/1041)). The rig has three
parts:

- **FreeRADIUS 3.2.11**, from the `freeradius` entry of `api/internal/mesh/mesh-images.json`, the
  one pin the product runs and the OS image bakes (`FreeRADIUSImage` in the rig reads it). The image
  is pinned by digest. The stock server runs in its stock state, on a docker network of its own.
- **`radclient`**, from that same image. It runs in a sibling container on the rig's network, or
  inside the server's own container, from 127.0.0.1.
- **`eapol_test`**, built from wpa_supplicant 2.12.2, which is pinned by hash and was
  signature-checked when it was pinned. It runs on the host, against the server's ports published
  on 127.0.0.1.

`radiusd` runs as `radiusd -f -l stdout`, so `docker logs` holds its log. The rig is ready when
the log holds "Ready to process requests".

## What it proves

- **The pinned server and both tools run together.** `TestRadius_Rig` sends a request from
  127.0.0.1 with the stock secret, which is the one client the stock server knows, and gets an
  Access-Reject. It also checks that `eapol_test -v` reports the pinned release.
- **Each probe reaches the real server.** This is the delivery control, `ProveDelivery`. One
  `radclient` probe goes from a sibling container and gets no reply, and one `eapol_test` probe goes
  from the host and times out. The server must then log "Ignoring request to … from unknown
  client" for both sources:
  - for the sibling, an address in the rig network's subnet;
  - for the host, the network's gateway, which is the address docker's port proxy uses.

  So a "no reply" verdict is the server refusing, not a broken test path.
- **Each pending CI-R case fails today for its written reason.** CI-R1 to CI-R12 are the cases
  in `projects/rasputin/design/identity/radius.md` §14. Every one is written today, so none is
  pending; CI-R10, the last, came with Identity 9.5
  ([geekdojo-brain#1046](https://github.com/geekdojo/geekdojo-brain/issues/1046)). `TestRadius_CIR`
  would run a case not yet written as a pending case, which passes only when it fails with its
  recorded reason:
  - `ErrNoReply`;
  - `ErrRadSecFailed`, when the RadSec connection to the published 2083 is closed or refused
    before the server sends any TLS record.

  A pending case that passes fails the job with "remove the mark", and so does one that fails for
  any other reason. The item that owns a case rewrites it and removes the mark when its code
  lands. The owner is named in the case table, `radius_cases_test.go`.

- **CI-R2 and CI-R9 run against the product's own server** (Identity 9.1,
  [geekdojo-brain#1042](https://github.com/geekdojo/geekdojo-brain/issues/1042)), not the stock one.
  `RadiusRig.Rendered` (`radius_rendered.go`) runs the real `radius.Converger` on real docker: it
  renders the product's configuration, runs the `rasputin-radius` container, and publishes 1812 and
  1813 on the runner's LAN IPv4. One device is registered, the runner's own LAN address, with a
  synthetic secret. One lock serialises the two cases, because CI-R9 recreates and disables the
  server.
  - **CI-R2:** a Status-Server from `docker run --network host` is answered. An Access-Request with
    Message-Authenticator is decided (since Identity 9.2, an unknown user's Access-Reject) and leaves `FreeRADIUS-Total-Auth-Malformed-Requests`
    unchanged. One sent without it (`Message-Authenticator !* ANY`; the attribute is absent from
    the bytes `radclient -x -x -x` prints) gets no reply and raises that counter by one. A container
    on the server's bridge, at an address no device holds, gets no reply, raises
    `FreeRADIUS-Total-Access-Requests`, and the server logs the unknown-client line naming it. The
    counters come from the server's statistics listener on its own loopback.
  - **CI-R9:** a Status-Server from source port 41812 is answered. Turning password Wi-Fi on
    recreates the container (a new ID and label, `Loaded virtual server inner-tunnel` in its log),
    and the probe is answered again; a converge with no change keeps the ID. `docker inspect` shows
    the container as built: a non-root user, a read-only root, every capability dropped,
    no-new-privileges, the memory and PID limits, ports bound on the LAN IP only, one read-only
    bind mount, `/opt/sbin/radiusd` without `-X`, and one `rasputin.generation` label. The case
    logs the container's `memory.peak` and `pids.peak` and fails if either reaches its limit.
    With the generation deleted, `docker restart` leaves it stopped with an error naming the
    path, and a converge brings it back. Disable leaves no container and no 1812/udp listener on
    the LAN IP.

  Since Identity 9.2 ([geekdojo-brain#1043](https://github.com/geekdojo/geekdojo-brain/issues/1043))
  the rendered server asks the api for every decision, through `rlm_rest` to the api's node
  listener under the control plane's own `radius` key (`mods/rest`; the api's routes are
  `/radius/v1/password`, `/certificate` and `/accounting`). Three devices are registered: the
  runner's address is gear and an access point with the Standard profile, `10.255.18.6` is an
  access point only, and `10.255.18.3` is gear with a Custom profile.
- **CI-R1, CI-R3 to CI-R8 and CI-R11 run on the bridge rig** (`radius_bridge_test.go`, cases in
  `radius_decider_cases_test.go`), one subtest per TC-1043 case. The rendered server reaches the
  production bridge handlers (`api.NewRadiusBridgeServer`) on a real TLS 1.3 listener through
  `host-gateway`, behind a relay the rig can close (the api down). Behind them are a real
  `inventory.Store` holding the self node's radius key, and the real `radius.Decider` over the
  rendered server's own store and the package's Keycloak, with the baseline realm and the
  product's user profile, reached through a second relay the rig can close (the identity service
  down). The decider's clock is the rig's, stepped past each wait, so CI-R8's 100 failures run in
  seconds. They cover PAP's Standard and Custom accepts and its one identical reject, EAP-TLS with
  device certificates from the rendered server's network-access CA, EAP-TTLS with password Wi-Fi
  off and on, silence with the api or the identity service down or with a foreign-CA listener
  leaf, accounting, the growing waits and the clear after 100 failures, the node listener's key
  checks, and a leak census of the bridge's bodies, the api's log, the server's log and the
  SQLite files. It is proven
  on amd64, which is the CI runner. arm64 is not run, and there is no architecture-specific code.
  The remote-LAN-host path is not CI's: a host on the runner reaches its own LAN address.

- **Every call the server makes to the api names the device** (`TestRadius_DeviceIDSent`,
  `radius_deviceid_test.go`). FreeRADIUS 3.2.11 can lose `%{client:shortname}` when it is nested in
  another expansion: it reads the unused end of an uncleared buffer, and a stray backslash there
  empties the value, so the api refuses the request and the sign-in goes unanswered. The test
  preloads a small library (`testdata/stale-buffer.c`, built with the host's `cc`) that puts the
  backslash there every time. It then makes a certificate sign-in, a password sign-in, a password
  Wi-Fi sign-in and an accounting request against the product's rendered configuration. A control
  runs the same configuration with the device nested again, and must lose it on all four. The
  api behind this server is a stand-in that records each request.

## How to run it

It is an **enforced gate**. The required `backend (vet + test + build)` CI job runs
`scripts/install-radius.sh` after `scripts/install-identity.sh`, into the same
`RASPUTIN_IDENTITY_HOME`. Its test step sets `RASPUTIN_IDENTITY_FUNCTIONAL=required`, so a missing
docker, image or `eapol_test` fails the job, naming what is missing. With the switch unset, the
tests skip and give the same reason.

On Linux with docker, a C compiler, make and the OpenSSL headers:

```sh
scripts/install-radius.sh "$HOME/.cache/rasputin-identity"
RASPUTIN_IDENTITY_HOME="$HOME/.cache/rasputin-identity" RASPUTIN_IDENTITY_FUNCTIONAL=required \
  go test -v -run 'TestRadius_' ./api/internal/identitytest/
```

`install-radius.sh` reads the image with `jq` from `mesh-images.json`, and exits 1 with an
`install-radius:` line when it cannot read a pin or the pull fails. Its own test is `scripts/test-install-radius.sh`.

Teardown disables the rendered server, removes the `rasputin-radius` network, and removes every
container and network labelled with the run's `rasputin-identitytest-radius` label, and proves that
none is left. A failed proof prints
`identitytest: teardown proof failed` and fails the package.

## Bumping a pin

Change the release and its hash in `pin.go` together. For wpa_supplicant, take the hash only from
a tarball whose `.asc` verified under the release key, and record that in `pin.go`'s comment.
For FreeRADIUS, change the `freeradius` entry of `mesh-images.json`: the index digest of the tag
from Docker Hub and the per-architecture digests beside it.
