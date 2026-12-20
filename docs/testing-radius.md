# Testing network sign-in against the real RADIUS server

`api/internal/identitytest` runs a RADIUS rig for network sign-in's CI cases
([geekdojo-brain#1041](https://github.com/geekdojo/geekdojo-brain/issues/1041)). The rig has three
parts:

- **FreeRADIUS 3.2.10**, from the image `FreeRADIUSImage` in `api/internal/identitytest/pin.go`.
  The image is pinned by digest and runs in its stock state, on a docker network of its own.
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
- **CI-R1 to CI-R12 each fail today for their written reason.** These are the cases in
  `projects/rasputin/design/identity/radius.md` §14. `TestRadius_CIR` runs each as a pending
  case. A pending case passes only when it fails with its recorded reason:
  - `ErrNoReply`;
  - `ErrEapolTimedOut`;
  - `ErrRadSecFailed`, when the RadSec connection to the published 2083 is closed or refused
    before the server sends any TLS record;
  - `errNoRadiusPurpose`.

  A pending case that passes fails the job with "remove the mark", and so does one that fails for
  any other reason. The item that owns a case rewrites it and removes the mark when its code
  lands. The owner is named in the case table, `radius_cases_test.go`.

It does not prove any RADIUS behaviour of the product. That starts with Identity 9.1
([geekdojo-brain#1042](https://github.com/geekdojo/geekdojo-brain/issues/1042)). It is proven on
amd64, which is the CI runner. arm64 is not run, and there is no architecture-specific code.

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

`install-radius.sh` exits 1 with an `install-radius:` line when it cannot read a pin or the pull
fails. Its own test is `scripts/test-install-radius.sh`.

Teardown removes every container and network labelled with the run's
`rasputin-identitytest-radius` label, and proves that none is left. A failed proof prints
`identitytest: teardown proof failed` and fails the package.

## Bumping a pin

Change the release and its hash in `pin.go` together. For wpa_supplicant, take the hash only from
a tarball whose `.asc` verified under the release key, and record that in `pin.go`'s comment.
For FreeRADIUS, take the index digest of the tag from Docker Hub.
