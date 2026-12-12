# Testing the trust page's Chrome/Chromium command

The trust page (`/trust`) gives Linux users a command that makes Chrome and Chromium trust the
cluster's certificate. Those browsers don't trust a certificate from the system command
(`update-ca-certificates`) alone, so the command writes their `CACertificates` enterprise policy
into the managed-policy folders instead
([geekdojo-brain#219](https://github.com/geekdojo/geekdojo-brain/issues/219)).

The command is built in one place, `chromiumPolicyCommand` in
[`ui/lib/trust-commands.ts`](../ui/lib/trust-commands.ts). The page shows that string, and a
unit test (`ui/test/trust-page.test.tsx`, TC-219-09) checks the page shows it exactly. This
functional test runs the same string in a real Chromium.

## What it proves

The exact command the page shows makes **Debian's packaged Chromium** trust a certificate
authority it did not trust before:

1. **Before.** Headless Chromium, with a fresh profile, loads an HTTPS page signed by a test
   certificate authority. The page does not load, and the parsed net log has an event with
   `net_error` -202 (`ERR_CERT_AUTHORITY_INVALID`).
2. **Command.** The command runs byte for byte with `sh` as root, `sudo` included, and exits 0.
   `/etc/chromium/policies/managed/rasputin-mesh-ca.json` exists afterwards.
3. **After.** A fresh Chromium process loads the same page. The page loads, and no event in the
   net log carries a certificate `net_error` (-200 to -299).

The net log is parsed and only its `events` array is read. Its `constants` table names every
error Chromium knows, so a text search of the file would always find -202.

Before either load, a harness check proves the test's own servers work with no Chromium
involved: `curl --cacert <test CA> https://site.test/index.html` returns the page, and
`curl http://ca.test/mesh-ca.pem` returns the certificate. If either server hasn't answered
within 30 seconds, the test fails and names it. So a failed "after" load points at the command,
not at the harness.

## What it does not prove

- **The Google Chrome folder** (`/etc/opt/chrome/policies/managed`). The command writes the same
  file there, but Google publishes no arm64 Linux Chrome, and Chrome for Testing is not the
  branded build that reads that folder.
- **Chromium installed as a snap or Flatpak.** Those keep their own settings, and the page says
  the command doesn't reach them.
- **Fedora's Chromium package**, and other distributions' packages.
- **Real-world network conditions.** The servers are local to the container (`ca.test` and
  `site.test` both map to 127.0.0.1).

## How it works

`ui/test/functional/chromium-ca-policy.functional.ts` builds the command with
`chromiumPolicyCommand('http://ca.test/mesh-ca.pem')` and writes it to a file. It starts a
`--rm`, uniquely named `debian:stable-slim` container, pinned by digest in the test file, and
mounts the command and `ui/test/functional/chromium-ca-policy/inside.sh` read-only.

`inside.sh` installs Debian's `chromium` package and prints its version. The package is not
pinned on purpose: the point is the Chromium a Debian user installs today. It then makes a test
certificate authority and a `site.test` certificate (subjectAltName `DNS:site.test`), serves
the authority's certificate over HTTP on `ca.test:80` and a page holding a random token over
HTTPS on `site.test:443`, runs the harness check and the two loads, and leaves the DOM and net
log of each load for the test file to check.

## Run it

You need Docker running (Docker Desktop, or Rancher Desktop with the `dockerd (moby)` engine).
Check with `docker info`. Then, from the repository root:

```bash
cd ui
npm ci
npm run test:chromium-ca
```

- `npm ci` installs the UI's packages exactly as `ui/package-lock.json` lists them.
- `npm run test:chromium-ca` compiles the tests and runs only this one. It takes about half a
  minute once the image is cached, longer on the first run while it downloads the image and
  Chromium.

Without Docker the test skips with a message. Set `RASPUTIN_CHROMIUM_FUNCTIONAL=required` to make
that skip a failure, as CI does:

```bash
RASPUTIN_CHROMIUM_FUNCTIONAL=required npm run test:chromium-ca
```

It runs on every pull request as the last step of CI's `frontend (typecheck + build)` job, on
amd64. On an Apple silicon Mac it runs on arm64. The command has nothing specific to either
architecture, so one platform is enough.

## When it fails

The failure names the step and shows the end of the container's output:

| Step | Means |
|---|---|
| `pull` | Docker couldn't download the pinned image after three tries. |
| `install` | `apt-get` failed three times. Usually a Debian mirror outage. |
| `pki`, `servers`, `harness-check` | The test's own set-up failed. Not a product failure. |
| `before` | Chromium loaded the page before the command ran, so the test proves nothing. |
| `command` | The page's command exited non-zero. A product failure. |
| `policy-file` | The command ran but left no policy file. A product failure. |
| `after` | Chromium still refused the certificate after the command. A product failure. |

To update the image, resolve the tag again with
`docker buildx imagetools inspect debian:stable-slim` and put the index digest it prints in
`IMAGE` in the test file, with the date.
