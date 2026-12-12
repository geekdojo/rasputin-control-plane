#!/bin/sh
# Runs inside the debian:stable-slim container that
# ../chromium-ca-policy.functional.ts starts (TC-219-14,
# geekdojo/geekdojo-brain#219). It does the mechanics and leaves the evidence
# in $OUT; the test file parses that evidence and makes the assertions.
#
#   $1   the trust page's Chrome/Chromium command, as a file (read-only)
#   $OUT a writable directory for the evidence
#   $TOKEN the string the HTTPS page holds
#
# A mechanical step that fails prints "FAILED STEP <name>" and exits non-zero,
# so the test can name it. The loads themselves never fail this script: their
# DOM and net log go to $OUT, and the test decides.
set -u

cmd_file="$1"
: "${OUT:?}" "${TOKEN:?}"

# Everything here runs as root, and Chromium creates its net log readable by
# its owner only. On native Linux Docker the host test, which runs as another
# user, then can't read it, so every exit path (fail() included) opens $OUT to
# all readers. Docker Desktop on a Mac maps ownership and hides this.
trap 'chmod -R a+rX "$OUT"' EXIT

fail() {
  echo "FAILED STEP $1${2:+: $2}"
  exit 1
}

step() {
  echo "STEP $1"
}

step install
# Three tries, so a single mirror hiccup does not read as a product failure.
# The chromium package is deliberately unpinned: the point is the Chromium a
# Debian user installs today.
installed=no
for attempt in 1 2 3; do
  if apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    chromium sudo curl openssl python3 ca-certificates >/dev/null; then
    installed=yes
    break
  fi
  echo "package install failed (attempt $attempt of 3)"
  [ "$attempt" -lt 3 ] && sleep 10
done
[ "$installed" = yes ] || fail install "apt-get failed 3 times"
chromium --version | tee "$OUT/chromium-version" || fail install "chromium --version"

step pki
pki="$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=Rasputin test CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$pki/ca.key" -out "$pki/ca.pem" 2>/dev/null || fail pki "the test CA"
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=site.test' \
  -keyout "$pki/leaf.key" -out "$pki/leaf.csr" 2>/dev/null || fail pki "the leaf request"
cat >"$pki/leaf.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:site.test
EOF
openssl x509 -req -in "$pki/leaf.csr" -CA "$pki/ca.pem" -CAkey "$pki/ca.key" -CAcreateserial -days 2 \
  -extfile "$pki/leaf.ext" -out "$pki/leaf.pem" 2>/dev/null || fail pki "signing the leaf"
openssl x509 -in "$pki/leaf.pem" -noout -ext subjectAltName

step servers
mkdir -p /srv/ca /srv/site
cp "$pki/ca.pem" /srv/ca/mesh-ca.pem
printf '<!doctype html><html><body><p id="token">%s</p></body></html>\n' "$TOKEN" >/srv/site/index.html
(cd /srv/ca && exec python3 -m http.server 80 --bind 127.0.0.1 >"$OUT/ca-server.log" 2>&1) &
(cd /srv/site && exec openssl s_server -quiet -WWW -accept 443 -cert "$pki/leaf.pem" -key "$pki/leaf.key" \
  >"$OUT/site-server.log" 2>&1) &

# Harness check: both servers answer, with no Chromium involved, before any
# load can be blamed on the product command. Waited on as a fact, with a hard
# deadline that names the server that never answered.
step harness-check
deadline=$(($(date +%s) + 30))
ca_ok=no
site_ok=no
while [ "$(date +%s)" -lt "$deadline" ]; do
  [ "$ca_ok" = yes ] || { curl -fsS -o /dev/null http://ca.test/mesh-ca.pem 2>/dev/null && ca_ok=yes; }
  [ "$site_ok" = yes ] || {
    curl -fsS --max-time 5 --cacert "$pki/ca.pem" https://site.test/index.html 2>/dev/null | grep -qF "$TOKEN" && site_ok=yes
  }
  [ "$ca_ok" = yes ] && [ "$site_ok" = yes ] && break
  sleep 0.5
done
[ "$ca_ok" = yes ] || fail harness-check "http://ca.test/mesh-ca.pem never answered within 30 s"
[ "$site_ok" = yes ] || fail harness-check "https://site.test/index.html never returned the token within 30 s"
echo "harness check passed: ca.test serves the CA, site.test serves the token under the test CA"

# One headless load with a fresh profile, so every load is a fresh process that
# reads the policies at start-up. --disable-background-networking keeps
# Chromium's own requests out of the net log; the timeout bounds one call.
load() {
  profile="$(mktemp -d)"
  timeout 120 chromium --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --no-first-run \
    --disable-background-networking --disable-component-update \
    --user-data-dir="$profile" --log-net-log="$OUT/$1.netlog.json" \
    --dump-dom https://site.test/index.html >"$OUT/$1.dom" 2>"$OUT/$1.stderr"
  echo "$?" >"$OUT/$1.exit"
  rm -rf "$profile"
}

step before
load before

# The command exactly as the page shows it, byte for byte, sudo included, run
# with sh as root from an empty directory.
step command
work="$(mktemp -d)"
(cd "$work" && sh "$cmd_file")
rc=$?
echo "$rc" >"$OUT/command.exit"
[ "$rc" -eq 0 ] || fail command "exit $rc"

step policy-file
[ -f /etc/chromium/policies/managed/rasputin-mesh-ca.json ] || fail policy-file \
  "/etc/chromium/policies/managed/rasputin-mesh-ca.json is missing"

step after
load after
echo "DONE"
