#!/usr/bin/env bash
#
# install-radius.sh — install the pinned RADIUS server image and build the
# pinned eapol_test for network sign-in's CI cases (docs/testing-radius.md,
# geekdojo/geekdojo-brain#1041).
#
# Usage: scripts/install-radius.sh <identity-home> [<download-dir>]
#
# It reads the FreeRADIUS image from the freeradius entry of
# api/internal/mesh/mesh-images.json, the one pin the product runs and the OS
# bakes (geekdojo/geekdojo-brain#1042), with jq, and WPASupplicantRelease and
# WPASupplicantSHA256 from api/internal/identitytest/pin.go, never repeating
# them here. It pulls the
# image by digest, so docker verifies its content; radclient ships in that
# image. It fetches the wpa_supplicant tarball, checks it against the pinned
# sha256, builds eapol_test with OpenSSL and RADIUS over TLS into
# <identity-home>/eapol_test/eapol_test, and prints its version. The hash in
# pin.go comes from a signature-verified download (see the comment there);
# this script checks bytes against it and does not verify signatures itself.
#
# With <download-dir>, the tarball is kept there, and one already there is
# used instead of downloading it again; CI restores that directory from the
# Actions cache. A kept file gets the same sha256 check as a fresh download.
#
# The build needs a C compiler, make and the OpenSSL headers; a missing one
# fails with the toolchain's own message.
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || [ -z "$1" ]; then
  echo "usage: $0 <identity-home> [<download-dir>]" >&2
  exit 2
fi
dest="$1"
keep="${2:-}"

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
pin="$repo_root/api/internal/identitytest/pin.go"
images="$repo_root/api/internal/mesh/mesh-images.json"

# shellcheck source=SCRIPTDIR/lib/release-lib.sh
. "$repo_root/scripts/lib/release-lib.sh"   # pin_const, fetch_pinned

need() {
  local v
  v="$(pin_const "$pin" "$1")"
  if [ -z "$v" ]; then
    echo "install-radius: cannot read $1 from $pin" >&2
    exit 1
  fi
  printf '%s' "$v"
}

fr_image="$(jq -r '.images.freeradius.ref // empty' "$images" 2>/dev/null || true)"
if [ -z "$fr_image" ]; then
  echo "install-radius: cannot read the freeradius image from $images" >&2
  exit 1
fi
wpa_release="$(need WPASupplicantRelease)"
wpa_sha256="$(need WPASupplicantSHA256)"

wpa_version="${wpa_release##*:}"             # 2.12.2
wpa_file="wpa_supplicant-${wpa_version}.tar.gz"
wpa_url="https://w1.fi/releases/${wpa_file}"

if ! docker pull "$fr_image"; then
  echo "install-radius: docker pull $fr_image failed, so the RADIUS server image is not installed." >&2
  exit 1
fi

if [ -n "$keep" ]; then
  mkdir -p "$keep"
  work="$keep"
else
  work="$(mktemp -d)"
fi
build="$(mktemp -d)"
trap 'rm -rf "$build"; if [ -z "$keep" ]; then rm -rf "$work"; fi' EXIT

fetch_pinned "$work" "$wpa_file" "$wpa_url" "$wpa_sha256" install-radius || exit 1

tar -xzf "$work/$wpa_file" -C "$build"
src="$build/wpa_supplicant-${wpa_version}/wpa_supplicant"
cat >"$src/.config" <<'EOF'
CONFIG_EAPOL_TEST=y
CONFIG_IEEE8021X_EAPOL=y
CONFIG_EAP_TLS=y
CONFIG_EAP_TTLS=y
CONFIG_TLS=openssl
CONFIG_TLSV12=y
CONFIG_RADIUS_TLS=y
CONFIG_L2_PACKET=none
EOF
# eapol_test builds with -Werror (wpa_supplicant/Makefile:190). On a current
# glibc, strchr on a const string returns a const pointer, and 2.12.2's
# source assigns it to a plain one (ieee802_11_common.c:1407, :3209), so
# that one warning stays a warning: it is printed, and fails nothing.
echo 'CFLAGS += -Wno-error=discarded-qualifiers' >>"$src/.config"
echo "install-radius: building eapol_test from $wpa_file"
make -C "$src" -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)" eapol_test >/dev/null

mkdir -p "$dest/eapol_test"
install -m 0755 "$src/eapol_test" "$dest/eapol_test/eapol_test"
"$dest/eapol_test/eapol_test" -v
