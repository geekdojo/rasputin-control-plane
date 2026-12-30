#!/usr/bin/env bash
#
# bump-pins.sh RUNNER_VERSION GH_VERSION — move the runner image's pins.
#
# Rewrites four things in runnerpool/images/runner/Dockerfile and nothing else:
#
#   1. UBUNTU_SNAPSHOT, to now (so the base upgrade and every apt package come
#      from today's archive);
#   2. RUNNER_VERSION and RUNNER_SHA256_X64 / RUNNER_SHA256_ARM64, from the
#      runner release body's <!-- BEGIN SHA linux-x64 --> and
#      <!-- BEGIN SHA linux-arm64 --> markers;
#   3. RUNNER_LICENSE_SHA256, the sha256 of the runner's LICENSE at that tag;
#   4. GH_VERSION and GH_SHA256_AMD64 / GH_SHA256_ARM64, from the release's
#      gh_<v>_checksums.txt.
#
# Every value is found before anything is written. A missing marker or
# checksum line exits non-zero with the Dockerfile unchanged. The DOTNET_*
# pins are not touched: when a runner bump moves the bundled .NET runtime,
# collect-notices.sh fails the build and says which version to pin.
#
# Then: a PR, a fresh review and green CI (which builds, tests and scans the
# bumped images), and Bryce's runner-pool-v* tag. runnerpool/README.md has the
# whole procedure.
#
# Inputs (tests set them; the defaults fetch from GitHub):
#   NOW                  ISO 8601; default: date -u
#   RUNNER_RELEASE_BODY  a file with the runner release body
#   GH_CHECKSUMS         a file with gh_<v>_checksums.txt
#   RUNNER_LICENSE       a file with the runner's LICENSE at the tag
#   DOCKERFILE           default: runnerpool/images/runner/Dockerfile
#
# Tests: runnerpool/test/test-bump-pins.sh.
set -euo pipefail

if [ "$#" -ne 2 ]; then
	echo "::error::usage: bump-pins.sh RUNNER_VERSION GH_VERSION (for example 2.340.0 2.109.0)." >&2
	exit 2
fi
runner="$1"
ghv="$2"
for v in "$runner" "$ghv"; do
	if ! [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
		echo "::error::'$v' is not a version (X.Y.Z)." >&2
		exit 2
	fi
done
here="$(cd "$(dirname "$0")" && pwd)"
DOCKERFILE="${DOCKERFILE:-$here/../images/runner/Dockerfile}"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

die() {
	echo "::error::$1 The Dockerfile is unchanged." >&2
	exit 1
}

fetch() { curl --fail --silent --show-error --location --proto '=https' --output "$2" "$1"; }

body="${RUNNER_RELEASE_BODY:-$work/body.md}"
[ -n "${RUNNER_RELEASE_BODY:-}" ] ||
	gh api "repos/actions/runner/releases/tags/v$runner" --jq .body >"$body" ||
	die "could not read the release notes of runner v$runner."
sums="${GH_CHECKSUMS:-$work/gh_checksums.txt}"
[ -n "${GH_CHECKSUMS:-}" ] ||
	fetch "https://github.com/cli/cli/releases/download/v$ghv/gh_${ghv}_checksums.txt" "$sums" ||
	die "could not fetch gh_${ghv}_checksums.txt."
license="${RUNNER_LICENSE:-$work/LICENSE}"
[ -n "${RUNNER_LICENSE:-}" ] ||
	fetch "https://raw.githubusercontent.com/actions/runner/v$runner/LICENSE" "$license" ||
	die "could not fetch the runner LICENSE at v$runner."

marker() {
	sed -n -E "s/.*<!-- BEGIN SHA linux-$1 -->([0-9a-f]{64})<!-- END SHA linux-$1 -->.*/\1/p" "$body" | head -n 1
}
checksum() {
	awk -v f="gh_${ghv}_linux_$1.tar.gz" '$2 == f && $1 ~ /^[0-9a-f]{64}$/ { print $1; exit }' "$sums"
}

r_x64="$(marker x64)"
[ -n "$r_x64" ] || die "the runner v$runner release notes have no <!-- BEGIN SHA linux-x64 --> marker."
r_arm64="$(marker arm64)"
[ -n "$r_arm64" ] || die "the runner v$runner release notes have no <!-- BEGIN SHA linux-arm64 --> marker."
g_amd64="$(checksum amd64)"
[ -n "$g_amd64" ] || die "gh_${ghv}_checksums.txt has no line for gh_${ghv}_linux_amd64.tar.gz."
g_arm64="$(checksum arm64)"
[ -n "$g_arm64" ] || die "gh_${ghv}_checksums.txt has no line for gh_${ghv}_linux_arm64.tar.gz."
[ -s "$license" ] || die "the runner LICENSE is empty."
lic="$(sha256sum "$license" 2>/dev/null || shasum -a 256 "$license")"
lic="${lic%% *}"
now="${NOW:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
snapshot="$(python3 -c 'import datetime as d,sys; print(d.datetime.fromisoformat(sys.argv[1].replace("Z","+00:00")).strftime("%Y%m%dT%H%M%SZ"))' "$now")" ||
	die "NOW '$now' is not an ISO 8601 time."

out="$work/Dockerfile"
UBUNTU_SNAPSHOT="$snapshot" RUNNER_VERSION="$runner" RUNNER_SHA256_X64="$r_x64" \
RUNNER_SHA256_ARM64="$r_arm64" RUNNER_LICENSE_SHA256="$lic" GH_VERSION="$ghv" \
GH_SHA256_AMD64="$g_amd64" GH_SHA256_ARM64="$g_arm64" \
	python3 - "$DOCKERFILE" "$out" <<'PY' || die "the Dockerfile does not carry every pin line this script rewrites."
import os, re, sys
src, dst = sys.argv[1:]
text = open(src, encoding="utf-8").read()
for k in ("UBUNTU_SNAPSHOT", "RUNNER_VERSION", "RUNNER_SHA256_X64", "RUNNER_SHA256_ARM64",
          "RUNNER_LICENSE_SHA256", "GH_VERSION", "GH_SHA256_AMD64", "GH_SHA256_ARM64"):
    text, n = re.subn(rf"^ARG {k}=.*$", lambda _: f"ARG {k}={os.environ[k]}", text, flags=re.M)
    if n != 1:
        print(f"::error::expected one 'ARG {k}=' line, found {n}", file=sys.stderr)
        sys.exit(1)
open(dst, "w", encoding="utf-8").write(text)
PY
cat "$out" >"$DOCKERFILE"
echo "bumped: runner $runner, gh $ghv, snapshot $snapshot"
