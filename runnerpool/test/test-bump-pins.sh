#!/usr/bin/env bash
#
# test-bump-pins.sh — TC-1222-39: bump-pins.sh rewrites exactly the four pins
# in the runner Dockerfile from fixture release notes, checksums and LICENSE,
# and changes nothing on a missing marker or checksum. No network.
#
# Run: runnerpool/test/test-bump-pins.sh
set -uo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "$0")/lib.sh"
BUMP="$rp/scripts/bump-pins.sh"
X64="$(printf 'a%.0s' {1..64})"
ARM="$(printf 'b%.0s' {1..64})"
GA="$(printf 'c%.0s' {1..64})"
GR="$(printf 'd%.0s' {1..64})"

# The fixture release body has the real notes' shape (v2.339.1's, one line per
# tarball, the sha between BEGIN and END markers).
cat >"$tmp/body.md" <<BODY
## Changes
- actions-runner-linux-x64-2.340.0.tar.gz <!-- BEGIN SHA linux-x64 -->$X64<!-- END SHA linux-x64 -->
- actions-runner-linux-arm64-2.340.0.tar.gz <!-- BEGIN SHA linux-arm64 -->$ARM<!-- END SHA linux-arm64 -->
- actions-runner-osx-x64-2.340.0.tar.gz <!-- BEGIN SHA osx-x64 -->$GR<!-- END SHA osx-x64 -->
BODY
printf '%s  gh_2.109.0_linux_amd64.tar.gz\n%s  gh_2.109.0_linux_arm64.tar.gz\n%s  gh_2.109.0_macOS_arm64.zip\n' "$GA" "$GR" "$X64" >"$tmp/sums.txt"
printf 'MIT License\nfixture\n' >"$tmp/LICENSE"
lic="$(sha256sum "$tmp/LICENSE" 2>/dev/null || shasum -a 256 "$tmp/LICENSE")"
lic="${lic%% *}"

export RUNNER_RELEASE_BODY="$tmp/body.md" GH_CHECKSUMS="$tmp/sums.txt" RUNNER_LICENSE="$tmp/LICENSE" NOW=2027-01-05T08:09:10Z

fresh_df() {
	cp "$rp/images/runner/Dockerfile" "$tmp/Dockerfile"
	export DOCKERFILE="$tmp/Dockerfile"
}

fresh_df
rc=0
"$BUMP" 2.340.0 2.109.0 >/dev/null 2>&1 || rc=$?
changed="$(diff "$rp/images/runner/Dockerfile" "$tmp/Dockerfile" | grep '^>' | sort)"
want="$(sort <<WANT
> ARG GH_SHA256_AMD64=$GA
> ARG GH_SHA256_ARM64=$GR
> ARG GH_VERSION=2.109.0
> ARG RUNNER_LICENSE_SHA256=$lic
> ARG RUNNER_SHA256_ARM64=$ARM
> ARG RUNNER_SHA256_X64=$X64
> ARG RUNNER_VERSION=2.340.0
> ARG UBUNTU_SNAPSHOT=20270105T080910Z
WANT
)"
[ "$rc" = 0 ] && [ "$changed" = "$want" ] &&
	[ "$(diff "$rp/images/runner/Dockerfile" "$tmp/Dockerfile" | grep -c '^<')" = 8 ] &&
	pass "rewrites exactly the snapshot, runner version and shas, LICENSE sha and gh version and shas" ||
	fail "bump: rc $rc, changed lines:"$'\n'"$changed"

# negative NAME — run with the current fixtures; the Dockerfile must be unchanged.
negative() {
	fresh_df
	rc=0
	"$BUMP" 2.340.0 2.109.0 >/dev/null 2>&1 || rc=$?
	[ "$rc" != 0 ] && cmp -s "$rp/images/runner/Dockerfile" "$tmp/Dockerfile" &&
		pass "$1: non-zero exit, Dockerfile unchanged" || fail "$1: rc $rc or the Dockerfile changed"
}
grep -v 'linux-arm64' "$tmp/body.md" >"$tmp/body-noarm.md"
RUNNER_RELEASE_BODY="$tmp/body-noarm.md" negative "missing linux-arm64 marker"
grep -v 'linux_amd64' "$tmp/sums.txt" >"$tmp/sums-noamd.txt"
GH_CHECKSUMS="$tmp/sums-noamd.txt" negative "missing gh amd64 checksum line"
fresh_df
rc=0
"$BUMP" '2.340.0;id' 2.109.0 >/dev/null 2>&1 || rc=$?
[ "$rc" = 2 ] && cmp -s "$rp/images/runner/Dockerfile" "$tmp/Dockerfile" && pass "a non-version argument is refused" ||
	fail "non-version argument: rc $rc"

finish
