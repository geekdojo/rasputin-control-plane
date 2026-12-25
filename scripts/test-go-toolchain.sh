#!/usr/bin/env bash
#
# test-go-toolchain.sh — tests for scripts/go-toolchain.sh: the pin it prints,
# and each second pin --verify must refuse. Offline; needs only go.
#
# Run:  ./scripts/test-go-toolchain.sh

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
failures=0

# fixture writes a tree in which every pin agrees, so each case below differs
# from a passing tree in one way.
fixture() {
	rm -rf "$tmp/r"
	mkdir -p "$tmp/r/.github/workflows" "$tmp/r/scripts"
	printf 'go 1.26.0\n\ntoolchain go1.26.99\n' >"$tmp/r/go.work"
	printf 'ARG GO_VERSION=1.26.99\n' >"$tmp/r/scripts/identity-on-mac.Dockerfile"
	# shellcheck disable=SC2016 # literal script text
	printf 'export GOTOOLCHAIN="${GOTOOLCHAIN:-$pin}"\n' >"$tmp/r/scripts/a.sh"
	printf '      - uses: actions/setup-go@v7\n        with:\n          go-version-file: go.work\n' \
		>"$tmp/r/.github/workflows/a.yml"
}

# check NAME WANT_STATUS WANT_OUTPUT [ARG]
check() {
	local name="$1" want="$2" text="$3" status=0 out
	shift 3
	out="$(GO_TOOLCHAIN_ROOT="$tmp/r" "$here/go-toolchain.sh" "$@" 2>&1)" || status=$?
	if [ "$status" != "$want" ] || ! grep -qF -- "$text" <<<"$out"; then
		printf 'FAIL %s: exit %s, want %s with %q\n%s\n' "$name" "$status" "$want" "$text" "$out"
		failures=$((failures + 1))
	else
		printf 'ok   %s\n' "$name"
	fi
}

fixture
check "prints go.work's toolchain" 0 "go1.26.99"
check "a tree with one pin passes" 0 "1 setup-go step(s)" --verify
check "an unknown argument is refused" 2 "unknown argument" --nope

printf 'go 1.26.0\n' >"$tmp/r/go.work"
check "go.work with no toolchain line is refused" 1 "no 'toolchain goX.Y.Z' line"

fixture
printf 'ARG GO_VERSION=1.26.98\n' >"$tmp/r/scripts/identity-on-mac.Dockerfile"
check "a Dockerfile on another version is refused" 1 "installs Go '1.26.98'" --verify

fixture
printf 'env:\n  GOTOOLCHAIN: go1.26.98\n' >>"$tmp/r/.github/workflows/a.yml"
check "a workflow that sets GOTOOLCHAIN is refused" 1 "pins its own Go version" --verify

fixture
printf '      - uses: actions/setup-go@v7\n        with:\n          go-version: "1.26"\n' >"$tmp/r/.github/workflows/b.yml"
check "a setup-go step with its own version is refused" 1 "b.yml pins its own Go version" --verify

fixture
printf '      - uses: actions/setup-go@v7\n' >"$tmp/r/.github/workflows/b.yml"
check "a setup-go step with no version is refused" 1 "1 setup-go step(s) but 0" --verify

fixture
rm "$tmp/r/.github/workflows/a.yml"
printf 'name: x\n' >"$tmp/r/.github/workflows/b.yml"
check "a tree with no setup-go step is refused" 1 "read nothing" --verify

fixture
# shellcheck disable=SC2016 # literal script text
printf 'export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.26.98}"\n' >"$tmp/r/scripts/b.sh"
check "a script with a literal version is refused" 1 "scripts/b.sh" --verify

if [ "$failures" -gt 0 ]; then
	printf '\ngo-toolchain: %d check(s) failed\n' "$failures"
	exit 1
fi
printf '\ngo-toolchain: all checks passed\n'
