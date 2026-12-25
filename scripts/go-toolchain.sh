#!/usr/bin/env bash
#
# go-toolchain.sh — print the one Go toolchain this repo builds with, as
# "go1.26.12", read from go.work's toolchain line.
#
# WHY THIS EXISTS. The version used to be written out in nine workflows, three
# scripts and a Dockerfile, and they drifted: the scripts said go1.26.4, the
# workflows said go1.26.6, and the release shipped go1.26.12, because
# actions/setup-go sets GOTOOLCHAIN=local and so overrode the workflows' own
# value. Now go.work holds the version and everything else reads it: the
# workflows through setup-go's go-version-file, the scripts through this one.
#
# A Go patch release is a bump of go.work's toolchain line, plus the version
# and the two hashes in scripts/identity-on-mac.Dockerfile, which cannot read
# go.work. --verify fails until both agree.
#
# Usage:
#   scripts/go-toolchain.sh            # print the pinned toolchain
#   scripts/go-toolchain.sh --verify   # CI: nothing else pins its own version
#
# A caller assigns the output to a variable first, so that a failure here stops
# it under `set -e`; inside `export X="$(...)"` the failure would be lost.

set -euo pipefail
cd "${GO_TOOLCHAIN_ROOT:-$(dirname "$0")/..}"

# `go work edit` is the toolchain's own parser, as in workspace-modules.sh, and
# -print writes the file back in its one canonical form. Not -json: Go 1.26
# leaves the toolchain out of it (1.27 does not). GOTOOLCHAIN=local: reading the
# pin must not first download the toolchain it names.
work="$(GOTOOLCHAIN=local go work edit -print go.work)"
pin="$(sed -n -E 's/^toolchain (go[0-9]+\.[0-9]+\.[0-9]+)( .*)?$/\1/p' <<<"$work")"
if [ -z "$pin" ]; then
	echo "::error::go.work has no 'toolchain goX.Y.Z' line, so there is no Go version to build with." >&2
	exit 1
fi

case "${1:-}" in
	"") printf '%s\n' "$pin"; exit 0 ;;
	--verify) ;;
	*) echo "::error::unknown argument '$1'; expected --verify or nothing." >&2; exit 2 ;;
esac

fail=0
problem() {
	echo "::error::$1" >&2
	fail=1
}

dockerfile=scripts/identity-on-mac.Dockerfile
got="$(sed -n -E 's/^ARG GO_VERSION=(.+)$/\1/p' "$dockerfile")"
[ "go$got" = "$pin" ] ||
	problem "$dockerfile installs Go '$got', but go.work pins $pin. Change GO_VERSION and both GO_SHA256 values together."

# A workflow that names its own version, or sets GOTOOLCHAIN, is a second pin.
setups=0
for wf in .github/workflows/*.yml; do
	if hits="$(grep -nE '^[[:space:]]*(go-version|GOTOOLCHAIN):' "$wf")"; then
		problem "$wf pins its own Go version; use 'go-version-file: go.work': $hits"
	fi
	uses="$(grep -cE '^[[:space:]]*(- )?uses: actions/setup-go@' "$wf" || true)"
	files="$(grep -cE '^[[:space:]]*go-version-file: go\.work$' "$wf" || true)"
	[ "$uses" = "$files" ] ||
		problem "$wf has $uses setup-go step(s) but $files 'go-version-file: go.work' line(s)."
	setups=$((setups + uses))
done
[ "$setups" -gt 0 ] || problem "found no setup-go step in .github/workflows, so this check read nothing."

# So is a script that writes one out.
if hits="$(grep -nE 'GOTOOLCHAIN[^#]*go1\.[0-9]' scripts/*.sh | grep -vE '^scripts/(test-)?go-toolchain\.sh:')"; then
	problem "a script pins its own Go version; read scripts/go-toolchain.sh: $hits"
fi

[ "$fail" = 0 ] || exit 1
echo "go.work pins $pin; $setups setup-go step(s) and $dockerfile agree"
