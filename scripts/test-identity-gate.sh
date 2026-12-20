#!/usr/bin/env bash
#
# test-identity-gate.sh — tests for scripts/identity-gate.sh.
#
# Run:  ./scripts/test-identity-gate.sh
#
# Builds a throwaway git repository holding a two-module go.work workspace with
# no external imports (so go list runs offline), an identity/ directory, a ui/
# project and a fixture .github/workflows/ci.yml. Each case makes a --no-ff
# merge commit, the shape of a pull request's merge ref, and runs the real
# script against it. Needs git and go; no network. Cases are named by their
# geekdojo/geekdojo-brain#1193 test-case IDs.

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="${SCRIPT:-$here/identity-gate.sh}"

tmp="$(mktemp -d)"
tmp="$(cd "$tmp" && pwd -P)"
trap 'rm -rf -- "$tmp"' EXIT

# Hermetic git: no user or system config (signing, hooks, default branch).
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
# Hermetic go: the local toolchain, no proxy, no inherited flags or workspace.
export GOTOOLCHAIN=local GOPROXY=off GOFLAGS='' GONOSUMDB='' GOWORK=''
unset GITHUB_OUTPUT

failures=0
repo="$tmp/repo"
pr=""

pass() { printf 'ok   %s\n' "$1"; }
flunk() {
	printf 'FAIL %s: %s\n' "$1" "$2"
	failures=$((failures + 1))
}

g() { git -C "$repo" "$@"; }

# put PATH TEXT — write TEXT to PATH in the fixture, making its directory.
put() {
	mkdir -p "$(dirname "$repo/$1")"
	printf '%s\n' "$2" >"$repo/$1"
}

ci_yml() {
	# $1: extra backend: steps; $2: the export project for RASPUTIN_UI_DIR;
	# $3: for RASPUTIN_CONSOLE_UI_DIR; $4: the identity install line.
	cat <<EOF
name: ci
on:
  pull_request:
    branches: [main]
jobs:
  backend:
    name: backend (vet + test + build)
    runs-on: ubuntu-latest
    steps:
      - name: install the pinned identity service
        run: $4
      - name: a script that installs elsewhere
        run: ./scripts/plain.sh "\$RUNNER_TEMP/elsewhere"
$1
      - name: console pages
        env:
          RASPUTIN_CONSOLE_UI_DIR: \${{ github.workspace }}/$3/out
        run: go test ./x
      - name: systemd
        run: |
          sudo env \\
            RASPUTIN_IDENTITY_HOME="\$RUNNER_TEMP/identity" \\
            RASPUTIN_UI_DIR="\$GITHUB_WORKSPACE/$2/out" \\
            ./identitytest.test

  later:
    runs-on: ubuntu-latest
    steps:
      - run: ./scripts/later.sh "\$RUNNER_TEMP/identity"
EOF
}

# shellcheck disable=SC2016 # fixture text: the expansions are literal
INSTALL='./scripts/install-identity.sh "$RUNNER_TEMP/identity" "$RUNNER_TEMP/identity-download"'

# write_ci [EXTRA [UI [CONSOLE_UI [INSTALL]]]] — the fixture ci.yml.
write_ci() {
	mkdir -p "$repo/.github/workflows"
	ci_yml "${1:-}" "${2:-ui}" "${3:-${2:-ui}}" "${4:-$INSTALL}" >"$repo/.github/workflows/ci.yml"
}

# The base tree: the state of main a PR is merged into.
git init -q -b main "$repo"
put go.work 'go 1.21

use (
	./core
	./extra
)'
put go.work.sum 'example.com/pinned v1.0.0/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
put core/go.mod 'module example.com/core

go 1.21'
put core/harness/harness.go 'package harness

import _ "example.com/core/dep"'
put core/harness/harness_test.go 'package harness'
put core/dep/dep.go 'package dep

import _ "embed"

//go:embed assets/e.txt
var E string'
put core/dep/assets/e.txt 'embedded'
put core/dep/testdata/x 'testdata'
put core/dep/notes.txt 'notes'
put core/other/other.go 'package other'
put extra/go.mod 'module example.com/extra

go 1.21'
put extra/go.sum 'example.com/pinned v1.0.0/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
put extra/extra.go 'package extra'
put identity/x 'realm'
put ui/package.json '{}'
put ui/x 'ui'
put ui/styles/tokens.css ':root {}'
put ui/package-lock.json '{}'
put ui/identity-theme/x 'theme'
put web/package.json '{}'
put web/x 'web'
# shellcheck disable=SC2016 # fixture text: the expansions are literal
put scripts/install-identity.sh '#!/bin/sh
repo_root="$(cd "$(dirname "$0")/.." && pwd)"'
put scripts/identity-gate.sh '# the gate (a fixture copy)'
put scripts/test-identity-gate.sh '# the gate tests (a fixture copy)'
put scripts/plain.sh '# backend script, not installing into the identity home'
put scripts/later.sh '# installs into the identity home, in another job'
put README.md 'readme'
write_ci
g add -A
g commit -q -m base
g branch base

# on_base CMD... — run CMD in the fixture and commit the result onto base, so
# a case's fixture change is not itself part of the PR's diff.
on_base() {
	g checkout -q -f base
	"$@"
	g add -A
	g commit -q --allow-empty -m "base: $*"
}

# reset_base — base back to the first commit.
reset_base() {
	g checkout -q -f main
	g branch -f base main
}

# pr_merge CMD... — a PR branch off base with CMD's change, merged --no-ff into
# base as a detached merge commit (the shape of refs/pull/N/merge). Sets $pr.
pr_merge() {
	g checkout -q -f -B pr base
	"$@"
	g add -A
	g commit -q --allow-empty -m "pr: $*"
	pr="$(g rev-parse HEAD)"
	g checkout -q --detach base
	g merge -q --no-ff -m merge pr
}

# change PATH — append a line to PATH; a comment where the file must still parse.
change() {
	case "$1" in
	*go.mod | *go.work) printf '// changed\n' >>"$repo/$1" ;;
	*) printf 'changed\n' >>"$repo/$1" ;;
	esac
}

# gate [ARGS...] — run the script in the fixture with the default arguments
# (or ARGS); sets status, out, err, decision (the $GITHUB_OUTPUT contents).
gate() {
	local o="$tmp/github_output"
	: >"$o"
	status=0
	if [ "$#" -eq 0 ]; then set -- --pr-head "$pr" -- ./core/harness; fi
	out="$(cd "$repo" && GITHUB_OUTPUT="$o" "$SCRIPT" "$@" 2>"$tmp/err")" || status=$?
	err="$(cat "$tmp/err")"
	decision="$(cat "$o")"
}

# expect NAME DECISION [FIXED STRING stdout must contain]...
expect() {
	local name="$1" want="$2" s
	shift 2
	if [ "$status" != 0 ]; then
		flunk "$name" "exit $status, want 0; stdout: $out; stderr: $err"
		return
	fi
	if [ "$decision" != "decision=$want" ]; then
		flunk "$name" "GITHUB_OUTPUT '$decision', want exactly 'decision=$want'; stdout: $out"
		return
	fi
	for s in "::notice title=identity gate::$want" "$@"; do
		if ! grep -qF -- "$s" <<<"$out"; then
			flunk "$name" "stdout lacks '$s': $out"
			return
		fi
	done
	pass "$name"
}

# expect_warned NAME [FIXED STRING the ::warning:: line must contain]...
expect_warned() {
	local name="$1" s w
	shift
	w="$(grep -F '::warning title=identity gate::' <<<"$out" || true)"
	if [ -z "$w" ]; then
		flunk "$name" "no ::warning::; stdout: $out"
		return
	fi
	for s in "$@"; do
		if ! grep -qF -- "$s" <<<"$w"; then
			flunk "$name" "warning lacks '$s': $w"
			return
		fi
	done
	expect "$name" run
}

# path_case ID PATH DECISION TAG — a PR changing only PATH decides DECISION
# and tags PATH with TAG.
path_case() {
	pr_merge change "$2"
	gate
	expect "$1 $2 gives $3 ($4)" "$3" "  $2: $4"
}

# --- TC-1193-07: a docs-only change skips --------------------------------------

pr_merge change README.md
gate
expect "TC-1193-07 a README.md-only change gives skip" skip \
	"  README.md: not in the set" \
	"identity gate: base=$(g rev-parse HEAD^1) head=$(g rev-parse HEAD)" \
	"roots: ./core/harness" \
	"set: 2 package directories" \
	"rig scripts: scripts/install-identity.sh" \
	"UI project: ui"

# --- TC-1193-08: the package rule ----------------------------------------------

path_case TC-1193-08 core/dep/dep.go run "package core/dep"
path_case TC-1193-08 core/other/other.go skip "not in the set"

# --- TC-1193-09: the testdata and embed rules ----------------------------------

path_case TC-1193-09 core/dep/testdata/x run testdata
path_case TC-1193-09 core/dep/assets/e.txt run embed

# --- TC-1193-10: the module rule -----------------------------------------------

path_case TC-1193-10 go.work run module
pr_merge sh -c "printf 'example.com/other v1.0.0/go.mod h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n' >>'$repo/go.work.sum'"
gate
expect "TC-1193-10 go.work.sum gives run (module)" run "  go.work.sum: module"
path_case TC-1193-10 extra/go.mod run module
pr_merge sh -c "printf 'example.com/other v1.0.0/go.mod h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n' >>'$repo/extra/go.sum'"
gate
expect "TC-1193-10 extra/go.sum gives run (module)" run "  extra/go.sum: module"

# --- TC-1193-11: the named rule ------------------------------------------------

path_case TC-1193-11 .github/workflows/ci.yml run named
path_case TC-1193-11 scripts/identity-gate.sh run named
path_case TC-1193-11 identity/x run named
path_case TC-1193-11 scripts/test-identity-gate.sh skip "not in the set"

# --- TC-1193-12: derived rig scripts and the script rule -----------------------

add_foo() {
	# shellcheck disable=SC2016 # fixture text: the expansions are literal
	write_ci '      - name: install foo
        run: ./scripts/install-foo.sh "$RUNNER_TEMP/identity"'
	# shellcheck disable=SC2016 # fixture text: the expansions are literal
	put scripts/install-foo.sh '#!/bin/sh
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
. "$repo_root/scripts/lib/a.sh"'
	# shellcheck disable=SC2016 # fixture text: the expansions are literal
	put scripts/lib/a.sh '"$repo_root/scripts/b.sh" x'
	put scripts/b.sh '# helper of a helper'
}
on_base add_foo
path_case TC-1193-12 scripts/install-foo.sh run script
if grep -qF "rig scripts: " <<<"$out" && grep -F "rig scripts: " <<<"$out" | grep -qF scripts/install-foo.sh; then
	pass "TC-1193-12 the printed rig list names scripts/install-foo.sh"
else
	flunk "TC-1193-12 the printed rig list names scripts/install-foo.sh" "stdout: $out"
fi
path_case TC-1193-12 scripts/lib/a.sh run script
path_case TC-1193-12 scripts/b.sh run script
path_case TC-1193-12 scripts/later.sh skip "not in the set"
path_case TC-1193-12 scripts/plain.sh skip "not in the set"
reset_base

# --- TC-1193-13: deletions and renames -----------------------------------------

pr_merge git -C "$repo" rm -q core/dep/notes.txt
gate
expect "TC-1193-13 deleting core/dep/notes.txt gives run" run "  core/dep/notes.txt: package core/dep"
pr_merge git -C "$repo" mv core/dep/notes.txt core/other/notes.txt
gate
expect "TC-1193-13 moving core/dep/notes.txt into other gives run" run \
	"  core/dep/notes.txt: package core/dep" "  core/other/notes.txt: not in the set"

# --- TC-1193-14: merge-ref checks ----------------------------------------------

pr_merge change README.md
g checkout -q -f pr
gate
expect_warned "TC-1193-14 HEAD with no second parent gives run" "no second parent"
pr_merge change README.md
gate --pr-head "$(g rev-parse base)" -- ./core/harness
expect_warned "TC-1193-14 HEAD^2 other than --pr-head gives run" "head mismatch"
pr_merge true
gate
expect_warned "TC-1193-14 a merge commit whose tree equals HEAD^1 gives run" "empty diff"

# --- TC-1193-15: a go list failure ---------------------------------------------

on_base put core/harness/harness.go 'package harness

import _ "example.com/core/missing"'
pr_merge change README.md
gate
expect_warned "TC-1193-15 a failing go list gives run" "go list"
reset_base

# --- TC-1193-16: an empty or rootless set --------------------------------------

real_go="$(command -v go)"
mkdir -p "$tmp/bin-empty" "$tmp/bin-rootless"
printf '#!/bin/sh\nexit 0\n' >"$tmp/bin-empty/go"
# Drops the root package's own directory from the -deps listing only.
cat >"$tmp/bin-rootless/go" <<EOF
#!/bin/sh
case " \$* " in
*" -deps "*) "$real_go" "\$@" | grep -v '/core/harness\$' ;;
*) exec "$real_go" "\$@" ;;
esac
EOF
chmod +x "$tmp/bin-empty/go" "$tmp/bin-rootless/go"

pr_merge change README.md
PATH="$tmp/bin-empty:$PATH" gate
expect_warned "TC-1193-16 a go that prints nothing gives run" "the dependency set is empty"
PATH="$tmp/bin-rootless:$PATH" gate
expect_warned "TC-1193-16 a set without the root's Dir gives run" "the set lacks the root package directory core/harness"

# --- TC-1193-18: usage errors --------------------------------------------------

expect_usage() {
	if [ "$status" = 2 ] && grep -qF usage <<<"$err" && ! grep -qF decision= <<<"$decision"; then
		pass "$1"
	else
		flunk "$1" "exit $status, want 2; stderr '$err'; GITHUB_OUTPUT '$decision'"
	fi
}
gate -- ./core/harness
expect_usage "TC-1193-18 no --pr-head exits 2 with no decision"
gate --pr-head "$pr" --
expect_usage "TC-1193-18 no package exits 2 with no decision"
gate --event push --pr-head "$pr" -- ./core/harness
expect_usage "TC-1193-18 an unknown option exits 2 with no decision"

# --- TC-1193-20: the UI export is derived --------------------------------------

path_case TC-1193-20 ui/x run ui-export
path_case TC-1193-20 ui/styles/tokens.css run ui-export
path_case TC-1193-20 ui/package-lock.json run ui-export
path_case TC-1193-20 ui/identity-theme/x run ui-export
on_base write_ci "" web
path_case TC-1193-20 web/x run ui-export
if grep -qF "UI project: web" <<<"$out"; then
	pass "TC-1193-20 the second fixture derives UI project web"
else
	flunk "TC-1193-20 the second fixture derives UI project web" "stdout: $out"
fi
path_case TC-1193-20 ui/x skip "not in the set"
reset_base

# --- TC-1193-21: rig-root and UI-export positive controls ----------------------

# shellcheck disable=SC2016 # fixture text: the expansions are literal
on_base write_ci "" ui ui './scripts/install-identity.sh "$RUNNER_TEMP/somewhere-else"'
pr_merge change README.md
gate
expect_warned "TC-1193-21 a backend: job with no identity install line gives run" "no rig-script root"
reset_base

on_base write_ci "" nope
pr_merge change README.md
gate
expect_warned "TC-1193-21 an export naming a missing directory gives run" "unresolved UI export" "nope/package.json"
reset_base

on_base sh -c "rm '$repo/web/package.json' && printf 'x\n' >'$repo/web/y'"
on_base write_ci "" web
pr_merge change README.md
gate
expect_warned "TC-1193-21 an export directory with no package.json gives run" "unresolved UI export" "web/package.json"
reset_base

on_base write_ci "" ui web
pr_merge change README.md
gate
expect_warned "TC-1193-21 export lines naming different projects give run" "unresolved UI export" "different projects"
reset_base

if [ "$failures" -ne 0 ]; then
	echo "$failures identity-gate test(s) failed"
	exit 1
fi
echo "all identity-gate tests passed"
