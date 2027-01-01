#!/usr/bin/env bash
#
# test-mutation-plan-check.sh — tests for scripts/mutation-changed.sh (the
# gate's one "what changed" command) and scripts/mutation-plan-check.sh (the
# plan checked against every module's own derivation)
# (geekdojo/geekdojo-brain#1219, F-1219-43).
#
# Run:  ./scripts/test-mutation-plan-check.sh
#
# Each case runs real git in a scratch repository with two go.work-style
# modules (agent, proto) and a path outside them. The plan is made exactly as
# the workflow's plan step makes it. No network, no gremlins.

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
CHANGED="$here/mutation-changed.sh"
PLAN="$here/mutation-plan.sh"
CHECK="$here/mutation-plan-check.sh"

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

failures=0
pass() { echo "ok   - $1"; }
fail() {
	echo "FAIL - $1"
	failures=$((failures + 1))
}

g() { git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }

# A repository with a base branch and a change on top of it. The non-ASCII
# name is the case git C-quotes by default (core.quotePath), set explicitly
# here so the test does not depend on the machine's git config.
repo="$tmp/repo"
mkdir -p "$repo/agent/internal" "$repo/proto" "$repo/runnerpool"
cd "$repo"
g init -q -b main
g config core.quotePath true
printf 'module a\n' >agent/go.mod
printf 'module p\n' >proto/go.mod
printf 'package p\n' >proto/old.go
g add -A && g commit -q -m base
g branch base
g checkout -q -b change
for f in 'proto/café.go' proto/a.go proto/a_test.go proto/x.pb.go agent/internal/w.go runnerpool/y.go; do
	printf 'package x\n' >"$f"
done
g add -A && g commit -q -m change
MODULES="agent proto"

# The plan, made as the workflow's plan step makes it.
"$CHANGED" base | "$PLAN" "$MODULES" >"$tmp/plan.json"

# check NAME WANT-STATUS WANT-OUTPUT PLAN-FILE — runs the plan check.
check() {
	local name="$1" want="$2" text="$3" plan="$4" out status=0
	out="$("$CHECK" "$plan" base 2>&1)" || status=$?
	if [ "$status" -eq "$want" ] && printf '%s\n' "$out" | grep -qF -- "$text"; then
		pass "$name"
	else
		fail "$name: status $status (want $want): $out"
	fi
}

# ── The derivation ───────────────────────────────────────────────────────────
got="$("$CHANGED" base proto)"
if [ "$got" = "$(printf '%s\n' a.go 'café.go')" ]; then
	pass "module-dir derivation: module-relative, unquoted non-ASCII name, tests and .pb.go left out"
else
	fail "module-dir derivation: got [$got]"
fi
got="$("$CHANGED" base)"
if [ "$got" = "$(printf '%s\n' agent/internal/w.go proto/a.go 'proto/café.go' runnerpool/y.go)" ]; then
	pass "repo-root derivation: repo-relative, every changed non-test Go path"
else
	fail "repo-root derivation: got [$got]"
fi

# ── A non-ASCII Go filename gets a part ──────────────────────────────────────
if jq -e '.parts | map(select(.module == "proto" and .file == "café.go")) | length == 1' "$tmp/plan.json" >/dev/null &&
	[ "$(jq -c '.in_scope' "$tmp/plan.json")" = '["agent","proto"]' ] &&
	[ "$(jq '.parts | length' "$tmp/plan.json")" -eq 3 ]; then
	pass "a non-ASCII Go filename gets its own part"
else
	fail "non-ASCII part: $(cat "$tmp/plan.json")"
fi
check "the plan the workflow makes: the check passes" 0 "plan check ok: 2 module(s)" "$tmp/plan.json"

# ── A plan that diverges from a module's own derivation fails ────────────────
# The plan the gate made before this fix: git's quoted name dropped by the
# line filter, so proto's café.go had no part.
g diff --name-only --diff-filter=d --merge-base base -- '*.go' | "$PLAN" "$MODULES" >"$tmp/quoted.json"
check "a plan that dropped a quoted non-ASCII file: fails, naming the module" 1 \
	"::error::mutation-gate plan check: proto's changed non-test Go files derived from its dir are [a.go café.go], the plan has [a.go]" \
	"$tmp/quoted.json"

jq -c '.parts |= map(select(.module != "proto")) | .in_scope = ["agent"]' "$tmp/plan.json" >"$tmp/dropped.json"
check "a plan that dropped a whole changed module: fails, naming it" 1 \
	"proto's changed non-test Go files derived from its dir are [a.go café.go], the plan has []" "$tmp/dropped.json"

jq -c '.parts += [{"index":"004","module":"agent","file":"internal/ghost.go"}]' "$tmp/plan.json" >"$tmp/extra.json"
check "a plan with a file the module did not change: fails" 1 \
	"agent's changed non-test Go files derived from its dir are [internal/w.go], the plan has [internal/ghost.go internal/w.go]" \
	"$tmp/extra.json"

# ── Refusals: fail closed, never "nothing changed" ───────────────────────────
status=0
out="$("$CHECK" "$tmp/plan.json" no-such-ref 2>&1)" || status=$?
if [ "$status" -eq 1 ] && printf '%s\n' "$out" | grep -qF "could not derive agent's changed files" &&
	printf '%s\n' "$out" | grep -qF "::error::mutation-changed: git diff against no-such-ref failed"; then
	pass "a git failure: the derivation and the check fail, never an empty list"
else
	fail "bad ref: status $status: $out"
fi

g checkout -q -b newline change
printf 'package x\n' >"$repo/agent/bad"$'\n'"name.go"
g add -A && g commit -q -m newline
status=0
out="$("$CHANGED" base agent 2>&1)" || status=$?
if [ "$status" -eq 1 ] && printf '%s\n' "$out" | grep -qF "holds a control character and cannot be planned"; then
	pass "a path with a newline: refused, exit 1"
else
	fail "newline path: status $status: $out"
fi
check "a path with a newline: the check fails" 1 "could not derive agent's changed files" "$tmp/plan.json"
g checkout -q change

echo '{"modules":[],"in_scope":[],"parts":[]}' >"$tmp/none.json"
check "a plan naming no module: fails" 1 "the plan names no go.work module" "$tmp/none.json"

# ── Usage errors ─────────────────────────────────────────────────────────────
for c in check-args check-plan changed-args changed-dir; do
	status=0
	case "$c" in
	check-args) "$CHECK" "$tmp/plan.json" >/dev/null 2>&1 || status=$? ;;
	check-plan) echo '{}' >"$tmp/bad.json" && { "$CHECK" "$tmp/bad.json" base >/dev/null 2>&1 || status=$?; } ;;
	changed-args) "$CHANGED" >/dev/null 2>&1 || status=$? ;;
	changed-dir) "$CHANGED" base no-such-dir >/dev/null 2>&1 || status=$? ;;
	esac
	if [ "$status" -eq 2 ]; then pass "usage error ($c): exit 2"; else fail "usage ($c): got $status"; fi
done

if [ "$failures" -ne 0 ]; then
	echo "$failures mutation-plan-check test(s) failed"
	exit 1
fi
echo "all mutation-plan-check tests passed"
