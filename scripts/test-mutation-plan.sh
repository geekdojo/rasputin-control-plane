#!/usr/bin/env bash
#
# test-mutation-plan.sh — tests for scripts/mutation-plan.sh, the mutation
# gate's split into one part per changed non-test Go file
# (geekdojo/geekdojo-brain#1219).
#
# Run:  ./scripts/test-mutation-plan.sh
#
# The changed-path list for the PR 765 case is `git diff --name-only
# --diff-filter=d --merge-base bbea666b 4f56327e -- '*.go'`, lifted verbatim
# (scripts/testdata/mutation-gate/4f56327e-changed-go.txt). The other cases are
# synthetic. No network, no git, no gremlins.

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
PLAN="${PLAN:-$here/mutation-plan.sh}"
fx="$here/testdata/mutation-gate"

failures=0
pass() { echo "ok   - $1"; }
fail() {
	echo "FAIL - $1"
	failures=$((failures + 1))
}

MODULES="agent api artifactsig backupxfer logkit netlinkwatch proto secret tileschema"

# plan NAME WANT-JSON MODULES < paths — runs the plan and compares its JSON
# output, normalised by jq, to WANT-JSON.
plan() {
	local name="$1" want="$2" mods="$3" out status=0
	out="$("$PLAN" "$mods" 2>&1)" || status=$?
	if [ "$status" -ne 0 ]; then
		fail "$name: exited $status: $out"
		return
	fi
	if [ "$(printf '%s' "$out" | jq -S -c .)" = "$(printf '%s' "$want" | jq -S -c .)" ]; then
		pass "$name"
	else
		fail "$name:"$'\n'"  got  $out"$'\n'"  want $want"
	fi
}

# ── PR 765: one part per changed non-test file, tests and other paths out ────
plan "PR 765 at 4f56327e: 15 parts, tests excluded, module-relative files" '{
  "modules":["agent","api","artifactsig","backupxfer","logkit","netlinkwatch","proto","secret","tileschema"],
  "in_scope":["agent","api","proto"],
  "parts":[
    {"index":"001","module":"agent","file":"cmd/rasputin-agent/main.go"},
    {"index":"002","module":"agent","file":"cmd/rasputin-agent/runnerworker_wiring.go"},
    {"index":"003","module":"agent","file":"internal/docker/worker.go"},
    {"index":"004","module":"agent","file":"internal/runnerworker/generation.go"},
    {"index":"005","module":"agent","file":"internal/runnerworker/handler.go"},
    {"index":"006","module":"agent","file":"internal/runnerworker/list.go"},
    {"index":"007","module":"agent","file":"internal/runnerworker/observe.go"},
    {"index":"008","module":"agent","file":"internal/runnerworker/remove.go"},
    {"index":"009","module":"agent","file":"internal/runnerworker/service.go"},
    {"index":"010","module":"agent","file":"internal/runnerworker/start.go"},
    {"index":"011","module":"api","file":"internal/runnerstart/github.go"},
    {"index":"012","module":"api","file":"internal/runnerstart/service.go"},
    {"index":"013","module":"api","file":"internal/runnerstart/teardown.go"},
    {"index":"014","module":"proto","file":"agentverbs.go"},
    {"index":"015","module":"proto","file":"runnerworker.go"}
  ]}' "$MODULES" <"$fx/4f56327e-changed-go.txt"

# ── The filters ───────────────────────────────────────────────────────────────
plan "tests, generated code, non-Go and non-go.work paths: nothing in scope" \
		"{\"modules\":[\"agent\",\"api\",\"proto\"],\"in_scope\":[],\"parts\":[]}" "agent api proto" \
	< <(printf '%s\n' api/x_test.go api/y.pb.go api/z_gen.go api/README.md ui/app/page.tsx runnerpool/main.go)

plan "an empty diff: nothing in scope (gremlins' empty-diff trap never reached)" \
	'{"modules":["agent","api"],"in_scope":[],"parts":[]}' "agent api" </dev/null

# A module whose name is a prefix of another dir is not matched by that dir.
plan "a dir that only shares a module's name prefix is not in that module" \
		'{"modules":["api"],"in_scope":["api"],"parts":[{"index":"001","module":"api","file":"y.go"}]}' "api" \
	< <(printf '%s\n' apiextra/x.go api/y.go)

# A nested module claims its own files (longest prefix wins).
plan "a module nested in another claims its own files" \
		'{"modules":["agent","agent/inner"],"in_scope":["agent","agent/inner"],"parts":[{"index":"001","module":"agent","file":"y.go"},{"index":"002","module":"agent/inner","file":"x.go"}]}' \
		"agent agent/inner" \
	< <(printf '%s\n' agent/inner/x.go agent/y.go)

# A path listed twice becomes one part, not two.
plan "a path listed twice is one part" \
		'{"modules":["api"],"in_scope":["api"],"parts":[{"index":"001","module":"api","file":"y.go"}]}' "api" \
	< <(printf '%s\n' api/y.go api/y.go)

# ── Refusals ──────────────────────────────────────────────────────────────────
status=0
out="$(for i in $(seq 1 257); do echo "api/f$i.go"; done | "$PLAN" "api" 2>&1)" || status=$?
if [ "$status" -eq 1 ] && printf '%s\n' "$out" | grep -q '^::error::mutation-plan: 257 changed files'; then
	pass "more parts than one matrix can run (257): refused, exit 1, named"
else
	fail "257 parts: status $status: $out"
fi
status=0
out="$(for i in $(seq 1 256); do echo "api/f$i.go"; done | "$PLAN" "api" 2>&1)" || status=$?
if [ "$status" -eq 0 ] && [ "$(printf '%s' "$out" | jq '.parts | length')" -eq 256 ] &&
	[ "$(printf '%s' "$out" | jq -r '.parts[255].index')" = 256 ]; then
	pass "256 parts, the matrix maximum: planned, last index 256"
else
	fail "256 parts: status $status"
fi
for args in none blank; do
	status=0
	if [ "$args" = none ]; then "$PLAN" </dev/null >/dev/null 2>&1 || status=$?; else "$PLAN" "  " </dev/null >/dev/null 2>&1 || status=$?; fi
	if [ "$status" -eq 2 ]; then pass "usage error ($args modules): exit 2"; else fail "usage ($args): got $status"; fi
done

if [ "$failures" -ne 0 ]; then
	echo "$failures mutation-plan test(s) failed"
	exit 1
fi
echo "all mutation-plan tests passed"
