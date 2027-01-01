#!/usr/bin/env bash
#
# test-mutation-scope-selfcheck.sh — tests for scripts/mutation-scope-selfcheck.sh
# (the mutation gate's scoping self-check) and scripts/mutation-survivors-section.sh
# (its survivors section) (geekdojo/geekdojo-brain#1219).
#
# Run:  ./scripts/test-mutation-scope-selfcheck.sh
#
# The reports are synthetic, in the shape the gate writes: one
# "- **<module>** — <result>" line per go.work module. No network, no gremlins.

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
CHECK="${CHECK:-$here/mutation-scope-selfcheck.sh}"
SECTION="${SECTION:-$here/mutation-survivors-section.sh}"

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

failures=0
pass() { echo "ok   - $1"; }
fail() {
	echo "FAIL - $1"
	failures=$((failures + 1))
}

MODULES="agent api proto"
bt='`' # a literal backtick, for the report's code spans
MUT_AGENT='- **agent** — mutated: efficacy 95.60% · coverage 94.79% · killed 87 / lived 4 / not-covered 5'
MUT_API="- **api** — mutated: changed lines have no mutable sites (0 mutants) · changed: ${bt}internal/x.go${bt}"
NOT_AGENT="- **agent** — NOT MUTATED: gremlins reported an error: failed to gather coverage · changed: ${bt}internal/y.go${bt}"
NOT_PROTO="- **proto** — NOT MUTATED: gremlins ended without its results summary · changed: ${bt}z.go${bt}"
NONE_API='- **api** — no changed non-test Go code'
NONE_PROTO='- **proto** — no changed non-test Go code'

# selfcheck NAME WANT-STATUS IN-SCOPE REPORT-LINE... — writes a report of the
# given lines, runs the check against MODULES and IN-SCOPE, and asserts the
# exit status and the report/annotation text for that outcome.
selfcheck() {
	local name="$1" want="$2" scope="$3"
	shift 3
	local report="$tmp/report.md" out status=0
	{
		echo "## Mutation gate (advisory)"
		printf '%s\n' "$@"
	} >"$report"
	out="$("$CHECK" "$report" "$MODULES" "$scope" 2>&1)" || status=$?
	if [ "$status" -ne "$want" ]; then
		fail "$name: exited $status, want $want: $out"
		return
	fi
	if [ "$want" -eq 0 ]; then
		if grep -q 'bug in the gate' "$report" || printf '%s\n' "$out" | grep -q '::error::'; then
			fail "$name: passed but wrote self-check failure text"
			return
		fi
	else
		if ! grep -q '^### ⚠️ Scoping self-check FAILED' "$report" ||
			! grep -q 'This is a bug in the gate, not in the PR.' "$report"; then
			fail "$name: failed but the report has no self-check section:"$'\n'"$(cat "$report")"
			return
		fi
		if [ "$(printf '%s\n' "$out" | grep -c '^::error::mutation-gate scoping self-check failed')" -ne 1 ]; then
			fail "$name: want exactly one self-check ::error:: line, got:"$'\n'"$out"
			return
		fi
	fi
	LAST_REPORT="$report" LAST_OUT="$out"
	pass "$name"
}

# ── Consistent reports pass ──────────────────────────────────────────────────
selfcheck "all in-scope modules mutated: ok" 0 "agent api" \
	"$MUT_AGENT" "$MUT_API" "$NONE_PROTO"

# The #1219 case: one module NOT MUTATED, the rest consistent. The job fails
# through the not-mutated path only, so the self-check must stay silent.
selfcheck "one in-scope module NOT MUTATED, the rest consistent: ok, no self-check text" 0 "agent api" \
	"$NOT_AGENT" "$MUT_API" "$NONE_PROTO"
if printf '%s\n' "$LAST_OUT" | grep -qxF 'scoping self-check ok — mutated: [api], not mutated: [agent]'; then
	pass "the ok line names the NOT MUTATED module separately"
else
	fail "ok line: $LAST_OUT"
fi

selfcheck "nothing in scope: ok" 0 "" "$NONE_API" "$NONE_PROTO" '- **agent** — no changed non-test Go code'

# ── Inconsistent reports fail ────────────────────────────────────────────────
selfcheck "an in-scope module missing from the report: fails" 1 "agent api" \
	"$MUT_AGENT" "$NONE_PROTO"

selfcheck "an in-scope module named but given no result: fails" 1 "agent api" \
	"$MUT_AGENT" "$NONE_API" "$NONE_PROTO"

selfcheck "an extra module not in go.work: fails" 1 "agent api" \
	"$MUT_AGENT" "$MUT_API" "$NONE_PROTO" '- **ghost** — mutated: efficacy 100.00% · coverage 100.00% · killed 1 / lived 0 / not-covered 0'

selfcheck "an out-of-scope module reported mutated: fails" 1 "agent" \
	"$MUT_AGENT" "$MUT_API" "$NONE_PROTO"

selfcheck "a module listed both mutated and NOT MUTATED: fails" 1 "agent api" \
	"$MUT_AGENT" "$NOT_AGENT" "$MUT_API" "$NONE_PROTO"
if grep -qF -- "- modules reported as both: ${bt}agent${bt}" "$LAST_REPORT"; then
	pass "the both-lists failure names the module"
else
	fail "both-lists failure does not name agent:"$'\n'"$(cat "$LAST_REPORT")"
fi

selfcheck "an out-of-scope module labelled NOT MUTATED: fails" 1 "agent api" \
	"$MUT_AGENT" "$MUT_API" "$NOT_PROTO"
if grep -qF -- "- modules reported as NOT MUTATED: ${bt}proto${bt}" "$LAST_REPORT"; then
	pass "the out-of-scope failure lists the NOT MUTATED module"
else
	fail "out-of-scope failure does not list proto:"$'\n'"$(cat "$LAST_REPORT")"
fi

selfcheck "a go.work module not named at all: fails" 1 "agent api" \
	"$MUT_AGENT" "$MUT_API"

selfcheck "a go.work module named twice: fails" 1 "agent api" \
	"$MUT_AGENT" "$MUT_API" "$NONE_PROTO" "$NONE_PROTO"

# Usage errors.
for args in "none" "two"; do
	status=0
	if [ "$args" = none ]; then
		"$CHECK" >/dev/null 2>&1 || status=$?
	else
		"$CHECK" "$tmp/report.md" "$MODULES" >/dev/null 2>&1 || status=$?
	fi
	if [ "$status" -eq 2 ]; then pass "self-check usage error ($args args): exit 2"; else fail "self-check usage ($args): got $status"; fi
done
status=0
"$CHECK" "$tmp/no-such-report.md" "$MODULES" "agent" >/dev/null 2>&1 || status=$?
if [ "$status" -eq 2 ]; then pass "self-check on a missing report: exit 2"; else fail "missing report: got $status"; fi

# ── Survivors section ────────────────────────────────────────────────────────
ALLCLEAR='✅ No surviving mutants the tests should catch in the changed code.'
LIVED='LIVED CONDITIONALS_BOUNDARY at agent/internal/x.go:12:5'

section() { printf '%s' "$3" | "$SECTION" "$1" "$2"; }

if [ "$(section 5 "" "")" = "$ALLCLEAR" ]; then
	pass "all mutated, mutants run, no survivors: all-clear line"
else
	fail "all-clear missing: $(section 5 "" "")"
fi
out="$(section 5 "agent"$'\n' "")"
if [ -z "$out" ]; then
	pass "a module NOT MUTATED with others clean: no all-clear line"
else
	fail "NOT MUTATED module still printed: $out"
fi
out="$(section 0 "" "")"
if [ -z "$out" ]; then pass "no mutants run: no all-clear line"; else fail "0 mutants printed: $out"; fi
out="$(section 5 "agent" "$LIVED"$'\n')"
if printf '%s\n' "$out" | grep -qxF "$LIVED" && printf '%s\n' "$out" | grep -q '^Surviving mutants' &&
	! printf '%s\n' "$out" | grep -qF "$ALLCLEAR"; then
	pass "survivors are listed, with or without a NOT MUTATED module"
else
	fail "survivors section: $out"
fi
status=0
"$SECTION" x "" </dev/null >/dev/null 2>&1 || status=$?
if [ "$status" -eq 2 ]; then pass "survivors section: non-numeric count is a usage error"; else fail "section usage: got $status"; fi

if [ "$failures" -ne 0 ]; then
	echo "$failures mutation-scope-selfcheck test(s) failed"
	exit 1
fi
echo "all mutation-scope-selfcheck tests passed"
