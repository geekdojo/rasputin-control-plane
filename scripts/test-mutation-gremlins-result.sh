#!/usr/bin/env bash
#
# test-mutation-gremlins-result.sh — tests for scripts/mutation-gremlins-result.sh,
# the mutation gate's "did gremlins actually mutate this module?" check
# (geekdojo/geekdojo-brain#1219).
#
# Run:  ./scripts/test-mutation-gremlins-result.sh
#
# The real-run fixtures in scripts/testdata/mutation-gate/ are gremlins' own
# output, lifted verbatim from the mutation-gate job logs:
#   c001d148-agent-coverage-failed.txt  run 53083241618, PR 761 at c001d148:
#                                       coverage gather failed, the gate went green
#   e8fa1ce1-agent-zero-mutants.txt     run 52899648073 at e8fa1ce1: changed
#                                       lines with no mutable site (0 mutants)
#   c0c25752-{agent,api,proto}.txt      run 53099535149 at c0c25752: normal runs
# The other cases are synthetic edits of those. No network, no gremlins.

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
CHECK="${CHECK:-$here/mutation-gremlins-result.sh}"
fx="$here/testdata/mutation-gate"

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

failures=0
pass() { echo "ok   - $1"; }
fail() {
	echo "FAIL - $1"
	failures=$((failures + 1))
}

# check NAME RC INPUT-FILE WANT... — runs the check on INPUT-FILE with exit
# status RC; every WANT is a full KEY=VALUE line its output must contain.
check() {
	local name="$1" rc="$2" input="$3"
	shift 3
	local output status=0 want
	output="$("$CHECK" "$rc" <"$input" 2>&1)" || status=$?
	if [ "$status" -ne 0 ]; then
		fail "$name: exited $status: $output"
		return
	fi
	for want in "$@"; do
		if ! printf '%s\n' "$output" | grep -qxF -- "$want"; then
			fail "$name: no line '$want' in:"$'\n'"$output"
			return
		fi
	done
	pass "$name"
}

# ── Proof 1: the c001d148 false pass ─────────────────────────────────────────
# gremlins exits 1 on this path (cmd/gremlins/main.go); the output alone must
# also be enough, so replay it at 0 too.
for rc in 1 0; do
	check "c001d148 agent, coverage gather failed (exit $rc): not mutated" "$rc" \
		"$fx/c001d148-agent-coverage-failed.txt" \
		result=not-mutated \
		"reason=gremlins reported an error: failed to gather coverage: impossible to executeCoverage coverage: exit status 1"
done

# ── Proof 2: a genuine zero-mutant run still passes ──────────────────────────
check "e8fa1ce1 agent, no mutable site: mutated with 0 mutants" 0 \
	"$fx/e8fa1ce1-agent-zero-mutants.txt" \
	result=mutated killed=0 lived=0 notcov=0 eff=0.00% mcov=0.00%

# ── Proof 3: normal runs still pass, with the counts the job printed ─────────
check "c0c25752 agent: mutated, counts unchanged" 0 "$fx/c0c25752-agent.txt" \
	result=mutated killed=87 lived=4 notcov=5
check "c0c25752 api: mutated, counts unchanged" 0 "$fx/c0c25752-api.txt" \
	result=mutated killed=132 lived=11 notcov=16 eff=92.31% mcov=89.94%
check "c0c25752 proto: mutated, counts unchanged" 0 "$fx/c0c25752-proto.txt" \
	result=mutated killed=11 lived=3 notcov=1 eff=78.57% mcov=93.33%
# Survivors stay advisory: LIVED lines never make a run "not mutated".
if grep -q '^ *LIVED' "$fx/c0c25752-api.txt"; then
	pass "the api fixture carries LIVED mutants (so the case above proves survivors stay advisory)"
else
	fail "the api fixture has no LIVED mutant"
fi

# ── Synthetic edits ──────────────────────────────────────────────────────────
# A test's own `level=ERROR` log line is not gremlins' ERROR prefix.
{
	echo 'time=2027-01-01T00:00:00Z level=ERROR msg="synthetic test log line"'
	cat "$fx/c0c25752-proto.txt"
} >"$tmp/test-error-log.txt"
check "a test's level=ERROR log line does not mark a run not mutated" 0 "$tmp/test-error-log.txt" \
	result=mutated killed=11

# Cut off before the summary (killed runner, timeout): no counts, not a 0.
sed '/^Mutation testing completed/,$d' "$fx/c0c25752-proto.txt" >"$tmp/truncated.txt"
check "output cut off before the summary: not mutated" 0 "$tmp/truncated.txt" \
	result=not-mutated "reason=gremlins ended without its results summary"
: >"$tmp/empty.txt"
check "no output at all: not mutated" 0 "$tmp/empty.txt" \
	result=not-mutated "reason=gremlins ended without its results summary"

# Timed-out and not-viable mutants are read too; a mutant that hangs until
# its own timeout is a result (gremlins counts it apart from killed and lived).
check "c0c25752 proto: timed out and not viable read as 0" 0 "$fx/c0c25752-proto.txt" \
	timedout=0 notviable=0
sed 's/^Timed out: 0, Not viable: 0,/Timed out: 2, Not viable: 1,/' "$fx/c0c25752-proto.txt" >"$tmp/timed-out.txt"
check "timed-out and not-viable mutants: mutated, counts read" 0 "$tmp/timed-out.txt" \
	result=mutated killed=11 timedout=2 notviable=1

# A part cut off by the gate's own timeout(1) bound says so.
check "timeout(1) exit 124: not mutated, named as the time limit" 124 "$tmp/truncated.txt" \
	result=not-mutated "reason=gremlins did not finish within the part's time limit (timeout exit 124)"

# A full summary but a non-zero exit is still a failed run.
check "full summary but exit 2: not mutated" 2 "$fx/c0c25752-proto.txt" \
	result=not-mutated "reason=gremlins exited with status 2"

# gremlins' own line for a module with no mutants at all (report.Do).
printf 'Starting...\nGathering files diff...\nGathering coverage... done in 1s\n\nNo results to report.\n' >"$tmp/no-results.txt"
check "'No results to report.': mutated with 0 mutants" 0 "$tmp/no-results.txt" \
	result=mutated killed=0 lived=0 notcov=0

# A coloured capture parses the same as a plain one.
esc="$(printf '\033')"
sed "s/^Killed: \([0-9]*\)/Killed: ${esc}[92m\1${esc}[0m/; s/^ERROR:/${esc}[31mERROR${esc}[0m:/" \
	"$fx/c0c25752-proto.txt" >"$tmp/coloured.txt"
check "colour codes are stripped before parsing" 0 "$tmp/coloured.txt" result=mutated killed=11
sed "s/^ERROR:/${esc}[31mERROR${esc}[0m:/" "$fx/c001d148-agent-coverage-failed.txt" >"$tmp/coloured-error.txt"
check "a coloured ERROR prefix is still an error" 0 "$tmp/coloured-error.txt" result=not-mutated

# Usage errors.
for bad in "" "x" "-1"; do
	status=0
	"$CHECK" "$bad" </dev/null >/dev/null 2>&1 || status=$?
	if [ "$status" -eq 2 ]; then
		pass "exit status '$bad' is a usage error"
	else
		fail "exit status '$bad': got $status, want 2"
	fi
done

if [ "$failures" -ne 0 ]; then
	echo "$failures mutation-gremlins-result test(s) failed"
	exit 1
fi
echo "all mutation-gremlins-result tests passed"
