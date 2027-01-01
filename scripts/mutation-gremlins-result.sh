#!/usr/bin/env bash
#
# mutation-gremlins-result.sh — decide whether one gremlins run actually
# mutated its module, and read its counts.
#
# WHY THIS EXISTS
# ---------------
# The mutation gate used to run gremlins with `|| true` and read the counts
# with sed, defaulting a missing count to 0. A run that never mutated anything
# (gremlins could not gather coverage because a test failed, or it errored, or
# it was cut off) therefore looked exactly like a run whose changed lines carry
# no mutable operator: "0 mutants", and the job passed. It happened on PR 761 at
# c001d148 (run 53083241618): agent's coverage run failed on
# TestRunnerWorkerFunctional/TC-1217-32 and the gate went green with agent
# never mutated (geekdojo/geekdojo-brain#1219).
#
# A run counts as MUTATED only when all of these hold:
#   - gremlins exited 0;
#   - it printed no `ERROR: ...` line (gremlins' own error prefix, at the start
#     of a line; a test's `level=ERROR` log line does not match);
#   - it printed its results summary: the "Mutation testing completed" line and
#     the "Killed: N, Lived: N, Not covered: N" line, or "No results to report."
#     (gremlins v0.6.0 internal/report/report.go, Do and fullRunReport).
# Surviving mutants do not make a run NOT MUTATED: they stay advisory.
#
# Exit status 124 is timeout(1)'s: the gate bounds each part's gremlins run
# below the job's own limit, so a part that runs too long is reported as such,
# with a result, instead of being cancelled with none.
#
# CONTRACT
# --------
#   Usage:  mutation-gremlins-result.sh <gremlins-exit-status>  < gremlins-output
#
#   stdout — KEY=VALUE lines, in this order:
#              result=mutated | result=not-mutated
#              killed=<n>  lived=<n>  notcov=<n>   (0 when absent)
#              timedout=<n>  notviable=<n>         (0 when absent)
#              eff=<text>  mcov=<text>             (empty when absent)
#              reason=<one line>                   (only when not-mutated)
#   exit   — 0 when it printed a result; 2 on a usage error.

set -euo pipefail

rc="${1:-}"
case "$rc" in
'' | *[!0-9]*)
	echo "usage: mutation-gremlins-result.sh <gremlins-exit-status> < gremlins-output" >&2
	exit 2
	;;
esac

# gremlins colours its output only on a terminal; strip SGR codes anyway so a
# coloured capture parses the same.
esc="$(printf '\033')"
out="$(sed "s/${esc}\[[0-9;]*m//g")"

# The same expressions the gate has always used, so the counts are unchanged.
last() { printf '%s\n' "$out" | sed -n "$1" | tail -1; }
killed="$(last 's/^Killed: \([0-9]*\).*/\1/p')"
lived="$(last 's/.*Lived: \([0-9]*\).*/\1/p')"
notcov="$(last 's/.*Not covered: \([0-9]*\).*/\1/p')"
timedout="$(last 's/^Timed out: \([0-9]*\).*/\1/p')"
notviable="$(last 's/.*Not viable: \([0-9]*\).*/\1/p')"
eff="$(last 's/^Test efficacy: \(.*\)$/\1/p')"
mcov="$(last 's/^Mutator coverage: \(.*\)$/\1/p')"

reason=""
error_line="$(printf '%s\n' "$out" | sed -n 's/^ERROR: //p' | head -1)"
if [ -n "$error_line" ]; then
	reason="gremlins reported an error: ${error_line}"
elif [ "$rc" -eq 124 ]; then
	reason="gremlins did not finish within the part's time limit (timeout exit 124)"
elif [ "$rc" -ne 0 ]; then
	reason="gremlins exited with status ${rc}"
elif printf '%s\n' "$out" | grep -qx 'No results to report\.'; then
	: # a module with no mutants at all: a genuine empty result
elif ! printf '%s\n' "$out" | grep -q '^Mutation testing completed in ' ||
	! printf '%s\n' "$out" | grep -qE '^Killed: [0-9]+, Lived: [0-9]+, Not covered: [0-9]+'; then
	reason="gremlins ended without its results summary"
fi

if [ -n "$reason" ]; then
	echo "result=not-mutated"
else
	echo "result=mutated"
fi
echo "killed=${killed:-0}"
echo "lived=${lived:-0}"
echo "notcov=${notcov:-0}"
echo "timedout=${timedout:-0}"
echo "notviable=${notviable:-0}"
echo "eff=${eff}"
echo "mcov=${mcov}"
if [ -n "$reason" ]; then
	echo "reason=${reason}"
fi
