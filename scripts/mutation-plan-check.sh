#!/usr/bin/env bash
#
# mutation-plan-check.sh — check the mutation gate's plan against a second,
# independent derivation of what changed in every go.work module
# (geekdojo/geekdojo-brain#1219).
#
# WHY THIS EXISTS
# ---------------
# The plan (mutation-plan.sh) assigns the repo-root diff's paths to modules.
# Everything after it (the parts, the report, the scoping self-check) starts
# from the plan, so a file or module the plan drops would be mutated by no
# part and reported as "no changed non-test Go code": a green gate with
# nothing mutated. Before the split, each module's own diff, run from its dir,
# was that second derivation. This restores it: for EVERY go.work module, not
# only those the plan holds, the module's changed files are derived again from
# the module dir (mutation-changed.sh, the command the parts run) and must
# equal the plan's files for that module exactly.
#
# CONTRACT
# --------
#   Usage:  mutation-plan-check.sh <plan.json> <base-ref>
#           run from the repo root
#   stdout — one ::error:: line per module whose lists differ
#   exit   — 0 when every module's lists are equal; 1 when any differs or a
#            derivation fails; 2 on a usage error.

set -euo pipefail

if [ "$#" -ne 2 ] || [ ! -r "$1" ] || [ -z "$2" ] ||
	! jq -e '.modules and .parts' "$1" >/dev/null 2>&1; then
	echo "usage: mutation-plan-check.sh <plan.json> <base-ref>" >&2
	exit 2
fi
plan="$1" base="$2"
here="$(cd "$(dirname "$0")" && pwd)"
CHANGED="${CHANGED:-$here/mutation-changed.sh}"

bad=0
nmod=0
while IFS= read -r m; do
	[ -n "$m" ] || continue
	nmod=$((nmod + 1))
	if ! derived="$("$CHANGED" "$base" "$m")"; then
		echo "::error::mutation-gate plan check: could not derive ${m}'s changed files from its dir, so the plan cannot be checked"
		bad=1
		continue
	fi
	planned="$(jq -r --arg m "$m" '.parts[] | select(.module == $m) | .file' "$plan" | LC_ALL=C sort -u)"
	if [ "$derived" != "$planned" ]; then
		echo "::error::mutation-gate plan check: ${m}'s changed non-test Go files derived from its dir are [$(printf '%s' "$derived" | paste -sd' ' -)], the plan has [$(printf '%s' "$planned" | paste -sd' ' -)]. This is a bug in the gate, not in the PR."
		bad=1
	fi
done < <(jq -r '.modules[]' "$plan")

if [ "$nmod" -eq 0 ]; then
	echo "::error::mutation-gate plan check: the plan names no go.work module"
	exit 1
fi
[ "$bad" -eq 0 ] && echo "mutation-gate plan check ok: ${nmod} module(s), each derived from its dir, equal the plan"
exit "$bad"
