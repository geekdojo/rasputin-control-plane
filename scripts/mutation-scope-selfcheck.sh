#!/usr/bin/env bash
#
# mutation-scope-selfcheck.sh — the mutation gate's scoping self-check: does
# the report name every go.work module, and does it give every in-scope module
# exactly one result?
#
# WHY THIS EXISTS
# ---------------
# The gate derives the in-scope modules (those with changed non-test Go code)
# once at the repo root (mutation-plan.sh), then mutates each changed file in
# its own job and combines the results (mutation-aggregate.sh). This check
# compares the REPORT TEXT, the artifact people see, against that first
# derivation, so a label edit, a parsing slip or a module the aggregate skipped
# all trip it. It reads only the report, never the aggregate's variables.
#
# Each in-scope module gets one of two results in the report:
#   - **<m>** — mutated: ...        gremlins mutated it
#   - **<m>** — NOT MUTATED: ...    gremlins did not (geekdojo/geekdojo-brain#1219)
# A NOT MUTATED module is a real failure of the PR's run, and the gate fails
# the job for it on its own path. It is not a gate bug, so this check accepts
# it, as long as the module is in scope and named once. Before #1219 the check
# compared only the "mutated" list, so every NOT MUTATED module also reported
# "a bug in the gate", which was false.
#
# The check FAILS when:
#   - the modules named at all differ from the go.work modules (one missing,
#     one extra, or one named twice);
#   - a module is listed both mutated and NOT MUTATED;
#   - the mutated plus NOT MUTATED modules differ from the in-scope modules
#     (an in-scope module with no result, or an out-of-scope module given one).
#
# CONTRACT
# --------
#   Usage:  mutation-scope-selfcheck.sh <report> <go.work-modules> <in-scope-modules>
#           The module lists are whitespace-separated (newlines are fine).
#
#   ok     — prints "scoping self-check ok — ..." and exits 0.
#   failed — appends a "Scoping self-check FAILED" section to <report>,
#            prints one ::error:: annotation and exits 1.
#   exit 2 — usage error (wrong argument count, report not readable).

set -euo pipefail

if [ "$#" -ne 3 ] || [ ! -r "$1" ]; then
	echo "usage: mutation-scope-selfcheck.sh <report> <go.work-modules> <in-scope-modules>" >&2
	exit 2
fi
report="$1"

# One module per line, sorted; whitespace split explicitly, never by the shell.
as_lines() { printf '%s\n' "$1" | tr -s '[:space:]' '\n' | sed '/^$/d' | sort; }
# Module names on the report's "- **<m>** — <label>" lines, sorted, duplicates kept.
listed() { sed -n "s/^- \*\*\([^*]*\)\*\* — $1.*\$/\1/p" "$report" | sort; }
# A list on one line, for the comment and the annotation.
flat() { if [ -n "$1" ]; then printf '%s\n' "$1" | paste -sd' ' -; else echo none; fi; }

want_all="$(as_lines "$2")"
want_scoped="$(as_lines "$3")"
listed_all="$(listed '')"
listed_mutated="$(listed 'mutated: ')"
listed_not="$(listed 'NOT MUTATED: ')"
# Sorted together WITHOUT -u, so a module given both results appears twice and
# cannot equal the in-scope list.
listed_scoped="$(printf '%s\n%s\n' "$listed_mutated" "$listed_not" | sed '/^$/d' | sort)"
in_both="$(comm -12 <(printf '%s\n' "$listed_mutated" | sort -u) <(printf '%s\n' "$listed_not" | sort -u) | sed '/^$/d')"

if [ "$listed_all" = "$want_all" ] && [ "$listed_scoped" = "$want_scoped" ] && [ -z "$in_both" ]; then
	echo "scoping self-check ok — mutated: [$(flat "$listed_mutated")], not mutated: [$(flat "$listed_not")]"
	exit 0
fi

{
	echo
	echo "### ⚠️ Scoping self-check FAILED — treat the results above as incomplete"
	echo
	echo "The modules this comment gives a result for (mutated or NOT MUTATED) do not match the modules with changed non-test Go code, or a module is named more than once. This is a bug in the gate, not in the PR."
	echo
	echo "- go.work modules: \`$(flat "$want_all")\`"
	echo "- modules named above: \`$(flat "$listed_all")\`"
	echo "- modules with changed non-test Go code: \`$(flat "$want_scoped")\`"
	echo "- modules reported as mutated: \`$(flat "$listed_mutated")\`"
	echo "- modules reported as NOT MUTATED: \`$(flat "$listed_not")\`"
	if [ -n "$in_both" ]; then
		echo "- modules reported as both: \`$(flat "$in_both")\`"
	fi
} >>"$report"
echo "::error::mutation-gate scoping self-check failed — want a result for [$(flat "$want_scoped")], comment reports mutated [$(flat "$listed_mutated")], not mutated [$(flat "$listed_not")], both [$(flat "$in_both")]"
exit 1
