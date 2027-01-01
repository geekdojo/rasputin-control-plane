#!/usr/bin/env bash
#
# mutation-plan.sh — split the mutation gate's work into parts: one part per
# changed non-test Go file, each run as its own job.
#
# WHY THIS EXISTS
# ---------------
# The gate used to run gremlins once per module, one module after another, in
# a single 45-minute job. On PR 765 (run 53182683336) that job was cancelled at
# its limit inside the agent module: 83 agent mutants, 74 of them in
# agent/internal/runnerworker, whose tests start a real Docker daemon, so every
# mutant pays a multi-minute package run (geekdojo/geekdojo-brain#1219).
# Running the files in parallel keeps the same mutants and finishes in time.
#
# A file is the smallest unit gremlins v0.6.0 can be scoped to: each part runs
# gremlins on its whole module, exactly as the gate always has, with every
# OTHER changed file of that module excluded (-E). gremlins creates a mutant
# from one position in one file, and its status depends only on the module's
# coverage profile and the diff, neither of which a part changes. So the parts
# together hold exactly the mutants a single run of the module would, each
# once. The aggregate job checks that they did (mutation-aggregate.sh).
#
# IN SCOPE. A changed file is in scope when it is a .go file, not a _test.go
# (gremlins never mutates tests), not .pb.go or _gen.go (the gate's -E
# patterns), and lies under a go.work module. The caller passes
# `mutation-changed.sh <base>` run at the repo root: the diff gremlins itself
# runs, every path unquoted. Deleted files are left out there because they
# have no lines to mutate. A path under no go.work module (for example
# runnerpool/, outside go.work) is out of scope, as it always was.
# mutation-plan-check.sh then checks the plan against each module's own
# derivation, so a path this script drops fails the gate instead of passing.
#
# CONTRACT
# --------
#   Usage:  mutation-plan.sh <go.work-modules>  < changed-paths
#           <go.work-modules>  whitespace-separated module dirs (agent api ...)
#           stdin              repo-relative changed paths, one per line
#
#   stdout — one JSON object:
#              {"modules":  [<every go.work module>],
#               "in_scope": [<modules with a part>],
#               "parts":    [{"index":"001","module":"agent",
#                             "file":"internal/x.go"}, ...]}
#            parts are sorted by module, then file; "file" is module-relative;
#            "index" is the part's 3-digit position, used in artifact names.
#   exit   — 0 on success; 1 when there are more parts than one matrix can
#            run (256); 2 on a usage error.

set -euo pipefail

# A GitHub Actions matrix runs at most 256 jobs. Past that the gate refuses
# instead of dropping parts.
max_parts=256

if [ "$#" -ne 1 ] || [ -z "$(printf '%s' "$1" | tr -d '[:space:]')" ]; then
	echo "usage: mutation-plan.sh <go.work-modules> < changed-paths" >&2
	exit 2
fi

# One module per line, sorted; whitespace split explicitly, never by the shell.
modules="$(printf '%s\n' "$1" | tr -s '[:space:]' '\n' | sed '/^$/d' | sort -u)"

# "<module><TAB><module-relative file>" for every in-scope path. The longest
# module prefix wins, so a module nested in another claims its own files.
rows="$(
	grep -E '\.go$' |
		grep -v -E '(_test\.go|\.pb\.go|_gen\.go)$' |
		awk -v mods="$(printf '%s\n' "$modules" | paste -sd' ' -)" '
			BEGIN { n = split(mods, m, " ") }
			{
				best = ""
				for (i = 1; i <= n; i++) {
					p = m[i] "/"
					if (substr($0, 1, length(p)) == p && length(m[i]) > length(best)) best = m[i]
				}
				if (best != "") print best "\t" substr($0, length(best) + 2)
			}' |
		LC_ALL=C sort -u
)" || true

count=0
[ -n "$rows" ] && count="$(printf '%s\n' "$rows" | grep -c .)"
if [ "$count" -gt "$max_parts" ]; then
	echo "::error::mutation-plan: ${count} changed files need ${count} parts, more than the ${max_parts} jobs one matrix can run; the gate refuses rather than skip any" >&2
	exit 1
fi

printf '%s\n' "$rows" | sed '/^$/d' | jq -R -s -c --arg modules "$modules" '
	(split("\n") | map(select(length > 0) | split("\t"))) as $rows
	| {
		modules:  ($modules | split("\n") | map(select(length > 0))),
		in_scope: ($rows | map(.[0]) | unique),
		parts:    ($rows | to_entries | map({
			index:  ((.key + 1) | tostring | ("00" + .) | .[-3:]),
			module: .value[0],
			file:   .value[1]
		}))
	}'
