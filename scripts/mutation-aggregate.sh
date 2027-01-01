#!/usr/bin/env bash
#
# mutation-aggregate.sh — the mutation gate's aggregate: combine every part's
# result into the one PR report, check that the parts together mutated exactly
# the planned files, and fail on any part that has no result
# (geekdojo/geekdojo-brain#1219).
#
# WHY THIS EXISTS
# ---------------
# The gate runs one job per changed file (mutation-plan.sh). Splitting the work
# must not cost the honesty of the single-job gate: a part that never finished
# must not read as "0 mutants", a file must not be mutated twice or not at all,
# and the PR still gets one comment. This script is where that is decided, from
# the parts' uploaded results and nothing else.
#
# PART CHECKS. The report fails the gate when:
#   - a planned part has no result: its job was cancelled, timed out or failed
#     before uploading (no directory), or it uploaded a partial directory with
#     no `part` or `result` file (the upload runs always(), so a job stopped
#     during its mutation step leaves one); or gremlins did not mutate it (NOT
#     MUTATED, mutation-gremlins-result.sh). Each one is named.
#     No file a part may lack is read in a way that can stop this script
#     under `set -e`: every missing file reads as empty.
#   - the union check fails (a bug in the gate, not in the PR):
#       * a result is for a part the plan does not hold, or names a different
#         module or file than the plan gave that part;
#       * the part's own derivation of its module's changed files (from the
#         module dir) differs from the plan's (from the repo root);
#       * gremlins printed a mutant in a file other than the part's own, so the
#         exclusions let another part's file in (mutated twice);
#       * the mutants gremlins printed do not add up to its own summary counts.
#
# PART RESULT LAYOUT (one directory per part, as the part job uploads it)
#   <parts-dir>/mutation-part-<index>/
#     part           index=<index>, module=<m>, file=<f>, then one
#                    changed=<f> line per module changed file (the part's own
#                    derivation)
#     result         mutation-gremlins-result.sh output
#     gremlins.txt   gremlins' output (run with -S lctkv: every run mutant)
#     survivors.txt  LIVED + genuinely NOT COVERED lines, module-qualified
#     artifacts.txt  NOT COVERED lines on covered code, module-qualified
#
# CONTRACT
# --------
#   Usage:  mutation-aggregate.sh <plan.json> <parts-dir> <report>
#           env GREMLINS_VERSION, BASE and GITHUB_REPOSITORY name the run in
#           the report.
#   <report> — written: the PR comment's markdown. Its module lines are the
#              "- **<m>** — ..." lines mutation-scope-selfcheck.sh reads.
#   stdout   — one ::error:: line per failed part and per union failure.
#   exit     — 0 when every part was mutated and the union check passed;
#              1 otherwise; 2 on a usage error.

set -euo pipefail

usage() {
	echo "usage: GREMLINS_VERSION=... BASE=... GITHUB_REPOSITORY=... mutation-aggregate.sh <plan.json> <parts-dir> <report>" >&2
	exit 2
}
[ "$#" -eq 3 ] && [ -r "$1" ] && [ -d "$2" ] || usage
[ -n "${GREMLINS_VERSION:-}" ] && [ -n "${BASE:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ] || usage
plan="$1" parts_dir="$2" report="$3"
jq -e '.modules and .in_scope and .parts' "$plan" >/dev/null 2>&1 || usage

here="$(cd "$(dirname "$0")" && pwd)"
SECTION="${SECTION:-$here/mutation-survivors-section.sh}"
esc="$(printf '\033')"

# kv FILE KEY — the first KEY=value line's value; empty when FILE is missing.
kv() { [ -f "$1" ] || return 0; awk -v k="$2=" 'index($0, k) == 1 { print substr($0, length(k) + 1); exit }' "$1"; }
num() { case "$1" in '' | *[!0-9]*) echo 0 ;; *) echo "$1" ;; esac; }
pct() { awk -v a="$1" -v b="$2" 'BEGIN { if (b > 0) printf "%.2f%%", a / b * 100; else printf "0.00%%" }'; }
# shellcheck disable=SC2016 # the backticks are literal markdown code spans
code_list() { sed 's/^/`/; s/$/`/' | paste -sd, - | sed 's/,/, /g'; }

union_errors=""  # one line per union-check failure
union() {
	union_errors="${union_errors}$1"$'\n'
	echo "::error::mutation-gate union check: $1"
}

summary=""      # module lines
table=""        # per-part rows
survivors=""    # real survivors, module-qualified
artifacts=""    # NOT COVERED on covered lines, module-qualified
total=0         # mutants run in parts that were mutated
not_mutated=""  # modules with a part that has no result

# Results for parts the plan does not hold.
planned_dirs="$(jq -r '.parts[] | "mutation-part-" + .index' "$plan" | sort)"
for d in "$parts_dir"/*/; do
	[ -d "$d" ] || continue
	name="$(basename "$d")"
	if ! printf '%s\n' "$planned_dirs" | grep -qxF -- "$name"; then
		union "a result \`${name}\` is for no planned part"
	fi
done

while IFS= read -r m; do
	[ -n "$m" ] || continue
	files="$(jq -r --arg m "$m" '.parts[] | select(.module == $m) | .file' "$plan")"
	if [ -z "$files" ]; then
		summary="${summary}- **${m}** — no changed non-test Go code"$'\n'
		continue
	fi
	plan_changed="$(printf '%s\n' "$files" | LC_ALL=C sort -u)"
	k=0 l=0 nc=0 to=0 nv=0 nart=0 nparts=0 nfailed=0 failed=""
	while IFS=$'\t' read -r idx f; do
		nparts=$((nparts + 1))
		dir="$parts_dir/mutation-part-$idx"
		why=""
		if [ ! -d "$dir" ]; then
			why="no result: the part's job was cancelled, timed out or failed before uploading one"
		elif [ ! -s "$dir/part" ] || [ ! -s "$dir/result" ]; then
			why="no result: the part's job stopped (cancelled, timed out or failed) before writing its result"
		fi
		if [ -n "$why" ]; then
			nfailed=$((nfailed + 1))
			failed="${failed}\`${f}\`: ${why}; "
			table="${table}| ${idx} | ${m} | \`${f}\` | ⛔ ${why} | | | | | |"$'\n'
			echo "::error::mutation-gate: part ${idx} (${m}/${f}) did not finish — ${why}"
			continue
		fi
		if [ "$(kv "$dir/part" index)" != "$idx" ] || [ "$(kv "$dir/part" module)" != "$m" ] ||
			[ "$(kv "$dir/part" file)" != "$f" ]; then
			union "part ${idx} was planned as ${m}/${f}, but its result is for $(kv "$dir/part" module)/$(kv "$dir/part" file)"
		fi
		part_changed="$(sed -n 's/^changed=//p' "$dir/part" | LC_ALL=C sort -u)"
		if [ "$part_changed" != "$plan_changed" ]; then
			union "part ${idx} (${m}/${f}) derived ${m}'s changed files as [$(printf '%s' "$part_changed" | paste -sd' ' -)], the plan as [$(printf '%s' "$plan_changed" | paste -sd' ' -)]"
		fi
		if [ "$(kv "$dir/result" result)" != mutated ]; then
			why="$(kv "$dir/result" reason)"
			[ -n "$why" ] || why="its result file gives no reason"
			nfailed=$((nfailed + 1))
			failed="${failed}\`${f}\`: ${why}; "
			table="${table}| ${idx} | ${m} | \`${f}\` | ⛔ NOT MUTATED: ${why} | | | | | |"$'\n'
			echo "::error::mutation-gate: part ${idx} (${m}/${f}) was not mutated — ${why}"
			continue
		fi
		pk="$(num "$(kv "$dir/result" killed)")" pl="$(num "$(kv "$dir/result" lived)")"
		pn="$(num "$(kv "$dir/result" notcov)")" pt="$(num "$(kv "$dir/result" timedout)")"
		pv="$(num "$(kv "$dir/result" notviable)")"
		# Every mutant gremlins printed, by file. -S lctkv prints each run mutant.
		printed="$( [ -f "$dir/gremlins.txt" ] && sed "s/${esc}\[[0-9;]*m//g" "$dir/gremlins.txt" |
			sed -n -E 's/^ *(KILLED|LIVED|NOT COVERED|TIMED OUT|NOT VIABLE) [A-Z_]+ at (.*):[0-9]+:[0-9]+$/\2/p')" || true
		nprinted=0
		[ -n "$printed" ] && nprinted="$(printf '%s\n' "$printed" | grep -c .)"
		others="$(printf '%s\n' "$printed" | sed '/^$/d' | grep -vxF -- "$f" | LC_ALL=C sort -u | paste -sd' ' -)" || true
		if [ -n "$others" ]; then
			union "part ${idx} (${m}/${f}) mutated other files too: ${others}"
		fi
		if [ "$nprinted" -ne $((pk + pl + pn + pt + pv)) ]; then
			union "part ${idx} (${m}/${f}) printed ${nprinted} mutants, but its summary counts $((pk + pl + pn + pt + pv))"
		fi
		k=$((k + pk)) l=$((l + pl)) nc=$((nc + pn)) to=$((to + pt)) nv=$((nv + pv))
		table="${table}| ${idx} | ${m} | \`${f}\` | mutated | ${pk} | ${pl} | ${pn} | ${pt} | ${pv} |"$'\n'
		# Optional: a missing or blank file is no lines.
		ps="$( [ -f "$dir/survivors.txt" ] && sed '/^$/d' "$dir/survivors.txt" || true)"
		[ -n "$ps" ] && survivors="${survivors}${ps}"$'\n'
		pa="$( [ -f "$dir/artifacts.txt" ] && sed '/^$/d' "$dir/artifacts.txt" || true)"
		if [ -n "$pa" ]; then
			artifacts="${artifacts}${pa}"$'\n'
			nart=$((nart + $(printf '%s\n' "$pa" | grep -c .)))
		fi
	done < <(jq -r --arg m "$m" '.parts[] | select(.module == $m) | .index + "\t" + .file' "$plan")

	run=$((k + l + nc + to + nv))
	total=$((total + run))
	changed="$(printf '%s\n' "$files" | code_list)"
	if [ -n "$failed" ]; then
		summary="${summary}- **${m}** — NOT MUTATED: ${nfailed} of ${nparts} parts have no result (${failed%; }) · changed: ${changed}"$'\n'
		not_mutated="${not_mutated}${m}"$'\n'
	elif [ "$run" -eq 0 ]; then
		summary="${summary}- **${m}** — mutated: changed lines have no mutable sites (0 mutants) · changed: ${changed}"$'\n'
	else
		notcov_disp="$nc"
		[ "$nart" -gt 0 ] && notcov_disp="${nc} (${nart} on covered lines — see note)"
		eff=0.00% mcov=0.00%
		[ "$k" -gt 0 ] && eff="$(pct "$k" $((k + l)))"
		mcov="$(pct $((k + l)) $((k + l + nc)))"
		summary="${summary}- **${m}** — mutated: efficacy ${eff} · coverage ${mcov} · killed ${k} / lived ${l} / not-covered ${notcov_disp} / timed out ${to} / not viable ${nv} · ${nparts} part(s)"$'\n'
	fi
done < <(jq -r '.modules[]' "$plan")

nparts_all="$(jq '.parts | length' "$plan")"
{
	echo "## Mutation gate (advisory)"
	echo "<!-- mutation-gate-marker -->"
	echo
	echo "Diff-scoped mutation testing on this PR's changed Go code — gremlins \`${GREMLINS_VERSION}\`, \`--diff origin/${BASE}\`, one job per changed file (${nparts_all} parts). **Advisory during calibration: this does not block merge.**"
	echo
	printf '%s\n' "$summary"
	if [ -n "$not_mutated" ]; then
		echo "### ⛔ Not mutated: $(printf '%s' "$not_mutated" | paste -sd' ' -) — this job fails"
		echo
		echo "gremlins did not mutate every changed file of these modules, so that code has **no mutation result**: a part errored, could not gather coverage (a test failed under gremlins' coverage run), ended without its results summary, ran past its time limit, or its job never uploaded a result. The part's job log has gremlins' output. Fix the cause and re-run; a zero here is not a pass."
		echo
	fi
	# Survivors, or the all-clear only when every in-scope module was mutated.
	printf '%s' "$survivors" | "$SECTION" "$total" "$not_mutated"
	if [ -n "$artifacts" ]; then
		echo
		echo "> **These \`NOT COVERED\` labels are false positives — the line *is* covered.** gremlins looks up coverage at the mutant's exact column, but Go opens the coverage block for a \`switch { case <expr>: }\` at the case *body* column, not the case *expression* column. No test is needed for these. ([#59](https://github.com/${GITHUB_REPOSITORY}/issues/59))"
		echo
		echo '```'
		printf '%s' "$artifacts"
		echo '```'
	fi
	if [ -n "$union_errors" ]; then
		echo
		echo "### ⚠️ Part self-check FAILED — treat the results above as incomplete"
		echo
		echo "The parts' results do not add up to exactly the planned files, each mutated once. This is a bug in the gate, not in the PR."
		echo
		printf '%s' "$union_errors" | sed 's/^/- /'
	fi
	if [ -n "$table" ]; then
		echo
		echo "<details><summary>Parts</summary>"
		echo
		echo "| part | module | file | result | killed | lived | not covered | timed out | not viable |"
		echo "|---|---|---|---|---|---|---|---|---|"
		printf '%s' "$table"
		echo
		echo "</details>"
	fi
	echo
	echo "<sub>Mutation testing checks whether tests *catch* faults, not just *execute* lines. LIVED = a code change the tests still passed on. Once calibrated, this becomes a required check.</sub>"
} >"$report"

[ -z "$not_mutated" ] && [ -z "$union_errors" ]
