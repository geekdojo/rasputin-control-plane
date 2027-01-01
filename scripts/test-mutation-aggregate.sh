#!/usr/bin/env bash
#
# test-mutation-aggregate.sh — tests for scripts/mutation-aggregate.sh, the
# mutation gate's combine-the-parts step (geekdojo/geekdojo-brain#1219).
#
# Run:  ./scripts/test-mutation-aggregate.sh
#
# Each case builds a plan and part result directories in the layout the part
# job uploads, with gremlins output in the -S lctkv shape (one line per run
# mutant, then the summary). The module counts of the first case are the
# c0c25752 api run's (run 53099535149: killed 132, lived 11, not covered 16,
# efficacy 92.31%, coverage 89.94%) split over two parts, so the recombined
# efficacy and coverage are checked against gremlins' own figures. Every
# consistent report is also fed to mutation-scope-selfcheck.sh, which must
# accept it. One case replays real part results (4f56327e-proto-parts).
# No network, no gremlins.

# shellcheck disable=SC2016 # the backticks in expected report text are literal markdown
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
AGG="${AGG:-$here/mutation-aggregate.sh}"
SELFCHECK="${SELFCHECK:-$here/mutation-scope-selfcheck.sh}"

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
export GREMLINS_VERSION=v0.6.0 BASE=main GITHUB_REPOSITORY=geekdojo/rasputin-control-plane

failures=0
pass() { echo "ok   - $1"; }
fail() {
	echo "FAIL - $1"
	failures=$((failures + 1))
}

# The plan every case starts from: api split over two files, proto one file,
# agent not in scope.
MODULES="agent api proto"
write_plan() {
	cat >"$tmp/plan.json" <<-'EOF'
		{"modules":["agent","api","proto"],"in_scope":["api","proto"],
		 "parts":[{"index":"001","module":"api","file":"internal/a.go"},
		          {"index":"002","module":"api","file":"internal/b.go"},
		          {"index":"003","module":"proto","file":"x.go"}]}
	EOF
}

# mkpart IDX MODULE FILE CHANGED K L NC TO NV [MUTANT-FILE] — writes one part
# result: CHANGED is the space-separated module changed files the part derived;
# MUTANT-FILE (default FILE) is the file gremlins' mutant lines name.
mkpart() {
	local idx="$1" m="$2" f="$3" changed="$4" k="$5" l="$6" nc="$7" to="$8" nv="$9" mf="${10:-$3}" d i c
	d="$tmp/parts/mutation-part-$idx"
	mkdir -p "$d"
	{
		echo "index=$idx"
		echo "module=$m"
		echo "file=$f"
		for c in $changed; do echo "changed=$c"; done
	} >"$d/part"
	{
		echo "Starting..."
		echo "Gathering coverage... done in 1s"
		for ((i = 1; i <= k; i++)); do echo "      KILLED CONDITIONALS_NEGATION at ${mf}:${i}:5"; done
		for ((i = 1; i <= l; i++)); do echo "       LIVED ARITHMETIC_BASE at ${mf}:$((100 + i)):5"; done
		for ((i = 1; i <= nc; i++)); do echo " NOT COVERED CONDITIONALS_BOUNDARY at ${mf}:$((200 + i)):5"; done
		for ((i = 1; i <= to; i++)); do echo "   TIMED OUT INCREMENT_DECREMENT at ${mf}:$((300 + i)):5"; done
		for ((i = 1; i <= nv; i++)); do echo "  NOT VIABLE INVERT_LOGICAL at ${mf}:$((400 + i)):5"; done
		echo
		echo "Mutation testing completed in 1 minute"
		echo "Killed: $k, Lived: $l, Not covered: $nc"
		echo "Timed out: $to, Not viable: $nv, Skipped: 10"
	} >"$d/gremlins.txt"
	"$here/mutation-gremlins-result.sh" 0 <"$d/gremlins.txt" >"$d/result"
	if [ "$l" -gt 0 ]; then
		echo "       LIVED ARITHMETIC_BASE at ${m}/${f}:101:5" >"$d/survivors.txt"
	else
		: >"$d/survivors.txt"
	fi
	: >"$d/artifacts.txt"
}

fresh() {
	rm -rf "$tmp/parts" "$tmp/report.md"
	mkdir -p "$tmp/parts"
	write_plan
}

# aggregate WANT-STATUS — runs the aggregate; sets OUT and REPORT.
aggregate() {
	local status=0
	OUT="$("$AGG" "$tmp/plan.json" "$tmp/parts" "$tmp/report.md" 2>&1)" || status=$?
	REPORT="$(cat "$tmp/report.md" 2>/dev/null || true)"
	STATUS="$status"
}

has() { printf '%s\n' "$REPORT" | grep -qF -- "$1"; }
out_has() { printf '%s\n' "$OUT" | grep -qF -- "$1"; }

# selfcheck_ok NAME — the existing scope self-check must accept the report.
selfcheck_ok() {
	if "$SELFCHECK" "$tmp/report.md" "$MODULES" "api proto" >/dev/null 2>&1; then
		pass "$1: the scope self-check accepts the report"
	else
		fail "$1: the scope self-check rejected the report:"$'\n'"$REPORT"
	fi
}

# ── Every part mutated: one combined report, counts recombined exactly ───────
fresh
mkpart 001 api internal/a.go "internal/a.go internal/b.go" 100 8 10 0 0
mkpart 002 api internal/b.go "internal/a.go internal/b.go" 32 3 6 0 0
mkpart 003 proto x.go "x.go" 11 3 1 2 1
aggregate
if [ "$STATUS" -eq 0 ] && [ -z "$OUT" ]; then pass "all parts mutated: exit 0, no error"; else fail "all mutated: status $STATUS: $OUT"; fi
if has '- **api** — mutated: efficacy 92.31% · coverage 89.94% · killed 132 / lived 11 / not-covered 16 / timed out 0 / not viable 0 · 2 part(s)'; then
	pass "api over two parts: counts summed, efficacy and coverage equal gremlins' single-run figures"
else
	fail "api line:"$'\n'"$REPORT"
fi
if has '- **proto** — mutated: efficacy 78.57% · coverage 93.33% · killed 11 / lived 3 / not-covered 1 / timed out 2 / not viable 1 · 1 part(s)'; then
	pass "timed-out and not-viable mutants are reported, and left out of efficacy as gremlins does"
else
	fail "proto line:"$'\n'"$REPORT"
fi
if has '- **agent** — no changed non-test Go code'; then pass "an out-of-scope module is named as such"; else fail "agent line missing"; fi
if [ "$(printf '%s\n' "$REPORT" | grep -c '<!-- mutation-gate-marker -->')" -eq 1 ] &&
	[ "$(printf '%s\n' "$REPORT" | grep -c '^## Mutation gate')" -eq 1 ]; then
	pass "one report, one marker, for all parts"
else
	fail "marker/heading count"
fi
if has 'LIVED ARITHMETIC_BASE at api/internal/a.go:101:5' && has 'LIVED ARITHMETIC_BASE at proto/x.go:101:5' && has 'Surviving mutants'; then
	pass "survivors from every part are listed"
else
	fail "survivors:"$'\n'"$REPORT"
fi
if has '| 002 | api | `internal/b.go` | mutated | 32 | 3 | 6 | 0 | 0 |'; then pass "the parts table has a row per part"; else fail "parts table:"$'\n'"$REPORT"; fi
if ! has 'self-check FAILED'; then pass "no failure section"; else fail "failure section on a clean run"; fi
selfcheck_ok "all parts mutated"

# ── A part that never finished fails the gate, named ─────────────────────────
fresh
mkpart 001 api internal/a.go "internal/a.go internal/b.go" 100 0 0 0 0
mkpart 003 proto x.go "x.go" 11 0 0 0 0
aggregate
if [ "$STATUS" -eq 1 ] && out_has '::error::mutation-gate: part 002 (api/internal/b.go) did not finish'; then
	pass "a part with no result (cancelled, timed out): exit 1, the part named"
else
	fail "missing part: status $STATUS: $OUT"
fi
if has "- **api** — NOT MUTATED: 1 of 2 parts have no result (\`internal/b.go\`: no result: the part's job was cancelled, timed out or failed before uploading one)" &&
	has '### ⛔ Not mutated: api — this job fails'; then
	pass "the module is NOT MUTATED in the report, naming the file and why"
else
	fail "missing part report:"$'\n'"$REPORT"
fi
if ! has '✅ No surviving mutants'; then pass "no all-clear while a part has no result"; else fail "all-clear printed with a part missing"; fi
selfcheck_ok "a part with no result"

# ── A part that stopped mid-run, or any file a part may lack (F-1219-46) ─────
# The upload step runs always(), so a part job cancelled or timed out during
# its mutation step uploads a directory with `part`, the streamed
# gremlins.txt and the empty survivors/artifacts files, but no `result`. That
# and every other file a part may lack must fail the gate by name (or, for
# optional files, pass), never stop the aggregate under `set -e`.
# stopped_case NAME — part 002 must fail by name, with a report written.
stopped_case() {
	aggregate
	if [ "$STATUS" -eq 1 ] &&
		out_has "::error::mutation-gate: part 002 (api/internal/b.go) did not finish — no result: the part's job stopped (cancelled, timed out or failed) before writing its result" &&
		has "- **api** — NOT MUTATED: 1 of 2 parts have no result (\`internal/b.go\`: no result: the part's job stopped" &&
		has '<!-- mutation-gate-marker -->' && ! has 'self-check FAILED'; then
		pass "$1: exit 1, part 002 named, report written, no union failure"
	else
		fail "$1: status $STATUS: $OUT"$'\n'"$REPORT"
	fi
	selfcheck_ok "$1"
}

fresh
mkpart 001 api internal/a.go "internal/a.go internal/b.go" 1 0 0 0 0
mkpart 002 api internal/b.go "internal/a.go internal/b.go" 1 0 0 0 0
mkpart 003 proto x.go "x.go" 1 0 0 0 0
rm "$tmp/parts/mutation-part-002/result"
sed -i.bak '/^Mutation testing completed/,$d' "$tmp/parts/mutation-part-002/gremlins.txt"
stopped_case "a part directory with no result file (job stopped mid-mutation)"

fresh
mkpart 001 api internal/a.go "internal/a.go internal/b.go" 1 0 0 0 0
mkpart 003 proto x.go "x.go" 1 0 0 0 0
mkdir -p "$tmp/parts/mutation-part-002"
stopped_case "an empty part directory"

fresh
mkpart 001 api internal/a.go "internal/a.go internal/b.go" 1 0 0 0 0
mkpart 002 api internal/b.go "internal/a.go internal/b.go" 1 0 0 0 0
mkpart 003 proto x.go "x.go" 1 0 0 0 0
rm "$tmp/parts/mutation-part-002/part"
stopped_case "a part directory with no part file"

fresh
mkpart 001 api internal/a.go "internal/a.go internal/b.go" 1 0 0 0 0
mkpart 002 api internal/b.go "internal/a.go internal/b.go" 1 0 0 0 0
mkpart 003 proto x.go "x.go" 1 0 0 0 0
: >"$tmp/parts/mutation-part-002/result"
stopped_case "a part with an empty result file"

fresh
mkpart 001 api internal/a.go "internal/a.go internal/b.go" 1 0 0 0 0
mkpart 002 api internal/b.go "internal/a.go internal/b.go" 1 0 0 0 0
mkpart 003 proto x.go "x.go" 1 0 0 0 0
rm "$tmp/parts/mutation-part-002/survivors.txt" "$tmp/parts/mutation-part-003/artifacts.txt"
printf '\n\n' >"$tmp/parts/mutation-part-001/artifacts.txt"
aggregate
if [ "$STATUS" -eq 0 ] && [ -z "$OUT" ] && has '- **api** — mutated:' && ! has 'false positives'; then
	pass "no survivors.txt or artifacts.txt, or a blank one: optional, exit 0"
else
	fail "optional files missing: status $STATUS: $OUT"$'\n'"$REPORT"
fi

# ── A part gremlins did not mutate fails the gate, with gremlins' reason ─────
fresh
mkpart 001 api internal/a.go "internal/a.go internal/b.go" 1 0 0 0 0
mkpart 002 api internal/b.go "internal/a.go internal/b.go" 1 0 0 0 0
printf 'result=not-mutated\nkilled=0\nreason=gremlins did not finish within the part'"'"'s time limit (timeout exit 124)\n' \
	>"$tmp/parts/mutation-part-002/result"
mkpart 003 proto x.go "x.go" 1 0 0 0 0
aggregate
if [ "$STATUS" -eq 1 ] && out_has "part 002 (api/internal/b.go) was not mutated — gremlins did not finish within the part's time limit" &&
	has "NOT MUTATED: 1 of 2 parts have no result (\`internal/b.go\`: gremlins did not finish within the part's time limit (timeout exit 124))"; then
	pass "a NOT MUTATED part: exit 1, the reason carried to the report"
else
	fail "not-mutated part: status $STATUS: $OUT"$'\n'"$REPORT"
fi
selfcheck_ok "a NOT MUTATED part"

# ── Union check ──────────────────────────────────────────────────────────────
union_case() {
	local name="$1" want="$2"
	aggregate
	if [ "$STATUS" -eq 1 ] && out_has "::error::mutation-gate union check: $want" &&
		has '### ⚠️ Part self-check FAILED' && has "- $want"; then
		pass "$name: exit 1, named in the annotation and the report"
	else
		fail "$name: status $STATUS: $OUT"$'\n'"$REPORT"
	fi
}

fresh
mkpart 001 api internal/a.go "internal/a.go internal/b.go" 2 0 0 0 0 internal/b.go
mkpart 002 api internal/b.go "internal/a.go internal/b.go" 2 0 0 0 0
mkpart 003 proto x.go "x.go" 1 0 0 0 0
union_case "a part mutated another part's file (mutated twice)" "part 001 (api/internal/a.go) mutated other files too: internal/b.go"

fresh
mkpart 001 api internal/a.go "internal/a.go internal/b.go" 2 0 0 0 0
mkpart 002 api internal/b.go "internal/a.go internal/b.go" 2 0 0 0 0
mkpart 003 proto x.go "x.go" 1 0 0 0 0
sed -i.bak '/KILLED .*:1:5$/d' "$tmp/parts/mutation-part-002/gremlins.txt"
union_case "printed mutants do not add up to gremlins' summary" "part 002 (api/internal/b.go) printed 1 mutants, but its summary counts 2"

fresh
mkpart 001 api internal/a.go "internal/a.go" 2 0 0 0 0
mkpart 002 api internal/b.go "internal/a.go internal/b.go" 2 0 0 0 0
mkpart 003 proto x.go "x.go" 1 0 0 0 0
union_case "the part's derivation of changed files differs from the plan's" \
	"part 001 (api/internal/a.go) derived api's changed files as [internal/a.go], the plan as [internal/a.go internal/b.go]"

fresh
mkpart 001 api internal/a.go "internal/a.go internal/b.go" 2 0 0 0 0
mkpart 002 api internal/b.go "internal/a.go internal/b.go" 2 0 0 0 0
mkpart 003 proto x.go "x.go" 1 0 0 0 0
mkpart 004 proto y.go "x.go" 1 0 0 0 0
union_case "a result for a part the plan does not hold" 'a result `mutation-part-004` is for no planned part'

fresh
mkpart 001 api internal/a.go "internal/a.go internal/b.go" 2 0 0 0 0
mkpart 002 api internal/c.go "internal/a.go internal/b.go" 2 0 0 0 0
mkpart 003 proto x.go "x.go" 1 0 0 0 0
union_case "a result naming a different file than the plan gave its part" \
	"part 002 was planned as api/internal/b.go, but its result is for api/internal/c.go"

# F-1219-46: a missing gremlins.txt reads as no mutants printed.
fresh
mkpart 001 api internal/a.go "internal/a.go internal/b.go" 1 0 0 0 0
mkpart 002 api internal/b.go "internal/a.go internal/b.go" 1 0 0 0 0
mkpart 003 proto x.go "x.go" 1 0 0 0 0
rm "$tmp/parts/mutation-part-002/gremlins.txt"
union_case "a mutated part with no gremlins.txt" "part 002 (api/internal/b.go) printed 0 mutants, but its summary counts 1"

# ── Real part results ────────────────────────────────────────────────────────
# testdata/mutation-gate/4f56327e-proto-parts: the gate's own part step run
# locally on PR 765's proto diff (4f56327e), one part per file, real gremlins
# -S lctkv output. An unsplit run of the same diff had 13 mutants.
real="$here/testdata/mutation-gate/4f56327e-proto-parts"
OUT="$("$AGG" "$real/plan.json" "$real" "$tmp/report.md" 2>&1)" && STATUS=0 || STATUS=$?
REPORT="$(cat "$tmp/report.md")"
if [ "$STATUS" -eq 0 ] && [ -z "$OUT" ] &&
	has '- **proto** — mutated: efficacy 100.00% · coverage 20.00% · killed 1 / lived 0 / not-covered 4 / timed out 8 / not viable 0 · 2 part(s)'; then
	pass "real PR 765 proto parts: union check passes, 13 mutants as unsplit (1+4+8)"
else
	fail "real proto parts: status $STATUS: $OUT"$'\n'"$REPORT"
fi

# ── Zero mutants, nothing in scope ───────────────────────────────────────────
fresh
mkpart 001 api internal/a.go "internal/a.go internal/b.go" 0 0 0 0 0
mkpart 002 api internal/b.go "internal/a.go internal/b.go" 0 0 0 0 0
mkpart 003 proto x.go "x.go" 3 0 0 0 0
aggregate
if [ "$STATUS" -eq 0 ] && has '- **api** — mutated: changed lines have no mutable sites (0 mutants) · changed: `internal/a.go`, `internal/b.go`'; then
	pass "parts with no mutable site: mutated, 0 mutants, files named"
else
	fail "zero mutants: status $STATUS:"$'\n'"$REPORT"
fi
selfcheck_ok "zero-mutant parts"

rm -rf "$tmp/parts"
mkdir -p "$tmp/parts"
echo '{"modules":["agent","api","proto"],"in_scope":[],"parts":[]}' >"$tmp/plan.json"
aggregate
if [ "$STATUS" -eq 0 ] && [ "$(printf '%s\n' "$REPORT" | grep -c 'no changed non-test Go code')" -eq 3 ] && ! has '<details>'; then
	pass "nothing in scope: every module named as unchanged, no parts table"
else
	fail "nothing in scope: status $STATUS:"$'\n'"$REPORT"
fi

# ── Usage errors ─────────────────────────────────────────────────────────────
write_plan
for c in args plan dir env; do
	status=0
	case "$c" in
	args) "$AGG" "$tmp/plan.json" "$tmp/parts" >/dev/null 2>&1 || status=$? ;;
	plan) echo '{}' >"$tmp/bad.json" && { "$AGG" "$tmp/bad.json" "$tmp/parts" "$tmp/r.md" >/dev/null 2>&1 || status=$?; } ;;
	dir) "$AGG" "$tmp/plan.json" "$tmp/no-such-dir" "$tmp/r.md" >/dev/null 2>&1 || status=$? ;;
	env) BASE='' "$AGG" "$tmp/plan.json" "$tmp/parts" "$tmp/r.md" >/dev/null 2>&1 || status=$? ;;
	esac
	if [ "$status" -eq 2 ]; then pass "usage error ($c): exit 2"; else fail "usage ($c): got $status"; fi
done

if [ "$failures" -ne 0 ]; then
	echo "$failures mutation-aggregate test(s) failed"
	exit 1
fi
echo "all mutation-aggregate tests passed"
