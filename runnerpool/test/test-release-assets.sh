#!/usr/bin/env bash
#
# test-release-assets.sh — the publish job's release asset list
# (release-assets.sh) never holds an empty file, so a clean scan, whose
# scan-failures.txt is empty, cannot fail the release upload with GitHub's
# "HTTP 400: Bad Content-Length" (geekdojo/geekdojo-brain#1222). The evidence
# comes from the real image-scan.sh gate over a clean fixture report. And the
# publish job's release step builds its list with release-assets.sh, not a
# bare glob of the evidence directory. No network, no Trivy.
#
# Run: runnerpool/test/test-release-assets.sh
set -uo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "$0")/lib.sh"
ASSETS="$rp/scripts/release-assets.sh"
WORKFLOW="$rp/../.github/workflows/runner-pool.yml"

ev="$tmp/evidence"
mkdir -p "$ev"
printf '{"SchemaVersion": 2, "ArtifactName": "fixture", "Results": []}' >"$ev/trivy-runner-arm64.json"
printf 'advisory\tpackage\timage\tseverity\treason\tissue\n' >"$tmp/register.tsv"
echo '{"images": {}}' >"$ev/runner-pool-images.json"
rc=0
IMAGE_SCAN_REGISTER="$tmp/register.tsv" "$rp/scripts/image-scan.sh" gate "$ev" runner:arm64 >"$tmp/gate.log" 2>&1 || rc=$?
if [ "$rc" = 0 ] && [ -e "$ev/scan-failures.txt" ] && [ ! -s "$ev/scan-failures.txt" ]; then
	pass "a clean scan writes an empty scan-failures.txt (the case that broke the release)"
else
	fail "clean scan fixture: gate rc $rc, scan-failures.txt not present and empty"
fi

rc=0
list="$("$ASSETS" "$ev" 2>"$tmp/assets.err")" || rc=$?
empties=0
listed=0
while IFS= read -r f; do
	[ -n "$f" ] || continue
	listed=$((listed + 1))
	[ -s "$f" ] || { empties=$((empties + 1)); fail "listed an empty asset: $f"; }
done <<<"$list"
if [ "$rc" = 0 ] && [ "$empties" = 0 ] && [ "$listed" = 3 ] &&
	! grep -q 'scan-failures.txt' <<<"$list" &&
	grep -q 'skipping empty evidence file scan-failures.txt' "$tmp/assets.err"; then
	pass "a clean scan's asset list holds the three non-empty files and skips scan-failures.txt, naming it"
else
	fail "asset list: rc $rc, $listed listed, $empties empty: $list"
fi

printf 'runner\tarm64\tCVE-2026-1111\tlibfoo\n' >"$ev/scan-failures.txt"
list="$("$ASSETS" "$ev" 2>/dev/null)"
grep -q 'scan-failures.txt' <<<"$list" &&
	pass "a non-empty scan-failures.txt is released" || fail "non-empty scan-failures.txt not listed: $list"

mkdir -p "$tmp/none"
: >"$tmp/none/scan-failures.txt"
rc=0
list="$("$ASSETS" "$tmp/none" 2>/dev/null)" || rc=$?
[ "$rc" = 1 ] && [ -z "$list" ] &&
	pass "a directory with no non-empty file fails and lists nothing" || fail "no assets: rc $rc, list $list"

# The publish job's release step: its asset list comes from release-assets.sh
# and no line of it attaches the evidence directory by glob.
step="$(awk '/- name: release the evidence/{on=1} on' "$WORKFLOW")"
if grep -q 'runnerpool/scripts/release-assets.sh runnerpool/dist/evidence' <<<"$step" &&
	! grep -q 'runnerpool/dist/evidence/\*' <<<"$step"; then
	pass "the release step builds its asset list with release-assets.sh, not a glob"
else
	fail "the release step does not use release-assets.sh, or still globs the evidence directory"
fi

finish
