#!/usr/bin/env bash
#
# test-runner-version-alarm.sh — TC-1222-42: runner-version-alarm.sh routes
# each check-pins.sh exit code, driven by fixture releases, a pinned NOW and
# stub-gh behind the real scripts/raise-alarm.sh. No network.
#
# Run: runnerpool/test/test-runner-version-alarm.sh
set -uo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "$0")/lib.sh"
ALARM="$rp/scripts/runner-version-alarm.sh"
dockerfile "$tmp/Dockerfile" 2.339.1
export DOCKERFILE="$tmp/Dockerfile" NOW=2026-12-29

# run NAME RELEASES — sets $rc and $out (stdout+stderr).
run() {
	fresh "$1"
	rc=0
	out="$(RELEASES_JSON="$2" WORK_DIR="$tmp/work.$1" "$ALARM" 2>&1)" || rc=$?
}
body() { cat "$STUB_GH_LOG.body.1" 2>/dev/null; }

releases "$tmp/r0.json" v2.339.1@2026-12-16
run rc0 "$tmp/r0.json"
[ "$rc" = 0 ] && [ "$(issuecalls)" = 0 ] && pass "rc 0: exit 0, no issue call" || fail "rc 0: rc $rc, $(issuecalls) issue call(s)"

releases "$tmp/r1.json" v2.339.1@2026-12-16 v2.340.0@2026-12-19 v2.340.1@2026-12-22
run rc1 "$tmp/r1.json"
want="Runner 2.340.0 released 2026-12-19; pool stops by 2027-02-20"
b="$(body)"
[ "$rc" = 0 ] && [ "$(calls issue create)" = 1 ] &&
	[ "$(argafter 'issue create' --label)" = runner-pool-runner-bump ] &&
	[ "$(argafter 'issue create' --title)" = "$want" ] &&
	grep -q '^::warning::' <<<"$out" &&
	grep -q 'First newer release: 2.340.0' <<<"$b" &&
	grep -q '63 days after the first runner release newer than it' <<<"$b" &&
	grep -q 'critical security update' <<<"$b" &&
	grep -q 'Newest release: \*\*2.340.1\*\*' <<<"$b" &&
	grep -q 'runnerpool/scripts/bump-pins.sh 2.340.1' <<<"$b" &&
	pass "rc 1: one raise with the exact title and every body section, ::warning::, exit 0" ||
	fail "rc 1: rc $rc, title '$(argafter 'issue create' --title)'"

export STUB_GH_EXISTING=12
rc=0
out="$(RELEASES_JSON="$tmp/r1.json" WORK_DIR="$tmp/work.rc1u" "$ALARM" 2>&1)" || rc=$?
[ "$rc" = 0 ] && [ "$(calls issue comment)" = 1 ] && [ "$(calls issue edit)" = 1 ] &&
	pass "rc 1 with an open alarm: commented and retitled" || fail "rc 1 update: rc $rc"

releases "$tmp/r3.json" v2.338.2@2026-10-26 v2.339.1@2026-12-16
dockerfile "$tmp/Dockerfile.old" 2.338.0
fresh rc3
rc=0
out="$(DOCKERFILE="$tmp/Dockerfile.old" RELEASES_JSON="$tmp/r3.json" WORK_DIR="$tmp/work.rc3" "$ALARM" 2>&1)" || rc=$?
[ "$rc" = 1 ] && [ "$(argafter 'issue create' --title)" = "URGENT — Runner 2.338.2 released 2026-10-26; pool stops by 2026-12-28" ] &&
	pass "rc 3: URGENT title, exit 1" || fail "rc 3: rc $rc, title '$(argafter 'issue create' --title)'"

printf 'not json' >"$tmp/r2.json"
run rc2 "$tmp/r2.json"
[ "$rc" = 1 ] && [ "$(issuecalls)" = 0 ] && grep -q '::error::.*the bump alarm is blind, not clear' <<<"$out" &&
	pass "rc 2: ::error:: blind, no issue call, exit 1" || fail "rc 2: rc $rc, $(issuecalls) issue call(s)"

fresh helperfail
export STUB_GH_WRITE_FAIL=1
rc=0
RELEASES_JSON="$tmp/r1.json" WORK_DIR="$tmp/work.hf" "$ALARM" >/dev/null 2>&1 || rc=$?
[ "$rc" != 0 ] && pass "a helper failure exits non-zero" || fail "helper failure: exit 0"

finish
