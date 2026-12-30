#!/usr/bin/env bash
#
# test-check-pins.sh — TC-1222-38: check-pins.sh's window and exit codes, from
# fixture releases (RELEASES_JSON) and a pinned NOW. No network.
#
# Run: runnerpool/test/test-check-pins.sh
set -uo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "$0")/lib.sh"
CHECK="$rp/scripts/check-pins.sh"

# run NAME PIN NOW RELEASES_FILE — runs check-pins; sets $rc and $out.
run() {
	out="$tmp/out.$1"
	mkdir -p "$out"
	dockerfile "$tmp/Dockerfile.$1" "$2"
	rc=0
	DOCKERFILE="$tmp/Dockerfile.$1" NOW="$3" RELEASES_JSON="$4" OUT_DIR="$out" \
		"$CHECK" >"$out/stdout" 2>"$out/stderr" || rc=$?
}
j() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$out/report.json" "$1"; }

releases "$tmp/current.json" v2.339.0@2026-12-10 v2.339.1@2026-12-16
run current 2.339.1 2026-12-29 "$tmp/current.json"
[ "$rc" = 0 ] && [ "$(j firstNewer)" = None ] && pass "pin is the newest stable release: exit 0" ||
	fail "pin current: rc $rc"

releases "$tmp/ten.json" v2.339.1@2026-12-16 v2.340.0@2026-12-19
run ten 2.339.1 2026-12-29 "$tmp/ten.json"
[ "$rc" = 1 ] && [ "$(j firstNewer)" = 2.340.0 ] && [ "$(j firstNewerPublished)" = 2026-12-19 ] &&
	[ "$(j windowEnd)" = 2027-02-20 ] && [ "$(j ageDays)" = 10 ] &&
	pass "one newer release, 10 days old: exit 1, release, date, window end and age reported" ||
	fail "ten days: rc $rc, $(cat "$out/report.json" 2>/dev/null)"

releases "$tmp/live.json" v2.338.0@2026-10-01 v2.338.2@2026-10-26 v2.339.0@2026-12-10 v2.339.1@2026-12-16
run live 2.338.0 2026-12-29 "$tmp/live.json"
[ "$rc" = 3 ] && [ "$(j firstNewer)" = 2.338.2 ] && [ "$(j windowEnd)" = 2026-12-28 ] &&
	[ "$(j ageDays)" = 64 ] && [ "$(j newest)" = 2.339.1 ] && ! grep -q 2027-02-17 "$out/report.json" "$out/report.txt" &&
	pass "the 2.338.0 shape: exit 3, measured from 2.338.2, window end 2026-12-28, age 64, newest 2.339.1" ||
	fail "2.338.0 shape: rc $rc, $(cat "$out/report.json" 2>/dev/null)"

releases "$tmp/patch.json" v2.339.1@2026-11-01 v2.340.0@2026-11-20 v2.340.1@2026-12-24
run patch 2.339.1 2026-12-29 "$tmp/patch.json"
[ "$rc" = 3 ] && [ "$(j firstNewer)" = 2.340.0 ] && [ "$(j ageDays)" = 39 ] &&
	pass "30+ day newer release with a 5-day patch: exit 3, age from the older release" ||
	fail "patch: rc $rc, $(cat "$out/report.json" 2>/dev/null)"

releases "$tmp/pre.json" v2.339.1@2026-12-16 v2.340.0@2026-12-20:draft v2.341.0@2026-12-21:pre
run pre 2.339.1 2026-12-29 "$tmp/pre.json"
[ "$rc" = 0 ] && pass "a draft and a prerelease newer than the pin are ignored: exit 0" || fail "drafts: rc $rc"

releases "$tmp/nodate.json" v2.339.1@2026-12-16 v2.340.0@-
printf 'not json' >"$tmp/nonjson.json"
printf '[]' >"$tmp/empty.json"
for c in "unreadable:$tmp/does-not-exist.json" "nonjson:$tmp/nonjson.json" "empty:$tmp/empty.json" "nodate:$tmp/nodate.json"; do
	run "${c%%:*}" 2.339.1 2026-12-29 "${c#*:}"
	[ "$rc" = 2 ] && grep -q '::error::' "$out/stderr" && pass "${c%%:*} releases: exit 2, never 0" ||
		fail "${c%%:*} releases: rc $rc"
done

# Without RELEASES_JSON it asks gh; a failed gh api is blind (2), not clear.
fresh api
dockerfile "$tmp/Dockerfile.api" 2.339.1
rc=0
DOCKERFILE="$tmp/Dockerfile.api" OUT_DIR="$tmp" "$CHECK" >/dev/null 2>&1 || rc=$?
[ "$rc" = 2 ] && pass "unreadable gh api: exit 2" || fail "gh api failure: rc $rc"
export STUB_GH_API_FILE="$tmp/current.json"
rc=0
DOCKERFILE="$tmp/Dockerfile.api" OUT_DIR="$tmp" NOW=2026-12-29 "$CHECK" >/dev/null 2>&1 || rc=$?
[ "$rc" = 0 ] && pass "gh api answer read: exit 0" || fail "gh api answer: rc $rc"

finish
