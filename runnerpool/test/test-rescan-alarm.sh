#!/usr/bin/env bash
#
# test-rescan-alarm.sh — TC-1222-43: rescan-alarm.sh raises one
# runner-pool-rescan issue through the real scripts/raise-alarm.sh, against
# stub-gh. No network.
#
# Run: runnerpool/test/test-rescan-alarm.sh
set -uo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "$0")/lib.sh"
ALARM="$rp/scripts/rescan-alarm.sh"
URL="https://github.com/geekdojo/rasputin-control-plane/actions/runs/123"

printf 'runner\tarm64\tCVE-2026-0001\tlibfoo\ncoordinator\tamd64\tCVE-2026-0002\tstdlib\n' >"$tmp/failures.txt"
fresh two
rc=0
"$ALARM" "$tmp/failures.txt" "$URL" >/dev/null 2>&1 || rc=$?
b="$(cat "$STUB_GH_LOG.body.1" 2>/dev/null)"
[ "$rc" = 0 ] && [ "$(calls issue create)" = 1 ] &&
	[ "$(argafter 'issue create' --label)" = runner-pool-rescan ] &&
	[ "$(argafter 'issue create' --title)" = "Runner pool images: 2 new fixable High/Critical findings" ] &&
	grep -qF '| runner | arm64 | CVE-2026-0001 | libfoo |' <<<"$b" &&
	grep -qF '| coordinator | amd64 | CVE-2026-0002 | stdlib |' <<<"$b" &&
	grep -qF "Run: $URL" <<<"$b" &&
	pass "two findings: one runner-pool-rescan issue naming image, arch, CVE, package and the run" ||
	fail "two findings: rc $rc, title '$(argafter 'issue create' --title)'"

: >"$tmp/empty.txt"
for c in "empty:$tmp/empty.txt" "missing:$tmp/none.txt"; do
	fresh "${c%%:*}"
	rc=0
	"$ALARM" "${c#*:}" "$URL" >/dev/null 2>&1 || rc=$?
	b="$(cat "$STUB_GH_LOG.body.1" 2>/dev/null)"
	t="$(argafter 'issue create' --title)"
	[ "$rc" = 0 ] && [ "$(calls issue create)" = 1 ] && grep -qF "Run: $URL" <<<"$b" &&
		[ "$t" = "Runner pool image rescan failed before it reported any findings" ] &&
		! grep -q '0 new' <<<"$t" &&
		pass "${c%%:*} failures file: still raised, with the run URL, and no '0 findings' title" ||
		fail "${c%%:*} failures file: rc $rc, title '$t'"
done

fresh helperfail
export STUB_GH_WRITE_FAIL=1
rc=0
"$ALARM" "$tmp/failures.txt" "$URL" >/dev/null 2>&1 || rc=$?
[ "$rc" != 0 ] && pass "a helper failure exits non-zero" || fail "helper failure: exit 0"

finish
