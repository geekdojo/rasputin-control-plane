#!/usr/bin/env bash
#
# test-raise-alarm.sh — tests for scripts/raise-alarm.sh, and for
# leaf-expiry.yml's "Raise or update the alarm" step, which calls it.
#
# Run:  ./scripts/test-raise-alarm.sh
#
# Every case runs against runnerpool/test/stub-gh (through runnerpool/test/lib.sh), first on PATH as `gh`, which
# records each call's arguments as separate fields. No network, no token.
#
#   TC-1222-40  create (label tolerated), comment + retitle, list failure, and
#               a title full of shell metacharacters reaching gh as ONE literal
#               argument.
#   TC-1222-41  the leaf-expiry step, lifted out of the workflow file and run on
#               a fixture report at rc 1: its body is today's text, it opens a
#               leaf-expiry issue titled "Signing leaf expires in N days —
#               <severity>", and with one open it comments and retitles it.

set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
HELPER="$root/scripts/raise-alarm.sh"
# The stub gh, the call-log readers and the pass/fail counting are shared with
# the runner pool's alarm tests.
# shellcheck source-path=SCRIPTDIR source=../runnerpool/test/lib.sh
. "$root/runnerpool/test/lib.sh"

printf 'alarm body\n' >"$tmp/body.md"

# ── TC-1222-40 ───────────────────────────────────────────────────────────────
fresh create
export STUB_GH_LABEL_EXISTS=1
if "$HELPER" test-alarm "A test alarm" "Alarm title" "$tmp/body.md" >/dev/null; then
	[ "$(calls issue create)" = 1 ] && [ "$(calls issue comment)" = 0 ] &&
		[ "$(argafter 'issue create' --title)" = "Alarm title" ] &&
		[ "$(argafter 'issue create' --label)" = test-alarm ] &&
		cmp -s "$STUB_GH_LOG.body.1" "$tmp/body.md" &&
		pass "no open issue: label tolerated, one issue opened with title, label and body" ||
		fail "no open issue: wrong calls: $(tr '\037' ' ' <"$STUB_GH_LOG")"
else
	fail "no open issue: helper failed although only 'label exists' failed"
fi

fresh update
export STUB_GH_EXISTING=42
if "$HELPER" test-alarm "A test alarm" "New title" "$tmp/body.md" >/dev/null; then
	[ "$(calls issue create)" = 0 ] && [ "$(calls issue comment)" = 1 ] && [ "$(calls issue edit)" = 1 ] &&
		[ "$(argafter 'issue edit' --title)" = "New title" ] &&
		grep -q "^issue"$'\x1f'"comment"$'\x1f'"42"$'\x1f' "$STUB_GH_LOG" &&
		pass "one open issue: commented and retitled, no second issue" ||
		fail "one open issue: wrong calls: $(tr '\037' ' ' <"$STUB_GH_LOG")"
else
	fail "one open issue: helper failed"
fi

fresh listfail
export STUB_GH_LIST_FAIL=1
if "$HELPER" test-alarm "A test alarm" "T" "$tmp/body.md" >/dev/null 2>&1; then
	fail "list failure: helper exited 0"
else
	[ "$(calls issue create)" = 0 ] && [ "$(calls issue comment)" = 0 ] &&
		pass "list failure: non-zero exit, nothing opened" ||
		fail "list failure: an issue call was still made"
fi

fresh meta
evil='Runner $(touch '"$tmp"'/pwned) `id`; echo hi'
if "$HELPER" test-alarm "A test alarm" "$evil" "$tmp/body.md" >/dev/null; then
	[ "$(argafter 'issue create' --title)" = "$evil" ] && [ ! -e "$tmp/pwned" ] &&
		pass "metacharacter title reaches gh as one literal argument" ||
		fail "metacharacter title was altered or executed"
else
	fail "metacharacter title: helper failed"
fi

fresh nobody
if "$HELPER" test-alarm "A test alarm" "T" "$tmp/missing.md" >/dev/null 2>&1; then
	fail "missing body: helper exited 0"
else
	[ "$(calls issue create)" = 0 ] && pass "missing body: refused, nothing opened" || fail "missing body: an issue was opened"
fi

# ── TC-1222-41 ───────────────────────────────────────────────────────────────
# Lift the step's run: block out of the workflow by indentation (no YAML
# parser on a stock runner), so the test runs the text the workflow runs.
step="$tmp/leaf-step.sh"
python3 - "$root/.github/workflows/leaf-expiry.yml" "$step" <<'PY'
import sys
src, out = sys.argv[1:]
lines = open(src, encoding="utf-8").read().splitlines()
i = next(n for n, l in enumerate(lines) if l.strip() == "- name: Raise or update the alarm")
j = next(n for n in range(i, len(lines)) if lines[n].strip() == "run: |")
indent = len(lines[j]) - len(lines[j].lstrip()) + 2
body = []
for l in lines[j + 1:]:
    if l.strip() and len(l) - len(l.lstrip()) < indent:
        break
    body.append(l[indent:])
open(out, "w", encoding="utf-8").write("\n".join(body) + "\n")
PY

leafdir="$tmp/leaf"
mkdir -p "$leafdir/scripts"
cp "$HELPER" "$leafdir/scripts/raise-alarm.sh"
printf '{"soonestDays": 80, "critDays": 90, "warnDays": 120}\n' >"$leafdir/report.json"
printf 'rasputin-os leaf CN=fixture expires in 80 days\n' >"$leafdir/report.txt"

fresh leaf-create
if (cd "$leafdir" && bash -e "$step" >/dev/null); then
	b="$STUB_GH_LOG.body.1"
	[ "$(calls issue create)" = 1 ] &&
		[ "$(argafter 'issue create' --title)" = "Signing leaf expires in 80 days — OVERDUE — the rollback window is being consumed" ] &&
		[ "$(argafter 'issue create' --label)" = leaf-expiry ] &&
		grep -q '^A publisher signing leaf is approaching expiry\.$' "$b" &&
		grep -q 'every artifact it ever signed stops' "$b" &&
		grep -q '^\*\*Status: OVERDUE — the rollback window is being consumed\*\* — soonest expiry in \*\*80 days\*\*\.$' "$b" &&
		grep -q 'CN=fixture expires in 80 days' "$b" &&
		grep -q 'scripts/pki-init.sh --rotate-leaf --leaf-num <NNN>' "$b" &&
		pass "leaf-expiry step: today's body, one leaf-expiry issue with the day count and severity" ||
		fail "leaf-expiry step (create): $(tr '\037' ' ' <"$STUB_GH_LOG")"
else
	fail "leaf-expiry step (create) failed"
fi

fresh leaf-update
export STUB_GH_EXISTING=7
printf '{"soonestDays": 100, "critDays": 90, "warnDays": 120}\n' >"$leafdir/report.json"
rm -f "$leafdir/body.md"
if (cd "$leafdir" && bash -e "$step" >/dev/null); then
	[ "$(calls issue create)" = 0 ] && [ "$(calls issue comment)" = 1 ] &&
		[ "$(argafter 'issue edit' --title)" = "Signing leaf expires in 100 days — rotate now" ] &&
		pass "leaf-expiry step: an open alarm is commented and retitled to the current days and severity" ||
		fail "leaf-expiry step (update): $(tr '\037' ' ' <"$STUB_GH_LOG")"
else
	fail "leaf-expiry step (update) failed"
fi

finish
