#!/usr/bin/env bash
#
# runner-version-alarm.sh — the runner bump alarm: run check-pins.sh and route
# its exit code. This is the runner-version job's only step, so the routing
# lives here, where test-runner-version-alarm.sh can drive every branch with
# fixtures, and not in workflow YAML, where only a real runner release would
# ever exercise it.
#
#   check-pins rc 0  nothing newer: exit 0, raise nothing.
#   check-pins rc 2  blind: ::error::, exit 1, raise nothing (there is nothing
#                    true to say in an issue, and a red run is the signal).
#   check-pins rc 1  a newer release, under 30 days old: raise or update the
#                    runner-pool-runner-bump issue, ::warning::, exit 0.
#   check-pins rc 3  30 days or more, or past the window end: the same issue,
#                    titled URGENT, and exit 1.
#
# A failure to raise the issue exits non-zero whatever the rc was.
#
# Environment: as check-pins.sh (RELEASES_JSON, NOW, DOCKERFILE), plus
# GITHUB_REPOSITORY and GH_TOKEN for scripts/raise-alarm.sh. WORK_DIR holds
# the report and the issue body; default: a temporary directory.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "$here/../.." && pwd)"
work="${WORK_DIR:-$(mktemp -d)}"
mkdir -p "$work"

rc=0
OUT_DIR="$work" "$here/check-pins.sh" || rc=$?

case "$rc" in
	0) exit 0 ;;
	1|3) ;;
	2)
		echo "::error::could not read the runner releases; the bump alarm is blind, not clear"
		exit 1 ;;
	*)
		echo "::error::check-pins.sh exited $rc, which it never should; the bump alarm is blind, not clear"
		exit 1 ;;
esac

field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$work/report.json" "$1"; }
first="$(field firstNewer)"
published="$(field firstNewerPublished)"
window_end="$(field windowEnd)"
age="$(field ageDays)"
newest="$(field newest)"
pin="$(field pin)"

title="Runner $first released $published; pool stops by $window_end"
[ "$rc" = 3 ] && title="URGENT — $title"

# Quoted heredocs and files only: nothing from the releases answer reaches a
# shell as code.
body="$work/body.md"
cat >"$body" <<'PREAMBLE'
The runner pool's runner image pins an Actions runner that is no longer the newest.

**Why this has a deadline.** Self-update is disabled in the pool (the runner moves only by a
reviewed image bump; `ghclient.RunnerSetting` in `runnerpool/internal/ghclient`). GitHub stops
assigning jobs to a runner **63 days after the first runner release newer than it**. When GitHub
marks a runner release a **critical security update**, it stops assigning jobs to older runners
**at once**, so the pool stops until the image is bumped.

PREAMBLE
{
	echo "**Status:** pin $pin; first newer release $first, published $published, $age days ago; the pool stops by **$window_end**. Newest release: **$newest**."
	echo
	echo '```'
	cat "$work/report.txt"
	echo '```'
	echo
	echo "**Bump procedure** (\`runnerpool/README.md\`, \"Bumping the runner\"):"
	echo
	echo "1. \`runnerpool/scripts/bump-pins.sh $newest <gh-version>\` rewrites the snapshot, runner and gh pins in \`runnerpool/images/runner/Dockerfile\`."
	echo "2. Open a PR; a fresh review and green CI (the \`images\` job builds, tests and scans both images); merge."
	echo "3. Bryce pushes a \`runner-pool-v<CalVer>\` tag and approves the \`runner-pool-publish\` environment."
	echo "4. A follow-up PR adds the old runner digests to \`runnerpool/worker-images.retired.json\` as \`deprecated\`."
} >>"$body"

"$repo_root/scripts/raise-alarm.sh" runner-pool-runner-bump \
	"Runner pool runner image needs a runner bump" "$title" "$body"

if [ "$rc" = 3 ]; then
	echo "::error::$title"
	exit 1
fi
echo "::warning::$title"
