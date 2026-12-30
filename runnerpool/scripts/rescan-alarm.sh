#!/usr/bin/env bash
#
# rescan-alarm.sh FAILURES_FILE RUN_URL — raise or update the
# runner-pool-rescan issue after the weekly rescan of the current pins failed.
#
# The rescan job runs ci-images.sh on the pinned inputs every week, so a
# vulnerability published after the last bump turns it red. A red scheduled
# run reaches nobody, so its `if: failure()` step runs this, which hands the
# result to a session as an issue. The fix is almost always a snapshot bump
# (runnerpool/scripts/bump-pins.sh), and a reviewed register row otherwise.
#
# FAILURES_FILE is image-scan.sh's scan-failures.txt: one tab-separated line
# per unregistered fixable High or Critical finding, "image arch CVE package".
# It is missing or empty when the job failed before the gate wrote it (a
# build or a test failure, or a scan that crashed); the issue is still
# raised, saying so and naming the run, so a crashed rescan is not silent.
#
# Environment: GITHUB_REPOSITORY and GH_TOKEN for scripts/raise-alarm.sh.
set -euo pipefail

if [ "$#" -ne 2 ]; then
	echo "::error::rescan-alarm.sh needs FAILURES_FILE RUN_URL; got $# argument(s)." >&2
	exit 2
fi
failures="$1"
run_url="$2"
here="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "$here/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
body="$work/body.md"

n=0
if [ -s "$failures" ]; then
	n="$(grep -c . "$failures" || true)"
fi

if [ "$n" -gt 0 ]; then
	title="Runner pool images: $n new fixable High/Critical findings"
	{
		echo "The weekly rescan of the runner pool images found fixable High or Critical"
		echo "vulnerabilities that \`.github/image-scan-register.tsv\` does not cover."
		echo
		echo "| Image | Arch | Advisory | Package |"
		echo "|---|---|---|---|"
		while IFS=$'\t' read -r image arch cve pkg; do
			[ -n "$image" ] || continue
			printf '| %s | %s | %s | %s |\n' "$image" "$arch" "$cve" "$pkg"
		done <"$failures"
	} >"$body"
else
	title="Runner pool image rescan failed before it reported any findings"
	{
		echo "The weekly rescan of the runner pool images failed, and its scan gate wrote no"
		echo "findings: the build, the functional test or the scan itself failed first. The"
		echo "images were NOT shown to be clean. Read the run log."
	} >"$body"
fi
{
	echo
	echo "Run: $run_url"
	echo
	echo "**Fix.** Bump the Ubuntu snapshot with \`runnerpool/scripts/bump-pins.sh\` (a reviewed PR;"
	echo "green CI proves the rebuilt images pass the gate). A finding with no fix yet gets a reviewed"
	echo "row in \`.github/image-scan-register.tsv\`, with its reason and issue."
} >>"$body"

"$repo_root/scripts/raise-alarm.sh" runner-pool-rescan \
	"Runner pool image scan found new fixable vulnerabilities" "$title" "$body"
