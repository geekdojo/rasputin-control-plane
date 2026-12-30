#!/usr/bin/env bash
#
# raise-alarm.sh — raise or update the one open alarm issue for a label.
#
# A red scheduled run reaches nobody: nothing hands it to a session. An open,
# labelled issue does, which is why leaf-expiry.yml raised one, and the runner
# pool's runner-version and rescan alarms need the same thing. This is that
# step, taken out of leaf-expiry.yml so the three alarms share one copy
# (ARCH-DRY) instead of three drifting ones.
#
#   1. Find the open issue carrying <label>. A `gh issue list` failure exits
#      non-zero: an alarm that cannot see whether it is already open has not
#      been raised.
#   2. If there is one, comment <body-file> on it and set its title to <title>,
#      so the title always carries the current numbers and severity.
#   3. Otherwise create the label (one that already exists is fine) and open
#      the issue.
#
# The title and body arrive as one argument and one file, and reach gh as one
# argument each: nothing here is re-parsed by a shell, so a title carrying
# data (a certificate subject, a version string) cannot run anything.
#
# Usage:
#   GITHUB_REPOSITORY=owner/repo GH_TOKEN=… \
#     scripts/raise-alarm.sh <label> <label-description> <title> <body-file>
#
# Tests: scripts/test-raise-alarm.sh.

set -euo pipefail

if [ "$#" -ne 4 ]; then
	echo "::error::raise-alarm.sh needs <label> <label-description> <title> <body-file>; got $# argument(s)." >&2
	exit 2
fi
label="$1"
description="$2"
title="$3"
body="$4"
repo="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must name the repository the alarm is raised in}"

if [ ! -s "$body" ]; then
	echo "::error::the alarm body file '$body' is missing or empty; refusing to raise an alarm that says nothing." >&2
	exit 1
fi

if ! existing="$(gh issue list --repo "$repo" --state open --label "$label" --limit 1 \
	--json number -q '.[0].number // empty')"; then
	echo "::error::could not list open '$label' issues in $repo; the alarm was not raised." >&2
	exit 1
fi

if [ -n "$existing" ]; then
	gh issue comment "$existing" --repo "$repo" --body-file "$body"
	gh issue edit "$existing" --repo "$repo" --title "$title"
	echo "updated existing alarm #$existing"
else
	# The label may already exist (it outlives its last issue), and gh fails
	# on that; any other failure surfaces at `issue create`, which needs it.
	gh label create "$label" --repo "$repo" --description "$description" --color B60205 2>/dev/null || true
	gh issue create --repo "$repo" --title "$title" --label "$label" --body-file "$body"
fi
