#!/usr/bin/env bash
#
# check-pins.sh — how long until GitHub stops assigning jobs to the runner
# version the runner image pins.
#
# The runner image disables self-update (ghclient.RunnerSetting), so the
# runner moves only by a reviewed image bump. GitHub's side of that bargain is
# a deadline: it stops queueing jobs to a runner 63 days after the FIRST runner
# release newer than it, and at once when it marks a release a critical
# security update. This measures the 63-day clock, from that first newer
# release: a pin at 2.338.0 is measured from 2.338.2 (2026-10-26, window end
# 2026-12-28), not from the newest release. GitHub's own runtime_deprecates_at
# runs 0 to 17 days later than first-newer + 63 on the versions checked, so
# this errs early, which is the safe side.
#
# Same contract as scripts/check-leaf-expiry.sh: one run, a human report on
# stdout and in report.txt, the numbers in report.json, the verdict in the
# exit code.
#
#   0  no stable release newer than the pin
#   1  the first newer release is less than 30 days old
#   3  it is 30 days old or more, or the window end has passed
#   2  the releases could not be read, or the answer is malformed. Never read
#      as "no newer release": a check that cannot see is blind, not clear.
#
# Drafts and prereleases are ignored. Inputs, all with real defaults:
#   RELEASES_JSON  a file holding the releases array (tests); default: gh api
#   NOW            "now", ISO 8601 (tests pin it); default: date -u
#   DOCKERFILE     the runner Dockerfile whose RUNNER_VERSION is the pin
#   OUT_DIR        where report.txt and report.json go; default: .
#
# Tests: runnerpool/test/test-check-pins.sh.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
DOCKERFILE="${DOCKERFILE:-$here/../images/runner/Dockerfile}"
OUT_DIR="${OUT_DIR:-.}"
NOW="${NOW:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"

blind() {
	echo "::error::$1" >&2
	exit 2
}

pin="$(sed -n -E 's/^ARG RUNNER_VERSION=([0-9]+\.[0-9]+\.[0-9]+)$/\1/p' "$DOCKERFILE" 2>/dev/null || true)"
[ -n "$pin" ] || blind "no 'ARG RUNNER_VERSION=X.Y.Z' line in $DOCKERFILE, so there is no pin to check."

releases="$(mktemp)"
trap 'rm -f "$releases"' EXIT
if [ -n "${RELEASES_JSON:-}" ]; then
	cp "$RELEASES_JSON" "$releases" 2>/dev/null || blind "the releases file '$RELEASES_JSON' cannot be read."
else
	gh api 'repos/actions/runner/releases?per_page=100' >"$releases" ||
		blind "could not read the actions/runner releases from the GitHub API."
fi
mkdir -p "$OUT_DIR"

rc=0
PIN="$pin" NOW="$NOW" OUT_DIR="$OUT_DIR" python3 - "$releases" <<'PY' || rc=$?
import datetime as dt, json, os, re, sys

WINDOW, URGENT = 63, 30
pin_s, now_s, out = os.environ["PIN"], os.environ["NOW"], os.environ["OUT_DIR"]

def blind(msg):
    print(f"::error::{msg}", file=sys.stderr)
    sys.exit(2)

def version(tag):
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", tag or "")
    return tuple(int(x) for x in m.groups()) if m else None

def when(s):
    try:
        return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).date()
    except (AttributeError, ValueError):
        return None

try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        data = json.load(fh)
except (OSError, ValueError) as exc:
    blind(f"the runner releases are not JSON ({exc}).")
if not isinstance(data, list) or not data:
    blind("the runner releases answer is not a non-empty array.")
now = when(now_s)
if now is None:
    blind(f"NOW '{now_s}' is not an ISO 8601 time.")
pin = version(pin_s)

stable = []
for r in data:
    if not isinstance(r, dict) or "tag_name" not in r:
        blind("a runner release has no tag_name; the answer is malformed.")
    if r.get("draft") or r.get("prerelease"):
        continue
    v, d = version(r["tag_name"]), when(r.get("published_at"))
    if v is None:
        blind(f"stable release tag '{r['tag_name']}' is not a version.")
    if d is None:
        blind(f"stable release {r['tag_name']} has no published_at.")
    stable.append((v, d))
if not stable:
    blind("the answer holds no stable runner release at all.")

fmt = lambda v: ".".join(map(str, v))
newest = max(stable)
newer = sorted(s for s in stable if s[0] > pin)
report = {"pin": pin_s, "now": now.isoformat(), "newest": fmt(newest[0]),
          "firstNewer": None, "firstNewerPublished": None, "windowEnd": None, "ageDays": None}
if not newer:
    rc = 0
    lines = [f"Runner pin {pin_s} is current: no stable release is newer (newest {fmt(newest[0])})."]
else:
    first_v, first_d = newer[0]
    end = first_d + dt.timedelta(days=WINDOW)
    age = (now - first_d).days
    rc = 3 if age >= URGENT or now > end else 1
    report.update(firstNewer=fmt(first_v), firstNewerPublished=first_d.isoformat(),
                  windowEnd=end.isoformat(), ageDays=age)
    lines = [
        f"Runner pin:          {pin_s}",
        f"First newer release: {fmt(first_v)}, published {first_d.isoformat()} ({age} days ago)",
        f"Window end:          {end.isoformat()} (first newer release + {WINDOW} days)",
        f"Newest release:      {fmt(newest[0])}",
    ]
    if rc == 3:
        lines.append(f"URGENT: {age} days since the first newer release (alarm at {URGENT}).")
report["rc"] = rc
with open(os.path.join(out, "report.json"), "w", encoding="utf-8") as fh:
    json.dump(report, fh, indent=2)
    fh.write("\n")
with open(os.path.join(out, "report.txt"), "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines) + "\n")
print("\n".join(lines))
sys.exit(rc)
PY
exit "$rc"
