# shellcheck shell=bash disable=SC2034  # sourced: its variables are used by the sourcing test
# lib.sh — shared helpers for the runnerpool script tests. Sourced, not run.
#
# Sets $tmp (removed on exit) and a PATH whose first entry holds stub-gh as
# `gh`, and provides pass/fail counting, releases-fixture writing and the
# call-log readers the alarm tests use.

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
rp="$(cd "$here/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/bin"
cp "$here/stub-gh" "$tmp/bin/gh"
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH" GITHUB_REPOSITORY=geekdojo/stub

fails=0
fail() { echo "FAIL: $*" >&2; fails=$((fails + 1)); }
pass() { echo "ok: $*"; }
finish() {
	if [ "$fails" -gt 0 ]; then
		echo "$fails case(s) failed" >&2
		exit 1
	fi
	echo "all cases passed"
}

# releases FILE SPEC... — a releases array. SPEC is tag@YYYY-MM-DD, with an
# optional :draft or :pre suffix, or tag@- for a release with no published_at.
releases() {
	python3 - "$@" <<'PY'
import json, sys
out, specs = sys.argv[1], sys.argv[2:]
rel = []
for s in specs:
    flag = ""
    if s.endswith(":draft") or s.endswith(":pre"):
        s, flag = s.rsplit(":", 1)
    tag, date = s.split("@")
    r = {"tag_name": tag, "draft": flag == "draft", "prerelease": flag == "pre"}
    if date != "-":
        r["published_at"] = date + "T15:00:00Z"
    rel.append(r)
json.dump(rel, open(out, "w"))
PY
}

# dockerfile FILE VERSION — a minimal Dockerfile pinning RUNNER_VERSION.
dockerfile() { printf 'FROM scratch\nARG RUNNER_VERSION=%s\n' "$2" >"$1"; }

# fresh NAME — a new stub call log and a clean stub configuration.
fresh() {
	export STUB_GH_LOG="$tmp/log.$1"
	rm -f "$STUB_GH_LOG" "$STUB_GH_LOG".body.*
	: >"$STUB_GH_LOG"
	unset STUB_GH_EXISTING STUB_GH_LIST_FAIL STUB_GH_LABEL_EXISTS STUB_GH_WRITE_FAIL STUB_GH_API_FILE
}

# calls A B — how many recorded calls start "A B".
calls() { grep -c "^$1"$'\x1f'"$2" "$STUB_GH_LOG" || true; }
# issuecalls — how many recorded calls are issue calls.
issuecalls() { grep -c "^issue"$'\x1f' "$STUB_GH_LOG" || true; }

# argafter "A B" FLAG — the field after FLAG in the first recorded "A B" call.
argafter() {
	python3 - "$STUB_GH_LOG" "$1" "$2" <<'PY'
import sys
log, call, flag = sys.argv[1:]
for line in open(log, encoding="utf-8"):
    f = line.rstrip("\n").split("\x1f")
    if " ".join(f[:2]) == call and flag in f:
        print(f[f.index(flag) + 1])
        break
PY
}
