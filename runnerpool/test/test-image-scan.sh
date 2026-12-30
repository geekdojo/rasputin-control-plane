#!/usr/bin/env bash
#
# test-image-scan.sh — TC-1222-28: image-scan.sh's gate against fixture Trivy
# reports and registers; and that `install` fetches Trivy with curl's bounded
# retry, over HTTPS only, failing on an HTTP error. No network, no Trivy: a
# stub curl on PATH records its arguments.
#
# Run: runnerpool/test/test-image-scan.sh
set -uo pipefail
# shellcheck source-path=SCRIPTDIR source=lib.sh
. "$(dirname "$0")/lib.sh"
SCAN="$rp/scripts/image-scan.sh"
HEADER=$'advisory\tpackage\timage\tseverity\treason\tissue'

# report FILE [CVE PKG SEVERITY FIXED]... — a Trivy schema-2 report.
report() {
	python3 - "$@" <<'PY'
import json, sys
out, a = sys.argv[1], sys.argv[2:]
vulns = [{"VulnerabilityID": a[i], "PkgName": a[i + 1], "Severity": a[i + 2],
          "InstalledVersion": "1.0", "FixedVersion": a[i + 3]} for i in range(0, len(a), 4)]
json.dump({"SchemaVersion": 2, "ArtifactName": "fixture",
           "Results": [{"Target": "fixture (ubuntu 24.04)", "Vulnerabilities": vulns}]}, open(out, "w"))
PY
}
# run NAME [REGISTER_ROW]... — gate dir $tmp/NAME for runner:arm64; sets $rc.
gate() {
	local d="$tmp/$1"
	shift
	{ echo "$HEADER"; for r in "$@"; do echo "$r"; done; } >"$d/register.tsv"
	rc=0
	IMAGE_SCAN_REGISTER="$d/register.tsv" "$SCAN" gate "$d" runner:arm64 >"$d/log" 2>&1 || rc=$?
}
mk() { mkdir -p "$tmp/$1"; report "$tmp/$1/trivy-runner-arm64.json" "${@:2}"; }

mk unregistered CVE-2026-1111 libfoo HIGH 1.1 CVE-2026-2222 libbar MEDIUM 2.0 CVE-2026-3333 libbaz CRITICAL ""
gate unregistered
[ "$rc" = 1 ] && grep -q 'runner arm64: fixed HIGH CVE-2026-1111 in libfoo' "$tmp/unregistered/log" &&
	[ "$(cat "$tmp/unregistered/scan-failures.txt")" = $'runner\tarm64\tCVE-2026-1111\tlibfoo' ] &&
	pass "an unregistered fixed High fails, naming image, arch and CVE; one line in scan-failures.txt" ||
	fail "unregistered: rc $rc"

mk registered CVE-2026-1111 libfoo HIGH 1.1
gate registered $'CVE-2026-1111\tlibfoo\trunner\tHIGH\tno fix in noble yet\tgeekdojo/geekdojo-brain#1'
[ "$rc" = 0 ] && grep -q 'CVE-2026-1111' "$tmp/registered/scan-accepted.tsv" && [ ! -s "$tmp/registered/scan-failures.txt" ] &&
	pass "the same finding with a full register row passes and appears in scan-accepted.tsv" ||
	fail "registered: rc $rc"

for c in reason issue; do
	mk "no$c" CVE-2026-1111 libfoo HIGH 1.1
	if [ "$c" = reason ]; then row=$'CVE-2026-1111\tlibfoo\trunner\tHIGH\t \tgeekdojo/geekdojo-brain#1'
	else row=$'CVE-2026-1111\tlibfoo\trunner\tHIGH\tno fix yet\t'; fi
	gate "no$c" "$row"
	[ "$rc" = 1 ] && pass "a row with an empty $c fails" || fail "empty $c: rc $rc"
done

mkdir -p "$tmp/missing" "$tmp/empty" "$tmp/shape"
gate missing
[ "$rc" = 1 ] && pass "a missing report fails" || fail "missing report: rc $rc"
: >"$tmp/empty/trivy-runner-arm64.json"
gate empty
[ "$rc" = 1 ] && pass "an empty report fails" || fail "empty report: rc $rc"
printf '{"Results": []}' >"$tmp/shape/trivy-runner-arm64.json"
gate shape
[ "$rc" = 1 ] && pass "a wrongly shaped report fails" || fail "wrong shape: rc $rc"

mk stale
gate stale $'CVE-2026-9999\tlibold\trunner\tHIGH\tfixed since\tgeekdojo/geekdojo-brain#1'
[ "$rc" = 0 ] && grep -q 'stale register row.*CVE-2026-9999' "$tmp/stale/log" &&
	pass "a stale row is printed and the gate still passes" || fail "stale: rc $rc"

# install: a stub curl records its arguments and fails as an exhausted retry
# would, so install must stop before the sha256 check and fail.
cat >"$tmp/bin/curl" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$@" >"$STUB_CURL_ARGS"
exit 22
SH
chmod +x "$tmp/bin/curl"
rc=0
STUB_CURL_ARGS="$tmp/curl.args" "$SCAN" install "$tmp/trivy" >"$tmp/install.log" 2>&1 || rc=$?
args="$(tr '\n' ' ' <"$tmp/curl.args" 2>/dev/null)"
want_ok=1
for want in "--retry 10 " "--retry-max-time 240 " "--fail " "--proto =https " \
	"https://github.com/aquasecurity/trivy/releases/download/v"; do
	case " $args" in *" $want"*) ;; *) want_ok=0; fail "install's curl lacks '$want': $args" ;; esac
done
if [ "$rc" != 0 ] && [ ! -e "$tmp/trivy/trivy" ] && [ "$want_ok" = 1 ]; then
	pass "install fetches Trivy with curl --fail --proto =https --retry 10 --retry-max-time 240, and fails when curl does"
else
	fail "install: rc $rc, args: $args"
fi
rm -f "$tmp/bin/curl"

finish
