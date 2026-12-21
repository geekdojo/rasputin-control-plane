#!/usr/bin/env bash
#
# test-install-radius.sh — tests for scripts/install-radius.sh
# (geekdojo/geekdojo-brain#1041, TC-1041-12; geekdojo/geekdojo-brain#1042,
# TC-1042-22): it exits 1 with an install-radius: line naming the cause when
# a pin cannot be read (the image from mesh-images.json through jq, the
# wpa_supplicant pins from pin.go), and when the image pull fails.
#
# Run:  ./scripts/test-install-radius.sh
#
# The real install-radius.sh and release-lib.sh run in a scratch copy of the
# repository layout, with a fixture pin.go and mesh-images.json. docker is a PATH stub that logs
# its arguments and fails, and curl a stub that fails if it is called. No
# network and no docker. A tarball that fails its hash is refused by
# fetch_pinned, which scripts/test-fetch-denylist.sh covers (TC-1145-01 to
# TC-1145-05).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

failures=0
ok() { printf 'ok   %s\n' "$1"; }
fail() { printf 'FAIL %s\n%s\n' "$1" "${2:-}"; failures=$((failures + 1)); }
check() { if [ "$2" = 0 ]; then ok "$1"; else fail "$1" "${3:-}"; fi; }

image="example/freeradius:0.0.0@sha256:0000000000000000000000000000000000000000000000000000000000000000"

mkdir -p "$tmp/bin"
cat >"$tmp/bin/docker" <<EOF
#!/usr/bin/env bash
echo "\$*" >>"$tmp/docker.log"
echo "Error response from daemon: pull access denied" >&2
exit 1
EOF
cat >"$tmp/bin/curl" <<EOF
#!/usr/bin/env bash
echo "\$*" >>"$tmp/curl.log"
exit 22
EOF
chmod 0755 "$tmp/bin/docker" "$tmp/bin/curl"

# repo WITHOUT — a scratch repository lacking the named pin ("" keeps all
# three): freeradius is the mesh-images.json entry, the others pin.go
# consts. Prints its root.
n=0
repo() {
	n=$((n + 1))
	local r="$tmp/repo$n"
	mkdir -p "$r/scripts/lib" "$r/api/internal/identitytest" "$r/api/internal/mesh"
	cp "$here/install-radius.sh" "$r/scripts/"
	cp "$here/lib/release-lib.sh" "$r/scripts/lib/"
	{
		echo 'package identitytest'
		echo
		echo 'const ('
		[ "$1" = WPASupplicantRelease ] || echo '	WPASupplicantRelease = "w1.fi/wpa_supplicant:0.0.0"'
		[ "$1" = WPASupplicantSHA256 ] || echo '	WPASupplicantSHA256  = "1111111111111111111111111111111111111111111111111111111111111111"'
		echo ')'
	} >"$r/api/internal/identitytest/pin.go"
	if [ "$1" = freeradius ]; then
		echo '{"schemaVersion":1,"images":{"headscale":{"ref":"example/headscale:0@sha256:2222222222222222222222222222222222222222222222222222222222222222"}}}'
	else
		printf '{"schemaVersion":1,"images":{"freeradius":{"ref":"%s"}}}\n' "$image"
	fi >"$r/api/internal/mesh/mesh-images.json"
	printf '%s' "$r"
}

# run REPO — runs the script with the stubs; sets RC and ERR (stderr).
run() {
	rm -f "$tmp/docker.log" "$tmp/curl.log"
	local rc=0
	PATH="$tmp/bin:$PATH" "$1/scripts/install-radius.sh" "$tmp/home$n" "$tmp/keep$n" >"$tmp/stdout" 2>"$tmp/stderr" || rc=$?
	RC=$rc ERR="$(cat "$tmp/stderr")"
}

# --- TC-1041-12 (a): a pin that cannot be read ------------------------------
# TC-1042-22: the image comes from mesh-images.json through jq, and a file
# with no freeradius entry fails before anything is pulled.
r="$(repo freeradius)"
run "$r"
check "TC-1042-22 no freeradius entry in mesh-images.json, exit 1 naming it" \
	"$({ [ "$RC" = 1 ] && grep -qF "install-radius: cannot read the freeradius image from $r/api/internal/mesh/mesh-images.json" <<<"$ERR"; } && echo 0 || echo 1)" "rc=$RC $ERR"
check "TC-1042-22 no freeradius entry: nothing is pulled or downloaded" \
	"$({ [ ! -e "$tmp/docker.log" ] && [ ! -e "$tmp/curl.log" ]; } && echo 0 || echo 1)"

for name in WPASupplicantRelease WPASupplicantSHA256; do
	r="$(repo "$name")"
	run "$r"
	check "TC-1041-12 no $name in the pin file, exit 1 naming it" \
		"$({ [ "$RC" = 1 ] && grep -qF "install-radius: cannot read $name from $r/api/internal/identitytest/pin.go" <<<"$ERR"; } && echo 0 || echo 1)" "rc=$RC $ERR"
	check "TC-1041-12 no $name: nothing is pulled or downloaded" \
		"$({ [ ! -e "$tmp/docker.log" ] && [ ! -e "$tmp/curl.log" ]; } && echo 0 || echo 1)"
done

# --- TC-1041-12 (b): the image pull fails ------------------------------------
r="$(repo "")"
run "$r"
check "TC-1041-12 a failed docker pull: exit 1 naming the image" \
	"$({ [ "$RC" = 1 ] && grep -qF "install-radius: docker pull $image failed" <<<"$ERR"; } && echo 0 || echo 1)" "rc=$RC $ERR"
check "TC-1041-12, TC-1042-22 the pull asked for the mesh-images.json reference" \
	"$({ [ -f "$tmp/docker.log" ] && [ "$(cat "$tmp/docker.log")" = "pull $image" ]; } && echo 0 || echo 1)" "$(cat "$tmp/docker.log" 2>/dev/null)"
check "TC-1041-12 a failed pull downloads nothing and builds nothing" \
	"$({ [ ! -e "$tmp/curl.log" ] && [ ! -e "$tmp/home$n/eapol_test" ]; } && echo 0 || echo 1)"

if [ "$failures" -ne 0 ]; then
	echo "$failures check(s) failed"
	exit 1
fi
echo "all checks passed"
