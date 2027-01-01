#!/usr/bin/env bash
#
# test-mutation-part-excludes.sh — tests for scripts/mutation-part-excludes.sh,
# the gremlins -E patterns that scope a mutation gate part to its own file
# (geekdojo/geekdojo-brain#1219).
#
# Run:  ./scripts/test-mutation-part-excludes.sh
#
# The patterns are also compiled with Go's regexp, the engine gremlins uses,
# and matched against every file: each must match its own file and no other.
# Go is required (the gate's plan job has it); without it the test fails. Synthetic file lists; no network, no gremlins.

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
EXCL="${EXCL:-$here/mutation-part-excludes.sh}"

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

failures=0
pass() { echo "ok   - $1"; }
fail() {
	echo "FAIL - $1"
	failures=$((failures + 1))
}

# excl NAME PART WANT-STATUS WANT-STDOUT < files
excl() {
	local name="$1" part="$2" want="$3" want_out="$4" out status=0
	out="$("$EXCL" "$part" 2>"$tmp/err")" || status=$?
	if [ "$status" -ne "$want" ]; then
		fail "$name: exited $status, want $want: $out $(cat "$tmp/err")"
	elif [ "$out" != "$want_out" ]; then
		fail "$name:"$'\n'"  got  $out"$'\n'"  want $want_out"
	else
		pass "$name"
	fi
}

# Only Go regexp.QuoteMeta's set is escaped: '-' and '/' stay as they are.
excl "the module's other changed files are excluded, anchored and escaped" internal/runnerworker/observe.go 0 \
	'^cmd/rasputin-agent/main\.go$
^internal/runnerworker/remove\.go$' \
	< <(printf '%s\n' internal/runnerworker/observe.go cmd/rasputin-agent/main.go internal/runnerworker/remove.go)

excl "the module's only changed file: no exclusions" x.go 0 '' < <(printf '%s\n' x.go)

excl "regexp metacharacters in a name are escaped" a.go 0 \
	'^weird\+\[1\]\(2\)\{3\}\|\^\$\*\?\.go$' \
	< <(printf '%s\n' a.go 'weird+[1](2){3}|^$*?.go')

excl "blank lines and a repeated name are ignored" a.go 0 '^b\.go$' < <(printf '%s\n' '' a.go b.go b.go '')

excl "the part's file is not among the module's changed files: refused" c.go 1 '' < <(printf '%s\n' a.go b.go)
if grep -q '^::error::mutation-part: c.go is not among its module' "$tmp/err"; then
	pass "the refusal names the file"
else
	fail "refusal text: $(cat "$tmp/err")"
fi

for args in none empty; do
	status=0
	if [ "$args" = none ]; then "$EXCL" </dev/null >/dev/null 2>&1 || status=$?; else "$EXCL" "" </dev/null >/dev/null 2>&1 || status=$?; fi
	if [ "$status" -eq 2 ]; then pass "usage error ($args): exit 2"; else fail "usage ($args): got $status"; fi
done

# ── Go's regexp, the engine gremlins matches -E with ─────────────────────────
if command -v go >/dev/null 2>&1; then
	files=(a.go internal/x.go 'weird+[1](2){3}|^$*?.go' internal/xgo internalXx.go sub/internal/x.go)
	printf '%s\n' "${files[@]}" >"$tmp/files"
	"$EXCL" a.go <"$tmp/files" >"$tmp/patterns"
	cat >"$tmp/main.go" <<-'EOF'
		package main

		import (
			"bufio"
			"fmt"
			"os"
			"regexp"
			"strings"
		)

		// Prints, per pattern, the files it matches.
		func main() {
			raw, _ := os.ReadFile(os.Args[1])
			files := strings.Split(strings.TrimSpace(string(raw)), "\n")
			sc := bufio.NewScanner(os.Stdin)
			for sc.Scan() {
				re := regexp.MustCompile(sc.Text())
				var hit []string
				for _, f := range files {
					if re.MatchString(f) {
						hit = append(hit, f)
					}
				}
				fmt.Println(strings.Join(hit, ","))
			}
		}
	EOF
	got="$(cd "$tmp" && GOWORK=off GOFLAGS='' go run main.go "$tmp/files" <"$tmp/patterns" 2>&1)" || true
	want="$(printf '%s\n' "${files[@]:1}" | LC_ALL=C sort)"
	if [ "$got" = "$want" ]; then
		pass "Go's regexp: each pattern compiles and matches exactly its own file"
	else
		fail "Go's regexp:"$'\n'"  got  $got"$'\n'"  want $want"
	fi
else
	fail "go is not on PATH: the Go regexp check cannot run"
fi

if [ "$failures" -ne 0 ]; then
	echo "$failures mutation-part-excludes test(s) failed"
	exit 1
fi
echo "all mutation-part-excludes tests passed"
