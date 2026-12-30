#!/usr/bin/env bash
#
# go-notices.sh OUT_DIR — collect the licence notices for the Go modules a
# binary links, read from stdin as `go list -deps` prints them with
#
#   -f '{{with .Module}}{{.Path}}{{"\t"}}{{.Dir}}{{end}}'
#
# one "module<TAB>dir" line per package (duplicates are fine). For each
# third-party module, every LICENSE*, LICENCE*, NOTICE* and COPYING* file at
# its root is copied to OUT_DIR/<module path>/. A module with none stops the
# collection with an ::error:: naming it. This repo's own modules
# (github.com/geekdojo/rasputin-control-plane/...) are covered by the repo
# LICENSE, copied to OUT_DIR/rasputin-control-plane/LICENSE, and Go's own
# LICENSE and PATENTS go to OUT_DIR/go/, for the standard library and runtime
# linked into every Go binary.
#
# build.sh runs it for the coordinator; the functional test runs it on a
# fixture module with no licence file.
set -euo pipefail

out="${1:?usage: go-notices.sh OUT_DIR < go-list-output}"
here="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "$here/../.." && pwd)"
goroot="$(go env GOROOT)"
mkdir -p "$out/go" "$out/rasputin-control-plane"
cp "$goroot/LICENSE" "$goroot/PATENTS" "$out/go/"
cp "$repo_root/LICENSE" "$out/rasputin-control-plane/LICENSE"

missing=0
while IFS=$'\t' read -r mod dir; do
	[ -n "$mod" ] || continue
	case "$mod" in github.com/geekdojo/rasputin-control-plane|github.com/geekdojo/rasputin-control-plane/*) continue ;; esac
	[ -d "$out/$mod" ] && continue
	found=()
	for f in "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/NOTICE* "$dir"/COPYING*; do
		[ -f "$f" ] && found+=("$f")
	done
	if [ "${#found[@]}" -eq 0 ]; then
		echo "::error::Go module $mod (${dir:-no directory}) ships no licence file, so the binary has no notice for it." >&2
		missing=$((missing + 1))
		continue
	fi
	mkdir -p "$out/$mod"
	cp "${found[@]}" "$out/$mod/"
done < <(sort -u)

if [ "$missing" -gt 0 ]; then
	echo "::error::$missing Go module(s) have no licence notice." >&2
	exit 1
fi
chmod -R a+rX "$out"
