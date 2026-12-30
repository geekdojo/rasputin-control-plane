#!/usr/bin/env bash
#
# release-assets.sh DIR — the evidence files the publish job attaches to the
# runner pool release, one path per line on stdout.
#
# GitHub rejects an empty release asset ("HTTP 400: Bad Content-Length"), and
# an empty evidence file is legitimate: image-scan.sh's scan-failures.txt is
# empty when the gate found no unregistered finding, and rescan-alarm.sh reads
# "empty" as "no findings written", so the file keeps that shape. Every empty
# file is therefore left out, with a notice naming it, rather than failing the
# release after the images are already on GHCR (geekdojo/geekdojo-brain#1222).
# The other evidence files are checked non-empty where they are made
# (ci-images.sh, image-scan.sh), so this filter hides no failed step.
#
# Fails, listing nothing, when DIR holds no non-empty file.
set -euo pipefail

if [ "$#" -ne 1 ]; then
	echo "::error::usage: release-assets.sh DIR" >&2
	exit 2
fi
dir="$1"
assets=()
for f in "$dir"/*; do
	[ -f "$f" ] || continue
	if [ -s "$f" ]; then
		assets+=("$f")
	else
		echo "::notice::skipping empty evidence file $(basename "$f"): GitHub rejects an empty release asset" >&2
	fi
done
if [ "${#assets[@]}" -eq 0 ]; then
	echo "::error::$dir holds no non-empty evidence file to release." >&2
	exit 1
fi
printf '%s\n' "${assets[@]}"
