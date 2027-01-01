#!/usr/bin/env bash
#
# mutation-changed.sh — the changed non-test Go files the mutation gate works
# on, relative to one directory (geekdojo/geekdojo-brain#1219).
#
# WHY THIS EXISTS
# ---------------
# The gate derives "what changed" twice and compares the two: once at the repo
# root, for the plan (mutation-plan.sh), and once from each go.work module's
# dir, for the plan check (mutation-plan-check.sh) and for each part's own
# exclusions. This is that one command, so the derivations differ only in the
# directory they start from.
#
# PATHS ARE READ NUL-SEPARATED (-z). By default git prints a path holding a
# non-ASCII or special character C-quoted ("caf\303\251.go", core.quotePath);
# a line filter on `\.go$` then drops it and the file is never planned. With
# -z git prints every path raw. A path holding a control character (newline,
# tab, ...) cannot be carried on a line, so it is refused, not dropped.
#
# CONTRACT
# --------
#   Usage:  mutation-changed.sh <base-ref> [<dir>]
#           <base-ref>  the ref gremlins diffs against (origin/<base>)
#           <dir>       the directory paths are relative to (default: the
#                       current one); run from the repo root
#
#   stdout — the .go files `git diff --name-only --diff-filter=d --merge-base
#            <base-ref>` lists under <dir>, relative to it, without _test.go,
#            .pb.go and _gen.go (never mutated), one per line, LC_ALL=C sorted,
#            unique
#   exit   — 0 on success; 1 when git fails or a path holds a control
#            character; 2 on a usage error.

set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || [ -z "$1" ]; then
	echo "usage: mutation-changed.sh <base-ref> [<dir>]" >&2
	exit 2
fi
base="$1" dir="${2:-.}"
[ -d "$dir" ] || {
	echo "usage: mutation-changed.sh: ${dir} is not a directory" >&2
	exit 2
}

raw="$(mktemp)"
trap 'rm -f -- "$raw"' EXIT

# Into a file first, so a git failure (a bad ref, no merge base) fails here
# instead of reading as "nothing changed".
if ! (cd "$dir" && git diff --name-only -z --relative --diff-filter=d --merge-base "$base" -- '*.go') >"$raw"; then
	echo "::error::mutation-changed: git diff against ${base} failed in ${dir}" >&2
	exit 1
fi

out=""
while IFS= read -r -d '' f; do
	case "$f" in
	*[[:cntrl:]]*)
		echo "::error::mutation-changed: a changed path in ${dir} holds a control character and cannot be planned: $(printf '%q' "$f")" >&2
		exit 1
		;;
	*_test.go | *.pb.go | *_gen.go) ;;
	*.go) out="${out}${f}"$'\n' ;;
	esac
done <"$raw"

printf '%s' "$out" | LC_ALL=C sort -u
