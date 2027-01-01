#!/usr/bin/env bash
#
# mutation-part-excludes.sh — the gremlins -E patterns that scope one mutation
# gate part to its own file (geekdojo/geekdojo-brain#1219).
#
# A part runs gremlins on its whole module with every OTHER changed file of
# the module excluded, so the module's other parts own those files' mutants
# (see mutation-plan.sh). The part job derives the module's changed files
# itself, from the module dir (`git diff --relative`), a second derivation
# beside the plan's repo-root one. When the part's own file is not among them
# the two derivations disagree, and the part refuses rather than mutate a
# scope nobody planned.
#
# gremlins matches -E patterns (Go regexp) against module-relative paths, so
# each pattern is the path anchored at both ends, with every character Go's
# regexp.QuoteMeta escapes escaped.
#
# CONTRACT
# --------
#   Usage:  mutation-part-excludes.sh <part-file>  < module-changed-files
#           <part-file>            the part's module-relative file
#           stdin                  the module's changed non-test Go files,
#                                  module-relative, one per line
#
#   stdout — one pattern per line, one per changed file other than <part-file>
#            (none when the part's file is the module's only one)
#   exit   — 0 on success; 1 when <part-file> is not in the list; 2 on a
#            usage error.

set -euo pipefail

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
	echo "usage: mutation-part-excludes.sh <part-file> < module-changed-files" >&2
	exit 2
fi
part="$1"

files="$(sed '/^$/d' | LC_ALL=C sort -u)"
if ! printf '%s\n' "$files" | grep -qxF -- "$part"; then
	echo "::error::mutation-part: ${part} is not among its module's changed files (${files//$'\n'/ }); the plan and the part disagree about the diff" >&2
	exit 1
fi

# QuoteMeta's set: \.+*?()|[]{}^$
printf '%s\n' "$files" | grep -vxF -- "$part" | sed 's/[][\\.+*?(){}|^$]/\\&/g; s/^/^/; s/$/$/' || true
