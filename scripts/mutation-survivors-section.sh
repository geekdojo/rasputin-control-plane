#!/usr/bin/env bash
#
# mutation-survivors-section.sh — the mutation gate report's survivors
# section: the surviving mutants, or the all-clear line, or nothing.
#
# The all-clear line ("No surviving mutants the tests should catch in the
# changed code") is printed only when at least one mutant ran AND every
# in-scope module was mutated. With a module NOT MUTATED its changed code has
# no result at all, so an all-clear would misdescribe the run
# (geekdojo/geekdojo-brain#1219).
#
# CONTRACT
# --------
#   Usage:  mutation-survivors-section.sh <mutants-run> <not-mutated-modules>  < survivors
#           <mutants-run>          total mutants run across modules (a number)
#           <not-mutated-modules>  the in-scope modules not mutated, whitespace-
#                                  separated; empty when all were mutated
#           stdin                  the surviving-mutant lines; empty when none
#
#   stdout — the section's markdown (possibly empty); exit 0.
#   exit 2 — usage error.

set -euo pipefail

if [ "$#" -ne 2 ]; then
	echo "usage: mutation-survivors-section.sh <mutants-run> <not-mutated-modules> < survivors" >&2
	exit 2
fi
total="$1"
case "$total" in
'' | *[!0-9]*)
	echo "usage: mutation-survivors-section.sh <mutants-run> <not-mutated-modules> < survivors" >&2
	exit 2
	;;
esac
not_mutated="$(printf '%s' "$2" | tr -d '[:space:]')"
# Kept byte for byte (trailing newline included) so the block reads as before.
survivors="$(
	cat
	echo x
)"
survivors="${survivors%x}"

if [ -n "$(printf '%s' "$survivors" | tr -d '[:space:]')" ]; then
	echo "Surviving mutants — either a change the tests still passed on (\`LIVED\`) or a line no test executes (\`NOT COVERED\`). Consider adding a case that fails when this line is mutated:"
	echo
	echo '```'
	printf '%s\n' "$survivors"
	echo '```'
elif [ "$total" -gt 0 ] && [ -z "$not_mutated" ]; then
	echo "✅ No surviving mutants the tests should catch in the changed code."
fi
