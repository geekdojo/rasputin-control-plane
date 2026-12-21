#!/usr/bin/env bash
#
# identity-gate.sh — decide whether a pull request's backend run needs the
# identity functional tests (geekdojo/geekdojo-brain#1193).
#
# Usage: scripts/identity-gate.sh --pr-head <sha> -- <go package>...
#
# Run on a pull request's merge commit (the checkout the backend job tests). It
# computes, at run time, every input the identity tests can read and decides
# `run` when the PR changes any of them, `skip` when it changes none:
#
#   package    the directory of a workspace package the given packages depend
#              on, tests included (go list -deps -test)
#   testdata   anything under such a package's testdata/
#   embed      one of such a package's //go:embed files
#   module     go.work, go.work.sum, or a workspace module's go.mod or go.sum
#   script     a rig script: every ./scripts/*.sh on a line of ci.yml's
#              backend: job that installs into $RUNNER_TEMP/identity, and every
#              $repo_root/scripts/... it invokes, transitively
#   ui-export  anything under the UI project whose export the backend job
#              serves (RASPUTIN_UI_DIR= and RASPUTIN_CONSOLE_UI_DIR: there,
#              less the workspace prefix and the trailing /out)
#   named      .github/workflows/ci.yml, this script, anything under identity/
#
# It prints its reasoning, writes exactly one decision=run|skip line to
# $GITHUB_OUTPUT when that is set, and exits 0 for either decision. Anything it
# cannot resolve, and every failed positive control, decides `run` with a
# ::warning:: naming it, never `skip`. A usage error exits 2 and decides
# nothing. The tests are scripts/test-identity-gate.sh.

set -euo pipefail

usage() {
	echo "usage: identity-gate.sh --pr-head <sha> -- <go package>..." >&2
	exit 2
}

pr_head=""
packages=()
while [ "$#" -gt 0 ]; do
	case "$1" in
	--pr-head)
		[ "$#" -ge 2 ] || usage
		pr_head="$2"
		shift 2
		;;
	--)
		shift
		packages=("$@")
		break
		;;
	*)
		echo "identity-gate.sh: unknown argument: $1" >&2
		usage
		;;
	esac
done
[ -n "$pr_head" ] || usage
[ "${#packages[@]}" -gt 0 ] || usage

decide() {
	local decision="$1" reason="$2"
	echo "::notice title=identity gate::$decision — $reason"
	echo "decision=$decision"
	if [ -n "${GITHUB_OUTPUT:-}" ]; then
		echo "decision=$decision" >>"$GITHUB_OUTPUT"
	fi
	exit 0
}

# fail_closed REASON — an input could not be resolved or a control failed.
fail_closed() {
	echo "::warning title=identity gate::$1; deciding run"
	decide run "$1"
}

top="$(git rev-parse --show-toplevel 2>/dev/null)" || fail_closed "not inside a git work tree"
cd "$top"
top="$(pwd -P)"
cd "$top"

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

# --- 1. The checkout is the PR's merge commit --------------------------------

second="$(git rev-parse -q --verify 'HEAD^2^{commit}' 2>/dev/null)" ||
	fail_closed "no second parent: HEAD is not a merge commit"
[ "$second" = "$pr_head" ] ||
	fail_closed "head mismatch: HEAD^2 is $second, the PR head is $pr_head"
base="$(git rev-parse --verify 'HEAD^1^{commit}')" || fail_closed "HEAD^1 does not resolve"
head="$(git rev-parse --verify 'HEAD^{commit}')"
echo "identity gate: base=$base head=$head"

# --- 2. The changed paths ----------------------------------------------------

git diff --name-only --no-renames "$base" "$head" >"$work/changed" ||
	fail_closed "git diff $base $head failed"
[ -s "$work/changed" ] || fail_closed "empty diff: the merge commit changes nothing against its base"

# --- 3. The set, computed now ------------------------------------------------

# rel ABS — ABS relative to the work tree, "." for its root; fails outside it.
rel() {
	if [ "$1" = "$top" ]; then
		echo .
	elif [ "${1#"$top"/}" != "$1" ]; then
		echo "${1#"$top"/}"
	else
		return 1
	fi
}

echo "roots: ${packages[*]}"

# shellcheck disable=SC2016 # a go template, not a shell expansion
tmpl='{{if and .Module .Module.Main}}D {{.Dir}}{{range .EmbedFiles}}{{"\n"}}E {{$.Dir}}/{{.}}{{end}}{{range .TestEmbedFiles}}{{"\n"}}E {{$.Dir}}/{{.}}{{end}}{{range .XTestEmbedFiles}}{{"\n"}}E {{$.Dir}}/{{.}}{{end}}{{end}}'
go list -deps -test -f "$tmpl" "${packages[@]}" >"$work/golist" ||
	fail_closed "go list -deps -test ${packages[*]} failed"

: >"$work/dirs"
: >"$work/embeds"
while IFS= read -r line; do
	case "$line" in
	"D "*) r="$(rel "${line#D }")" || fail_closed "package directory ${line#D } is outside the work tree"
		echo "$r" >>"$work/dirs" ;;
	"E "*) r="$(rel "${line#E }")" || fail_closed "embed file ${line#E } is outside the work tree"
		echo "$r" >>"$work/embeds" ;;
	esac
done <"$work/golist"
sort -u -o "$work/dirs" "$work/dirs"
sort -u -o "$work/embeds" "$work/embeds"
[ -s "$work/dirs" ] || fail_closed "the dependency set is empty: go list -deps -test printed no workspace package"

go list -f '{{.Dir}}' "${packages[@]}" >"$work/rootdirs" ||
	fail_closed "go list ${packages[*]} failed"
[ -s "$work/rootdirs" ] || fail_closed "the root packages resolved to no directory"

go list -m -f '{{.Dir}}' >"$work/moddirs" || fail_closed "go list -m failed"
{
	echo go.work
	echo go.work.sum
	while IFS= read -r d; do
		[ -n "$d" ] || continue
		r="$(rel "$d")" || fail_closed "module root $d is outside the work tree"
		if [ "$r" = . ]; then
			printf 'go.mod\ngo.sum\n'
		else
			printf '%s/go.mod\n%s/go.sum\n' "$r" "$r"
		fi
	done <"$work/moddirs"
} >"$work/modfiles"

ci=.github/workflows/ci.yml
[ -f "$ci" ] || fail_closed "$ci not found"
awk '
	/^  backend:[[:space:]]*$/ { inb = 1; next }
	inb && /^  [A-Za-z0-9_-]+:/ { exit }
	inb { print }
' "$ci" >"$work/backend"
[ -s "$work/backend" ] || fail_closed "no backend: job in $ci"

# Rig-script roots, then their $repo_root/scripts/... helpers, transitively.
# shellcheck disable=SC2016 # literal text matched in ci.yml
grep -F '$RUNNER_TEMP/identity' "$work/backend" |
	grep -oE '\./scripts/[A-Za-z0-9._/-]+\.sh' |
	sed 's#^\./##' | sort -u >"$work/rigroots" || true
[ -s "$work/rigroots" ] ||
	fail_closed "no rig-script root: no ./scripts/*.sh on a backend: line that installs into \$RUNNER_TEMP/identity"
cp "$work/rigroots" "$work/scripts"
cp "$work/rigroots" "$work/queue"
while [ -s "$work/queue" ]; do
	s="$(head -n 1 "$work/queue")"
	sed -i.bak 1d "$work/queue"
	[ -f "$s" ] || continue
	{ grep -oE '\$\{?repo_root\}?/scripts/[A-Za-z0-9._/-]+' "$s" || true; } |
		sed -E 's#^\$\{?repo_root\}?/##' | sort -u |
		while IFS= read -r h; do
			if ! grep -qxF -- "$h" "$work/scripts"; then
				echo "$h" >>"$work/scripts"
				echo "$h" >>"$work/queue"
			fi
		done
done

# The UI project whose export the identity steps serve.
# shellcheck disable=SC2016 # sed patterns matching literal ci.yml text
{ grep -E 'RASPUTIN_UI_DIR=|RASPUTIN_CONSOLE_UI_DIR:' "$work/backend" || true; } |
	sed -E \
		-e 's/.*RASPUTIN_(CONSOLE_)?UI_DIR[=:][[:blank:]]*//' \
		-e 's/[[:blank:]]*\\$//' \
		-e "s/^[\"']//" \
		-e "s/[\"'].*\$//" \
		-e 's/[[:blank:]]+$//' \
		-e 's#^\$GITHUB_WORKSPACE/##' \
		-e 's#^\$\{GITHUB_WORKSPACE\}/##' \
		-e 's#^\$\{\{[[:blank:]]*github\.workspace[[:blank:]]*\}\}/##' \
		-e 's#/+$##' \
		-e 's#/out$##' |
	sort -u >"$work/ui"
case "$(wc -l <"$work/ui" | tr -d ' ')" in
0) fail_closed "unresolved UI export: no RASPUTIN_UI_DIR= or RASPUTIN_CONSOLE_UI_DIR: in the backend: job" ;;
1) ;;
*) fail_closed "unresolved UI export: the export lines name different projects: $(tr '\n' ' ' <"$work/ui")" ;;
esac
ui="$(cat "$work/ui")"
case "$ui" in
"" | /* | *'$'* | *..*) fail_closed "unresolved UI export: '$ui' is not a project in the work tree" ;;
esac
[ -f "$ui/package.json" ] || fail_closed "unresolved UI export: $ui/package.json does not exist"

echo "set: $(wc -l <"$work/dirs" | tr -d ' ') package directories, $(wc -l <"$work/embeds" | tr -d ' ') embed files, $(wc -l <"$work/modfiles" | tr -d ' ') module files"
echo "rig scripts: $(tr '\n' ' ' <"$work/scripts")"
echo "UI project: $ui"

# --- 5. The matcher ----------------------------------------------------------

# classify PATH — prints the first rule PATH matches, or nothing.
classify() {
	local p="$1" d s pre
	d="${p%/*}"
	[ "$d" != "$p" ] || d=.
	if grep -qxF -- "$d" "$work/dirs"; then
		echo "package $d"
		return
	fi
	s="/$p"
	while [ "${s%/testdata/*}" != "$s" ]; do
		pre="${s%/testdata/*}"
		pre="${pre#/}"
		if grep -qxF -- "${pre:-.}" "$work/dirs"; then
			echo testdata
			return
		fi
		s="/$pre"
		[ -n "$pre" ] || break
	done
	if grep -qxF -- "$p" "$work/embeds"; then
		echo embed
	elif grep -qxF -- "$p" "$work/modfiles"; then
		echo module
	elif grep -qxF -- "$p" "$work/scripts"; then
		echo script
	elif [ "${p#"$ui"/}" != "$p" ]; then
		echo ui-export
	elif [ "$p" = "$ci" ] || [ "$p" = scripts/identity-gate.sh ] || [ "${p#identity/}" != "$p" ]; then
		echo named
	fi
}

# --- 4. Positive controls ----------------------------------------------------

while IFS= read -r d; do
	r="$(rel "$d")" || fail_closed "root package directory $d is outside the work tree"
	grep -qxF -- "$r" "$work/dirs" || fail_closed "the set lacks the root package directory $r"
	probe="identity-gate-probe.go"
	[ "$r" = . ] || probe="$r/$probe"
	[ "$(classify "$probe")" = "package $r" ] ||
		fail_closed "the matcher does not tag $probe as package $r"
done <"$work/rootdirs"
while IFS= read -r s; do
	[ "$(classify "$s")" = script ] || fail_closed "the matcher does not tag the rig-script root $s as script"
done <"$work/rigroots"
[ "$(classify "$ui/identity-gate-probe")" = ui-export ] ||
	fail_closed "the matcher does not tag $ui/identity-gate-probe as ui-export"

# --- 6. The decision ---------------------------------------------------------

total=0
hits=0
echo "changed paths:"
while IFS= read -r p; do
	total=$((total + 1))
	tag="$(classify "$p")"
	if [ -n "$tag" ]; then
		hits=$((hits + 1))
		echo "  $p: $tag"
	else
		echo "  $p: not in the set"
	fi
done <"$work/changed"

if [ "$hits" -gt 0 ]; then
	decide run "$hits of $total changed paths are in the identity tests' inputs"
fi
decide skip "none of the $total changed paths is in the identity tests' inputs"
