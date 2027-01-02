#!/usr/bin/env bash
#
# toolcheck.sh TOOLS_LIST — prove the runner image's job tool set, from inside
# the image, as the user jobs run as. runnerpool/test/functional.sh runs it as
#
#   docker run --rm -i --user 1001 -v "$PWD/tools.list:/tmp/tools.list:ro" \
#     IMAGE bash -s -- /tmp/tools.list < toolcheck.sh
#
# on each platform. It checks:
#   * every tools.list line's proof command passes (and an empty list fails:
#     a check over nothing has proved nothing);
#   * it runs as uid 1001;
#   * neither sudo nor docker is present;
#   * the runner is the pinned version, and gh is the pinned release in
#     /usr/local/bin with no apt gh package installed;
#   * the runner's bundled Node runs (externals/node24/bin/node), and npm, npx
#     and corepack are absent from every externals/ directory, notices
#     included (strip-node-tools.sh removed them);
#   * every licence notice the build collected is present;
#   * the board check (geekdojo/geekdojo-brain#1224): the job-started hook
#     variable names the hook, the image sets RASPUTIN_JOBGATE_CONTAINER=1,
#     and the hook and jobgate are root-owned, mode 0555. jobgate itself is
#     never run here: in the image it ends the container.
# Every failure is printed; the exit is 1 if any failed.
set -uo pipefail

list="${1:?usage: toolcheck.sh TOOLS_LIST}"
RUNNER_VERSION="${RUNNER_VERSION:-2.339.1}"
GH_VERSION="${GH_VERSION:-2.108.0}"
fails=0
bad() { echo "toolcheck: FAIL: $*" >&2; fails=$((fails + 1)); }
ok() { echo "toolcheck: ok: $*"; }

n=0
while read -r source name proof; do
	case "$source" in ''|'#'*) continue ;; esac
	n=$((n + 1))
	if bash -c "$proof" >/dev/null 2>&1; then
		ok "$source $name"
	else
		bad "missing tool: $name ($source): '$proof' failed"
	fi
done <"$list"
[ "$n" -gt 0 ] || bad "tools.list names no tools"

[ "$(id -u)" = 1001 ] && ok "uid 1001" || bad "running as uid $(id -u), not 1001"
command -v sudo >/dev/null 2>&1 && bad "sudo is present" || ok "no sudo"
command -v docker >/dev/null 2>&1 && bad "docker is present" || ok "no docker"

# The listener reads the registration's files whenever it starts, even for
# --version (HostContext's user agents), and outside a worker /opt/runner's
# links into /rrp/cred dangle, which aborts it (134, "Could not find file
# '/opt/runner/.credentials'"). In this throwaway container, empty stand-ins
# let it start; a worker gets the real files from rrp-shim.
for f in .runner .credentials .credentials_rsaparams; do
	[ -e "/rrp/cred/$f" ] || { printf '{}' >"/rrp/cred/$f"; } 2>/dev/null
done
if v="$(env -u ACTIONS_RUNNER_PRINT_LOG_TO_STDOUT /opt/runner/config.sh --version 2>/dev/null)" && [ "$v" = "$RUNNER_VERSION" ]; then
	ok "runner $v"
else
	bad "config.sh --version printed '${v:-nothing}', want $RUNNER_VERSION"
fi
if [ "$(command -v gh)" = /usr/local/bin/gh ] && gh --version 2>/dev/null | grep -q "gh version $GH_VERSION "; then
	ok "gh $GH_VERSION at /usr/local/bin/gh"
else
	bad "gh is not $GH_VERSION at /usr/local/bin/gh"
fi
dpkg-query -W gh >/dev/null 2>&1 && bad "an apt gh package is installed" || ok "no apt gh package"

node=/opt/runner/externals/node24/bin/node
if nv="$("$node" -e 'process.stdout.write(process.version)' 2>/dev/null)" && [ -n "$nv" ]; then
	ok "bundled node $nv runs"
else
	bad "$node does not run"
fi
left="$(find /opt/runner/externals /usr/share/licenses/runner-externals \( -iname npm -o -iname 'npm.*' \
	-o -iname npx -o -iname 'npx.*' -o -iname corepack -o -iname 'corepack.*' -o -name node_modules \) -print 2>/dev/null)"
[ -z "$left" ] && ok "no npm, npx or corepack in externals/" || bad "npm, npx or corepack in externals/: $(tr '\n' ' ' <<<"$left")"

for f in /usr/share/licenses/actions-runner/LICENSE /usr/share/licenses/gh/LICENSE \
	/usr/share/licenses/dotnet-runtime-*/LICENSE.TXT /usr/share/licenses/dotnet-runtime-*/THIRD-PARTY-NOTICES.TXT \
	/usr/share/licenses/runner-externals/node24/LICENSE /usr/share/doc/git/copyright; do
	[ -s "$f" ] && ok "notice $f" || bad "notice missing: $f"
done
for d in /opt/runner/externals/*/; do
	d="$(basename "$d")"
	[ -n "$(ls -A "/usr/share/licenses/runner-externals/$d" 2>/dev/null)" ] && ok "notice externals/$d" ||
		bad "notice missing for externals/$d"
done
pk="$(find /usr/share/licenses/nuget -mindepth 2 -maxdepth 2 -type d 2>/dev/null | wc -l)"
[ "$pk" -gt 0 ] && ok "$pk NuGet package notices" || bad "no NuGet package notices"

gate=/usr/local/lib/rasputin-runner-pool
[ "${ACTIONS_RUNNER_HOOK_JOB_STARTED:-}" = "$gate/job-started.sh" ] && ok "the job-started hook is $gate/job-started.sh" ||
	bad "ACTIONS_RUNNER_HOOK_JOB_STARTED is '${ACTIONS_RUNNER_HOOK_JOB_STARTED:-}', want $gate/job-started.sh"
[ "${RASPUTIN_JOBGATE_CONTAINER:-}" = 1 ] && ok "RASPUTIN_JOBGATE_CONTAINER=1" || bad "RASPUTIN_JOBGATE_CONTAINER is not 1"
[ "${ACTIONS_RUNNER_HOOK_JOB_COMPLETED:-}" = "$gate/job-completed.sh" ] && ok "the job-completed hook is $gate/job-completed.sh" ||
	bad "ACTIONS_RUNNER_HOOK_JOB_COMPLETED is '${ACTIONS_RUNNER_HOOK_JOB_COMPLETED:-}', want $gate/job-completed.sh"
[ "${PIPELINE_JOB_OOMSCOREADJ:-}" = 1000 ] && ok "PIPELINE_JOB_OOMSCOREADJ=1000" || bad "PIPELINE_JOB_OOMSCOREADJ is '${PIPELINE_JOB_OOMSCOREADJ:-}', not 1000"
for f in "$gate/job-started.sh" "$gate/job-completed.sh" "$gate/jobgate"; do
	[ "$(stat -c '%u %g %a' "$f" 2>/dev/null)" = "0 0 555" ] && ok "$f is root-owned, 0555" ||
		bad "$f is not root-owned at 0555: $(stat -c '%u %g %a' "$f" 2>&1)"
done

if [ "$fails" -gt 0 ]; then
	echo "toolcheck: $fails check(s) failed" >&2
	exit 1
fi
echo "toolcheck: all checks passed"
