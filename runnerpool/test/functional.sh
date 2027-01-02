#!/usr/bin/env bash
#
# functional.sh RECORD — the runner pool images' functional test, run in CI
# (ci-images.sh) against what build.sh just pushed, on every platform in the
# record: amd64 natively and arm64 under QEMU.
#
# What it proves:
#   TC-1222-21  toolcheck.sh passes in the runner image as uid 1001 (the
#               bundled node runs; npm, npx and corepack are absent), and fails
#               against the bare base image and with an empty tools.list; and
#               strip-node-tools.sh fails when its targets are missing, when
#               npm is left anywhere under externals/, or when node is gone.
#   TC-1222-22  the coordinator runs as nonroot, logs the policy it loaded
#               with the record's per-arch runner digests and "setup
#               required", and `docker stop` ends it with exit 0 after an
#               INFO "coordinator stopping".
#   TC-1222-23  with a malformed policy, or none, it exits non-zero with FATAL
#               and never logs "setup required".
#   TC-1222-26  the coordinator carries a notice for every module in
#               `go version -m`, Go's LICENSE and PATENTS and the repo LICENSE;
#               the runner carries one per deps.json package (and the runtime,
#               externals, runner, gh and Ubuntu copyright files); and each
#               negative notice run stops with an error naming what is missing.
#   TC-1222-24  build.sh refuses a policy that does not admit the runner it
#               built, and pushes no coordinator.
#   TC-1222-25  an update moves admission from runner A to runner B, and A
#               (deprecated), R (revoked), an unknown U, B under the other arch
#               and B's index digest are refused, by coordinator v2's baked
#               policy; v1's policy admits A.
#   TC-1224-50  the board check in the runner image, on every platform:
#               (a) Config.Env holds ACTIONS_RUNNER_HOOK_JOB_STARTED,
#               RASPUTIN_JOBGATE_CONTAINER=1 and RUNNER_MANUALLY_TRAP_SIG=1,
#               with no Entrypoint and the Dockerfile's CMD; (d) the hook
#               and jobgate are root-owned, mode 0555. Its (b) and (c), the
#               hook's admissions and refusals, run as TC-1219-51 below.
#   TC-1219-41  the image's contract with the agent, on every platform, by
#   TC-1219-51  the Go harness agent/internal/runnerworker/
#               image_functional_test.go: the worker the agent creates
#               (buildSpec, createArgs, --read-only, the real CMD) passes
#               verify, rrp-shim takes a synthetic registration on stdin
#               and is PID 1 over the listener, /opt/runner is root's, the
#               registration is only in /rrp/cred, docker stop ends it with
#               the listener's code; and #1224's hook admits the private PR,
#               fork PR, push and schedule fixtures and ends the container
#               (137, the exact jobgate line) for the public PR, the
#               issue_comment and an unreadable event file.
#   TC-1220-36  the same harness: a refused event's jobgate line is read
#               back through WorkerRuntime.Logs and proto.LastJobRefusal,
#               the facts runner.worker.remove reports, and an admitted run
#               reports no refusal.
#   TC-1219-44  the runner notice check at /opt/runner passes, and fails
#               closed with 0 packages at /home/runner and with no
#               externals directory.
#   TC-1219-48  rrp-shim exits with the listener's exact code (a stub
#               bind-mounted read-only over Runner.Listener, the real CMD,
#               --read-only), 137 when it is killed, 1 not 143 on a
#               docker stop it handles, and never restarts it.
#   #1222 fetch retries (the 2026-12-30 publish failure): every apt in
#               both build stages retries a transient failure, bounded
#               (apt-config dump in the runner image on every platform, and
#               in the fetch stage), and apt and fetch-verified.sh each fetch
#               a file that a local stub answers with 503 four times first
#               (test/fetch-retries.sh, in the fetch stage, native platform).
#
# What it does not prove: that GitHub accepts the runner or runs a job on it
# (the rasputin-runner-pool-test bench skill in geekdojo-brain), that GitHub
# copies DisableUpdate into JIT runners (#1225), anything about the
# network the pool runs on (#1218), or that the runner itself fires the
# job-started hook on a real job: TC-1219-51 runs the hook through docker
# exec against the real CMD, and RPT-12 S6 and RPT-13 in the
# rasputin-runner-pool-test bench skill are the real-job proof.
#
# Run it after build.sh, against the same registry:
#   runnerpool/scripts/build.sh --registry localhost:5000/geekdojo --version 0.0.0-local
#   runnerpool/test/functional.sh runnerpool/dist/runner-pool-images.json
# It needs docker with buildx (and binfmt for the foreign platform), go and
# python3; go from the workspace's go.work for the TC-1219-41 harness.
# TC-1222-24 and TC-1222-25 rebuild the runner (from cache) under
# extra tags of the same version.
set -uo pipefail

record="${1:?usage: functional.sh runnerpool/dist/runner-pool-images.json}"
here="$(cd "$(dirname "$0")" && pwd)"
rp="$(cd "$here/.." && pwd)"
tmp="$(mktemp -d)"
containers=()
cleanup() {
	for c in "${containers[@]}"; do docker rm -f "$c" >/dev/null 2>&1; done
	rm -rf -- "$tmp"
}
trap cleanup EXIT

fails=0
fail() { echo "::error::functional: $*" >&2; fails=$((fails + 1)); }
pass() { echo "functional: ok: $*"; }
rec() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): d=d[k]
print(d if not isinstance(d,dict) else " ".join(sorted(d)))' "$record" "$1"; }

version="$(rec version)"
runner_repo="$(rec images.runner.repository)"
coord_repo="$(rec images.coordinator.repository)"
registry="${runner_repo%/rasputin-runner-pool-runner}"
read -r -a arches <<<"$(rec images.runner.platforms)"
runner_base="$(rec images.runner.base)"
dockerfile_arg() { sed -n -E "s/^ARG $1=(.+)$/\1/p" "$rp/images/runner/Dockerfile"; }
(cd "$rp" && GOWORK=off go build -o "$tmp/workerpolicy" ./cmd/workerpolicy) ||
	{ echo "::error::functional: could not build workerpolicy" >&2; exit 1; }
wp="$tmp/workerpolicy"

# ── TC-1222-21: the tool set ─────────────────────────────────────────────────
toolcheck() { # IMAGE PLATFORM LIST
	docker run --rm -i --platform "$2" --user 1001 -v "$3:/tmp/tools.list:ro" "$1" \
		bash -s -- /tmp/tools.list <"$rp/images/runner/toolcheck.sh"
}
: >"$tmp/empty.list"
chmod 0644 "$tmp/empty.list"
cp "$rp/images/runner/tools.list" "$tmp/tools.list"
chmod 0644 "$tmp/tools.list"
for a in "${arches[@]}"; do
	img="$runner_repo@$(rec images.runner.platforms."$a")"
	if toolcheck "$img" "linux/$a" "$tmp/tools.list"; then pass "toolcheck linux/$a"; else fail "toolcheck failed on linux/$a"; fi
done
a="${arches[0]}"
img="$runner_repo@$(rec images.runner.platforms."$a")"
if out="$(toolcheck "$runner_base" "linux/$a" "$tmp/tools.list" 2>&1)"; then
	fail "toolcheck passed against the bare base image"
elif grep -q 'missing tool: jq' <<<"$out"; then
	pass "toolcheck fails against the bare base, naming the missing tools"
else
	fail "toolcheck against the bare base failed without naming the missing tools"
fi
if toolcheck "$img" "linux/$a" "$tmp/empty.list" >/dev/null 2>&1; then
	fail "toolcheck passed with an empty tools.list"
else
	pass "toolcheck fails with an empty tools.list"
fi

# ── TC-1224-50: the board check (job-started hook) ───────────────────────────
# The image's hook configuration and modes. The hook's admissions and
# refusals run against the real CMD under --read-only, as TC-1219-51, in the
# harness below.
gate=/usr/local/lib/rasputin-runner-pool
events="$rp/../proto/testdata/events"
want_cmd="$(sed -n -E 's/^CMD (.*)$/\1/p' "$rp/images/runner/Dockerfile")"
for a in "${arches[@]}"; do
	img="$runner_repo@$(rec images.runner.platforms."$a")"
	docker pull --quiet --platform "linux/$a" "$img" >/dev/null 2>&1
	env_json="$(docker image inspect -f '{{json .Config.Env}}' "$img")"
	entry="$(docker image inspect -f '{{json .Config.Entrypoint}}' "$img")"
	cmd="$(docker image inspect -f '{{json .Config.Cmd}}' "$img")"
	missing=""
	for v in "ACTIONS_RUNNER_HOOK_JOB_STARTED=$gate/job-started.sh" RASPUTIN_JOBGATE_CONTAINER=1 RUNNER_MANUALLY_TRAP_SIG=1 \
		"ACTIONS_RUNNER_HOOK_JOB_COMPLETED=$gate/job-completed.sh" PIPELINE_JOB_OOMSCOREADJ=1000; do
		grep -qF "\"$v\"" <<<"$env_json" || missing="$missing $v"
	done
	if [ -z "$missing" ] && { [ "$entry" = null ] || [ "$entry" = "[]" ]; } && [ "$cmd" = "$want_cmd" ]; then
		pass "linux/$a runner config: the hook variables, no entrypoint, CMD $cmd"
	else
		fail "linux/$a runner config: missing$missing; entrypoint $entry; cmd $cmd, want $want_cmd"
	fi
	modes="$(docker run --rm --platform "linux/$a" "$img" stat -c '%u %g %a' "$gate/job-started.sh" "$gate/job-completed.sh" "$gate/jobgate" | tr '\n' ' ')"
	if [ "$modes" = "0 0 555 0 0 555 0 0 555 " ]; then
		pass "linux/$a hooks and jobgate are root-owned, 0555"
	else
		fail "linux/$a hooks and jobgate modes: $modes"
	fi
done

# ── TC-1219-41, TC-1219-51, TC-1220-36, TC-1230-36: the image's contract, through the harness
# The Go test builds the worker with the agent's own buildSpec and
# createArgs, so no flag is restated here. It runs on the host's docker, once
# per platform, against the per-arch digest in the record.
if (cd "$rp/.." && go test -c -o "$tmp/runnerworker.test" ./agent/internal/runnerworker); then
	for a in "${arches[@]}"; do
		img="$runner_repo@$(rec images.runner.platforms."$a")"
		if (cd "$rp/../agent/internal/runnerworker" &&
			RASPUTIN_RUNNER_IMAGE_FUNCTIONAL=required RASPUTIN_RUNNER_IMAGE="$img" RASPUTIN_RUNNER_ARCH="$a" \
				RASPUTIN_RUNNER_EVENTS="$events" "$tmp/runnerworker.test" -test.run '^TestRunnerImageContract$' \
				-test.v -test.count=1 -test.timeout=40m); then
			pass "linux/$a the image's contract with the agent, the board check under the real CMD with --read-only, and the out-of-memory order and report"
		else
			fail "linux/$a the image's contract harness (TC-1219-41, TC-1219-51, TC-1220-36, TC-1230-36; its output is above)"
		fi
	done
else
	fail "could not build the TC-1219-41 harness"
fi

# ── TC-1219-48: rrp-shim's exit codes and no restart ────────────────────────
# A stub over Runner.Listener, bind-mounted read-only, logs each invocation
# to stderr and exits as STUB told it. The real CMD runs under --read-only
# with the mounts the shim needs; the registration is synthetic.
cat >"$tmp/stub" <<'STUB'
#!/bin/bash
echo "rrp-stub: invoked" >&2
case "$STUB" in
kill) kill -9 $$ ;;
trap1) trap 'echo "rrp-stub: SIGINT" >&2; sleep 1; exit 1' INT; echo "rrp-stub: ready" >&2; while :; do sleep 0.1; done ;;
trap0) trap 'exit 0' INT; echo "rrp-stub: ready" >&2; while :; do sleep 0.1; done ;;
*) exit "$STUB" ;;
esac
STUB
chmod 0755 "$tmp/stub"
stub_jit="$(python3 -c 'import base64,json
f={k: base64.b64encode(b"{\"Synthetic\":true}").decode() for k in (".runner",".credentials",".credentials_rsaparams")}
print(base64.b64encode(json.dumps(f).encode()).decode())')"
a="${arches[0]}"
img="$runner_repo@$(rec images.runner.platforms."$a")"
stub_create() { # NAME STUB
	containers+=("$1")
	docker create -i --name "$1" --platform "linux/$a" --read-only --tmpfs /tmp --tmpfs /home/runner:uid=1001 \
		--tmpfs /rrp/cred:mode=0700,uid=1001 --tmpfs /opt/runner/_diag --tmpfs /opt/runner/_work \
		-v "$tmp/stub:/opt/runner/bin/Runner.Listener:ro" -e STUB="$2" "$img" >/dev/null
}
stub_state() { docker inspect -f '{{.State.ExitCode}} {{.RestartCount}}' "$1"; }
for want in 0 1 2 3 4 5 7 kill; do
	c="rp-func-shim-$$-$want"
	stub_create "$c" "$want"
	printf '%s\n' "$stub_jit" | docker start -a -i "$c" >/dev/null 2>&1
	read -r code restarts <<<"$(stub_state "$c")"
	n="$(docker logs "$c" 2>&1 | grep -c '^rrp-stub: invoked$')"
	expect=$want
	[ "$want" = kill ] && expect=137
	if [ "$code" = "$expect" ] && [ "$n" = 1 ] && [ "$restarts" = 0 ]; then
		pass "rrp-shim exits $code for a listener exit of $want, one invocation, no restart"
	else
		fail "rrp-shim for a listener exit of $want: container exit $code, $n invocation(s), $restarts restart(s)"
	fi
done
shim_stop() { # NAME — start detached, wait for the stub, docker stop; print exit, invocations, restarts, SIGINT lines
	printf '%s\n' "$stub_jit" | docker start -a -i "$1" >/dev/null 2>&1 &
	local start=$SECONDS
	until docker logs "$1" 2>&1 | grep -q '^rrp-stub: ready$'; do
		[ $((SECONDS - start)) -lt 120 ] || break
		sleep 0.2
	done
	docker stop -t 30 "$1" >/dev/null
	wait
	read -r code restarts <<<"$(stub_state "$1")"
	echo "$code $(docker logs "$1" 2>&1 | grep -c '^rrp-stub: invoked$') $restarts $(docker logs "$1" 2>&1 | grep -c '^rrp-stub: SIGINT$')"
}
c="rp-func-shim-$$-trap1"
stub_create "$c" trap1
read -r code n restarts sigint <<<"$(shim_stop "$c")"
if [ "$code" = 1 ] && [ "$n" = 1 ] && [ "$restarts" = 0 ] && [ "$sigint" = 1 ]; then
	pass "docker stop reaches the listener as SIGINT and the container exits 1, not 143"
else
	fail "docker stop with a listener that exits 1 on SIGINT: exit $code, $n invocation(s), $restarts restart(s), $sigint SIGINT line(s)"
fi
bad=0
for i in $(seq 1 20); do
	c="rp-func-shim-$$-trap0-$i"
	stub_create "$c" trap0
	read -r code n restarts _ <<<"$(shim_stop "$c")"
	{ [ "$code" = 0 ] && [ "$n" = 1 ] && [ "$restarts" = 0 ]; } || { bad=$((bad + 1)); echo "functional: run $i: exit $code, $n invocation(s), $restarts restart(s)"; }
	docker rm -f "$c" >/dev/null 2>&1
done
if [ "$bad" = 0 ]; then
	pass "20 docker stops of a listener that exits 0 at once on SIGINT all exit 0"
else
	fail "$bad of 20 docker stops of a listener that exits 0 on SIGINT did not exit 0"
fi

# ── #1222 fetch retries: the runner stage's apt configuration ──────────────
# The fetch stage's, and the retries themselves, are checked with the negative
# notice runs below, where that stage is built.
for a in "${arches[@]}"; do
	img="$runner_repo@$(rec images.runner.platforms."$a")"
	if docker run --rm --platform "linux/$a" "$img" apt-config dump 2>&1 | grep -qxF 'Acquire::Retries "10";'; then
		pass "linux/$a runner stage: apt retries 10 times"
	else
		fail "linux/$a runner image: apt-config dump lacks Acquire::Retries \"10\""
	fi
done

# ── TC-1222-22 / 23: the coordinator runs, and fails closed ─────────────────
# wait_log CONTAINER TEXT — until TEXT is in the logs or the container exits;
# a deadline of 120 s (QEMU start-up) names what never happened.
wait_log() {
	local deadline=$((SECONDS + 120))
	while [ "$SECONDS" -lt "$deadline" ]; do
		docker logs "$1" 2>&1 | grep -q "$2" && return 0
		[ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ] || {
			docker logs "$1" 2>&1 | grep -q "$2"
			return
		}
		sleep 1
	done
	echo "functional: '$2' never appeared in $1's log within 120 s" >&2
	return 1
}
coord_index="$coord_repo@$(rec images.coordinator.index)"
# One platform's manifest per run: the classic image store keeps one platform
# per index digest ("cannot overwrite digest" on the second).
coord_img() { echo "$coord_repo@$(rec images.coordinator.platforms."$1")"; }
for a in "${arches[@]}"; do
	c="rp-func-coord-$a-$$"
	containers+=("$c")
	docker run -d --name "$c" --platform "linux/$a" "$(coord_img "$a")" >/dev/null
	user="$(docker inspect -f '{{.Config.User}}' "$c")"
	if ! wait_log "$c" "setup required"; then
		fail "linux/$a coordinator never logged setup required: $(docker logs "$c" 2>&1)"
		continue
	fi
	log="$(docker logs "$c" 2>&1)"
	want_arm="$(rec images.runner.platforms.arm64 2>/dev/null || true)"
	want_amd="$(rec images.runner.platforms.amd64 2>/dev/null || true)"
	if grep 'msg="worker image policy loaded"' <<<"$log" | grep -q "current_arm64=$want_arm " &&
		grep 'msg="worker image policy loaded"' <<<"$log" | grep -q "current_amd64=$want_amd "; then
		pass "linux/$a coordinator logs the record's runner digests"
	else
		fail "linux/$a coordinator's loaded digests differ from the record: $log"
	fi
	docker stop -t 20 "$c" >/dev/null
	code="$(docker inspect -f '{{.State.ExitCode}}' "$c")"
	if [ "$user" = nonroot ] && [ "$code" = 0 ] && docker logs "$c" 2>&1 | grep -q 'level=INFO msg="coordinator stopping"'; then
		pass "linux/$a coordinator runs as nonroot and stops with exit 0"
	else
		fail "linux/$a coordinator: user '$user', exit $code after docker stop"
	fi
done
mkdir -p "$tmp/emptydir"
chmod 0755 "$tmp/emptydir"
printf '{"current":{"arm64":"sha256:nope"}}\n' >"$tmp/bad.json"
chmod 0644 "$tmp/bad.json"
for a in "${arches[@]}"; do
	for c in "refused:-v $tmp/bad.json:/etc/rasputin-runner-pool/worker-images.json:ro" \
		"unavailable:-v $tmp/emptydir:/etc/rasputin-runner-pool:ro"; do
		want="${c%%:*}"
		# shellcheck disable=SC2086  # the mount is two words on purpose
		out="$(docker run --rm --platform "linux/$a" ${c#*:} "$(coord_img "$a")" 2>&1)"
		code=$?
		if [ "$code" != 0 ] && grep -q "level=FATAL msg=\"worker image policy $want\"" <<<"$out" && ! grep -q 'setup required' <<<"$out"; then
			pass "linux/$a coordinator exits $code with FATAL $want"
		else
			fail "linux/$a coordinator with a $want policy: exit $code: $out"
		fi
	done
done

# ── TC-1222-26: licence notices ──────────────────────────────────────────────
# Coordinator: every module `go version -m` lists has a notice.
for a in "${arches[@]}"; do
	c="rp-func-notices-$a-$$"
	containers+=("$c")
	docker create --name "$c" --platform "linux/$a" "$(coord_img "$a")" >/dev/null
	rm -rf "$tmp/coord-$a"
	mkdir -p "$tmp/coord-$a"
	docker cp "$c:/usr/local/bin/coordinator" "$tmp/coord-$a/coordinator" >/dev/null
	docker cp "$c:/usr/share/licenses/rasputin-runner-pool" "$tmp/coord-$a/licenses" >/dev/null
	missing=""
	while read -r kind mod _; do
		[ "$kind" = dep ] || continue
		case "$mod" in github.com/geekdojo/rasputin-control-plane/*) dir=rasputin-control-plane ;; *) dir="$mod" ;; esac
		[ -n "$(ls -A "$tmp/coord-$a/licenses/$dir" 2>/dev/null)" ] || missing="$missing $mod"
	done < <(go version -m "$tmp/coord-$a/coordinator")
	for f in go/LICENSE go/PATENTS rasputin-control-plane/LICENSE; do
		[ -s "$tmp/coord-$a/licenses/$f" ] || missing="$missing $f"
	done
	if [ -z "$missing" ] && go version -m "$tmp/coord-$a/coordinator" | grep -q 'github.com/actions/scaleset'; then
		pass "linux/$a coordinator: a notice for every module in go version -m, Go's and the repo's"
	else
		fail "linux/$a coordinator notices missing:$missing"
	fi
done
mkdir -p "$tmp/nolicence"
if out="$(printf 'example.com/nolicence\t%s\n' "$tmp/nolicence" | "$rp/scripts/go-notices.sh" "$tmp/gonotices" 2>&1)"; then
	fail "go-notices.sh passed a module with no licence file"
elif grep -q 'example.com/nolicence' <<<"$out"; then
	pass "a Go module with no licence file stops the notice collection, by name"
else
	fail "go-notices.sh failed without naming the module: $out"
fi

# Runner: one notice per deps.json package, and the rest, per platform.
for a in "${arches[@]}"; do
	img="$runner_repo@$(rec images.runner.platforms."$a")"
	notice_probe() { # ROOT [EXTERNALS]
		docker run --rm --platform "linux/$a" --user 1001 "$img" python3 -c '
import glob, json, os, sys
root, externals = sys.argv[1], sys.argv[2]
pk = set()
for f in glob.glob(f"{root}/bin/*.deps.json"):
    for k, v in json.load(open(f, encoding="utf-8-sig"))["libraries"].items():
        if v.get("type") == "package":
            pk.add(k)
have = {f"{i}/{v}" for i in os.listdir("/usr/share/licenses/nuget") for v in os.listdir(f"/usr/share/licenses/nuget/{i}")
        if os.listdir(f"/usr/share/licenses/nuget/{i}/{v}")}
ext = [d for d in os.listdir(externals) if os.path.isdir(f"{externals}/{d}")]
miss = sorted(pk - have) + [f"externals/{d}" for d in ext if not os.listdir(f"/usr/share/licenses/runner-externals/{d}")]
miss += [p for p in glob.glob("/usr/share/licenses/dotnet-runtime-*/*") if not os.path.getsize(p)]
if not glob.glob("/usr/share/licenses/dotnet-runtime-*/THIRD-PARTY-NOTICES.TXT"): miss.append("dotnet runtime")
if len(glob.glob("/usr/share/doc/*/copyright")) < 20: miss.append("ubuntu copyright files")
print(len(pk), len(have & pk), " ".join(miss))
' "$1" "${2:-$1/externals}" 2>&1
	}
	notices_pass() { # OUT — the pass condition, unchanged from 5be4e99c
		local want got rest
		read -r want got rest <<<"$1"
		[ -n "$want" ] && [ "$want" = "$got" ] && [ -z "$rest" ] && [ "$want" -gt 0 ]
	}
	out="$(notice_probe /opt/runner)"
	read -r want got rest <<<"$out"
	if notices_pass "$out"; then
		pass "linux/$a runner: $got package notices for $want deps.json packages, runtime, externals and Ubuntu"
	else
		fail "linux/$a runner notices: $out"
	fi
	# TC-1219-44: the check fails closed where no runner is.
	out="$(notice_probe /home/runner)"
	if notices_pass "$out"; then
		fail "linux/$a the notice check passed at /home/runner, which holds no runner: $out"
	else
		pass "linux/$a the notice check fails at /home/runner with $(cut -d' ' -f1 <<<"$out") packages"
	fi
	out="$(notice_probe /opt/runner /opt/runner/no-externals)"
	if notices_pass "$out"; then
		fail "linux/$a the notice check passed with no externals directory: $out"
	else
		pass "linux/$a the notice check fails with no externals directory"
	fi
done

# Negative runs of collect-notices.sh, in the runner's own fetch stage, on a
# copy of the unpacked runner. The fetched packages are cached across runs.
fetch_img="rp-func-fetch:$$"
if docker buildx build --quiet --load --platform "linux/${arches[0]}" --target fetch -t "$fetch_img" "$rp/images/runner" >/dev/null; then
	if docker run --rm -i "$fetch_img" bash -s <"$here/fetch-retries.sh"; then
		pass "the fetch stage's apt and fetch-verified.sh retry four 503s"
	else
		fail "the fetch stage's fetch retries (fetch-retries.sh, above)"
	fi
	mkdir -p "$tmp/nupkg"
	negative() { # NAME WANT MUTATION
		local out
		out="$(docker run --rm -v "$tmp/nupkg:/cache" "$fetch_img" bash -euo pipefail -c "
cp -a /out/runner /tmp/r && cp -a /src/notices /tmp/n && cp -a /src/spdx /tmp/s
$3
collect-notices.sh --runner /tmp/r --out /tmp/o --notices /tmp/n --spdx /tmp/s \
  --dotnet-version $(dockerfile_arg DOTNET_VERSION) --cache /cache" 2>&1)" && {
			fail "collect-notices passed with $1"
			return
		}
		grep -q -- "$2" <<<"$out" && pass "collect-notices stops on $1, naming $2" ||
			fail "collect-notices with $1 did not name '$2': $(tail -5 <<<"$out")"
	}
	negative "a tampered package hash" "Newtonsoft.Json 13.0.3: content hash" \
		"python3 -c \"import glob,json
for f in glob.glob('/tmp/r/bin/*.deps.json'):
    d=json.load(open(f,encoding='utf-8-sig')); l=d['libraries'].get('Newtonsoft.Json/13.0.3')
    if l: l['sha512']='sha512-AAAA'; json.dump(d,open(f,'w'))\""
	negative "a reviewed notice removed" "Minimatch 2.0.0" "rm -rf /tmp/n/Minimatch"
	negative "a package with no notice from any source" "licence expression MIT has no checked-in SPDX text" "rm -f /tmp/s/MIT.txt"
	negative "an externals directory with no notice" "externals/node24: ships no licence file" "rm -f /tmp/r/externals/node24/LICENSE"

	# TC-1222-21: the npm/npx/corepack strip fails rather than passing quietly.
	# /out/runner is already stripped; restore puts the five targets back.
	# shellcheck disable=SC2016  # expanded by the container's shell, not here
	restore='n=/tmp/r/externals/node24; mkdir -p $n/lib/node_modules/npm $n/lib/node_modules/corepack
for b in npm npx corepack; do ln -s ../lib/node_modules/npm/x.js $n/bin/$b; done'
	strip_run() { # NAME WANT MUTATION — WANT empty means the strip must pass
		local out code
		out="$(docker run --rm "$fetch_img" bash -euo pipefail -c "
cp -a /out/runner /tmp/r
$3
strip-node-tools.sh /tmp/r && ! find /tmp/r/externals -name node_modules -o -name npm | grep -q ." 2>&1)"
		code=$?
		if [ -z "$2" ]; then
			[ "$code" = 0 ] && pass "strip-node-tools passes $1" || fail "strip-node-tools on $1: exit $code: $(tail -5 <<<"$out")"
		elif [ "$code" != 0 ] && grep -q '::error::strip-node-tools' <<<"$out" && grep -q -- "$2" <<<"$out"; then
			pass "strip-node-tools stops on $1, naming $2"
		else
			fail "strip-node-tools on $1: exit $code, did not name '$2': $(tail -5 <<<"$out")"
		fi
	}
	strip_run "the runner's own layout" "" "$restore"
	strip_run "a runner with the targets missing" "externals/node24/bin/npm is not in the runner" ":"
	strip_run "npm in a second Node directory" "still under externals" \
		"$restore; mkdir -p /tmp/r/externals/node26/lib/node_modules/npm"
	strip_run "a runner with no node" "bin/node is not an executable file" "$restore; rm /tmp/r/externals/node24/bin/node"
	docker rmi "$fetch_img" >/dev/null 2>&1
else
	fail "could not build the runner's fetch stage for the negative notice runs"
fi

# ── TC-1222-24: build.sh refuses a policy that does not admit its runner ────
a="${arches[0]}"
A_a="$(rec images.runner.platforms."$a")"
refused_build() { # NAME [env...]
	local name="$1" out
	shift
	mkdir -p "$tmp/$name"
	out="$(env "$@" DIST_DIR="$tmp/$name/dist" "$rp/scripts/build.sh" --registry "$registry" \
		--version "$version-$name" --platforms "linux/$a" 2>&1)" && {
		fail "build.sh succeeded with $name"
		return
	}
	if grep -q '::error::' <<<"$out" && ! docker buildx imagetools inspect "$coord_repo:$version-$name" >/dev/null 2>&1; then
		pass "build.sh refuses $name with ::error:: and pushes no coordinator"
	else
		fail "build.sh with $name: no ::error::, or a coordinator was pushed: $(tail -5 <<<"$out")"
	fi
}
printf '[{"digest":"%s","status":"revoked"}]\n' "$A_a" >"$tmp/retire-built.json"
refused_build retired-built RETIRED_FILE="$tmp/retire-built.json"
refused_build wrong-digest POLICY_DIGEST_OVERRIDE="sha256:$(printf 'e%.0s' {1..64})"

# ── TC-1222-25: replacement on an update ─────────────────────────────────────
R="sha256:$(printf 'f%.0s' {1..64})"
U="sha256:$(printf '9%.0s' {1..64})"
python3 - "$record" "$R" >"$tmp/retired-v2.json" <<'PY'
import json, sys
rec, r = json.load(open(sys.argv[1])), sys.argv[2]
out = [{"digest": d, "status": "deprecated", "note": f"runner A {a}"} for a, d in sorted(rec["images"]["runner"]["platforms"].items())]
print(json.dumps(out + [{"digest": r, "status": "revoked", "note": "synthetic R"}]))
PY
plats="$(printf 'linux/%s,' "${arches[@]}")"
mkdir -p "$tmp/v2"
if RETIRED_FILE="$tmp/retired-v2.json" RUNNER_VARIANT=B DIST_DIR="$tmp/v2/dist" "$rp/scripts/build.sh" \
	--registry "$registry" --version "$version-v2" --platforms "${plats%,}" >"$tmp/v2/log" 2>&1; then
	v2="$tmp/v2/dist/runner-pool-images.json"
	baked() { # INDEX_REF OUT — extract the baked policy from a coordinator image
		local c="rp-func-policy-$$-$RANDOM"
		containers+=("$c")
		docker create --name "$c" --platform "linux/${arches[0]}" "$1" >/dev/null &&
			docker cp "$c:/etc/rasputin-runner-pool/worker-images.json" "$2" >/dev/null
	}
	baked "$coord_repo@$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["images"]["coordinator"]["index"])' "$v2")" "$tmp/p2.json"
	baked "$coord_index" "$tmp/p1.json"
	expect() { # POLICY ARCH DIGEST WANT_EXIT WANT_TEXT WHAT
		local out code
		out="$("$wp" check --policy "$1" --arch "$2" --digest "$3" 2>&1)"
		code=$?
		[ "$code" = "$4" ] && grep -q -- "$5" <<<"$out" && pass "$6" || fail "$6: exit $code: $out"
	}
	for a in "${arches[@]}"; do
		B="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["images"]["runner"]["platforms"][sys.argv[2]])' "$v2" "$a")"
		A="$(rec images.runner.platforms."$a")"
		other=amd64
		[ "$a" = amd64 ] && other=arm64
		[ "$A" != "$B" ] || fail "runner B has runner A's $a digest; the variant label did not change it"
		expect "$tmp/p2.json" "$a" "$B" 0 admitted "v2 admits B for $a"
		expect "$tmp/p2.json" "$a" "$A" 1 worker_image.deprecated "v2 refuses A for $a as deprecated"
		expect "$tmp/p2.json" "$a" "$R" 1 worker_image.revoked "v2 refuses R for $a as revoked"
		expect "$tmp/p2.json" "$a" "$U" 1 worker_image.unknown "v2 refuses an unknown U for $a"
		expect "$tmp/p2.json" "$other" "$B" 1 worker_image.unknown "v2 refuses B's $a digest under $other"
		expect "$tmp/p1.json" "$a" "$A" 0 admitted "v1 admits A for $a"
	done
	Bi="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["images"]["runner"]["index"])' "$v2")"
	expect "$tmp/p2.json" "${arches[0]}" "$Bi" 1 worker_image.unknown "v2 refuses B's index digest"
else
	fail "the runner B / coordinator v2 build failed: $(tail -20 "$tmp/v2/log")"
fi

if [ "$fails" -gt 0 ]; then
	echo "::error::functional: $fails check(s) failed" >&2
	exit 1
fi
echo "functional: all checks passed"
