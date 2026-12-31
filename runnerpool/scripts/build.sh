#!/usr/bin/env bash
#
# build.sh — build and push the runner pool's two images, and write their
# record.
#
#   build.sh --registry HOST[:PORT]/NS --version V [--platforms P,P]
#
#   1. Takes the Go version from scripts/go-toolchain.sh (go.work's toolchain
#      line, the repo's one Go pin) and cross-builds coordinator, workerpolicy
#      and jobgate for each platform with CGO_ENABLED=0 -trimpath, GOWORK=off.
#   2. Builds and pushes the runner image for every platform, with BuildKit
#      provenance (mode=max) and an SPDX SBOM from the pinned syft scanner.
#      The runner's jobgate comes from the dist directory, a named build
#      context (--build-context jobgate=DIST).
#   3. Reads the per-platform manifest digests from the pushed index.
#   4. Generates the worker image policy from them and
#      worker-images.retired.json, then checks that the policy admits each
#      just-built runner digest for its arch. A refusal stops the build here,
#      and no coordinator is pushed.
#   5. Collects the coordinator's licence notices (go-notices.sh); a module
#      without one stops the build.
#   6. Builds and pushes the coordinator image, the same way as the runner.
#   7. Writes dist/runner-pool-images.json: version and revision, the index and
#      per-arch digests of each image, the runner, gh and scaleset versions,
#      the Ubuntu snapshot and both base references. It is the one source of
#      the per-arch worker digests (internal/workerimage's package doc).
#
# Needs: go, docker buildx with a builder that can push to the registry,
# python3. CI runs it through ci-images.sh against a local registry.
#
# Test hooks, for runnerpool/test/functional.sh only:
#   RETIRED_FILE            the retired list (default worker-images.retired.json)
#   POLICY_DIGEST_OVERRIDE  generate the policy with this digest for every arch
#                           in place of the built runner's (the check must then
#                           refuse it)
#   RUNNER_VARIANT          an extra label on the runner, giving it a new digest
#   DIST_DIR                where the binaries, policy, notices and record go
#                           (default runnerpool/dist; must end in /dist)
set -euo pipefail

registry="" version="" platforms="linux/amd64,linux/arm64"
while [ "$#" -gt 0 ]; do
	case "$1" in
		--registry) registry="$2"; shift 2 ;;
		--version) version="$2"; shift 2 ;;
		--platforms) platforms="$2"; shift 2 ;;
		*) echo "::error::build.sh: unknown argument '$1'." >&2; exit 2 ;;
	esac
done
if [ -z "$registry" ] || [ -z "$version" ]; then
	echo "::error::build.sh needs --registry and --version." >&2
	exit 2
fi

here="$(cd "$(dirname "$0")" && pwd)"
rp="$(cd "$here/.." && pwd)"
repo_root="$(cd "$rp/.." && pwd)"
dist="${DIST_DIR:-$rp/dist}"
if [ "$(basename "$dist")" != dist ]; then
	echo "::error::DIST_DIR must end in /dist: the coordinator Dockerfile copies from dist/." >&2
	exit 2
fi
mkdir -p "$dist"

# Pinned build tooling. The SBOM generator is BuildKit's syft scanner by
# digest; the builder itself (moby/buildkit) and binfmt are pinned by the
# workflow that creates the builder.
# docker/buildkit-syft-scanner 1.13.0:
SBOM_GENERATOR="docker/buildkit-syft-scanner@sha256:a190379321cf51fba8c284a1834555b55e7bf58d577d574db23370461defc430"

go_pin="$("$repo_root/scripts/go-toolchain.sh")"
export GOTOOLCHAIN="$go_pin" GOWORK=off CGO_ENABLED=0 GOFLAGS=-trimpath
revision="$(git -C "$repo_root" rev-parse HEAD)"
# The commit time is the images' creation time, so rebuilding a commit gives
# the same platform manifests (the same digests) as long as the layers are the
# same. No per-build label (such as the version) goes on the runner for the
# same reason: its digest is what the worker policy admits.
SOURCE_DATE_EPOCH="$(git -C "$repo_root" log -1 --format=%ct)"
export SOURCE_DATE_EPOCH
dockerfile_arg() { sed -n -E "s/^ARG $1=(.+)$/\1/p" "$rp/images/runner/Dockerfile"; }
# from_refs DOCKERFILE — the image reference of each FROM line, deduplicated.
from_refs() { sed -n -E 's/^FROM (--platform=[^ ]+ )?([^ ]+)( AS .*)?$/\2/p' "$1" | sort -u; }
runner_base="$(from_refs "$rp/images/runner/Dockerfile")"
coord_base="$(from_refs "$rp/images/coordinator/Dockerfile")"
for b in "$runner_base" "$coord_base"; do
	if [ "$(wc -l <<<"$b")" != 1 ] || ! [[ "$b" =~ @sha256:[0-9a-f]{64}$ ]]; then
		echo "::error::each Dockerfile must build FROM one base, pinned by digest; found: $b" >&2
		exit 1
	fi
done

IFS=',' read -r -a plats <<<"$platforms"
arches=()
for p in "${plats[@]}"; do
	case "$p" in
		linux/amd64|linux/arm64) arches+=("${p#linux/}") ;;
		*) echo "::error::unsupported platform '$p'; the pool builds linux/amd64 and linux/arm64." >&2; exit 2 ;;
	esac
done

# ── 1. Go binaries ───────────────────────────────────────────────────────────
echo "::group::go build ($go_pin)"
(cd "$rp" && go build -o "$dist/host/workerpolicy" ./cmd/workerpolicy)
for a in "${arches[@]}"; do
	(cd "$rp" && GOOS=linux GOARCH="$a" go build -o "$dist/linux-$a/" ./cmd/coordinator ./cmd/workerpolicy ./cmd/jobgate)
done
echo "::endgroup::"
workerpolicy="$dist/host/workerpolicy"

# inspect REF — print "index <digest>" and "<arch> <digest>" per platform of
# the pushed index, from its raw bytes (the digest is their sha256).
inspect() {
	docker buildx imagetools inspect --raw "$1" | python3 -c '
import hashlib, json, sys
raw = sys.stdin.buffer.read()
print("index sha256:" + hashlib.sha256(raw).hexdigest())
for m in json.loads(raw).get("manifests", []):
    p = m.get("platform", {})
    if p.get("os") == "linux" and p.get("architecture") in ("amd64", "arm64"):
        print(p["architecture"], m["digest"])
'
}

build_push() { # NAME CONTEXT DOCKERFILE [extra buildx args...]
	local name="$1" context="$2" file="$3"
	shift 3
	echo "::group::build $name"
	docker buildx build --platform "$platforms" \
		--provenance=mode=max --sbom=generator="$SBOM_GENERATOR" \
		--build-arg SOURCE_DATE_EPOCH --label "org.opencontainers.image.revision=$revision" \
		--file "$file" --tag "$registry/rasputin-runner-pool-$name:$version" --push "$@" "$context"
	echo "::endgroup::"
}

# ── 2–3. runner ──────────────────────────────────────────────────────────────
runner_ref="$registry/rasputin-runner-pool-runner:$version"
variant=()
[ -n "${RUNNER_VARIANT:-}" ] && variant=(--label "org.geekdojo.rasputin-runner-pool.variant=$RUNNER_VARIANT")
build_push runner "$rp/images/runner" "$rp/images/runner/Dockerfile" --build-context "jobgate=$dist" "${variant[@]}"
runner_digests="$(inspect "$runner_ref")"
digest_of() { awk -v k="$2" '$1 == k { print $2 }' <<<"$1"; }

# ── 4. worker image policy ───────────────────────────────────────────────────
retired="${RETIRED_FILE:-$rp/worker-images.retired.json}"
gen=(generate --retired "$retired" --out "$dist/worker-images.json")
for a in "${arches[@]}"; do
	d="$(digest_of "$runner_digests" "$a")"
	if [ -z "$d" ]; then
		echo "::error::the pushed runner index $runner_ref has no linux/$a manifest." >&2
		exit 1
	fi
	gen+=(--current "$a=${POLICY_DIGEST_OVERRIDE:-$d}")
done
rm -f "$dist/worker-images.json"
if ! "$workerpolicy" "${gen[@]}"; then
	echo "::error::the worker image policy could not be generated; no coordinator is built." >&2
	exit 1
fi
for a in "${arches[@]}"; do
	d="$(digest_of "$runner_digests" "$a")"
	if ! "$workerpolicy" check --policy "$dist/worker-images.json" --arch "$a" --digest "$d"; then
		echo "::error::the generated policy refuses the runner just built for linux/$a ($d); no coordinator is built." >&2
		exit 1
	fi
done
# The image copies the file with its mode: world-readable, so the nonroot
# coordinator can read it. (COPY --chmod would also give the directory it
# creates that mode, and a 0444 directory cannot be entered.)
chmod 0444 "$dist/worker-images.json"

# ── 5. coordinator notices ───────────────────────────────────────────────────
rm -rf "$dist/licenses"
(cd "$rp" && GOOS=linux go list -deps -f '{{with .Module}}{{.Path}}{{"\t"}}{{.Dir}}{{end}}' ./cmd/coordinator) |
	"$here/go-notices.sh" "$dist/licenses"

# ── 6. coordinator ───────────────────────────────────────────────────────────
coordinator_ref="$registry/rasputin-runner-pool-coordinator:$version"
build_push coordinator "$(dirname "$dist")" "$rp/images/coordinator/Dockerfile" \
	--build-arg "VERSION=$version" --build-arg "REVISION=$revision"
coordinator_digests="$(inspect "$coordinator_ref")"

# ── 7. the record ────────────────────────────────────────────────────────────
scaleset="$(cd "$rp" && go list -m -f '{{.Version}}' github.com/actions/scaleset)"
VERSION="$version" REVISION="$revision" REGISTRY="$registry" \
	RUNNER_DIGESTS="$runner_digests" COORDINATOR_DIGESTS="$coordinator_digests" \
	RUNNER_VERSION="$(dockerfile_arg RUNNER_VERSION)" GH_VERSION="$(dockerfile_arg GH_VERSION)" \
	UBUNTU_SNAPSHOT="$(dockerfile_arg UBUNTU_SNAPSHOT)" RUNNER_BASE="$runner_base" \
	COORDINATOR_BASE="$coord_base" SCALESET="$scaleset" \
	python3 - "$dist/runner-pool-images.json" <<'PY'
import json, os, sys
e = os.environ

def image(name, digests):
    d = dict(l.split(" ", 1) for l in digests.splitlines())
    return {"repository": f"{e['REGISTRY']}/rasputin-runner-pool-{name}",
            "index": d.pop("index"), "platforms": d}

rec = {
    "version": e["VERSION"], "revision": e["REVISION"],
    "images": {
        "runner": dict(image("runner", e["RUNNER_DIGESTS"]), base=e["RUNNER_BASE"]),
        "coordinator": dict(image("coordinator", e["COORDINATOR_DIGESTS"]), base=e["COORDINATOR_BASE"]),
    },
    "runner": e["RUNNER_VERSION"], "gh": e["GH_VERSION"], "scaleset": e["SCALESET"],
    "ubuntuSnapshot": e["UBUNTU_SNAPSHOT"],
}
json.dump(rec, open(sys.argv[1], "w"), indent=2)
open(sys.argv[1], "a").write("\n")
PY
cat "$dist/runner-pool-images.json"
