#!/usr/bin/env bash
#
# ci-images.sh — the one image sequence the runner-pool workflow's images,
# rescan and publish jobs run, so the three cannot drift apart.
#
#   ci-images.sh --registry HOST:PORT/NS --version V [--publish GHCR_NS]
#
#   1. build.sh: both images, both platforms, pushed to the (local) registry.
#   2. test/functional.sh against what build.sh pushed.
#   3. image-scan.sh: Trivy, gated by .github/image-scan-register.tsv.
#   4. The evidence: the record, the SBOM per image per platform and the
#      provenance per image, into dist/evidence/ beside the Trivy reports.
#   5. With --publish: copy both tested indexes to GHCR with `imagetools
#      create`, which keeps the digests, and check that each GHCR digest
#      equals the tested one. The caller (the publish job) has already
#      refused a version whose GHCR tag or release exists.
#
# Trivy must be on PATH (image-scan.sh install).
set -euo pipefail

registry="" version="" publish=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		--registry) registry="$2"; shift 2 ;;
		--version) version="$2"; shift 2 ;;
		--publish) publish="$2"; shift 2 ;;
		*) echo "::error::ci-images.sh: unknown argument '$1'." >&2; exit 2 ;;
	esac
done
if [ -z "$registry" ] || [ -z "$version" ]; then
	echo "::error::ci-images.sh needs --registry and --version." >&2
	exit 2
fi

here="$(cd "$(dirname "$0")" && pwd)"
rp="$(cd "$here/.." && pwd)"
record="$rp/dist/runner-pool-images.json"
evidence="$rp/dist/evidence"
rm -rf "$evidence"
mkdir -p "$evidence"

"$here/build.sh" --registry "$registry" --version "$version"
"$rp/test/functional.sh" "$record"
"$here/image-scan.sh" scan "$record" "$evidence"

cp "$record" "$evidence/"
while IFS=$'\t' read -r image arch _ref index; do
	docker buildx imagetools inspect "$index" --format "{{ json (index .SBOM \"linux/$arch\").SPDX }}" \
		>"$evidence/sbom-$image-$arch.spdx.json"
	python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d.get("spdxVersion"), "no SPDX document"' \
		"$evidence/sbom-$image-$arch.spdx.json" ||
		{ echo "::error::no SPDX SBOM for $image linux/$arch." >&2; exit 1; }
	[ -s "$evidence/provenance-$image.json" ] ||
		docker buildx imagetools inspect "$index" --format '{{ json .Provenance }}' >"$evidence/provenance-$image.json"
done < <(python3 - "$record" <<'PY'
import json, sys
rec = json.load(open(sys.argv[1]))
for name, img in sorted(rec["images"].items()):
    for arch, d in sorted(img["platforms"].items()):
        print(f"{name}\t{arch}\t{img['repository']}@{d}\t{img['repository']}@{img['index']}")
PY
)
[ -n "$(ls "$evidence"/sbom-*.spdx.json 2>/dev/null)" ] ||
	{ echo "::error::no SBOM was exported; the record names no image." >&2; exit 1; }

[ -n "$publish" ] || exit 0

while IFS=$'\t' read -r image src index; do
	dst="$publish/rasputin-runner-pool-$image:$version"
	echo "::group::publish $dst"
	docker buildx imagetools create --tag "$dst" "$src"
	got="$(docker buildx imagetools inspect --raw "$dst" | sha256sum)"
	got="sha256:${got%% *}"
	if [ "$got" != "$index" ]; then
		echo "::error::$dst has digest $got, but the tested index is $index." >&2
		exit 1
	fi
	echo "$dst@$got"
	echo "::endgroup::"
done < <(python3 - "$record" <<'PY'
import json, sys
rec = json.load(open(sys.argv[1]))
for name, img in sorted(rec["images"].items()):
    print(f"{name}\t{img['repository']}@{img['index']}\t{img['index']}")
PY
)
