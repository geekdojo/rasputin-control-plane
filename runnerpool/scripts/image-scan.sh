#!/usr/bin/env bash
#
# image-scan.sh — Trivy known-vulnerability scan of the runner pool images,
# gated against a register of reviewed exceptions.
#
#   image-scan.sh install DIR                 install the pinned Trivy into DIR
#   image-scan.sh scan RECORD OUT_DIR         scan every image and platform in
#                                             runner-pool-images.json, then gate
#   image-scan.sh gate OUT_DIR IMAGE:ARCH...  gate existing reports (tests)
#
# The register is .github/image-scan-register.tsv, and its design is
# scripts/npm-audit.sh's, for the same reasons (read that header): an accepted
# finding carries its own written reason and an issue, per row; there is no
# refresh mode, because the answer to a finding is to upgrade (here: bump the
# Ubuntu snapshot or the pinned release), not to mass-generate exceptions.
#
# Trivy runs once per image per platform, on the per-arch manifest digest from
# the record, with --severity HIGH,CRITICAL --ignore-unfixed --format json, to
# OUT_DIR/trivy-<image>-<arch>.json. The gate fails on:
#
#   * a fixed High or Critical finding with no register row for its advisory,
#     package and image;
#   * a register row with no reason or no issue;
#   * a missing, empty or wrongly shaped report: a scan that did not run is
#     not a clean scan.
#
# On every run it writes OUT_DIR/scan-failures.txt, one tab-separated line per
# unregistered finding ("image arch advisory package"; empty when there are
# none), which the rescan alarm (rescan-alarm.sh) reads, and
# OUT_DIR/scan-accepted.tsv, the register rows that matched, as evidence.
# Stale rows, matching no finding, are printed and do not fail.
#
# Environment: IMAGE_SCAN_REGISTER overrides the register path (tests).
set -euo pipefail

TRIVY_VERSION=0.76.1
TRIVY_SHA256=c7cbe3137fb8a48a17574bede3dd6beb16742d1e9772929940fc90082c39d9c0

here="$(cd "$(dirname "$0")" && pwd)"
REGISTER="${IMAGE_SCAN_REGISTER:-$here/../../.github/image-scan-register.tsv}"

usage() {
	echo "::error::usage: image-scan.sh install DIR | scan RECORD OUT_DIR | gate OUT_DIR IMAGE:ARCH..." >&2
	exit 2
}

gate() {
	local out="$1"
	shift
	[ "$#" -gt 0 ] || usage
	REGISTER="$REGISTER" python3 - "$out" "$@" <<'PY'
import json, os, sys

out, expected = sys.argv[1], sys.argv[2:]
COLS = ["advisory", "package", "image", "severity", "reason", "issue"]
problems, failures, accepted, used = [], [], [], set()

def problem(msg):
    problems.append(msg)
    print(f"::error::{msg}", file=sys.stderr)

rows = []
try:
    lines = [l.rstrip("\n") for l in open(os.environ["REGISTER"], encoding="utf-8")]
except OSError as exc:
    problem(f"the register cannot be read ({exc})")
    lines = []
lines = [l for l in lines if l.strip() and not l.startswith("#")]
if not lines or lines[0].split("\t") != COLS:
    problem(f"the register's header is not {' '.join(COLS)}")
else:
    for n, l in enumerate(lines[1:], 2):
        f = l.split("\t")
        if len(f) != len(COLS):
            problem(f"register row {n} has {len(f)} fields, want {len(COLS)}")
            continue
        r = dict(zip(COLS, f))
        if not r["reason"].strip() or not r["issue"].strip():
            problem(f"register row for {r['advisory']} {r['package']} ({r['image']}) has no reason or no issue")
        rows.append(r)
index = {(r["advisory"], r["package"], r["image"]): r for r in rows}

for spec in expected:
    image, arch = spec.split(":", 1)
    path = os.path.join(out, f"trivy-{image}-{arch}.json")
    try:
        doc = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError) as exc:
        problem(f"{image} {arch}: no readable Trivy report at {path} ({exc})")
        continue
    if not isinstance(doc, dict) or doc.get("SchemaVersion") != 2 or "ArtifactName" not in doc \
            or not isinstance(doc.get("Results", []), list):
        problem(f"{image} {arch}: {path} is not a Trivy JSON report (schema 2)")
        continue
    for res in doc.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            if v.get("Severity") not in ("HIGH", "CRITICAL") or not v.get("FixedVersion"):
                continue
            key = (v["VulnerabilityID"], v["PkgName"], image)
            if key in index:
                used.add(key)
                accepted.append((image, arch) + key[:2] + (index[key]["issue"],))
                print(f"accepted: {image} {arch} {key[0]} {key[1]} ({index[key]['issue']})")
            else:
                failures.append((image, arch, key[0], key[1]))
                problem(f"{image} {arch}: fixed {v['Severity']} {key[0]} in {key[1]} "
                        f"{v.get('InstalledVersion', '')} (fixed in {v['FixedVersion']}) is not in the register")

with open(os.path.join(out, "scan-failures.txt"), "w", encoding="utf-8") as fh:
    for f in sorted(set(failures)):
        fh.write("\t".join(f) + "\n")
with open(os.path.join(out, "scan-accepted.tsv"), "w", encoding="utf-8") as fh:
    fh.write("image\tarch\tadvisory\tpackage\tissue\n")
    for a in sorted(set(accepted)):
        fh.write("\t".join(a) + "\n")
for key in sorted(set(index) - used):
    print(f"stale register row (matches no finding; remove it): {' '.join(key)}")

if problems:
    print(f"::error::image scan gate: {len(problems)} problem(s); see above.", file=sys.stderr)
    sys.exit(1)
print(f"image scan gate: {len(expected)} report(s), no unregistered fixable High or Critical finding, "
      f"{len(set(accepted))} accepted by the register")
PY
}

case "${1:-}" in
	install)
		dir="${2:?}"
		mkdir -p "$dir"
		tarball="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
		# A transient failure (a timeout, or HTTP 408, 429, 500, 502, 503 or
		# 504) is retried against the same URL, bounded as in
		# images/runner/fetch-verified.sh (geekdojo/geekdojo-brain#1222); the
		# sha256 check below is unchanged.
		curl --fail --silent --show-error --location --proto '=https' --retry 10 --retry-max-time 240 \
			--output "$dir/$tarball" \
			"https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/$tarball"
		echo "$TRIVY_SHA256  $dir/$tarball" | sha256sum --check --strict
		tar -xzf "$dir/$tarball" -C "$dir" trivy
		rm -f "$dir/$tarball"
		"$dir/trivy" --version ;;
	scan)
		record="${2:?}" out="${3:?}"
		mkdir -p "$out"
		command -v trivy >/dev/null || { echo "::error::trivy is not on PATH; run image-scan.sh install first." >&2; exit 1; }
		specs=()
		while IFS=$'\t' read -r image arch ref; do
			echo "::group::trivy $image $arch"
			if ! trivy image --quiet --severity HIGH,CRITICAL --ignore-unfixed --format json \
				--output "$out/trivy-$image-$arch.json" "$ref"; then
				echo "::error::trivy could not scan $image $arch ($ref)." >&2
				rm -f "$out/trivy-$image-$arch.json"
			fi
			echo "::endgroup::"
			specs+=("$image:$arch")
		done < <(python3 - "$record" <<'PY'
import json, sys
rec = json.load(open(sys.argv[1]))
for name, img in sorted(rec["images"].items()):
    for arch, d in sorted(img["platforms"].items()):
        print(f"{name}\t{arch}\t{img['repository']}@{d}")
PY
)
		[ "${#specs[@]}" -gt 0 ] || { echo "::error::the record $record names no image platforms." >&2; exit 1; }
		gate "$out" "${specs[@]}" ;;
	gate)
		shift
		gate "$@" ;;
	*) usage ;;
esac
