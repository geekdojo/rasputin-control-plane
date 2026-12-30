#!/usr/bin/env bash
#
# collect-notices.sh — assemble the licence notices for everything the runner
# image bundles, and fail when any bundled component has none.
#
#   collect-notices.sh --runner DIR --out DIR --notices DIR --spdx DIR
#                      --dotnet-version V [--cache DIR]
#
# The Dockerfile has already fetched and sha256-checked the runner tarball
# (unpacked at --runner), the runner's LICENSE, gh's LICENSE and the .NET
# runtime's LICENSE.TXT and THIRD-PARTY-NOTICES.TXT, and placed those four
# under --out. This script adds the rest:
#
#   * the .NET runtime: the runner's *.deps.json names the runtime pack it
#     bundles; its version must equal --dotnet-version, the version whose
#     notices the Dockerfile pinned. A runner bump that moves the runtime
#     fails here until the pins move with it.
#   * each directory under externals/ (node24, and node24_alpine on x64):
#     every licence file it ships at its top level. None is a failure.
#   * every `type: package` library in the union of bin/*.deps.json. Each
#     .nupkg is fetched from api.nuget.org (a transient failure retried as
#     fetch-verified.sh retries one), its repository signature
#     (.signature.p7s) removed with `zip -d`, and the result checked against
#     the sha512 deps.json records — NuGet's content hash, which excludes that
#     signature. A mismatch fails. Then, into nuget/<id>/<version>/:
#       - every licence file the package carries (LICENSE*, LICENCE*,
#         license.txt, dotnet_library_license.txt, ThirdPartyNotices.txt,
#         THIRD-PARTY-NOTICES*, and the file a nuspec <license type="file">
#         names), all of them, not only the first;
#       - for a <license type="expression">, EXPRESSION: the expression, the
#         nuspec <copyright>, and the SPDX text from --spdx/<id>.txt. An
#         expression with no checked-in text fails;
#       - with neither, the reviewed notice --notices/<id>/<version>/LICENSE,
#         checked in with its upstream source and commit. None fails, so a
#         bumped version needs a new reviewed notice.
#
# Every failure is an ::error:: naming the package id and version (or the
# directory) and the script exits 1 having listed them all. --cache keeps the
# fetched packages, so a re-run (the functional test's negative runs) does not
# fetch them again.
set -euo pipefail

runner="" out="" notices="" spdx="" dotnet_version="" cache=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		--runner) runner="$2"; shift 2 ;;
		--out) out="$2"; shift 2 ;;
		--notices) notices="$2"; shift 2 ;;
		--spdx) spdx="$2"; shift 2 ;;
		--dotnet-version) dotnet_version="$2"; shift 2 ;;
		--cache) cache="$2"; shift 2 ;;
		*) echo "::error::collect-notices.sh: unknown argument '$1'." >&2; exit 2 ;;
	esac
done
for v in runner out notices spdx dotnet_version; do
	if [ -z "${!v}" ]; then
		echo "::error::collect-notices.sh: --${v//_/-} is required." >&2
		exit 2
	fi
done
[ -n "$cache" ] || cache="$(mktemp -d)"
mkdir -p "$out" "$cache"

exec python3 - "$runner" "$out" "$notices" "$spdx" "$dotnet_version" "$cache" <<'PY'
import base64, glob, hashlib, json, os, re, shutil, subprocess, sys, tempfile, zipfile
import xml.etree.ElementTree as ET

runner, out, notices, spdx, dotnet_version, cache = sys.argv[1:]
LICENCE = re.compile(
    r"^(licen[cs]e.*|dotnet_library_license\.txt|thirdpartynotices\.txt|third-party-notices.*)$",
    re.I)
errors = []

def err(msg):
    errors.append(msg)
    print(f"::error::{msg}", file=sys.stderr)

# ── the bundled packages and runtime pack, from every deps.json ─────────────
deps_files = sorted(glob.glob(os.path.join(runner, "bin", "*.deps.json")))
if not deps_files:
    err(f"no bin/*.deps.json under {runner}; cannot tell what the runner bundles")
packages, runtime = {}, set()
for f in deps_files:
    with open(f, encoding="utf-8-sig") as fh:
        doc = json.load(fh)
    for key, lib in doc.get("libraries", {}).items():
        if lib.get("type") == "package":
            packages[key] = lib.get("sha512", "")
        elif lib.get("type") == "runtimepack":
            runtime.add(key.split("/", 1)[1])
if runtime != {dotnet_version}:
    err(f".NET runtime: the runner bundles {sorted(runtime)}, but the pinned notices are for "
        f"{dotnet_version}; pin LICENSE.TXT and THIRD-PARTY-NOTICES.TXT for the bundled version")

# ── externals/ ───────────────────────────────────────────────────────────────
ext_root = os.path.join(runner, "externals")
for d in sorted(os.listdir(ext_root)) if os.path.isdir(ext_root) else []:
    src = os.path.join(ext_root, d)
    if not os.path.isdir(src):
        continue
    found = [n for n in sorted(os.listdir(src)) if LICENCE.match(n) and os.path.isfile(os.path.join(src, n))]
    if not found:
        err(f"externals/{d}: ships no licence file, so it has no notice")
        continue
    dst = os.path.join(out, "runner-externals", d)
    os.makedirs(dst, exist_ok=True)
    for n in found:
        shutil.copyfile(os.path.join(src, n), os.path.join(dst, n))

# ── NuGet packages ───────────────────────────────────────────────────────────
def fetch(pid, ver):
    lid, lver = pid.lower(), ver.lower()
    path = os.path.join(cache, f"{lid}.{lver}.nupkg")
    if not os.path.isfile(path):
        url = f"https://api.nuget.org/v3-flatcontainer/{lid}/{lver}/{lid}.{lver}.nupkg"
        r = subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location",
                            "--proto", "=https", "--retry", "10", "--retry-max-time", "240",
                            "--output", path + ".part", url])
        if r.returncode != 0:
            return None
        os.replace(path + ".part", path)
    return path

def content_hash(path):
    with tempfile.TemporaryDirectory() as t:
        copy = os.path.join(t, "p.nupkg")
        shutil.copyfile(path, copy)
        with zipfile.ZipFile(copy) as z:
            signed = ".signature.p7s" in z.namelist()
        if signed:
            subprocess.run(["zip", "-q", "-d", copy, ".signature.p7s"], check=True)
        with open(copy, "rb") as fh:
            return "sha512-" + base64.b64encode(hashlib.sha512(fh.read()).digest()).decode()

for key in sorted(packages):
    pid, ver = key.split("/", 1)
    label = f"NuGet package {pid} {ver}"
    path = fetch(pid, ver)
    if path is None:
        err(f"{label}: could not be fetched from api.nuget.org")
        continue
    if content_hash(path) != packages[key]:
        err(f"{label}: content hash does not match the sha512 in deps.json (signature removed)")
        continue
    dst = os.path.join(out, "nuget", pid, ver)
    os.makedirs(dst, exist_ok=True)
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        nuspec = next(n for n in names if n.endswith(".nuspec") and "/" not in n)
        root = ET.fromstring(z.read(nuspec))
        md = next(c for c in root if c.tag.endswith("metadata"))
        field = lambda tag: next((c for c in md if c.tag.split("}")[-1] == tag), None)
        lic, cpr = field("license"), field("copyright")
        wanted = {n for n in names if LICENCE.match(os.path.basename(n)) and not n.endswith("/")}
        if lic is not None and lic.get("type") == "file" and lic.text:
            target = lic.text.strip().replace("\\", "/")
            if target in names:
                wanted.add(target)
            else:
                err(f"{label}: its nuspec names licence file {target}, which the package does not carry")
        for n in sorted(wanted):
            with open(os.path.join(dst, n.replace("/", "__")), "wb") as fh:
                fh.write(z.read(n))
    have = bool(wanted)
    if lic is not None and lic.get("type") == "expression" and lic.text:
        expr = lic.text.strip()
        text = os.path.join(spdx, f"{expr}.txt")
        if not os.path.isfile(text):
            err(f"{label}: licence expression {expr} has no checked-in SPDX text ({text})")
            continue
        with open(os.path.join(dst, "EXPRESSION"), "w", encoding="utf-8") as fh:
            fh.write(f"License-Expression: {expr}\n")
            fh.write(f"Copyright: {(cpr.text or '').strip() if cpr is not None else ''}\n\n")
            with open(text, encoding="utf-8") as src:
                fh.write(src.read())
        have = True
    if not have:
        reviewed = os.path.join(notices, pid, ver, "LICENSE")
        if os.path.isfile(reviewed):
            shutil.copyfile(reviewed, os.path.join(dst, "LICENSE"))
        else:
            err(f"{label}: has no licence file, no licence expression and no reviewed notice at {reviewed}")

if errors:
    print(f"::error::{len(errors)} bundled component(s) have no verified notice; the image is not built.",
          file=sys.stderr)
    sys.exit(1)
print(f"notices: {len(packages)} NuGet packages, .NET runtime {dotnet_version}, "
      f"{len(os.listdir(os.path.join(out, 'runner-externals')))} externals")
PY
