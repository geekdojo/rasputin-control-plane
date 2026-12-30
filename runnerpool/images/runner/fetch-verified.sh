#!/usr/bin/env bash
#
# fetch-verified.sh URL SHA256 FILE — download URL to FILE and check its
# sha256. Either failure is an ::error:: naming the target architecture
# ($TARGETARCH, which the Dockerfile's build stage carries) and the URL, and
# fails the build. There is no retry from another source.
set -euo pipefail
url="$1" sha="$2" file="$3"
arch="linux/${TARGETARCH:?TARGETARCH must be set}"
if ! curl --fail --silent --show-error --location --proto '=https' --retry 3 --output "$file" "$url"; then
	echo "::error::download failed for ${arch}: ${url}" >&2
	exit 1
fi
if ! echo "${sha}  ${file}" | sha256sum --check --strict --quiet; then
	echo "::error::sha256 mismatch for ${arch}: ${url} (expected ${sha})" >&2
	exit 1
fi
