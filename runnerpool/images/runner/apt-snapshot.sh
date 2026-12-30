#!/usr/bin/env bash
#
# apt-snapshot.sh SNAPSHOT — point apt at one Ubuntu snapshot and update.
#
# Every apt source, on both architectures, is rewritten to
# https://snapshot.ubuntu.com/ubuntu/SNAPSHOT for noble, noble-updates and
# noble-security, so the base upgrade and every package install come from one
# frozen point in time and a rebuild of the same Dockerfile gets the same
# packages. The stock sources point arm64 at ports.ubuntu.com, and apt's own
# --snapshot maps that to snapshot.ubuntu.com/ubuntu-ports, which answers 401;
# /ubuntu serves arm64 too, so the sources are written out here rather than
# left to --snapshot.
#
# Every apt fetch after this, the update here and every later install or
# upgrade in the same stage, retries a transient failure against the same
# snapshot URL (80-rasputin-snapshot-retries, below). apt's default of 3
# retries, about 7 s of backoff, did not ride out snapshot.ubuntu.com's 503s on
# 2026-12-30 (geekdojo/geekdojo-brain#1222); 10 retries with the delay capped
# at 30 s wait about 3.5 minutes in all before the build fails. A retry only
# re-fetches the same URI, so it never reaches another mirror.
#
# An unreachable snapshot fails the build (apt-get update --error-on=any; apt
# otherwise exits 0 with stale or missing lists). There is no fallback to the
# live archive.
set -euo pipefail

snapshot="${1:?usage: apt-snapshot.sh SNAPSHOT (for example 20261229T000000Z)}"
arch="$(dpkg --print-architecture)"

rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
cat >/etc/apt/sources.list.d/ubuntu-snapshot.sources <<SOURCES
Types: deb
URIs: https://snapshot.ubuntu.com/ubuntu/${snapshot}
Suites: noble noble-updates noble-security
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
SOURCES
cat >/etc/apt/apt.conf.d/80-rasputin-snapshot-retries <<'RETRIES'
// Written by apt-snapshot.sh: retry a transient fetch failure, bounded.
Acquire::Retries "10";
Acquire::Retries::Delay "true";
Acquire::Retries::Delay::Maximum "30";
Acquire::http::Timeout "30";
Acquire::https::Timeout "30";
RETRIES

if ! apt-get update --error-on=any; then
	echo "::error::the Ubuntu snapshot ${snapshot} is unreachable for ${arch}; refusing to build from anything else." >&2
	exit 1
fi
