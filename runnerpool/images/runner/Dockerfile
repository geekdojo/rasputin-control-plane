# syntax=docker/dockerfile:1.9@sha256:fe40cf4e92cd0c467be2cfc30657a680ae2398318afd50b0c80585784c604f28
#
# The runner pool's runner image: the GitHub Actions runner a pool worker runs,
# one job per container. Built for linux/amd64 and linux/arm64 by
# runnerpool/scripts/build.sh. What is in it, and why: TOOLS.md.
#
# Every input is pinned. The base by digest, written out in both FROM lines so
# Dependabot can read it (it does not resolve ARGs; build.sh refuses the two
# disagreeing); every apt package from one Ubuntu
# snapshot (apt-snapshot.sh), with the base itself upgraded from that snapshot;
# the runner, gh and the licence texts by sha256. A mismatch or an unreachable
# source fails the build; nothing falls back to an unpinned source.
#
# The pins below are the ones runnerpool/scripts/bump-pins.sh rewrites (the
# snapshot, the runner version and its sha256s and LICENSE sha256, gh's version
# and sha256s). A runner bump that moves the bundled .NET runtime also needs
# the DOTNET_* pins moved; collect-notices.sh fails until they are.
#
# Not here, deliberately: sudo and Docker. A pool job runs unprivileged and
# with no container socket (TOOLS.md, "Excluded").

ARG UBUNTU_SNAPSHOT=20261229T000000Z
ARG RUNNER_VERSION=2.339.1
ARG RUNNER_SHA256_X64=54f810059f43463d2caf9d57fec2fc04fab8f57fd207c6d77be57ff7f07ba11f
ARG RUNNER_SHA256_ARM64=e281e58381a03c67a5f4387b0323ac57c879e24872a46e14570b1ef0690f49d0
ARG RUNNER_LICENSE_SHA256=621a1e0b6163b9d63fe780b9d6f5a7f775a5781065024a1ebf8010726c44cec1
ARG GH_VERSION=2.108.0
ARG GH_SHA256_AMD64=09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e
ARG GH_SHA256_ARM64=46bb1b078dc84ce817b6a14dc1eeb3e1d7c7e6c16f61a84b73ed8a2f4466df02
ARG DOTNET_VERSION=8.0.34
ARG DOTNET_LICENSE_SHA256=cfc21f5e8bd655ae997eec916138b707b1d290b83272c02a95c9f821b8c87310
ARG DOTNET_TPN_SHA256=97c1a7b3da6a4c6ad516448719f45114b41a4d4c5aa300a944476e2e4f5da438

# ── fetch: download, verify and unpack; collect the notices ────────────────
# Runs on the build platform (no emulation) and fetches the TARGET arch's
# tarballs, so the notice collection, which reads 149 packages, is native.
# npm, npx and corepack are removed from the bundled Node in the RUN that
# unpacks the runner (strip-node-tools.sh), so no layer holds them and the
# notices are collected over what ships.
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/runtime-deps:8.0-noble@sha256:7745316518f2abec3e133889558c2e8d4b616d3ca138db4c5b8c0914a0af3919 AS fetch
ARG TARGETARCH
ARG UBUNTU_SNAPSHOT
ARG RUNNER_VERSION
ARG RUNNER_SHA256_X64
ARG RUNNER_SHA256_ARM64
ARG RUNNER_LICENSE_SHA256
ARG GH_VERSION
ARG GH_SHA256_AMD64
ARG GH_SHA256_ARM64
ARG DOTNET_VERSION
ARG DOTNET_LICENSE_SHA256
ARG DOTNET_TPN_SHA256
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
COPY apt-snapshot.sh /usr/local/sbin/apt-snapshot.sh
RUN apt-snapshot.sh "$UBUNTU_SNAPSHOT" \
 && apt-get install -y --no-install-recommends curl python3 zip unzip \
 && rm -rf /var/lib/apt/lists/*

COPY fetch-verified.sh /usr/local/bin/get
COPY strip-node-tools.sh /usr/local/bin/strip-node-tools.sh

RUN case "$TARGETARCH" in \
      amd64) rarch=x64;   rsha="$RUNNER_SHA256_X64"; gsha="$GH_SHA256_AMD64" ;; \
      arm64) rarch=arm64; rsha="$RUNNER_SHA256_ARM64"; gsha="$GH_SHA256_ARM64" ;; \
      *) echo "::error::unsupported TARGETARCH $TARGETARCH" >&2; exit 1 ;; \
    esac \
 && get "https://github.com/actions/runner/releases/download/v${RUNNER_VERSION}/actions-runner-linux-${rarch}-${RUNNER_VERSION}.tar.gz" "$rsha" /tmp/runner.tgz \
 && get "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_${TARGETARCH}.tar.gz" "$gsha" /tmp/gh.tgz \
 && mkdir -p /out/runner /out/gh /out/licenses/actions-runner /out/licenses/gh "/out/licenses/dotnet-runtime-${DOTNET_VERSION}" \
 && tar -xzf /tmp/runner.tgz -C /out/runner \
 && strip-node-tools.sh /out/runner \
 && tar -xzf /tmp/gh.tgz -C /out/gh --strip-components=1 \
 && cp /out/gh/LICENSE /out/licenses/gh/LICENSE \
 && get "https://raw.githubusercontent.com/actions/runner/v${RUNNER_VERSION}/LICENSE" "$RUNNER_LICENSE_SHA256" /out/licenses/actions-runner/LICENSE \
 && get "https://raw.githubusercontent.com/dotnet/runtime/v${DOTNET_VERSION}/LICENSE.TXT" "$DOTNET_LICENSE_SHA256" "/out/licenses/dotnet-runtime-${DOTNET_VERSION}/LICENSE.TXT" \
 && get "https://raw.githubusercontent.com/dotnet/runtime/v${DOTNET_VERSION}/THIRD-PARTY-NOTICES.TXT" "$DOTNET_TPN_SHA256" "/out/licenses/dotnet-runtime-${DOTNET_VERSION}/THIRD-PARTY-NOTICES.TXT" \
 && rm -f /tmp/runner.tgz /tmp/gh.tgz

COPY collect-notices.sh /usr/local/bin/collect-notices.sh
COPY notices /src/notices
COPY spdx /src/spdx
RUN collect-notices.sh --runner /out/runner --out /out/licenses \
      --notices /src/notices --spdx /src/spdx --dotnet-version "$DOTNET_VERSION"

# ── the runner image ─────────────────────────────────────────────────────────
FROM mcr.microsoft.com/dotnet/runtime-deps:8.0-noble@sha256:7745316518f2abec3e133889558c2e8d4b616d3ca138db4c5b8c0914a0af3919
ARG UBUNTU_SNAPSHOT
ARG RUNNER_VERSION
ARG GH_VERSION
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
COPY apt-snapshot.sh /usr/local/sbin/apt-snapshot.sh
COPY tools.list /usr/share/rasputin-runner-pool/tools.list
# The base is upgraded and every tool installed from the one snapshot; a
# package the snapshot cannot supply fails here.
RUN apt-snapshot.sh "$UBUNTU_SNAPSHOT" \
 && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
 && mapfile -t pkgs < <(awk '$1 == "apt" { print $2 }' /usr/share/rasputin-runner-pool/tools.list) \
 && [ "${#pkgs[@]}" -gt 0 ] \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${pkgs[@]}" \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 1001 --user-group --no-create-home --home-dir /home/runner --shell /bin/bash runner

COPY --from=fetch /out/gh/bin/gh /usr/local/bin/gh
COPY --from=fetch /out/licenses /usr/share/licenses

# The runner (geekdojo/geekdojo-brain#1219) lives in /opt/runner, owned by
# root and not writable by the job: the worker runs it with a read-only root
# filesystem, so nothing it writes outlives the job. run.sh and its helper are
# removed: rrp-shim is PID 1 and runs the listener itself. The registration's
# three files are root-owned links into /rrp/cred, a tmpfs the shim fills from
# stdin; _work and _diag, /home/runner (an empty HOME) and /tmp are tmpfs
# mounts too (agent/internal/runnerworker/spec.go).
COPY --from=fetch /out/runner /opt/runner
COPY --chmod=0555 rrp-shim /usr/local/bin/rrp-shim
RUN rm -f /opt/runner/run.sh /opt/runner/run-helper.sh /opt/runner/run-helper.sh.template \
 && chown -R root:root /opt/runner \
 && chmod -R go-w /opt/runner \
 && chmod 0755 /opt/runner \
 && install -d -m 0755 -o 1001 -g 1001 /opt/runner/_work /opt/runner/_diag \
 && for f in .runner .credentials .credentials_rsaparams; do ln -s "/rrp/cred/$f" "/opt/runner/$f"; done \
 && install -d -m 0700 -o 1001 -g 1001 /rrp/cred \
 && install -d -m 0755 -o 1001 -g 1001 /home/runner

# The board check (geekdojo/geekdojo-brain#1224): the runner runs the
# job-started hook before any step or action code, and jobgate ends the
# container when the job is not one the pool admits (TOOLS.md). Root-owned
# and 0555, so the job cannot change them. The jobgate context is build.sh's
# dist directory (--build-context jobgate=...), holding linux-<arch>/jobgate.
ARG TARGETARCH
COPY --from=jobgate --chmod=0555 linux-${TARGETARCH}/jobgate /usr/local/lib/rasputin-runner-pool/jobgate
COPY --chmod=0555 hooks/job-started.sh /usr/local/lib/rasputin-runner-pool/job-started.sh
# The out-of-memory order and report (geekdojo/geekdojo-brain#1230): the
# agent creates the worker at --oom-score-adj 900, and the runner raises every
# process it starts for a step to PIPELINE_JOB_OOMSCOREADJ, so a step is
# killed before Runner.Worker, the listener and rrp-shim, which stay at 900.
# The job-completed hook, root-owned and 0555 like the others, prints one
# error annotation naming the job's memory limit when the job's cgroup
# counts an out-of-memory kill, and never fails the job.
COPY --chmod=0555 hooks/job-completed.sh /usr/local/lib/rasputin-runner-pool/job-completed.sh
ENV ACTIONS_RUNNER_HOOK_JOB_STARTED=/usr/local/lib/rasputin-runner-pool/job-started.sh \
    RASPUTIN_JOBGATE_CONTAINER=1 \
    ACTIONS_RUNNER_HOOK_JOB_COMPLETED=/usr/local/lib/rasputin-runner-pool/job-completed.sh \
    PIPELINE_JOB_OOMSCOREADJ=1000

LABEL org.opencontainers.image.title="rasputin-runner-pool-runner" \
      org.opencontainers.image.description="GitHub Actions runner ${RUNNER_VERSION} for the Rasputin runner pool, gh ${GH_VERSION}" \
      org.opencontainers.image.source="https://github.com/geekdojo/rasputin-control-plane"

ENV ImageOS=ubuntu24 \
    RUNNER_MANUALLY_TRAP_SIG=1 \
    ACTIONS_RUNNER_PRINT_LOG_TO_STDOUT=1
ENV HOME=/home/runner
USER runner
WORKDIR /opt/runner
CMD ["/usr/local/bin/rrp-shim"]
