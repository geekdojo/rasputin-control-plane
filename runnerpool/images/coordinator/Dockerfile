# syntax=docker/dockerfile:1.9@sha256:fe40cf4e92cd0c467be2cfc30657a680ae2398318afd50b0c80585784c604f28
#
# The runner pool coordinator image. Nothing is compiled here: build.sh
# cross-builds the binary on the go.work Go pin (a Go toolchain inside this
# build would be a second pin) and generates the worker image policy from the
# runner image it has just pushed, then builds this from runnerpool/.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG TARGETARCH
ARG VERSION=unset
ARG REVISION=unset
COPY --chmod=0555 dist/linux-${TARGETARCH}/coordinator /usr/local/bin/coordinator
COPY --chmod=0444 dist/worker-images.json /etc/rasputin-runner-pool/worker-images.json
COPY dist/licenses/ /usr/share/licenses/rasputin-runner-pool/
LABEL org.opencontainers.image.title="rasputin-runner-pool-coordinator" \
      org.opencontainers.image.source="https://github.com/geekdojo/rasputin-control-plane" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.version="${VERSION}"
USER nonroot
ENTRYPOINT ["/usr/local/bin/coordinator"]
