# Base image pinned by digest so a rebuild cannot silently pick up a different
# toolchain. Bump the tag and digest together; the tag must satisfy go.mod.
#
# A nox:ignore directive must sit on the line IMMEDIATELY above the finding it
# waives -- prose may precede the directive, but not separate it from its target.
# nox:ignore IAC-121 -- HEALTHCHECK needs a binary to poll; the runtime stage is scratch, holding one static plugin and no shell.
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
# nox:ignore IAC-123 -- build stage; the layer is discarded, and chowning the sources away from root would break the compile that follows.
COPY go.mod go.sum ./
RUN go mod download
# nox:ignore IAC-123 -- build stage; as above.
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /plugin .

# nox:ignore IAC-002 -- scratch is the empty image; there is no digest to pin.
FROM scratch

# Maintainer as a profile URL, not an email: this label ships inside a public
# image, and a personal address there is PII in a published artifact.
LABEL maintainer="https://github.com/nox-hq" \
      org.opencontainers.image.title="nox-plugin-triage-agent" \
      org.opencontainers.image.description="Automated security finding triage and prioritization for review workflows." \
      org.opencontainers.image.source="https://github.com/nox-hq/nox-plugin-triage-agent" \
      org.opencontainers.image.licenses="Apache-2.0"

# Owned by, and run as, an unprivileged uid. A scratch image has no
# /etc/passwd, so the numeric form is required.
COPY --from=build --chown=65532:65532 /plugin /plugin
USER 65532:65532

ENTRYPOINT ["/plugin"]
