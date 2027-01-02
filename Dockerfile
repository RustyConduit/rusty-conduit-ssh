# syntax=docker/dockerfile:1

# Base images are pinned by digest (multi-arch index); Dependabot proposes updates.
FROM rust:1-trixie@sha256:6b610a3d7898d4531aee71ec90b7ac072f128c323e5719af8ff8a97fd1fbe663 AS builder
WORKDIR /src

# Cache dependency compilation separately from source changes. The cache mount keeps compiled
# dependencies between local builds, so a Cargo.lock change (such as an engine bump) rebuilds
# only what changed; copying them into the layer keeps CI's layer cache working, because CI
# starts every build with an empty mount. `docker builder prune` clears the mount.
COPY Cargo.toml Cargo.lock ./
RUN --mount=type=cache,id=rusty-conduit-ssh-deps,target=/cache/target,sharing=locked \
    mkdir -p src \
    && printf 'pub fn _stub() {}\n' > src/lib.rs \
    && printf 'fn main() {}\n' > src/main.rs \
    && CARGO_TARGET_DIR=/cache/target cargo build --release --locked \
    && cp -a /cache/target /src/target \
    && rm -rf src

COPY src ./src
RUN touch src/lib.rs src/main.rs \
    && cargo build --release --locked

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS base
ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get dist-upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 rusty-conduit-ssh \
    && useradd --system --uid 10001 --gid 10001 --create-home --home-dir /home/rusty-conduit-ssh --shell /usr/sbin/nologin rusty-conduit-ssh \
    && install -d -o 10001 -g 10001 -m 0755 /var/log/rusty-conduit-ssh

LABEL org.opencontainers.image.title="rusty-conduit-ssh" \
      org.opencontainers.image.description="Single-binary HTTP/HTTPS and SOCKS4/4a/5 forward proxy that routes all upstream traffic and DNS through an auto-reconnecting SSH dynamic tunnel" \
      org.opencontainers.image.source="https://github.com/RustyConduit/rusty-conduit-ssh" \
      org.opencontainers.image.licenses="BSD-3-Clause"

ENV RUSTY_CONDUIT_SSH_BIND=0.0.0.0

# glibc gives every worker thread its own malloc arena, which multiplies memory on hosts with
# many CPUs (about 8x per open connection); two arenas keep it low with no measurable
# throughput cost.
ENV MALLOC_ARENA_MAX=2

EXPOSE 3128 1080
# Numeric, so orchestrators can verify the image never runs as root (Kubernetes
# runAsNonRoot).
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/rusty-conduit-ssh"]

# Fast multi-arch packaging target for CI (uses native binaries built in release.yml).
FROM base AS prebuilt
ARG TARGETARCH
COPY --chmod=0755 dist/linux-${TARGETARCH}/rusty-conduit-ssh /usr/local/bin/rusty-conduit-ssh

# Default target for local `docker build .` and CI Dockerfile validation.
FROM base AS runtime
COPY --from=builder --chmod=0755 /src/target/release/rusty-conduit-ssh /usr/local/bin/rusty-conduit-ssh
