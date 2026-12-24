# syntax=docker/dockerfile:1.7
#
# Self-contained multi-stage build. Works from a clean checkout with:
#   docker buildx build -f docker/Dockerfile -t nono .
#
# For the CI release image (copies a prebuilt binary into a slim base),
# see docker/Dockerfile-CI, which is staged by .github/workflows/image-build.yml.

FROM rust:1-bookworm AS builder

RUN apt-get update && \
    apt-get install -y --no-install-recommends pkg-config python3 && \
    rm -rf /var/lib/apt/lists/*

RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    cargo install --locked --version 0.9.3 --features cli cargo-about

WORKDIR /build
COPY . .

RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/build/target,sharing=locked \
    cargo build --locked --release -p nono-cli && \
    cp target/release/nono /usr/local/bin/nono && \
    python3 scripts/generate-third-party-licenses.py \
        --target "$(rustc -vV | sed -n 's/^host: //p')" && \
    cp target/release-licenses/THIRD_PARTY_LICENSES.txt .

FROM debian:bookworm-slim

LABEL org.opencontainers.image.source="https://github.com/nolabs-ai/nono"
LABEL org.opencontainers.image.description="Capability-based sandboxing for untrusted AI agents"
LABEL org.opencontainers.image.licenses="Apache-2.0"

RUN groupadd -r nono && useradd -r -m -g nono -s /usr/sbin/nologin nono && \
    apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    mkdir /work && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/local/bin/nono /usr/bin/nono
COPY --from=builder /build/LICENSE /build/THIRD_PARTY_LICENSES.txt /usr/share/licenses/nono/

WORKDIR /work
USER nono
ENTRYPOINT ["nono"]
