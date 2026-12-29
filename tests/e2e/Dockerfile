# syntax=docker/dockerfile:1
# Test image: keel from the working tree, debug profile. Release builds need
# more memory than a small Docker VM has, and the tests do not need the speed.
# The cargo registry and target directory are cache mounts, so a rebuild after
# a change compiles only what changed.

# Rust as rust-toolchain.toml pins it; bump them together.
FROM rust:1.101.0-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl-dev pkg-config cmake \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY src ./src
COPY tests/e2e ./tests/e2e

ARG CARGO_BUILD_JOBS=3
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS} cargo build -p keel -p keelctl \
    && cp target/debug/keel /keel && cp target/debug/keelctl /keelctl

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl3 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/log/keel /var/run/keel /etc/keel \
    && useradd --system --no-create-home --shell /usr/sbin/nologin keel-control

COPY --from=builder /keel /usr/local/bin/keel
COPY --from=builder /keelctl /usr/local/bin/keelctl

ENTRYPOINT ["/usr/local/bin/keel"]
