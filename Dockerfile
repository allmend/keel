#  Build stage
# Rust as rust-toolchain.toml pins it; bump them together.
FROM rust:1.101.0-bookworm AS builder

WORKDIR /build

RUN apt-get update \
    && apt-get install -y libssl-dev pkg-config cmake \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY src ./src
COPY tests ./tests

RUN cargo build --release

#  Runtime stage
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y libssl3 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/log/keel /var/run/keel /etc/keel/config /var/lib/keel \
    && useradd --system --no-create-home --shell /usr/sbin/nologin keel-control

COPY --from=builder /build/target/release/keel /usr/local/bin/keel

EXPOSE 80 443 10790

ENTRYPOINT ["/usr/local/bin/keel"]
CMD ["--config", "/etc/keel/node.hcl"]
