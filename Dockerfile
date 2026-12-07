# syntax=docker/dockerfile:1

FROM lukemathwalker/cargo-chef:latest-rust-1-slim-bookworm AS chef
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev cmake \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --bin peyk

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime
COPY --from=builder /app/target/release/peyk /usr/local/bin/peyk
COPY docker/peyk.conf /etc/peyk/peyk.conf

EXPOSE 5353/udp 5353/tcp 8853/tcp 8443/tcp

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/peyk", "-healthcheck", "127.0.0.1:5353"]

ENTRYPOINT ["/usr/local/bin/peyk"]
CMD ["-config", "/etc/peyk/peyk.conf"]
