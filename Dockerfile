# ---------- Build ----------
# Version épinglée : sqlx 0.7.4 ne compile plus avec les rustc plus récents
# (changement d'inférence de types, rust-lang/rust#148922).
FROM rust:1.99-slim AS builder
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
COPY wasm ./wasm
RUN cargo build --release -p eliterama-core

# ---------- Runtime ----------
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /app/target/release/eliterama-core /usr/local/bin/eliterama-core
ENV HOST=0.0.0.0 \
    PORT=8080 \
    DEBUG=false \
    RUST_LOG=info
EXPOSE 8080
CMD ["eliterama-core"]
