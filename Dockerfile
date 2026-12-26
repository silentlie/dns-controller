FROM rust:bookworm AS source
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates

FROM source AS web
RUN rustup target add wasm32-unknown-unknown && \
    curl -fsSL https://github.com/trunk-rs/trunk/releases/download/v0.21.14/trunk-x86_64-unknown-linux-gnu.tar.gz -o /tmp/trunk.tar.gz && \
    echo "f2b4680cd239693a646a2795e4633c625328d7b2a044fbe749fa3a2fe9e7036b  /tmp/trunk.tar.gz" | sha256sum -c - && \
    tar xzf /tmp/trunk.tar.gz -C /usr/local/bin trunk
WORKDIR /src/crates/frontend
RUN trunk build --release --locked --dist /dist && sh build-worker.sh /dist

FROM source AS server
RUN cargo build --release --locked -p dns-controller-backend

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=server /src/target/release/dns-controller-backend /app/controller
COPY --from=web /dist /app/dist
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=4s --start-period=15s --retries=3 CMD ["curl", "-fsS", "--max-time", "3", "http://127.0.0.1:8080/health/live"]
ENTRYPOINT ["/app/controller"]
