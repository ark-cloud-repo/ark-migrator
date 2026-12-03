FROM rust:1.85-slim AS builder

WORKDIR /src
COPY Cargo.toml ./
COPY crates ./crates

RUN cargo build --release --bin ark-migrator

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    nbdkit \
    qemu-utils \
    virt-v2v \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/ark-migrator /usr/local/bin/ark-migrator

RUN mkdir -p /var/lib/ark-migrator/checkpoints /var/lib/ark-migrator/scratch

EXPOSE 8090

ENTRYPOINT ["/usr/local/bin/ark-migrator"]
CMD ["serve", "--listen", "0.0.0.0:8090", "--checkpoint-dir", "/var/lib/ark-migrator/checkpoints"]
