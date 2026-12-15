FROM rust:1.99-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked --bins

FROM debian:bookworm-slim

RUN useradd --create-home --uid 10001 limpia
WORKDIR /app
COPY --from=builder /src/target/release/limpia /usr/local/bin/limpia
COPY --from=builder /src/target/release/bench_dedup /usr/local/bin/bench_dedup
COPY config ./config
COPY examples ./examples
USER limpia

ENTRYPOINT ["limpia"]
