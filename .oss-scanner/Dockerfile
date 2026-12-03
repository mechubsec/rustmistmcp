# Build context is the repo root. Builds every workspace member and test target,
# then runs the suite as CI does (`cargo test --workspace --locked`).
# The toolchain matches rust-toolchain.toml (1.100.0, rustfmt + clippy).
FROM rust:1.100.0-trixie

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential ca-certificates git pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY . /src
WORKDIR /src

ARG CARGO_BUILD_JOBS=4
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}

# Fetch everything (crates.io + the mecmcp git tag) and install the toolchain
# components rust-toolchain.toml asks for, while the network is still up.
RUN rustup component add clippy rustfmt && cargo fetch --locked

ENV CARGO_NET_OFFLINE=true

# Build and test in one layer, then drop target/: the debug target dir is ~13 GB and
# made the BuildKit image export hang past the scanner's 40 minute limit.
RUN cargo build --locked --workspace --all-targets \
    && cargo test --locked --workspace \
    && rm -rf target

# Build jobs above are for the image build only; the scanner runs on 2 CPUs / 8 GB.
ENV CARGO_BUILD_JOBS=2
