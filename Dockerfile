# syntax=docker/dockerfile:1

FROM rust:1-slim-bookworm AS builder

WORKDIR /src

# Prebuild third-party dependencies in a cached layer before copying real sources.
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/cli/Cargo.toml crates/cli/Cargo.toml
COPY crates/core/Cargo.toml crates/core/Cargo.toml

RUN mkdir -p crates/core/src crates/cli/src \
    && printf '' > crates/core/src/lib.rs \
    && printf 'fn main() {}\n' > crates/cli/src/main.rs \
    && cargo build --release --locked -p ward \
    && rm -rf crates/core/src crates/cli/src

# Copy real sources and rebuild only workspace crates.
COPY crates ./crates

RUN touch crates/core/src/lib.rs crates/cli/src/main.rs \
    && cargo build --release --locked -p ward \
    && strip /src/target/release/ward

FROM debian:bookworm-slim AS base

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /usr/sbin/nologin ward

COPY --from=builder /src/target/release/ward /usr/local/bin/ward
COPY scripts/action-entrypoint.sh /usr/local/bin/ward-action-entrypoint.sh
COPY license.md /usr/share/doc/ward/license.md
COPY readme.md /usr/share/doc/ward/readme.md

RUN chmod +x /usr/local/bin/ward /usr/local/bin/ward-action-entrypoint.sh

LABEL org.opencontainers.image.title="Ward" \
      org.opencontainers.image.description="Open-source SBOM generator (CycloneDX, SPDX) and dependency vulnerability scanner (OSV, CISA KEV, EUVD) for EU CRA security workflows." \
      org.opencontainers.image.source="https://github.com/bernardoforcillo/ward" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

ENV WARD_HOME=/tmp/.ward

ENTRYPOINT ["ward"]
CMD ["--help"]

# Image of the GitHub Action (published as `<version>-action`). GitHub requires Docker actions to
# run as root: the workspace is owned by the runner's user, so any other user cannot write to it.
FROM base AS action

# Default target: the image for direct `docker run`, without root.
FROM base AS runtime

USER ward
