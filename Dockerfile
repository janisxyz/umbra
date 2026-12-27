# Umbra — multi-stage build:
#   1. web     : Vite/React/TypeScript frontend -> web/dist
#   2. server  : Rust/Axum backend -> umbra-server binary
#   3. runtime : slim Debian, non-root, binary + static assets only
#
# Build:  docker build -t umbra .
# Run:    docker compose --profile local up -d   (localhost only)
#         docker compose --profile tls up -d     (production, via Caddy)
#    or:  docker run -d -p 127.0.0.1:8080:8080 -v umbra-data:/data umbra
#
# Supply chain (see docs/SUPPLY_CHAIN.md): both dependency sets are
# installed from committed lockfiles only (`npm ci`, `cargo --locked`);
# a missing/stale lockfile fails the build instead of silently resolving
# fresh versions. Base images are floating minor tags by default —
# pin them by digest for release builds as documented there, and let
# Dependabot propose the bumps.

# ---------------------------------------------------------------- web ----
FROM node:22-bookworm-slim AS web
WORKDIR /build/web

# Install dependencies first so this layer is cached until the manifest
# or lockfile changes.
# Lockfile is required (no `*` glob, no `npm install` fallback):
# fail closed rather than build against unreviewed resolved versions.
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY web/ ./
# SOURCE_DATE_EPOCH (pass --build-arg SOURCE_DATE_EPOCH=$(git log -1
# --format=%ct)) keeps any timestamp the toolchain embeds reproducible.
ARG SOURCE_DATE_EPOCH
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}
RUN npm run build

# ------------------------------------------------------------- server ----
FROM rust:1-bookworm AS server
WORKDIR /build/server

# rusqlite is bundled (SQLite compiled from source) and TLS is rustls, so
# no system SQLite/OpenSSL libraries are needed at build or run time.
# pkg-config/ca-certificates cover any transitive build scripts.
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY server/ ./
# --locked: build exactly the committed Cargo.lock; error if it would
# need to change. (Not --frozen: crates still have to be fetched.)
RUN cargo build --release --locked --bin umbra-server \
    && strip target/release/umbra-server

# ------------------------------------------------------------ runtime ----
FROM debian:bookworm-slim AS runtime

# wget is used only by the HEALTHCHECK; ca-certificates lets the server
# verify TLS when talking to S3-compatible storage.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates wget \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 umbra \
    && useradd --system --uid 10001 --gid umbra --home-dir /app \
        --shell /usr/sbin/nologin umbra \
    && mkdir -p /app/web /data \
    && chown -R umbra:umbra /app /data

# Binary and assets stay root-owned and world-readable: the runtime
# user can execute/serve them but cannot modify what it serves, even
# combined with the read-only root filesystem in docker-compose.yml.
COPY --from=server /build/server/target/release/umbra-server /usr/local/bin/umbra-server
COPY --from=web /build/web/dist /app/web/dist

LABEL org.opencontainers.image.title="Umbra" \
      org.opencontainers.image.description="Zero-knowledge, self-hosted file hosting" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
# Numeric UID:GID so orchestrators can verify non-root without
# resolving names inside the image.
USER 10001:10001
STOPSIGNAL SIGTERM

# Inside the container the server must listen on all interfaces; publish
# the port (or front it with a TLS proxy) at the Compose/host level.
# These defaults are for plain-HTTP *localhost* use only:
# UMBRA_COOKIE_SECURE=0 and no UMBRA_ENV=production. The production
# Compose profile (docker-compose.yml, `--profile tls`) overrides with
# UMBRA_ENV=production, UMBRA_COOKIE_SECURE=1 and
# UMBRA_BEHIND_TLS_PROXY=1, and publishes no app port at all. Never
# expose this image's port directly to a network with these defaults.
ENV UMBRA_BIND=0.0.0.0:8080 \
    UMBRA_DATA_DIR=/data \
    UMBRA_DB=/data/umbra.db \
    UMBRA_WEB_DIR=/app/web/dist \
    UMBRA_COOKIE_SECURE=0

EXPOSE 8080
VOLUME ["/data"]

# Port follows UMBRA_BIND, so changing the bind port keeps the check
# pointed at the right place.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD-SHELL wget -q -O /dev/null "http://127.0.0.1:${UMBRA_BIND##*:}/api/health" || exit 1

ENTRYPOINT ["/usr/local/bin/umbra-server"]
