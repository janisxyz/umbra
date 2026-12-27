# Umbra — multi-stage build:
#   1. web     : Vite/React/TypeScript frontend -> web/dist
#   2. server  : Rust/Axum backend -> umbra-server binary
#   3. runtime : slim Debian, non-root, binary + static assets only
#
# Build:  docker build -t umbra .
# Run:    docker compose up -d        (see docker-compose.yml)
#    or:  docker run -d -p 8080:8080 -v umbra-data:/data umbra

# ---------------------------------------------------------------- web ----
FROM node:22-bookworm-slim AS web
WORKDIR /build/web

# Install dependencies first so this layer is cached until the manifest
# or lockfile changes.
COPY web/package.json web/package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi

COPY web/ ./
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
RUN cargo build --release --bin umbra-server \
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

COPY --from=server /build/server/target/release/umbra-server /usr/local/bin/umbra-server
COPY --from=web /build/web/dist /app/web/dist

WORKDIR /app
USER umbra

# Inside the container the server must listen on all interfaces; publish
# the port (or front it with a TLS proxy) at the Compose/host level.
# UMBRA_COOKIE_SECURE stays 0 here so plain-HTTP localhost use works out
# of the box — set it to 1 when serving behind TLS (see README).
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
