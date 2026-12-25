# syntax=docker/dockerfile:1.7

# ---------------------------------------------------------------------------
# Stage 1: Fast native / cross-compile of SQLite >= 3.51.3 (3.55.0)
# Runs natively on BUILDPLATFORM (zero slow QEMU C compilation)
# ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS sqlite-builder

ARG TARGETARCH
ARG SQLITE_URL=https://www.sqlite.org/2026/sqlite-autoconf-3550000.tar.gz
ARG SQLITE_SHA256=""

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
      ca-certificates \
      curl \
      gcc-aarch64-linux-gnu \
      libc6-dev-arm64-cross \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp/sqlite
RUN curl -fsSL "${SQLITE_URL}" -o sqlite.tar.gz \
    && if [ -n "${SQLITE_SHA256}" ]; then echo "${SQLITE_SHA256}  sqlite.tar.gz" | sha256sum -c -; fi \
    && tar -xzf sqlite.tar.gz --strip-components=1 \
    && if [ "$TARGETARCH" = "arm64" ]; then \
         CC=aarch64-linux-gnu-gcc CFLAGS="-O2 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_JSON1 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_COLUMN_METADATA" \
           ./configure --host=aarch64-linux-gnu --prefix=/out; \
       else \
         CFLAGS="-O2 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_JSON1 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_COLUMN_METADATA" \
           ./configure --prefix=/out; \
       fi \
    && make -j"$(nproc)" \
    && make install

# ---------------------------------------------------------------------------
# Stage 2: Fetch standalone native Codex CLI binary (zero Node.js/voice bloat)
# Runs natively on BUILDPLATFORM for both amd64 & arm64
# ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS codex-fetcher

ARG TARGETARCH
ARG CODEX_VERSION=0.177.4

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /codex-out \
    && if [ "$TARGETARCH" = "arm64" ]; then \
         NPM_ARCH="arm64"; TRIPLE="aarch64-unknown-linux-musl"; \
       else \
         NPM_ARCH="x64"; TRIPLE="x86_64-unknown-linux-musl"; \
       fi \
    && curl -fsSL "https://registry.npmjs.org/@openai/codex/-/codex-${CODEX_VERSION}-linux-${NPM_ARCH}.tgz" -o /tmp/codex.tgz \
    && tar -xzf /tmp/codex.tgz -C /tmp \
    && cp "/tmp/package/vendor/${TRIPLE}/bin/codex" /codex-out/codex \
    && cp "/tmp/package/vendor/${TRIPLE}/codex-path/rg" /codex-out/rg \
    && chmod +x /codex-out/codex /codex-out/rg \
    && rm -rf /tmp/codex.tgz /tmp/package

# ---------------------------------------------------------------------------
# Stage 3: Build platform-independent Web Console bundle natively on BUILDPLATFORM
# ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS web-builder

WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# ---------------------------------------------------------------------------
# Stage 4: Slim, Self-Contained Plumb Control-Plane Runtime Image
# ---------------------------------------------------------------------------
FROM python:3.13-slim-bookworm AS runtime

ARG PLUMB_COMMIT_SHA=unknown
ARG PLUMB_BUILT_AT=unknown

LABEL org.opencontainers.image.source="https://github.com/Exploit-Garbage/Plumb" \
      org.opencontainers.image.url="https://github.com/Exploit-Garbage/Plumb" \
      org.opencontainers.image.title="Plumb Control Plane" \
      org.opencontainers.image.description="Turnkey Plumb control-plane container (Python 3.13, SQLite 3.55+, standalone Codex CLI, Web UI, SSH lab tools)" \
      org.opencontainers.image.revision="${PLUMB_COMMIT_SHA}" \
      org.opencontainers.image.created="${PLUMB_BUILT_AT}" \
      org.opencontainers.image.licenses="Apache-2.0"

# 1. SQLite 3.55.0 + standalone Codex CLI & ripgrep + OS control-plane tools
COPY --from=sqlite-builder /out/lib/libsqlite3* /usr/local/lib/
COPY --from=sqlite-builder /out/include/sqlite3* /usr/local/include/
COPY --from=sqlite-builder /out/bin/sqlite3 /usr/local/bin/sqlite3
COPY --from=codex-fetcher /codex-out/codex /usr/local/bin/codex
COPY --from=codex-fetcher /codex-out/rg /usr/local/bin/rg

ENV LD_LIBRARY_PATH=/usr/local/lib

RUN echo "/usr/local/lib" > /etc/ld.so.conf.d/00-local-sqlite.conf \
    && ldconfig \
    && apt-get update && apt-get install -y --no-install-recommends \
      bubblewrap \
      ca-certificates \
      curl \
      git \
      jq \
      openssh-client \
      tzdata \
      zstd \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -c "import sqlite3; print('Linked SQLite:', sqlite3.sqlite_version); assert sqlite3.sqlite_version_info >= (3, 55, 0), sqlite3.sqlite_version" \
    && codex --version

# 2. Plumb backend (cli + lab + api), pre-built Web Console & turnkey bootstrap
WORKDIR /app
COPY backend/ ./backend/
COPY plumb plumb.example.json ./
COPY scripts/install_preparation_tools.sh ./scripts/install_preparation_tools.sh
COPY --from=web-builder /src/web/dist ./web/dist
COPY docker/bootstrap_config.py /usr/local/bin/plumb-bootstrap
COPY docker/entrypoint.sh /usr/local/bin/plumb-entrypoint

RUN pip install --no-cache-dir -e "/app/backend[cli,lab,api]" \
    && chmod +x /app/plumb /app/scripts/install_preparation_tools.sh /usr/local/bin/plumb-bootstrap /usr/local/bin/plumb-entrypoint \
    && python3 -c "import pathlib, plumb.modules.knowledge as k; p = pathlib.Path(k.__file__).parent / 'defaults.toml'; assert p.is_file(), f'missing {p}'; print('KB_DEFAULTS_OK:', p)" \
    && plumb --help >/dev/null

ENV PLUMB_CODEX_TRANSPORT=app-server \
    PLUMB_CODEX_EXECUTABLE=/usr/local/bin/codex \
    PLUMB_CONTAINER_BRIDGE=1 \
    PLUMB_IMAGE_COMMIT="${PLUMB_COMMIT_SHA}" \
    PLUMB_IMAGE_BUILT_AT="${PLUMB_BUILT_AT}" \
    PLUMB_WORKSPACE=/workspace \
    PYTHONUNBUFFERED=1

RUN mkdir -p /workspace /root/.ssh && chmod 700 /root/.ssh

WORKDIR /workspace
VOLUME ["/workspace"]
EXPOSE 8000

ENTRYPOINT ["/usr/local/bin/plumb-entrypoint"]
CMD ["--help"]
