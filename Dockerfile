# Standalone OmniVault (OBLP v1 Server + Admin Console)
ARG VITE_ADMIN_BASE=/admin/

FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS admin-builder
ARG VITE_ADMIN_BASE
WORKDIR /build/admin-web
COPY admin-web/package.json admin-web/package-lock.json ./
RUN npm ci
COPY admin-web/ ./
RUN VITE_ADMIN_BASE=${VITE_ADMIN_BASE} npm run build

FROM rust:1-bookworm AS vault-builder
WORKDIR /build/omnivault
COPY Cargo.toml Cargo.lock ./
COPY admin-web/public/favicon.svg ./admin-web/public/favicon.svg
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl python3 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 omnivault \
    && useradd --uid 10001 --gid 10001 --home-dir /app --shell /usr/sbin/nologin omnivault

WORKDIR /app
COPY --from=vault-builder /build/omnivault/target/release/omni-vault /usr/local/bin/omni-vault
COPY --from=admin-builder /build/admin-web/dist /app/admin
COPY tools/restore.py /app/tools/restore.py

RUN mkdir -p /data/books \
    && chown -R 10001:10001 /app /data/books
VOLUME ["/data/books"]

USER 10001:10001

ENV OMNI_HOST=0.0.0.0 \
    OMNI_PORT=1430 \
    OMNI_STORAGE=/data/books \
    OMNI_ADMIN_DIR=/app/admin

EXPOSE 1430

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:1430/healthz >/dev/null || exit 1

ENTRYPOINT ["omni-vault"]
