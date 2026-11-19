# syntax=docker/dockerfile:1.7
# =============================================================================
# NEXUS Engine — multi-stage container image
#
# Stage 1 (js): builds the TypeScript gateway, CLI, and benchmark runner.
# Stage 2 (rust): builds the Rust workspace release binaries.
# Stage 3 (runtime): slim Debian + Node 22 image containing both tracks.
#
# The image runs `nexus-proxy` on 0.0.0.0:11435 and persists state to /data.
# =============================================================================

# -----------------------------------------------------------------------------
# Stage 1 — TypeScript workspaces
# -----------------------------------------------------------------------------
FROM node:22-bookworm-slim AS js

WORKDIR /build
COPY package.json package-lock.json ./
COPY packages/mcp-gateway/package.json packages/mcp-gateway/
COPY packages/nexus-cli/package.json packages/nexus-cli/
COPY benchmarks/baseline-runner/package.json benchmarks/baseline-runner/
RUN npm ci --no-audit --no-fund

COPY tsconfig.json ./
COPY packages ./packages
COPY benchmarks ./benchmarks
RUN npm run build

# -----------------------------------------------------------------------------
# Stage 2 — Rust workspace
# -----------------------------------------------------------------------------
FROM rust:1.82-bookworm AS rust

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --workspace

# -----------------------------------------------------------------------------
# Stage 3 — runtime
# -----------------------------------------------------------------------------
FROM node:22-bookworm-slim AS runtime

LABEL org.opencontainers.image.title="NEXUS Engine" \
      org.opencontainers.image.description="Dual-track LLM context middleware and 1.58-bit ternary weight toolchain" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.source="https://github.com/Shatoshinakamoto/nexus-engine"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Node workspace manifests + production dependencies
COPY package.json package-lock.json ./
COPY packages/mcp-gateway/package.json packages/mcp-gateway/
COPY packages/nexus-cli/package.json packages/nexus-cli/
COPY benchmarks/baseline-runner/package.json benchmarks/baseline-runner/
RUN npm ci --omit=dev --no-audit --no-fund

# Compiled JS from stage 1
COPY --from=js /build/packages/mcp-gateway/dist packages/mcp-gateway/dist
COPY --from=js /build/packages/nexus-cli/dist packages/nexus-cli/dist
COPY --from=js /build/benchmarks/baseline-runner/dist benchmarks/baseline-runner/dist

# Compiled Rust binaries from stage 2
COPY --from=rust /build/target/release/nexus-proxy /usr/local/bin/nexus-proxy
COPY --from=rust /build/target/release/nexus-ir /usr/local/bin/nexus-ir
COPY --from=rust /build/target/release/nexus-ternary-kernels /usr/local/bin/nexus-ternary

COPY docs ./docs
COPY README.md LICENSE-MIT LICENSE-APACHE ./
COPY research ./research
COPY scripts/run-proxy.sh scripts/run-proxy.sh

# SECURITY: run as unprivileged user; state directory is writable only by it
RUN useradd --system --uid 10001 --home /app nexus \
    && mkdir -p /data \
    && chown -R nexus:nexus /app /data
USER nexus

ENV NEXUS_PROXY_HOST=0.0.0.0 \
    NEXUS_PROXY_PORT=11435 \
    NEXUS_OLLAMA_URL=http://127.0.0.1:11434 \
    NEXUS_DB_PATH=/data/nexus_state.db \
    NODE_ENV=production

VOLUME ["/data"]
EXPOSE 11435

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:11435/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["nexus-proxy"]
CMD ["--host", "0.0.0.0", "--port", "11435", "--db-path", "/data/nexus_state.db"]
