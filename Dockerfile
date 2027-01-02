# syntax=docker/dockerfile:1.7
# =============================================================================
# NEXUS Engine — multi-stage container image.
# Stages: TypeScript build, Rust build, then an unprivileged runtime image.
# The published host port should remain loopback-bound unless an authenticated
# front end is deliberately deployed in front of this service.
# =============================================================================

FROM node:22-bookworm-slim AS js
WORKDIR /build
COPY package.json package-lock.json ./
COPY packages/mcp-gateway/package.json packages/mcp-gateway/
COPY packages/nexus-cli/package.json packages/nexus-cli/
COPY benchmarks/baseline-runner/package.json benchmarks/baseline-runner/
RUN npm ci --no-audit --no-fund
COPY tsconfig.json ./
COPY scripts/make-executable.cjs scripts/
COPY packages ./packages
COPY benchmarks ./benchmarks
RUN npm run build

# The official Rust image of the release pinned in rust-toolchain.toml, by digest (looked up 2026-12-22 on Docker Hub).
# Raise the tag and the digest together with the pin, in the same commit: docs/configuration/rust-toolchain.md.
# SECURITY: a digest cannot be moved to another image, a tag can (CWE-829, NIST SP 800-161 SR-3).
FROM docker.io/library/rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS rust
# SECURITY: with a digest the tag above is only a label. This stops the build when the image brings another compiler than
# the pinned one, for example after a raise that forgot the digest (NIST SP 800-53 CM-2). The pin file gets another name
# in here, because rustup would act on a file named rust-toolchain.toml and download that release instead of failing.
# `tr` removes the carriage returns that a checkout on Windows can add.
COPY rust-toolchain.toml /tmp/rust-pin.toml
RUN tr -d '\r' < /tmp/rust-pin.toml | grep -Fxq "channel = \"$(rustc --version | cut -d ' ' -f 2)\""
WORKDIR /build
COPY --from=nexus-database Cargo.toml /nexus-database/Cargo.toml
COPY --from=nexus-database crates/nxdb /nexus-database/crates/nxdb
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY scripts/build ./scripts/build
# Crates compile in registry JSON, deploy option tables, and the fourth-mode evidence catalog via include_str!.
COPY registry ./registry
COPY deploy/volunteer/options.json ./deploy/volunteer/options.json
COPY deploy/nexus/parity-pass-list.json ./deploy/nexus/parity-pass-list.json
COPY docs/track2/fourth-mode-cap-evidence.json ./docs/track2/fourth-mode-cap-evidence.json
COPY docs/track2/fourth-mode-cap-reach.json ./docs/track2/fourth-mode-cap-reach.json
# Optional: the Git commit the image is built from (`--build-arg NEXUS_BUILD_COMMIT="$(git rev-parse HEAD)"`). The build
# context has no .git folder, so without it `--version` and GET /health say "unknown". Only hex digits are used (CWE-20).
ARG NEXUS_BUILD_COMMIT=
# Build only the 5 binaries copied into the runtime stage below (skips unused workspace crates such as nexus-federation/duckdb).
RUN cargo build --release \
    -p nexus-proxy --bin nexus-proxy \
    -p nexus-runtime --bin nexus-runtime \
    -p nexus-ollama --bin nexus-ollama \
    -p nexus-ir --bin nexus-ir \
    -p nexus-ternary-kernels --bin nexus-ternary

FROM node:22-bookworm-slim AS runtime
LABEL org.opencontainers.image.title="NEXUS Engine" \
      org.opencontainers.image.description="Dual-track LLM context middleware and 1.58-bit ternary weight toolchain" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.source="https://github.com/Shatoshinakamoto/nexus-engine"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates python3 python3-venv \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY package.json package-lock.json ./
COPY packages/mcp-gateway/package.json packages/mcp-gateway/
COPY packages/nexus-cli/package.json packages/nexus-cli/
COPY benchmarks/baseline-runner/package.json benchmarks/baseline-runner/
RUN npm ci --omit=dev --no-audit --no-fund

COPY --from=js /build/packages/mcp-gateway/dist packages/mcp-gateway/dist
COPY --from=js /build/packages/nexus-cli/dist packages/nexus-cli/dist
COPY --from=js /build/benchmarks/baseline-runner/dist benchmarks/baseline-runner/dist

# SECURITY: use the actual Cargo binary target names; fail the image build if
# any advertised executable is missing rather than shipping a partial image.
COPY --from=rust /build/target/release/nexus-proxy /usr/local/bin/nexus-proxy
COPY --from=rust /build/target/release/nexus-runtime /usr/local/bin/nexus-runtime
COPY --from=rust /build/target/release/nexus-ollama /usr/local/bin/nexus-ollama
COPY --from=rust /build/target/release/nexus-ir /usr/local/bin/nexus-ir
COPY --from=rust /build/target/release/nexus-ternary /usr/local/bin/nexus-ternary

COPY docs ./docs
# Licence and attribution files travel with the image (MIT/Apache-2.0 notice
# conditions of reimplemented code; see docs/files/credits-and-citations.md).
COPY README.md LICENSE-MIT LICENSE-APACHE NOTICE CREDITS.md CITATION.cff ./
COPY third_party ./third_party
COPY research ./research
RUN python3 -m venv /opt/nexus-venv \
    && /opt/nexus-venv/bin/pip install --no-cache-dir -r /app/research/weight-compiler/requirements.txt
COPY scripts/run-proxy.sh scripts/run-proxy.sh

# SECURITY: run unprivileged; keep application and Python runtime read-only.
# Only the dedicated /data volume is writable by the service account.
RUN useradd --system --uid 10001 --home /app nexus \
    && mkdir -p /data \
    && chown nexus:nexus /data \
    && chmod -R a-w /app /opt/nexus-venv
USER nexus

# SECURITY: the proxy refuses a non-loopback bind unless the p2p-ai profile is on with a bearer token (NIST SC-7),
# so the image enables the profile and fails closed when no token file is mounted at NEXUS_P2P_TOKEN_FILE.
ENV NEXUS_PROXY_HOST=0.0.0.0 \
    NEXUS_PROXY_PORT=11435 \
    NEXUS_OLLAMA_URL=http://127.0.0.1:11434 \
    NEXUS_DB_PATH=/data/nexus_state.db \
    NEXUS_PROFILE=p2p-ai \
    NEXUS_P2P_TOKEN_FILE=/run/secrets/nexus_p2p_token \
    NODE_ENV=production \
    PATH=/opt/nexus-venv/bin:$PATH

VOLUME ["/data"]
EXPOSE 11435

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:11435/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["nexus-proxy"]
CMD ["--host", "0.0.0.0", "--port", "11435", "--db-path", "/data/nexus_state.db"]
