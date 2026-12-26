# NEXUS Engine Makefile
# Common targets for building, running, testing, and releasing.
#
# Quick start:
#   make install     # JS workspace dependencies
#   make build       # Rust workspace (debug)
#   make test        # Rust unit tests + TS workspace tests
#   make e2e         # full 4-tier E2E suite (requires release build)

SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help
.PHONY: help install build release proxy mock-proxy test test-rust test-js \
        desktop desktop-install desktop-test desktop-deprecated-test coverage converter-test weight-compiler-test \
        validate validate-all run-all build-all e2e e2e-tier1 e2e-tier2 e2e-tier3 e2e-tier4 e2e-report \
        release-check fmt lint audit docker-build docker-run clean clean-e2e

help:
	@echo "NEXUS Engine – common targets"
	@echo ""
	@echo "  make install          – npm ci workspace dependencies"
	@echo "  make build            – cargo build (debug)"
	@echo "  make release          – cargo build --release"
	@echo "  make proxy            – run nexus-proxy (real Ollama)"
	@echo "  make mock-proxy       – run nexus-proxy in mock mode"
	@echo "  make test             – Rust unit tests + TypeScript tests"
	@echo "  make test-rust        – cargo test --workspace"
	@echo "  make test-js          – npm test (gateway, CLI, benchmark)"
	@echo "  make desktop-install  – npm ci for claude-ui and claude-rust (NEXUS Desktop)"
	@echo "  make desktop-test     – tests of NEXUS Desktop (claude-ui + claude-rust scripts)"
	@echo "  make desktop          – build the interface and launch NEXUS Desktop (claude-rust)"
	@echo "  make desktop-deprecated-test – tests of the deprecated Electron shell (deprecated/)"
	@echo "  make coverage         – audit feature/route/CLI documentation coverage"
	@echo "  make converter-test   – GGUF reader + ternary fidelity tests"
	@echo "  make weight-compiler-test – weight compiler CLI integration tests (.venv required)"
	@echo "  make validate         – coverage, Track 2 tests, and E2E suite structure"
	@echo "  make validate-all     – all-language builds/tests + attachable logs/ZIP"
	@echo "  make run-all          – alias for validate-all"
	@echo "  make e2e              – run all E2E tiers 1–4"
	@echo "  make e2e-tier1..4     – run a single E2E tier"
	@echo "  make e2e-report       – run all tiers and write e2e-reports/all.json"
	@echo "  make release-check    – full release validation + e2e-reports/summary.md"
	@echo "  make fmt              – cargo fmt"
	@echo "  make lint             – cargo clippy (workspace, all targets)"
	@echo "  make audit            – cargo audit + npm audit (best effort)"
	@echo "  make docker-build     – build the container image"
	@echo "  make docker-run       – run mock proxy via docker compose"
	@echo "  make clean            – remove build outputs"
	@echo "  make clean-e2e        – remove local E2E scratch + reports"

install:
	npm ci --no-audit --no-fund

build:
	cargo build

release:
	cargo build --release --workspace

proxy: release
	@./scripts/run-proxy.sh

mock-proxy: release
	NEXUS_MOCK_OLLAMA=1 ./scripts/run-proxy.sh

test: test-rust test-js desktop-test desktop-deprecated-test

test-rust:
	cargo test --workspace

test-js: install
	npm run build
	npm test

# NEXUS Desktop (claude-desktop: claude-ui interface + claude-rust Tauri app) is the default desktop app.
# The older shells live in deprecated/ and are only kept until they are removed (see deprecated/README.md).
# SECURITY: installs only what the lock files list, with integrity hashes, and runs no install scripts (CWE-829).
desktop-install:
	npm --prefix claude-ui ci --ignore-scripts --no-audit --no-fund
	npm --prefix claude-rust ci --ignore-scripts --no-audit --no-fund

desktop-test:
	@test -d claude-ui/node_modules -a -d claude-rust/node_modules || { echo "desktop dependencies missing: run 'make desktop-install'"; exit 1; }
	npm --prefix claude-ui test
	npm --prefix claude-rust test

# SECURITY: the app is started as the current user, never with sudo (least privilege, CWE-250); it binds its
# services to 127.0.0.1 only. `cargo run` uses claude-rust's own lock file through its own workspace.
desktop:
	@test -d claude-ui/node_modules || { echo "interface dependencies missing: run 'make desktop-install'"; exit 1; }
	npm --prefix claude-ui run build
	cd claude-rust && cargo run --locked -p claude-rust

desktop-deprecated-test:
	node --test deprecated/desktop-electron/test/*.test.js

coverage:
	python3 scripts/coverage-audit.py --check

converter-test:
	python3 research/converter/test_gguf_reader.py

weight-compiler-test:
	@test -x .venv/bin/python || { echo "Track 2 dependencies missing: run 'bash scripts/setup-dev.sh'"; exit 1; }
	.venv/bin/python research/weight-compiler/test_compile_weights.py

validate: coverage converter-test weight-compiler-test
	python3 tests/e2e/run_e2e.py --validate-suite

build-all:
	python3 scripts/build-all.py

validate-all:
	python3 scripts/validate-all.py

run-all: validate-all

e2e: release test-js
	python3 tests/e2e/run_e2e.py --all

e2e-tier1: release test-js
	python3 tests/e2e/run_e2e.py --tier 1

e2e-tier2: release test-js
	python3 tests/e2e/run_e2e.py --tier 2

e2e-tier3: release test-js
	python3 tests/e2e/run_e2e.py --tier 3

e2e-tier4: release test-js
	python3 tests/e2e/run_e2e.py --tier 4

e2e-report: release test-js
	mkdir -p e2e-reports
	python3 tests/e2e/run_e2e.py --all --json-report e2e-reports/all.json

release-check:
	bash scripts/release-check.sh

fmt:
	cargo fmt --all

lint:
	cargo clippy --workspace --all-targets -- -D warnings

audit:
	@command -v cargo-audit >/dev/null 2>&1 && cargo audit || echo "cargo-audit not installed (cargo install cargo-audit)"
	@npm audit --omit=dev || true

# The Rust stage of `Dockerfile` copies the crate `nxdb` from the nexus-database repository, which lies beside this one.
# SECURITY: a folder on this computer. Without the option the build looks for an image called "nexus-database" in a
# public registry, where a stranger could take that name (CWE-427).
docker-build:
	docker build --build-context nexus-database=../nexus-database -t nexus-engine:local .

docker-run:
	./scripts/gen-container-token.sh
	docker compose up --build

clean:
	rm -rf target/
	rm -rf node_modules/
	rm -rf packages/*/dist benchmarks/*/dist
	rm -f nexus_state.db nexus_state.db-*

clean-e2e:
	rm -rf scratch/ e2e-reports/
