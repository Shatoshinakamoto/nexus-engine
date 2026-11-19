# NEXUS Engine Makefile
# Common targets for building, running, and testing.

.PHONY: help build release proxy mock-proxy test-e2e-validate test-e2e-tier1 clean

help:
	@echo "NEXUS Engine – common targets"
	@echo ""
	@echo "  make build          – cargo build (debug)"
	@echo "  make release        – cargo build --release"
	@echo "  make proxy          – run nexus-proxy (real Ollama)"
	@echo "  make mock-proxy     – run nexus-proxy in mock mode"
	@echo "  make test-e2e-validate – validate E2E suite structure"
	@echo "  make test-e2e-tier1 – run E2E Tier 1 tests"
	@echo "  make clean          – remove target/ and node_modules/"

build:
	cargo build

release:
	cargo build --release

proxy: release
	@./scripts/run-proxy.sh

mock-proxy: release
	NEXUS_MOCK_OLLAMA=1 ./scripts/run-proxy.sh

test-e2e-validate:
	python3 tests/e2e/run_e2e.py --validate-suite

test-e2e-tier1:
	python3 tests/e2e/run_e2e.py --tier 1

clean:
	rm -rf target/
	rm -rf node_modules/
	rm -rf packages/*/dist benchmarks/*/dist
	rm -f nexus_state.db nexus_state.db-*
