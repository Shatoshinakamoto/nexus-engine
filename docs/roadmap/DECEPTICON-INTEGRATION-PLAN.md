# Decepticon Security Pentesting Integration Plan (`DCP-*`)

Date: 2026-12-17. Incorporates **Decepticon** (`BitterSecurity/Decepticon`) cleanly into **NEXUS Engine** alongside the existing ARTEX integration ([ARTEX-INTEGRATION-PLAN.md](ARTEX-INTEGRATION-PLAN.md)), following identical arm's-length, authorized-use-only, human-gated security boundaries.

## 1. Security & Licensing Boundary
- **Arm's-length client only**: Zero Decepticon source code is vendored or statically linked into NEXUS Engine. Operators install and run their own Decepticon server inside an isolated sandbox container.
- **Deny by default (`NIST CM-7`)**: Disabled unless `NEXUS_DECEPTICON=1`, `NEXUS_DECEPTICON_ENDPOINT` (loopback/private only, `CWE-918`), `NEXUS_DECEPTICON_TOKEN` (redacted in `Debug`, `CWE-532`), and `NEXUS_DECEPTICON_AUTHORIZED` are explicitly set.
- **Rules of Engagement (RoE) & OPPLAN Gate**: Optional `NEXUS_DECEPTICON_ROE_SHA256` pins the RoE digest; `DecepticonOpPlan::validate()` refuses IP literals (`CWE-918`) and refuses `require_human_approval == false` (no unattended offensive execution).
- **Management Route Protection**: `/v1/nexus/decepticon/*` enforces loopback `Origin` checks (`CWE-352`) and constant-time `NEXUS_MANAGEMENT_TOKEN` validation (`CWE-306`, `CWE-208`).

## 2. Task Matrix (`DCP-1`..`DCP-6`)

| ID | Task | Status |
|---|---|---|
| `DCP-1` | Arm's-length HTTP client & RoE/OPPLAN validator (`crates/nexus-proxy/src/decepticon.rs`) | `[x]` Built & unit-tested (2026-12-17) |
| `DCP-2` | Opt-in `/v1/nexus/decepticon/{status,health,engagements,findings}` routes (`crates/nexus-proxy/src/routes/decepticon.rs`, mounted in `server.rs`) | `[x]` Built & wired (2026-12-17) |
| `DCP-3` | Offline-lab gateway engine allow-list parity in `nexus-p2p-network` (`GATEWAY_OFFLINE_LAB_ENGINES=...,decepticon`) | `[x]` Built & unit-tested in Go gateway (2026-12-17) |
| `DCP-4` | Bind Decepticon findings to `mcp_nx::guardrail` hash-chained audit trail & `HistoryTest` archive | `[ ]` planned |
| `DCP-5` | Desktop Security Lab panel for RoE SHA-256 pinning, OPPLAN preview, and per-step human approval cards | `[ ]` planned |
| `DCP-6` | Live E2E smoke test against a local containerized Decepticon instance (authorized loopback target only) | `[ ]` planned |
