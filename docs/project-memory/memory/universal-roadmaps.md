---
name: universal-roadmaps
description: Universal roadmaps with totals in P2P-AI, P2P-AI-IDE, P2P-AI-Private (2026-12-05); owner goal map G-01..G-30
---
Thread "Finish open roadmap goals across repos", 2026-12-05. Owner asked for direct commits to main (their own words).

- Each of P2P-AI, P2P-AI-IDE, P2P-AI-Private has `docs/roadmap/UNIVERSAL-ROADMAP.md` (a `## Sources` table) +
  generated `UNIVERSAL-ROADMAP-TOTALS.txt` / `-CHECKLIST.txt` from one shared script
  `scripts/universal_roadmap_inventory.py` (same file in all three; `--check` for staleness; NOT in unit tests on
  purpose, other threads edit MASTER-TODO constantly). Add a doc = add a row to Sources, then regenerate.
- Cross-repo map of the 30 goals of the owner's 2026-12-05 mega-request: P2P-AI
  `docs/roadmap/OWNER-GOALS-2026-12-05.md` (G-01..G-30, owner repo/doc/ids/status). IDE has its own filtered copy.
- P2P-AI-Private now has `docs/ROADMAP.md` PRV-01..PRV-28.
- Security audit 2026-12-05 pages: P2P-AI docs/security/audit-2026-12-05.md, nexus docs/security/audit-2026-12-05.md,
  IDE docs/security-audit-2026-12-05.md, Private docs/security-audit-2026-12-05.md (AUD-* ids, open checklists).
- Owner decided 2026-12-05: `P2P-AI-Private-main.zip` deleted from public P2P-AI main (ab8b4063), NO history rewrite.
- RS-5 history scan: P2P-AI docs/security/history-scan-2026-12-05.md; HS-02 (throwaway fed hub key, 2026-11-10 test log) awaits owner confirmation.
- IDE clone at /home/user/P2P-AI-IDE stays dirty from CRLF; work in a fresh clone (fixed upstream by 76391f0 .gitattributes).
- Thread ownership 2026-12-05: restructure thread owns P2P-AI gateway routing NR-*; licence thread owns D29-D31; a
  NEXUS Develop tab/CLI thread owns G-18..G-22. I8a needs the gateway to report which engine served (restructure thread).


## Cross-project agent workflows and world models (2026-12-23)

The shared architecture and repository-specific adoption plans are indexed in [Cross-Project Agent Workflows, World Models, and Research Directions](../../research/cross-project-agent-workflows-and-world-models.md). The initial transport-neutral contract is [workflow-v1.schema.json](../../../registry/schemas/workflow-v1.schema.json), with a read-only example at [job.read-only.example.json](../../../registry/examples/workflow-v1/job.read-only.example.json). This is a design contract and initial schema, not a completed runtime. Rust typed contracts and initial durable run/task/event ledger primitives now exist; authenticated HTTP dispatch, atomic transition+event writes, worker leases/attempt lifecycle, P2P execution, and live adversarial integration tests remain open.


## Connectome, JEPA, world models, and embodied research (2026-12-23)

Research survey and proposed profile contract: [Connectome-Inspired Models and JEPA World Models in NEXUS](../../research/connectome-and-jepa-world-models.md). Candidate implementations include Generational Connectome GPT (learned/random/no-connectome controls), FlyWire/Male CNS graph data, BrainGFM, I-JEPA, V-JEPA 2/2.1, JEPA-WMs, RoboJEPA and the early federated Lensemble stack. None is a drop-in decentralized general-purpose model; audit code/checkpoint/data licenses and provenance before adoption.

Extend existing NEXUS subsystems rather than create parallel ones:
- NNSR owns sparse gating, expert selection, delta reuse, ThalamusMux, signed .nxn profile sidecar and .nxu update overlay. Keep experimental gates/caches opt-in and quality-gated.
- OGEC owns generative output, audio/speech/video streaming and efferent records; use predictive world models as optional input/state providers.
- Existing NT network training owns .nxu verification/signing, .nxz, adapter generations, DP accounting, quarantine/inbox, aggregation and Sybil controls. JEPA/connectome federation needs model-family-specific update validation and evaluation; not yet implemented.
- NXM v2.1 is the multimodal composite packaging path; NXDB body_world/episodes are state and history stores; DBRT is not a generic JEPA executor.
- NEXUS P2P supplies authenticated whole-task inference and bounded training workers; raw data stays local by default.

New implementation evidence (2026-12-23): nexus-engine now has a declarative world-model profile JSON Schema and a non-deployable JEPA fixture, plus a Rust workflow-v1 typed contract validator with DAG validation tests. Neither is yet wired to model loading, P2P dispatch, or durable orchestration. The next workflow milestone remains transactional durable job/task/attempt/event state and crash recovery before enabling dispatch.


Workflow implementation update (2026-12-23): typed Rust validation, a durable SQLite job/task/event ledger, and an operator-only persisted-ingress/status/replay API now exist. P2P Go parity tests remain in progress; no dispatch, leases or worker execution are complete. See NEXUS docs/roadmap/WORKFLOW-V1-RUNTIME-PLAN.md.

Connectome/JEPA implementation track: docs/roadmap/CONNECTOME-JEPA-IMPLEMENTATION-PLAN.md (CWM-01..10), indexed by MASTER-UNIFIED-ROADMAP.md. Initial profile schema and a non-deployable JEPA fixture are committed; adapter loading, NXM/NXDB integration, P2P inference and federated training remain unimplemented.


## Workflow-v1 runtime status (2026-12-23)

NEXUS now has typed Rust validation, a durable job/task/event ledger, and operator-only persisted ingress/status/event replay. The P2P Go contract validator and shared fixture tests are in progress; no worker dispatch, leases, scheduler or artifact transfer is complete. The current management token is global operator authority, not tenant authentication. Follow [WFR-1..WFR-9](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/WORKFLOW-V1-RUNTIME-PLAN.md) and keep the API unavailable to untrusted clients until principal-to-tenant binding exists.


Atomic workflow audit follow-up (2026-12-23): added a transactional compare-and-swap plus audit-event persistence primitive to nexus-store. Stale CAS produces no event; event insert failure rolls back the state mutation. Tests added for both invariants. Not yet adopted by lifecycle callers and not yet verified by Cargo/CI. WFR dispatch remains blocked on principal-to-tenant binding, lease/attempt operations, worker enforcement and completed cross-language tests.

Workflow ingress hardening (2026-12-23): typed persistence errors now distinguish duplicate-key/constraint conflicts from storage failures; the operator-only submit endpoint returns 409 on duplicate job IDs, including concurrent submission races. Tests cover same-tenant and cross-tenant global ID collisions. Not Cargo/CI verified yet; WFR-3 remains partial and WFR-4 identity mapping remains outstanding.


## WFR and ALR-5/6/8/NTI-93 status (2026-12-28)

- WFR-1 DONE (2026-12-28): schema + shared fixture corpus (`registry/examples/workflow-v1/`) on the Rust side, 16/16 unit tests pass (strict parsing, duplicate keys at every depth, nulls, RFC3339 timestamps/offsets/fractions, digest/timestamp bounds, cycle detection); same six invalid fixtures mirrored in `nexus-p2p-network/.../workflowcontract/testdata/invalid/`, Go validator 9/9 pass. No longer partial.
- ALR-6 partial: C++ reference plugin (`engines/cpp/reference_plugin.cpp`) is bit-identical to the Rust CPU kernels for F32/F16/Q8_0/Q4_0; `crates/nexus-ternary-kernels/tests/cpp_plugin_parity.rs` green; ABI header + libloading loader in place. Fuzz: 10 000-iteration run of `tests/engines/fuzz_cpp_plugin.cpp` archived 2026-12-27 (0 crashes; `docs/roadmap/ALR-6-fuzz-and-sanitizer-run.md`). ASan/UBSan unavailable on the local MSYS2 MinGW 16.2.0 toolchain (no libasan/libubsan, no clang) — closed 2026-12-27 by the `cpp-plugin-sanitize` CI job (`.github/workflows/ci.yml`: ASan+UBSan build of the fuzz harness and parity self-test on Linux, wired into `release-gate`); ALR-6 moves to done when its first green CI run lands.
- ALR-8 partial: `scripts/alr8_cross_engine_bench.py` matrix sweep (engine x format x device, `--metrics-out`) built. First live matrix run archived 2026-12-27: Python reference engine (Qwen2.5-0.5B, CPU) + Ollama (Clairvoyance-2b, CPU), 3/3 prompts each, results in `benchmarks/alr8-archives/2026-12-27/` (`docs/roadmap/ALR-8-first-matrix-archive.md`). Open: GPU column and a model-matched native-vs-alternative cell.
- NTI-93 built (2026-12-27): `crates/nexus-mesh/src/pq_mlke.rs` (opt-in `pq` feature) is the ML-KEM-768 KEM step inside the mesh's Noise_IK_25519_ChaChaPoly_SHA256 channel; keys derived HKDF-SHA256-bound to the handshake hash; PQ exchange integrated in `transport.rs` `finish()` with both-sides-requires-`pq:1` downgrade protection. `nti93_pq_interop.rs` 4/4 pass; `pq_mlke` unit tests 5/5. Push-notify PQ half built 2026-12-27 (`crates/nexus-runtime/src/notify_pq.rs` + `notify_push.rs`, opt-in `pq` feature): per-event ML-KEM-768 sealed box (HKDF-SHA256 key from the Noise_N prologue, ChaCha20-Poly1305 over the classical Noise_N message, seq + device binding into the prologue) layered on top of the Noise_N_25519_ChaChaPoly_SHA256 push-notify hub; `notify_pq` unit tests 8/8, `notify_push` hybrid tests 9/9 pass (`cargo test -p nexus-runtime --features pq`), classical suite unchanged (1769 pass, same 3 pre-existing environmental failures).
