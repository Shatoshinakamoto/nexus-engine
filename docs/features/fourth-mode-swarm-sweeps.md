# Fourth mode: slice swarms, sweeps and grid rows (Domains I-II, 2026-12-07)

Built in the cloud by the thread "Build fourth-mode slice swarms and sweeps" as part of the universal roadmap push
(owner 2026-12-07 20:45Z). All code is new, opt-in, and sits in four `nexus-runtime` files; the default runtime path
does not call it. The only edits to existing files are four route lines and three guard entries in `server.rs`, and
a "paused" check in the existing `/v1/nexus/sweeps/step` handler.

## 1. Overview

The fourth-mode encyclopedia ([`docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md`](../track2/fourth-mode-500-plus-capabilities-encyclopedia.md))
lists Domain I (storage: `SafeTensors-NX`, `.nxm` v2, cell-major micro-cells, `M x #B` slicing) and Domain II
(progressive sweeps across a large model). This work adds the missing pieces at unit scale and verifies 285 CAP ids
at contract level with the FM-V method ([`fourth-mode-verification.md`](./fourth-mode-verification.md)).

| File | What it holds |
|---|---|
| `crates/nexus-runtime/src/fourth_mode_core.rs` | Domain I: T2_GROUPED dtype (CAP-002) and packed dot (CAP-018), precision elasticity (019), `.nxdelta` overlay (006), hot core planner (008), Horizon-K router + prefetch queue (009), SSM section handoff (013), carved-delta re-integration (015), CAS cell pool (020), low-rank residual (024), SIMD swizzle profiles (025), streamed FFN (030), active-vocab head (031), layer schedule (032; a library function, the engine runs layers in their fixed order), deterministic integer dot (034), in-flight resize (037), RAID-0 striping (039), signed hardware profile (040). |
| `crates/nexus-runtime/src/fourth_mode_sweep_engine.rs` | Domain II on top of `fourth_mode::ProgressiveModelCycler`: SQLite cursor (041), atomic checkpoints (045), signed migration (046), novelty-first order (047), SQLite audit ledger (051), consolidation (052), widening (054), co-cycling (058), atlas (059), pinned hybrid (060), saturation stop (062), priority injection (063), tournament (066), drift (068), arena recycling (069), prefetch (070), micro-cycling (072), presets (074), dead slices (075), retroactive matches (076), importance sampling (077), handover (078), federation (080). |
| `crates/nexus-runtime/src/fourth_mode_grid.rs` | The combinatorial rows CAP-561..977 (section 3). |
| `crates/nexus-runtime/src/fourth_mode_api.rs` | Routes CAP-522, 523, 525, 526 (CAP-521 and 524 already existed in `server.rs`). |
| `crates/nexus-runtime/tests/fourth_mode_swarm_sweep_caps.rs` | 65 contract tests, listed in `scripts/fourth_mode_cap_evidence.py` `TEST_FILES`. |

## 2. How it works

```mermaid
flowchart LR
  A[POST /v1/nexus/sweeps/start] --> C[ProgressiveModelCycler]
  C -->|step| S[POST /v1/nexus/sweeps/step]
  C -->|pause / resume| P[paused set]
  P -. refuses .-> S
  C -->|export| B[signed migration bundle<br/>Ed25519, checkpoint + findings]
  B -->|import on device B| C2[ProgressiveModelCycler]
  C -->|heatmap SSE| H[GET /v1/nexus/sweeps/:id/heatmap]
  C --> K[atomic .nxckpt file / SQLite cursor]
  C --> L[SQLite audit ledger]
```

Routes (all are management routes: token when `NEXUS_MANAGEMENT_TOKEN` is set, cross-origin and foreign-Host refusal):

| Route | Body / query | Result |
|---|---|---|
| `POST /v1/nexus/models/carve` | `d_model`, `d_ff`, `neurons_per_cell`, `gate`, `up`, `down` (each `d_model*d_ff` <= 1,048,576 floats), `domain_query` (64 floats), `budget_cells` (1..=4096) | `carve_id`, `parent_merkle_root`, `carved_cells`. The parent is kept in memory (64 most recent carves). |
| `POST /v1/nexus/models/merge-delta` | `carve_id`, `parent_merkle_root` (from the carve), `carved_cells` | `changed_cell_ids`, new `parent_merkle_root`. Refused when the parent changed since the carve. |
| `POST /v1/nexus/sweeps/{id}/pause` and `/resume` | none | A paused sweep's `/sweeps/step` returns 400. |
| `POST /v1/nexus/sweeps/{id}/export` | none | Signed bundle (this runtime's per-process Ed25519 key). |
| `POST /v1/nexus/sweeps/{id}/import` | `{"bundle": ...}` | Registers the sweep. The signer must be this runtime or a key in `NEXUS_SWEEP_TRUSTED_KEYS` (comma-separated 64-hex keys). |
| `GET /v1/nexus/sweeps/{id}/heatmap?max_events=1..200&interval_ms=50..5000` | none | Server-Sent Events: `heatmap` events (`bitmap_hex`, `visited`, `total`, `coverage_ratio`, `cursor_position`, `findings`, `paused`) when coverage changes, then `end`. Hard 10-minute cap. |

Environment variables read: `NEXUS_SWEEP_TRUSTED_KEYS` (import route only).

## 3. What a ticked grid row means

The encyclopedia's CAP-561..860 cross 15 storage topics with 20 techniques; CAP-861..977 cross sweep and backbone
topics with cross-cutting qualities. The rows are generic by construction ("combines X with Y"), so the code is too:

- **Grid A (CAP-561..860).** `build_topic_tile` builds the topic's real structure (cell-major cells, T2 tensor,
  Horizon-K router, SSM handoff states, `.nxdelta` read-through, Matryoshka outputs, swizzled tile, carved cells,
  super-weight lane, CAS pool) from seeded weights and takes its 16 x 16 numeric tile. Each of 15 techniques is
  applied to that tile and checked against an independent reference: sub-budget clamping, telemetry header + OOD rows,
  shared RoPE arena (one table, Arc-shared), rank-8 residual tail on the top-5% rows, i32 accumulator lock,
  safetensors polyglot envelope (parsed independently, page-aligned), RAID-0 striping, `.nxwarm` snapshot, RAID parity
  recovery, active-vocab slicing, elastic 1B->8B upscaling, ZBS packing, Walsh-Hadamard rotation, RCU swap (threaded
  readers), clean-page-first eviction. 11 topics x 15 techniques = 165 rows ticked.
- **Added 2026-12-08 ([fourth-mode-hw-primitives.md](fourth-mode-hw-primitives.md)):** topics *Shared-Trunk arena*
  (641..660) and *SHA-256 & BLAKE3 Merkle* (681..700), and in every topic the columns O_DIRECT `preadv2`,
  `userfaultfd` cold paging, thermal / battery throttling and selective AES-256-XTS. 13 topics x 19 techniques.
- **Added 2026-12-12 ([fourth-mode-pcie-lan-swarm.md](fourth-mode-pcie-lan-swarm.md)):** the PCIe backpressure column
  and the *Waterfall cache* topic (741..760), on scripted stand-ins (no GPU device). **Still open (GPU / PC pass,
  FM-PC-33):** the *WebGPU zero-copy mapping* topic (781..800). GPU work needs the owner's yes.
- **Grid B (CAP-861..977).** Six qualities over any serde state: binary wire frame (`NXF1` header, length, 8-byte
  SHA-256 check; payload is JSON, the decoder returns a borrowed slice), pre-execution invariant gate, Ed25519
  provenance over canonical JSON, bounded-memory + step + deadline SLA, savepoints with rollback and crash recovery,
  canary-guarded fallback. Applied to 8 sweep topics (48 rows) and 5 backbone topics: BLT, Coconut, Titans, TTT,
  Gated DeltaNet-2 (25 rows). Epistemic divergence (933..937) was added 2026-12-08 on the shared `uncertainty.rs`. Also added
  2026-12-08: live telemetry (901..908, each sweep topic publishes counts-only events from its real code path to
  the shared [telemetry stream](telemetry-stream.md)), power-budget scaling (925..932, shared `power_budget.rs`,
  tested on fake sysfs trees; real sensors are PC check FM-PC-31) and tenant isolation (909..916, shared
  `tenancy.rs`, root key in an owner-only 0600 file; TPM sealing is PC check FM-PC-34). **Left open:** the MONETA, NSA/MLA and TL1/TL2 topics
  (941, 944, 945 and their columns) which have no code here.

Deep grids CAP-1861..3860 (Domains 1-2): see [fourth-mode-deep-i-ii.md](fourth-mode-deep-i-ii.md).

A tick is contract level only. It does not show 600B scale, NVMe throughput or any wall-clock target.

## 4. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Unauthenticated state changes | All new POSTs and the heatmap GET are under `management_guard_middleware`; `/v1/nexus/sweeps/` added to both prefix lists | CWE-306, NIST AC-3 |
| Resource exhaustion | Carve input <= 1 M floats per matrix, 64 carves kept, SSE capped at 200 events / 10 min, checkpoint <= 16 MB, frame payload <= 16 MB, savepoints <= 4096 | CWE-400 / CWE-770, OWASP API4 |
| Forged or tampered migration | Ed25519 over a domain-separated encoding; signer allow-list from this runtime + env only; findings must hash to the checkpoint root; every checkpoint field re-checked against the re-computed plan | CWE-345 / CWE-347, NIST SC-13 |
| Stale merge (lost update) | merge-delta must name the parent root it was carved from | CWE-367 |
| Torn files after a crash | temp + fsync + rename (+ dir fsync); SHA-256 trailer; leftover `.tmp` ignored | NIST CP-10, CWE-367 |
| SQL injection | rusqlite parameterized statements only; test stores hostile text verbatim | CWE-89 |
| Path traversal | sweep ids, tensor names, preset names allow-listed | CWE-22 / CWE-20 |
| ReDoS | retroactive matching is literal, no regex | CWE-1333 |
| Torn reads during hot-patch | RCU publish of `Arc` snapshots | CWE-362 |

Keys: the migration key is generated per process from the OS CSPRNG (ring `SystemRandom`) and never written or
logged; exports from a restarted runtime need that runtime's new key, or a long-lived key in `NEXUS_SWEEP_TRUSTED_KEYS`.

## 5. How to use it

```bash
# start, pause, export, import, stream coverage (token from NEXUS_MANAGEMENT_TOKEN)
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -d '{"sweep_id":"audit1","workspace_id":"repo","config":{"total_model_b":600,"core_trunk_b":0.5,"slice_size_b":1,"concurrency_m":4,"quorum_mode":"parallel_sweep"},"policy":"incremental_turns"}' -H 'content-type: application/json' http://127.0.0.1:11436/v1/nexus/sweeps/start
curl -s -X POST -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" http://127.0.0.1:11436/v1/nexus/sweeps/audit1/pause
curl -s -X POST -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" http://127.0.0.1:11436/v1/nexus/sweeps/audit1/export > bundle.json
curl -N -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" "http://127.0.0.1:11436/v1/nexus/sweeps/audit1/heatmap?max_events=5&interval_ms=500"
```

11436 is the default `--port`; use yours if you changed it.

## 6. Dependencies

No new crates. `rusqlite 0.43.0` (workspace pin, bundled SQLite 3.54.1, RUSTSEC-2026-0459 fixed; already used by
`nexus-store` and the cognitive workspace), `ring 0.17.14` (Ed25519, SHA-256), `sha2`, `hex`, `serde_json`, `axum 0.7`.
CVE status: no dependency was added or bumped, so no new lookup was needed; the workspace advisory scan covers them.

## 7. Limitations and known risks

- Unit scale only; the sweep engine plans and records, it does not run a model (real model sweeps:
  `sweep_exec.rs`, `/v1/nexus/sweep/run`). PC checks FM-PC-7..9 in
  [`docs/qa/single-pc-pass-2026-12.md`](../qa/single-pc-pass-2026-12.md).
- `/v1/nexus/slices/configure` (CAP-521) is not a management route (pre-existing): it only computes a plan.
- The carve registry and paused set are in memory and are lost on restart; export a sweep to keep it.
- Grid wire frames carry JSON payloads, not a hand-packed binary layout.

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `Sweep '...' is paused` from `/sweeps/step` | call `/sweeps/{id}/resume` |
| import: `migration bundle from an untrusted device` | add the exporting runtime's public key (`source_public_key_hex`) to `NEXUS_SWEEP_TRUSTED_KEYS` |
| merge-delta: `parent changed since this carve` | another merge landed first; carve again |
| 401 on any of these routes | send the management token |

## 9. Test evidence

- [`HistoryTest/runs/2026-12-07_221143Z_fourth-mode-swarm-sweeps_3b7fbf2`](../../HistoryTest/runs/2026-12-07_221143Z_fourth-mode-swarm-sweeps_3b7fbf2/RUN.md): 65 / 65 contract tests + 68 related lib tests pass (evidence run for 285 CAP ids).
- [`HistoryTest/runs/2026-12-07_221127Z_fourth-mode-swarm-sweeps_4fd803b`](../../HistoryTest/runs/2026-12-07_221127Z_fourth-mode-swarm-sweeps_4fd803b/RUN.md): fail, the manifest did not load (duplicate `rusqlite` key after a rebase); fixed in the next commit.
