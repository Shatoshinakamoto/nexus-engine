# Fourth mode deep-grid harness (CAP-1861..CAP-16860)

## 1. Overview

The fourth mode encyclopedia ends every domain with a deep-expansion block. Each cell is "engine #n ×
quality". Domains I–XIII each have 5 engines × 8 instances × 25 qualities = 1,000 ids. Domain XIV
has 10 engines, so 2,000 ids. `crates/nexus-runtime/src/fourth_mode_deep_grid.rs` gives every
domain thread one shared way to verify these cells, so a tick means the same thing in every domain.

Every thread uses it. Domain threads add their engines and their own test files. The harness itself
claims no ids.

## 2. How it works

- **Ids:** `deep_cap_id(domain, topic, copy, column)` returns
  `1861 + (domain-1)*1000 + topic*200 + (copy-1)*25 + column`. Domain XIV starts at 14861.
  Anchors checked by unit test: 3861, 3885, 3886, 4060, 14860, 16860.
- **Engines:** an engine implements `DeepEngine`. That means a real, deterministic `run(&[u8])`,
  `save_state` and `load_state`, and `quality(probe)` in [0, 1]. Two hooks are optional:
  `weights_mut` for the ternary column and `recurrent_state_mut` for the O(1) SSM column.
- **Copies:** copies #1..#8 are eight distinct `DeepConfig`s, each with its own seed and parameters.
  `assert_distinct_configs` refuses a duplicate copy number or an identical configuration digest.
  Copy #n ticks only its own id.
- **Column checks:** each `check_*` function runs the engine's real operation through the quality
  mechanism, asserts the observable effect, and returns a `DeepEvidence` record (cap id, copy,
  config digest, measured detail).

| Col | Quality | What the check proves |
|---|---|---|
| 0 | Zero-copy page-aligned layout | State and input served from 4096-aligned pages behind a 64 B checked sub-header; output equals the heap run |
| 1 | Ternary LUT | Absmean ternarisation, 5 trits/byte packing, exact 243-entry LUT decode, LUT dot = dense dot, engine runs on ternary weights |
| 2 | io_uring / IoRing prefetch | `check_prefetch` (re-exported from `fourth_mode_world_swe_deep`): saved state read back as 4 KiB cells through the `nexus-fm-sys` ring arena, overlapping compute; bytes and output equal; a kernel without io_uring fails |
| 3 | O(1) SSM coupling | Chunked run with carried state = one pass; recurrent state size independent of input length ; stream form `check_ssm_coupling_stream` for engines that frame each call's output (content decoded per call from the state it started with must equal the one-pass content, recurrent state bit-identical; Domain VI Noise transport, 2026-12-12) |
| 4 | Merkle attestation | SHA-256 page tree (leaf/node domain tags), P-256-signed root, per-page proofs; tamper and foreign key refused before load |
| 5 | CoW `.nxdelta` overlay | Two page overlays on one untouched base rebuild their branches exactly; foreign base refused |
| 6 | Pre-execution verifier gate | Oversize / wrong-prefix input and changed state refused before the engine runs |
| 7 | Tenant scoping | Uses `tenancy`: per-tenant sealed state, cross-tenant open refused, exact restore |
| 8 | Power throttling | Uses `power_budget`: the batch shrinks exactly per policy on sysfs-shaped roots |
| 9 | Fork / revert savepoints | Content-addressed savepoints; replay after revert is exact |
| 10 | Divergence | Uses `uncertainty`: epistemic spread over perturbed probes equals an f64 reference, 0 for identical probes |
| 11 | SQLite ACID | Versions committed in transactions; an aborted transaction is invisible; reopen restores exactly |
| 14 | Canary guard | Corruption drops canary quality; fallback restores it exactly |
| 15 | Novelty-first scheduling | Farthest-point order over output features; repeats are scheduled after every new input |
| 17 | Bitemporal versioning | as-of(valid, tx) queries before and after a correction load the right states |
| 18 | Outbound scrub | Planted AWS/`sk-`/GitHub keys and an e-mail never leave; digest and plain text kept |
| 19 | Quarantine floor | Healthy state admitted; corrupted candidate refused and never becomes live |
| 20 | Proof receipt | P-256 receipt over config/state/input/output digests, verified by re-execution; tampering refused |
| 21 | SLA governor | Delivery, call cap, size and latency violations enforced with state rollback |
| 22 | Attribution log | The log line names exactly the 4 KiB cells that changed (checked against a byte diff) |
| 23 | Tombstone unlearning | Unlearning input i equals a fresh run without it; only the suffix is replayed; re-entry refused |
| 24 | Real-time telemetry | `run_with_telemetry` publishes progress + `done` to the shared telemetry bus (topic `deep.d<domain>.t<topic>`, id `c<copy>`; read by the SSE stream, `/v1/nexus/telemetry/recent`, the desktop Live telemetry tab and `nexus-runtime telemetry tail`); outputs equal a plain run; events in order; a 300-update burst is held to 60 Hz with exact coalesced counts (added 2026-12-08) |

| 12 | Airlock interception | `check_airlock_interception` (re-exported from `fourth_mode_world_swe_deep`): a small output passes through unchanged, a >250-token output is intercepted to a smaller concept map and archived byte-exact |
| 13 | 512-D anchor alignment | `check_anchor_alignment` (re-exported): unit 512-D anchors; identical and reordered concept sets give cos 1, other outputs less |

Columns not built yet (no check function, so their ids cannot tick):
- 16, WebGPU/Vulkan: owner's PC only, under the GPU safety rules.

**Generic engine (2026-12-08).** `crates/nexus-runtime/src/fourth_mode_deep_record.rs` gives any domain a
ready `DeepEngine`: implement `RecordTopic` (domain/topic, slug, op allow-list, per-copy config, `run_op` on the
real primitive, a record fixture generator and an independent `verify`) and use `RecordEngine<T>`. The engine
reads framed JSON records (`0x1E "NXWR" <8 hex length> ":" <JSON>`, the same framing as XII-XIII) and runs a
recurrent byte scorer over every byte, so all columns above work unchanged. Domains III-V use it
(`fourth_mode_iii_v_deep.rs`).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Tampered saved state | Merkle root signed with ECDSA P-256, checked before `load_state` | NIST SI-7, SP 800-131A |
| Second preimage on the tree | 0x00 leaf / 0x01 node prefixes | CWE-328 |
| Running unverified configs or inputs | Verifier gate denies by default | CWE-693 |
| Cross-tenant leakage | HMAC-derived scope keys, AES-256-GCM | NIST SC-28, AC-4 |
| SQL injection | Bound parameters only | CWE-89 |
| Secrets leaving | Outbound scrubber | CWE-200, CWE-532 |
| Log forging | JSON-escaped single-line records | CWE-117 |
| Resource exhaustion | State 256 MiB, input 64 MiB, delta pages bounded | CWE-400 |

The harness uses no `unsafe`. Page alignment comes from `align_offset` on an over-allocated `Vec`.

## 4. How to use it

```rust
use nexus_runtime::fourth_mode_deep_grid::*;
struct MyEngine { cfg: DeepConfig, /* ... */ }
impl DeepEngine for MyEngine { /* domain(), topic(), name(), config(), run(), save_state(), load_state(), quality() */ }

let mut e = MyEngine::new(3); // copy #3
let ev = check_merkle(&mut e, b"input")?; // ev.cap_id is this copy's Merkle id
```

Write one `#[test]` per (topic, column) in your domain's TEST_FILES file. Its first doc line lists
the 8 copy ids (`/// CAP-a CAP-b ...: text`). Loop over the 8 copies and assert that each
`DeepEvidence.cap_id` equals the id you listed.

## 5. Dependencies

The harness adds no new crates. It uses `sha2`, `ring`, `rusqlite` and `serde_json`, which the
workspace already pins.

## 6. Limitations and known risks

- A check proves the mechanism on the engine's real operation. It does not prove the engine itself
  is good. Engine quality is each domain's own test.
- The canary and quarantine checks need a `quality` that actually drops when the engine is
  corrupted. An engine whose quality ignores its state fails these checks, which is the intended
  result.
- The scrubber is pattern-based and catches known key shapes only.
- Columns 2 (io_uring / IoRing prefetch), 12 (Airlock interception) and 13 (512-D anchor) are written in
  [`fourth_mode_world_swe_deep.rs`](../../crates/nexus-runtime/src/fourth_mode_world_swe_deep.rs) (XII-XIII
  thread: `check_prefetch`, `check_airlock_interception`, `check_anchor_alignment`) and re-exported from the
  harness, so `use nexus_runtime::fourth_mode_deep_grid::*` brings them in. Column 24 is the harness's own
  `check_telemetry` (Domain VI thread); XII-XIII's `check_telemetry_stream` is an equivalent older variant.

## 7. Troubleshooting

| Symptom | Cause |
|---|---|
| `zero-copy: aligned run differs` | The engine's output depends on buffer address or capacity |
| `ssm: chunked run differs` | State is not fully carried between calls |
| `canary: corruption not detectable` | `quality` does not depend on the weights or state |
| `savepoint: revert/replay mismatch` | `load_state` does not restore every field |

## 8. Test evidence

- Self-tests: `cargo test -p nexus-runtime --test fourth_mode_deep_grid_harness` (good engine passes
  all 20 columns; broken engines are rejected; `harness_telemetry_column_publishes_to_the_shared_bus` for
  column 24).
- Unit tests: `cargo test -p nexus-runtime --lib fourth_mode_deep_grid` (id anchors, trit packing,
  scrubber).
- Domain evidence runs are listed in `docs/features/fourth-mode-verification.md`.
