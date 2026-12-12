# Fourth mode deep grids, Domains 1-2 (CAP-1861..3860)

## 1. Overview
The fourth mode encyclopedia's deep expansion gives each domain 5 engines x 8 copies x 25 quality columns.
This page covers the 10 engines of Domain 1 (SafeTensors-NX / Cell-Major) and Domain 2 (slice swarms and
sweeps) in `crates/nexus-runtime/src/fourth_mode_deep_i_ii.rs`. They plug into the shared harness
[`fourth_mode_deep_grid.rs`](fourth-mode-deep-grid-harness.md), which runs the column checks. Everything is
opt-in library code; nothing changes runtime defaults.

## 2. How it works
Every engine is a **streaming kernel** wrapped in `StreamEngine<K>`:
- `run` reads input bytes one at a time, updates a fixed-size recurrent state and writes one text token per
  input byte (the step's output byte as `x` + two hex digits and a space, e.g. `x8a `), so text consumers such as the Airlock and
  the 512-D anchor read it as tokens. Chunked runs therefore equal one pass, and the saved state (weights + state, binary layout `NXDS`)
  fully decides behaviour.
- Each engine has real weights for its topic. `quality(probe)` compares its computation against the same
  computation with weights regenerated from the seed. Corrupted weights lower the score.
- Copies #1..#8 are eight different configurations; the harness refuses duplicate config hashes.

| Topic | Engine | What it does |
|---|---|---|
| 1.0 | `CellTile` | FFN rows packed into 4 KiB cells; cell-major matvec (tested against a dense row-major reference) |
| 1.1 | `CoLocated` | up-proj column i and down-proj row i stored in one record (tested against split Wu / transposed Wd) |
| 1.2 | `HorizonRing` | K-deep request queue, ring of slots, one DMA load per step, Belady-in-window eviction weighted by learned costs |
| 1.3 | `TrunkArena` | M slices are views into one trunk allocation (zero duplication, checked by pointer) |
| 1.4 | `T2Codec` | grouped ternary + exact super weights, >= 4x smaller than f32 |
| 2.0 | `SweepCursor` | priority stride order, odd bytes skip a group; `persist` / `resume` in SQLite |
| 2.1 | `HeatmapCkpt` | per-slice heat with learned decay; SHA-256 coverage checkpoints |
| 2.2 | `RepoAuditor` | line-streamed sink rules (sql, shell, path, alloc, hash), per-slice risk |
| 2.3 | `QuorumJudge` | red claim, blue rebuttal, verifier, judge with learned role weights |
| 2.4 | `BatchCoalescer` | each distinct cell loaded once per batch, served to every waiting prompt |

Column 2 (prefetch) is `check_prefetch` in the same file. It writes the engine state as 4 KiB cells, then
reads them back through the nexus-fm-sys `RingArena`, loading cell k+1 while cell k is read (io_uring on
Linux, IoRing on Windows 11, a reader thread elsewhere). The restored engine must give identical output.

Evidence: `crates/nexus-runtime/tests/fourth_mode_deep_i_ii_caps.rs` is generated with one `#[test]` per
(domain, topic, column), 240 tests covering 24 columns (1,920 ids). It also has 4 engine-semantics tests.

## 3. How it is secure
| Threat | Control |
|---|---|
| Oversized input (CWE-400) | `MAX_INPUT` 1 MiB per call; harness caps state at 256 MiB |
| Malformed or foreign state (CWE-20, CWE-502, NIST SP 800-53 SI-10) | magic, domain/topic/copy bytes, exact lengths, finite floats checked before any field changes; no code-carrying formats |
| Out-of-range indices (CWE-129) | every id is reduced modulo a size; no input can panic an engine |
| SQL injection (CWE-89) | `SweepCursor::persist/resume` use bound parameters only (tested with a quote payload) |
| Temp-file abuse (CWE-22, CWE-377) | prefetch files go to a caller-chosen private dir, names built from numbers only, removed after use |
| Weak randomness | SplitMix64 is used for model data only, never for keys or nonces |

## 4. How to use it
```rust
use nexus_runtime::fourth_mode_deep_i_ii::copies;
use nexus_runtime::fourth_mode_deep_grid::check_savepoint;
let mut engines = copies(1, 0)?;            // 8 Cell-Major tile engines
let ev = check_savepoint(engines[0].as_mut(), b"one", b"two")?;
assert_eq!(ev.cap_id, 1870);
```
Run the evidence: `cargo test -p nexus-runtime --test fourth_mode_deep_i_ii_caps -- --test-threads=1`.

## 5. Dependencies
No new crates. The code uses rusqlite, sha2, hex and nexus-fm-sys, which nexus-runtime already depends on.

## 6. Limitations & known risks
- Ticks are contract level. They do not show 600B scale or NVMe throughput.
- Column 16 (WebGPU / Vulkan co-execution) is still open: it is GPU work, PC only and needs the owner's yes.
- Windows IoRing prefetch is type-checked in the cloud only; the real run is PC check FM-PC-30.

## 7. Troubleshooting
- `canary: corruption not detectable`: the probe does not exercise the weights. For example, a ring larger
  than the request window never evicts. Use longer probes with reuse.
- `divergence: engine output ignores its input`: the engine's output bytes must depend on each input byte.

## 8. Test evidence
See the evidence run listed in the checklist banner of
[FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md](../track2/FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md).
- [`2026-12-08_060031Z_fourth-mode-caps_24c9501`](../../HistoryTest/runs/2026-12-08_060031Z_fourth-mode-caps_24c9501/RUN.md):
  all 244 tests in `fourth_mode_deep_i_ii_caps.rs` pass, including the airlock (12), anchor (13) and
  telemetry (24) columns. The earlier try `2026-12-08_051318Z_fourth-mode-caps_24c9501` failed on a
  Domain VIII 1 ms timing bound and is kept with a note.

## Column 16 (GPU co-execution), added 2026-12-12
`deep_d{1,2}_t{0..4}_gpu_coexec` in `tests/fourth_mode_deep_i_ii_caps.rs` run every engine copy through the shared
`fourth_mode_gpu_coexec::check_gpu_coexec` (owner's GPU yes 2026-12-12, gpu_safety-bounded). They are `#[ignore]` in the
cloud; ids CAP-1877+25n and 2877+25n tick only after the PC pass (FM-PC-33, `NEXUS_GPU_CELLS=1`).
