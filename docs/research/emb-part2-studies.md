# Embodied Intelligence DB Part 2 — Pre-Build Studies (`EMB-21`, `EMB-24`, `EMB-27`, `EMB-28`, `EMB-30`, `EMB-31`, `EMB-33`)

- **Run ID:** [`2026-12-09_204329Z_emb-part2-studies_dd4a5f1`](../../HistoryTest/runs/2026-12-09_204329Z_emb-part2-studies_dd4a5f1/RUN.md)
- **Command:** `cargo run --release -j 2 -p nexus-embodb --example emb_part2_studies`
- **Source:** [`crates/nexus-embodb/examples/emb_part2_studies.rs`](../../crates/nexus-embodb/examples/emb_part2_studies.rs)
- **Rule:** Archived before adding or compiling any `[study]` winner module in `nexus-embodb` (`STANDING-RULES.md`).

## Summary of Measured Outcomes

| Task | Study | Baseline vs Candidate | Decision | Limits / PC Follow-up |
|---|---|---|---|---|
| **EMB-21** | Overlay rehearsal before risky batches (`batches=200`, 40 items/batch, ~25% injected collision rate) | Direct apply: `48/200` bad batches (`928` partial corrupted items) · Overlay rehearsal: `48/48` faults caught before live, `152` clean commits, `0` live partial corruptions | **Build (`rehearsal.rs`)** | Synthetic rename-collision simulator; real OS snapshots remain sandbox/policy-checked per effector |
| **EMB-24** | Effector ladder (`CLI -> API -> MCP -> a11y -> pixels`, `tasks=300`, 10 task families) | Screenshot-first: `2750.0 tok`, `3.60s` (`297/300` ok) · Learned ladder: `643.5 tok`, `0.75s` (`300/300` ok) → **4.3x token reduction, 4.8x time reduction** | **Build (`effector.rs`)** | Fixed per-tier synthetic failure rates and token estimates; real desktop timing tracked via `BodySchema` + `Waits` |
| **EMB-27** | World atlas state-graph routing across device states (`n=36`, `goals=120`) | Blind BFS probe: `2488` probe actions · Atlas shortest route: `494` actions → **5.0x action reduction** | **Build (`world_atlas.rs`)** | Deterministic state transition graph; physical device adapters (Home Assistant / serial / Android) are adapter-fed |
| **EMB-28** | Vocal gesture bank (`5` parametric gestures: `laugh`, `hum`, `sigh`, `whistle`, `click` at 16 kHz) | Raw PCM16 storage: `128,960 B` · Parametric DSP presets: `508 B` (**253.9x compression**), `acoustic_classes_separable=true` (`ZCR` + `RMS` distance) | **Build (`vocal_gestures.rs`)** | `human_listener_eval=untested_needs_PC`: naturalness & human preference evaluation remains PC-open (`EMB-PC-10`) |
| **EMB-30** | Learned per-edge p95 settle waits on bimodal settle jitter (`edges=10`, `steps=400`, ~45ms vs ~380ms + 90ms jitter) | Fixed `150ms`: `400/400` flaky (`60s` total wait) · Fixed `500ms`: `0/400` flaky (`200s` total wait) · Learned p95 (+15ms margin): `19/400` flaky (`187.5s` total wait) | **Build (`waits.rs`)** | Warmup converges over the first ~10 samples per edge; histogram window bounded at `64` observations per edge |
| **EMB-31** | Budgeted sandbox curiosity (`states=64`, `budget=160`, `20` trials) | Random walk: `17.7/64` (`27.7%` coverage) · Novelty frontier: `64.0/64` (`100.0%` coverage) | **Build (`curiosity.rs`)** | Deterministic directed UI/app state graph; live sandbox isolation enforced separately by runtime/container policy |
| **EMB-33** | Turn-taking memory for realtime voice (`turns=300`, crisp vs thoughtful speakers) | Fixed `350ms` VAD: `150/300` (`50.0%`) interruptions · Fixed `800ms` wait: `800.0ms` avg · Learned speaker EMA ceiling: `5/300` (`1.7%`) interruptions, `416.8ms` avg wait | **Build (`turn_taking.rs`)** | Bimodal synthetic pause distributions; live microphone VAD integration tested separately in voice E2E |

## Decision Rule Applied

Each study had a clear quantitative improvement over its baseline under fixed LCG seeds (`21_2026`, `24_2026`, `27_2026`, `2800..2804`, `30_2026`, `31_2026`, `33_2026`). `EMB-21`, `EMB-24`, `EMB-27`, `EMB-28` (parametric DSP + acoustic synthesizer), `EMB-30`, `EMB-31`, and `EMB-33` all clear their build gates and are implemented in `nexus-embodb`, while human audio perception for `EMB-28` stays explicitly open as `EMB-PC-10`.

## Correction 2026-12-13 (EMB-30b): the studies' generator drew one parity class

- **Run ID:** [`2026-12-13_150119Z_emb-part2-studies_3cd8d16`](../../HistoryTest/runs/2026-12-13_150119Z_emb-part2-studies_3cd8d16/RUN.md)
- **What was wrong:** `Rng::usize` returned `next % bound` on a 64-bit LCG. The lowest bit of such an LCG alternates
  0, 1, 0, 1, so with an even `bound` the parity of each choice followed the parity of the draw count. EMB-30 draws
  twice per episode, so every episode drew an odd edge (the slow half) and the fast edges were never exercised;
  EMB-31's random walk, choosing between two exits, alternated them instead of choosing at random; EMB-27's start and
  goal always had opposite parity. Found while mirroring EMB-30 on NXDB (nexus-database row NXDB-58.30, bench M,
  where a xorshift generator gave a fixed 150 ms sleep about 50 % flaky steps, not 100 %). The old run reproduces
  exactly in a separate re-implementation (19 / 400, 400 / 400, 187.5 s).
- **Fix:** `usize` now takes the high 32 bits (multiply-shift), commit `3cd8d168b`. Seeds and sizes unchanged.

| Task | Before (run `2026-12-09_204329Z`) | After (run `2026-12-13_150119Z`) | Decision |
|---|---|---|---|
| **EMB-21** | `48/200` bad batches, `928` partial items; `48/48` caught | `48/200`, `865` partial items; `48/48` caught | unchanged: build |
| **EMB-27** | blind probe `2488` vs atlas `494` (`5.0x`), `120/120` goals | `2057` vs `423` (`4.9x`), `116/120` goals reachable for both | unchanged: build |
| **EMB-30** | fixed 150 ms `400/400` flaky; learned `19/400`, `187.5 s` waiting | fixed 150 ms `181/400`; learned `24/400`, `113.9 s` (fixed 500 ms: `0/400`, `200 s`) | still a clear win: 7.5x fewer flaky steps than 150 ms, 43 % less waiting than 500 ms |
| **EMB-31** | random walk `27.7 %` coverage vs novelty frontier `100 %` | random walk **`93.4 %`** vs `100 %` | still better, by 6.6 points, not 72: the feature stays (owner rule 2026-12-13: never drop a feature that improves a side of the triangle), the claim is corrected |
| **EMB-24, 28, 33** | | identical (no choice draws) | unchanged |

