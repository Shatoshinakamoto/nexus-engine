# Elastic precision for MoE experts (NNS-9)

## 1. Overview

A Mixture-of-Experts model reads only a few experts per token, but all of them sit in memory. Elastic precision
(`crates/nexus-runtime/src/neuro_elastic.rs`) keeps the most used experts at full precision within a memory budget
and runs the rest from 4-bit copies, so resident memory follows the budget instead of the model size. Off by default.

## 2. How it works

- `NEXUS_NNS_ELASTIC=budget=<GiB>` (or `NexusEngine::set_elastic_budget(Some(bytes))`) splits the budget in half.
- Hot half: the most used routed experts (decayed use counts, rebuilt every 4,096 expert uses) run from the model
  file as stored (`Q8_0`).
- Cold half: other experts run from `Q4_0` copies built in RAM on first use (llama.cpp rounding), kept with LRU.
- Pages: when elastic precision starts, and when an expert leaves the hot set or gets a copy, its file pages are
  handed back to the OS (`madvise(MADV_DONTNEED)` on Linux/macOS; `VirtualUnlock` on Windows, which drops the
  unlocked pages from the working set into the standby cache).
- Only experts read from a file map are released. Experts held in RAM (transcoded at load by a direct GGUF or
  safetensors load) still run cold from copies but are never released, which would zero them.
- `elastic_stats()` reports hot and cold runs, copies built and evicted, copy bytes and released bytes.

Applies to experts stored as separate `Q8_0` or `Q4_0` tensors on the ungated path; with an `sffn` / `sdown` gate,
or other dtypes, experts run as before.

### 2-bit copies and the on-disk sidecar (part 2)

- `Q2A` is a NEXUS-internal 2-bit format: per 32 weights an f16 scale `d`, an f16 minimum `m` and 2-bit codes `q`
  (weight = `m + d q`, 12 bytes per block, 3 bits per weight). The quantiser fits `d` and `m` by least squares.
  It is only used for copies; no model file is ever written in it.
- `NEXUS_NNS_ELASTIC=budget=<GiB>,bits=2` builds `Q2A` copies of `Q8_0` experts instead of `Q4_0`. Experts stored as
  `Q4_0` get `Q2A` copies at `bits=2` (a 4-bit copy of a 4-bit expert would save nothing).
- **Default since 2026-12-21:** at the default `bits=4`, `Q4_0` and K-quant experts get `CQ3` copies (below) instead
  of `Q2A`; `Q8_0` experts keep `Q4_0` copies. Reason, measured on the owner's PC (Granite 4.0 H Tiny, 2 GiB budget,
  WikiText 1024 tokens, one run each, `HistoryTest/runs/2026-12-21_110642Z_runtime-elastic-moe_1ffd14d`): Q4_0
  experts with no copies 7.004 ppl / 140 ms per token; `Q2A` copies 7.332 / 811 ms; `CQ3` copies 7.046 / 351 ms.
  `CQ3` wins on both quality and speed. `bits=2` still selects `Q2A`; widths that are not whole 128-groups fall back
  to `Q2A`. Q8_0 experts (follow-up run `2026-12-21_120410Z_runtime-elastic-moe_3813f96`): no copies 6.883, default
  `bits=4` (`Q4_0` copies) 6.874 / 355 ms, `bits=3` 7.037 / 330 ms (an earlier 501 ms overlapped other PC work), so `Q8_0`
  experts keep `Q4_0` copies by default. A repeat on Q4_0 in reverse order (512 tokens) confirmed `CQ3` 9.836 / 230 ms
  against `Q2A` 9.949 / 691 ms.
- `NEXUS_NNS_ELASTIC=budget=<GiB>,bits=3` (opt-in, 2026-12-12, MRG-R1) builds `CQ3` copies for every expert, from
  `Q8_0` or `Q4_0`: per 128 weights of a row, rotate by the normalised Hadamard matrix, keep the f16 L2 norm and a
  3-bit Lloyd-Max code per coordinate (50 bytes per 128 weights, 3.125 bits per weight). It follows the CQ scheme
  that Cactus Compute published with Mirage (Apache-2.0); the code is NEXUS's own. Measured on Qwen2.5 0.5B with
  every MLP matrix copied from `Q4_0`: perplexity 45.9 with `CQ3` against 341 with `Q2A` (Q4_0 itself 31.3), for
  4% more bytes ([run](../../HistoryTest/runs/2026-12-12_130559Z_runtime-elastic_079de45/RUN.md)). A `CQ3` matvec
  is slower than `Q2A` (1.9 ms vs 1.0 ms for 2048 x 7168 on 4 cloud cores) and still faster than `Q4_0` (2.9 ms).
  Projections whose input width is not a multiple of 128 fall back to the `bits=2` rules. The `.q2a` sidecar
  stays 2-bit. Since 2026-12-12 `bits=3` also copies `Q4_K` / `Q5_K` / `Q6_K` experts. The types may be mixed per
  projection, as in llama.cpp `Q4_K_M` files where `down` is `Q6_K`. Those copies are always `CQ3`; the other bits
  settings still need `Q8_0` or `Q4_0` experts.
- For models whose experts are far larger than RAM (DeepSeek 671B: about 370 GB of `Q4_0` experts), copies cannot
  live in RAM. `nexus-runtime elastic sidecar` writes every routed expert's `Q2A` copy once into a `.q2a` file
  ([command page](../commands/elastic.md)); with `NEXUS_NNS_ELASTIC_SIDECAR=<file>` cold experts read from that
  read-only mapping, a third fewer bytes than the `Q4_0` original, and nothing is built or held in RAM. Hot experts
  still run from the model file. `elastic_stats().sidecar_runs` counts these runs.
- The `Q2A` matvec uses a 256-entry lookup table and runs rows in parallel on large matrices (1.9 ms per expert
  matrix, faster than `Q4_0`), so with a sidecar elastic precision is about as fast as off on Granite (part 3).
- Opt-in cold start (part 3): `NEXUS_NNS_ELASTIC_COLD_START=1` makes experts the sidecar holds start cold until the
  first rebalance, so a huge model's first tokens do not read the full-precision experts at all. It costs
  perplexity on Granite (+14.9 % instead of +9.9 % at 2 GiB), so it is off by default.

```mermaid
flowchart LR
  R[router picks expert] --> H{hot?}
  H -- yes --> F[model file, Q8_0 / Q4_0]
  H -- no --> S{in sidecar?}
  S -- yes --> Q[.q2a mapping, Q2A]
  S -- no --> C[RAM copy, Q4_0 or Q2A, LRU]
```

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Bad setting | Strict grammar and range (0.001 to 4096 GiB); bad values leave it off with a warning; API refuses < 64 KiB | CWE-20 |
| Memory growth | Copies capped at half the budget (at most 64 GiB), LRU eviction | CWE-400, NIST SC-5 |
| Malformed weight bytes | Requantiser accepts whole `Q8_0` blocks only, checked arithmetic | CWE-125, CWE-190 |
| Unsafe memory advice | Only whole pages inside the engine's own read-only file mapping; dropped pages re-read from the file | CWE-119 |
| Damaged or edited sidecar index | SHA-256 over header and index checked before any range is used | CWE-345, NIST SI-7 |
| Sidecar for another model | Identity = SHA-256 of every expert's names, types and shapes plus 4 KiB samples of 64 experts | CWE-345 |
| Out-of-bounds sidecar ranges | Every range after the index, inside the file, exactly the `Q2A` size of its projection; re-checked per copy | CWE-125 |
| Link or overwrite tricks | Open refuses non-regular files and links; build uses `create_new` on `<out>.partial` and never overwrites | CWE-59, CWE-367 |
| Bad sidecar at runtime | Refused files print one warning and elastic precision falls back to RAM copies (fail safe) | CWE-636 |

## 4. How to use it

```bash
NEXUS_NNS_ELASTIC=budget=4 nexus-runtime serve --models-dir ./models
```

Measure on your model (one budget per process):

```bash
NEXUS_NNS_ELASTIC=budget=2 NEXUS_NNS_ELASTIC_MODEL=<moe.nexus> \
  cargo test --release -p nexus-runtime --test nns_moe real_moe_model_elastic_row -- --nocapture
```

## 5. Dependencies

No new crate: `libc` 0.2.191 (Unix `madvise`), `memmap2` and `sha2` (sidecar mapping and SHA-256) and `rayon`
1.12.0 (parallel sidecar build), all already dependencies of `nexus-runtime`, and the kernels' `Q4_0` matvec.

## 6. Limitations and known risks

- Answers change slightly with 4-bit cold experts (about 1 % perplexity on Granite 4 Tiny) and noticeably with 2-bit
  ones (+4.6 % at 4 GiB, +9.9 % at 2 GiB, +22.7 % with every expert cold).
- Cold start (`NEXUS_NNS_ELASTIC_COLD_START=1`) lowers quality further because the hot set is picked later.
- Slower: copies are built on the CPU; when the cold experts do not fit their half, copies are rebuilt (2.1x slower at
  2 GiB on Granite).
- The load peak is unchanged: loading reads every page once.
- Sidecar weight bytes are not hashed at load (that would read the whole file); `nexus-runtime elastic verify` does.
  An edited sidecar can change answers but cannot read outside its mapping. Keep it next to the model.
- On Windows, released pages leave the process working set but stay in the standby cache, so Task Manager shows
  them as cached (available to other programs) rather than in use. Before 2026-12-02 Windows released nothing and a
  671B sidecar build filled the working set (83 of 96 GB). On the 671B timing runs the working set still reached
  ~82 GB with the release in place, so on Windows it does not yet bound the working set (open item).
- `Q4_K` / `Q2_K` experts are not eligible; the 671B on the owner's PC is a `Q4_0` fuse, which is.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| Warning `NEXUS_NNS_ELASTIC: ...; elastic precision stays off` | Use `off` or `budget=<GiB>`. |
| `cold_runs` stays 0 | The budget holds every expert, or the experts are not `Q8_0`, or a gate is on. |
| Very slow decoding | Raise the budget until `copies_evicted` stops growing, or build a sidecar. |
| Warning `NEXUS_NNS_ELASTIC_SIDECAR: sidecar: built for another model` | Rebuild the sidecar for this model file. |
| First tokens of a huge model are slow with a sidecar | Try `NEXUS_NNS_ELASTIC_COLD_START=1` (costs some quality). |
| `sidecar_runs` stays 0 | Elastic precision is off (`NEXUS_NNS_ELASTIC` unset) or every used expert is hot. |

## 8. Test evidence

- Granite 4.0 H Tiny: [`2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910`](../../HistoryTest/runs/2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910/RUN.md); plan section 7.17.
- 2-bit copies and sidecar on Granite: [`2026-12-02_063600Z_runtime-nns-elastic-real_6895482`](../../HistoryTest/runs/2026-12-02_063600Z_runtime-nns-elastic-real_6895482/RUN.md) (sidecar 348 ms/token vs 574 for 4-bit RAM copies at 2 GiB); plan section 7.18.
- DeepSeek 671B on the owner's PC: [`2026-12-02_094942Z_runtime-nns-elastic-671b_f724e83`](../../HistoryTest/runs/2026-12-02_094942Z_runtime-nns-elastic-671b_f724e83/RUN.md) (decode 2.2x faster with the sidecar, first token ~72 s slower, working set unchanged at ~82 GB); plan section 7.18.
- Faster kernel and opt-in cold start on Granite: [`2026-12-05_150644Z_runtime-nns-elastic-real_43c06de`](../../HistoryTest/runs/2026-12-05_150644Z_runtime-nns-elastic-real_43c06de/RUN.md) (sidecar 249 ms/token at 2 GiB, off 256); plan section 7.19.
- Sidecar tests: [`2026-12-02_065820Z_runtime-nns_1a757ec`](../../HistoryTest/runs/2026-12-02_065820Z_runtime-nns_1a757ec/RUN.md) (907 passed).
- Tests: [`2026-12-02_053700Z_runtime-nns_c0c1910`](../../HistoryTest/runs/2026-12-02_053700Z_runtime-nns_c0c1910/RUN.md) (903 passed).
