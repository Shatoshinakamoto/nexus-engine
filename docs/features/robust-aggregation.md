# Robust local aggregation of `.nxu` updates

Roadmap row **NT-04** of [`NETWORK-TRAINING-ROADMAP.md`](../roadmap/NETWORK-TRAINING-ROADMAP.md); design section 7 of
[`network-training-design.md`](../architecture/network-training-design.md). Code: `crates/nexus-runtime/src/aggregate.rs`
and `nxu::verified_deltas`. Command: [`update aggregate`](../commands/update.md#update-aggregate).

## 1. Overview

When many people share small model updates (`.nxu` files), some of them may be broken or deliberately harmful. The
aggregator combines a folder of updates into **one** new update for your own copy of the model, so that a minority of
bad updates cannot pull the result far. Each node does this for itself: there is no central server and no global model
(design decision NTD-03).

**Built now:** the library (`aggregate.rs`), the dense effective-delta expansion that runs only after the full verifier,
and `nexus-runtime update aggregate`. **Not yet:** the network that fills the inbox (NT-08), backdoor canaries and the
held-out keep gate on the aggregated result (with NT-05), and the desktop view (NT-09).

## 2. How it works

```mermaid
flowchart TB
  IN[(inbox: *.nxu, untrusted)] --> V{full .nxu verifier<br/>signature, base, shapes, norm cap}
  V -->|refused| REF[refused_files with reason code]
  V -->|ok| D[dense effective delta per target<br/>alpha/r · B·A, size-capped]
  D --> P[one update per signing key, newest wins]
  P --> L[per target: shape most holders use,<br/>skip if fewer than min-updates hold it]
  L --> C[clip each target to its median norm]
  C --> W{reference given?}
  W -->|yes| T[trust weight = max 0, cosine to own direction]
  W -->|no| E[equal weights]
  T --> M[robust combine: trimmed mean / median / Multi-Krum]
  E --> M
  M --> R[re-factor to rank r, subspace iteration]
  R --> S[sign with the local key, verify again, write .nxu]
```

1. Every `*.nxu` file directly in the inbox is read through the size-capped, link-refusing reader and the full verifier.
   Files that fail are listed with their reason code and never used.
2. Only verified updates are expanded to their effective delta `ΔW = (alpha/r)·B·A`. Combining `A` and `B`
   separately would be wrong: the average of the factors is not the average of their products.
3. **One update per signer:** a key that sent several counts once (newest), the others are `same_peer_newer_update`.
4. **Per target:** each target is combined from the updates that hold it, so peers can share different slices of a
   large model (for example a few experts each of a 600B MoE). The shape most holders use wins (`shape_differs` for the
   rest). A target held by fewer than `--min-updates` updates (at least `2f + 3` for Multi-Krum) is listed in
   `skipped_targets` (`too_few_updates`). With `--reference`, a target the reference does not cover is skipped
   (`no_reference`) rather than combined unweighted. An update that counts for no target gets `target_skipped`.
5. **Clipping:** each target is scaled down to the round's median norm for that target, so no single update can weigh
   more than a typical one.
6. **Trust weighting (optional, FLTrust idea):** with `--reference` (a `.nxu` you trained on your own trusted data),
   each update's weight is its cosine similarity to that direction, clipped at 0. Updates pointing away count for
   nothing (`against_trusted_direction`).
7. **Combination:**
   - `trimmed-mean` (default): per coordinate, drop the lowest and highest `trim` fraction (by count) and take the
     weighted mean of the rest. The number dropped from each side is `updates × trim`, rounded down, **but at least one**
     when `trim` is above 0. With the default 0.2 that is one per side for 3 to 9 updates and two for 10 to 14. With 3
     updates only the middle value is left, which is the median. `--trim 0` drops nothing: that is a plain mean of the
     clipped updates.
   - `median`: weighted median per coordinate.
   - `multi-krum`: assume up to `f` bad updates, score each by the squared distance to its `n - f - 2` nearest
     neighbours, average the `n - f` best; the rest are `krum_outlier`. Needs at least `2f + 3` updates.
8. **Re-factor** each combined `ΔW` back to rank `r` (subspace iteration, 12 rounds, fixed seed) as `A = Qᵀ`,
   `B = ΔW·Q` with `alpha = r`, so the file carries the exact scale. The relative error is reported per target.
9. **Factored path (600B-size targets, roadmap NT-14):** when a target's dense work (`out × in × updates`) is above
   16 Mi numbers, **or the whole round's dense work is above the round cap (512 Mi numbers; 2026-11-30: a real 0.5B
   model's ~170 small targets already pass it with three updates)**, and every update holds it as LoRA factors (always
   true for `update aggregate` and the desktop's aggregate job), the target is never expanded. Norms, distances and trust cosines come from r×r Gram products of the factors; the least central updates
   are dropped Multi-Krum style (`f` from `--krum-f`, or `n × trim` for `trimmed-mean`, or `(n - 3) / 2` for
   `median`, capped at `(n - 3) / 2`). `trimmed-mean` (with a trim above 0) and `median` always drop at least one, so a
   round of 3 or 4 updates leaves out the one that is farthest from its nearest neighbour. The weighted mean of the rest is kept as stacked factors and re-factored to
   rank r exactly (QR of both sides, Jacobi SVD of the small core). Coordinate-wise trimmed mean and median need the
   dense values, so they are not used on this path. The report's `path` says which path each target took.
   A left-out update has the reason `krum_outlier`, so a round of 3 can report 2 counted updates on this path.
10. The result is signed with your key and must pass the same verifier (including the norm cap) before it is written.

**Fewer than three updates.** A robust combination needs three, so a round of one or two is refused: `--min-updates`
cannot be set below 3, and a target that fewer than `--min-updates` updates hold is skipped (`too_few_updates`). When no
target is left, the command ends with `not enough updates to aggregate` and writes nothing. The same holds when trust
weighting leaves fewer than `--min-updates` updates for a target (`too_few_trusted`).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A crafted or corrupt file | Only files that pass the full `.nxu` verifier are used; expansion happens after verification | CWE-345, CWE-502, NIST SI-7 |
| One huge update dominating | Per-target clip to the round's median norm | design 7.2 |
| A minority of bad updates pulling the result | Trimmed mean, weighted median or Multi-Krum | design 7.2, 7.4 |
| Many updates from one identity (cheap Sybil) | One update per signing key per round | design 9 |
| Updates pointing the model the wrong way | Optional trust weighting against your own trusted delta | FLTrust |
| Memory exhaustion | Per-update dense cap (64 Mi elements) checked before expansion; round cap (512 Mi elements); file count and size caps | CWE-400, CWE-770 |
| Path tricks in the inbox | Only `*.nxu` names directly in the folder; links and non-regular files refused | CWE-22, CWE-59 |
| An output that would not be accepted | Signed, then re-verified with the same policy before writing; never overwrites | NIST SI-7, CWE-59 |
| Leaking internals | Fixed reason codes; reports show update ids, signer keys, weights and norms only | CWE-209 |

## 4. How to use it

```bash
# Received updates in ./inbox, all for the same base
nexus-runtime update aggregate --inbox ./inbox --base models/base.safetensors --arch llama --out round-1.nxu

# Multi-Krum assuming up to 2 bad updates, rank 4
nexus-runtime update aggregate --inbox ./inbox --base models/base.safetensors --arch llama \
  --out round-2.nxu --method multi-krum --krum-f 2 --rank 4

# Weighted by agreement with your own trusted update
nexus-runtime update aggregate --inbox ./inbox --base models/base.safetensors --arch llama \
  --out round-3.nxu --reference my-own.nxu

nexus-runtime update verify round-1.nxu --base models/base.safetensors --arch llama
```

The JSON report lists `contributions` (each update: `counted`, `reason`, `weight`, `norm`, `clipped`, `krum_score`),
`refused_files`, the method, the rank and `refactor_rel_error`. All options: [`commands/update.md`](../commands/update.md#update-aggregate).

## 5. Dependencies

No new crate: std only in `aggregate.rs`; `nxu`, `media_signing` (`ring` 0.17.14) and `native_io` from the crate. CVE
status: nothing new to check (2026-11-30).

## 6. Limitations and known risks

- Robust aggregation bounds the damage of a **minority** of bad updates when honest ones are similar enough. It does not
  detect every stealthy backdoor and does not help when bad updates are the majority (design 7.4). Backdoor canaries and
  the held-out keep gate on the result come with NT-05.
- Small rounds protect less. With 3 or 4 updates the default methods withstand **one** bad update, not two. Dropping one
  of 3 or 4 on the factored path is weaker than Multi-Krum's own rule, which needs `2f + 3` updates. Until 2026-12-26 the
  trimmed mean rounded down to nothing for 3 and 4 updates, and `median` dropped nothing there on the factored path; only
  the clip to the median norm protected such a round. Results made before that keep that weakness.
- `--min-updates` counts the updates that take part in the combination of a target. The factored path and `multi-krum`
  then leave some of them out, so the number that counted can be lower.
- Large targets take the factored path, where trimmed mean and median become Multi-Krum selection plus a weighted
  mean (see step 9). The stacked rank of one target (sum of the selected updates' ranks) is capped at 512, so a round
  holds at most 64 rank-8 updates per target.
- Not yet measured on a real 600B adapter: tested on a DeepSeek `q_b_proj`-sized target (24576 × 1536) built in the
  test; a real DeepSeek-Coder-V2-Lite adapter now exists (13.8 MB, 189 targets, [run](../../HistoryTest/runs/2026-11-30_224241Z_runtime-deepseek-train_dac2058/RUN.md)); aggregation of several real ones is still to be measured.
- Measured (test round, 7 honest + 3 crafted, 2026-11-30): distance to the honest mean was 0.072 (trimmed mean), 0.077
  (median) and 0.0024 (Multi-Krum), against 8.53 for a plain mean. Real-model numbers are still to be measured.
- `steps` and `rows` of the output are 0: the aggregator does no training. Provenance of the inputs is in the report,
  not yet in the manifest.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `not enough updates to aggregate` | More verified updates, or lower `--min-updates` (at least 3). |
| `Multi-Krum with f = N needs at least ...` | Lower `--krum-f` or collect more updates. |
| `the round is larger than the element cap` | Fewer updates per round, or smaller targets. |
| `refused_files` lists a file | See its reason code in [`files/nxu-format.md`](../files/nxu-format.md). |
| `skipped_targets` lists a target | Fewer than `--min-updates` peers sent it, or the reference does not cover it. |
| `update refused: norm_too_large` on the output | Raise `--max-rel-norm` only if you trust the inputs; median results can exceed the inputs' norms. |

## 8. Test evidence

- [`2026-11-30_082534Z_aggregator_c960ea0`](../../HistoryTest/runs/2026-11-30_082534Z_aggregator_c960ea0/RUN.md):
  8 `aggregate` unit tests (each method within 0.35 of the honest mean with 30 % crafted updates, Multi-Krum drops all
  three, clipping, trust weighting, one update per peer, shapes, refusals, rank-r re-factor and determinism, helpers),
  15 `nxu` tests including `verified_deltas`, `tests/aggregate_cli.rs` (junk, tampered and linked files refused,
  crafted update left out, output passes `update verify`, no overwrite) and `nxu_cli`. All passed.
- [`2026-11-30_082554Z_runtime_c960ea0`](../../HistoryTest/runs/2026-11-30_082554Z_runtime_c960ea0/RUN.md): full
  `nexus-runtime` lib + bin suite, 711 passed, 0 failed.
- [`2026-11-30_085940Z_aggregator_9277845`](../../HistoryTest/runs/2026-11-30_085940Z_aggregator_9277845/RUN.md) (NT-14a): 10 aggregate tests including
  expert slices from different peers combined per target, 15 nxu tests including the DeepSeek MLA names, `aggregate_cli`,
  `nxu_cli`; all passed. [`2026-11-30_085945Z_runtime_9277845`](../../HistoryTest/runs/2026-11-30_085945Z_runtime_9277845/RUN.md): full lib + bin suite, 712 passed, 0 failed.
- [`2026-11-30_091337Z_aggregator_983efc5`](../../HistoryTest/runs/2026-11-30_091337Z_aggregator_983efc5/RUN.md) (NT-14b, factored path): 15 aggregate tests (factored
  inner products equal the dense ones, factored Multi-Krum equals dense Multi-Krum, stacked SVD exact, a DeepSeek
  `q_b_proj`-sized target 24576 × 1536 combined under a 4 M element cap while the dense path is refused, factored
  trimmed mean / median / trust), nxu tests, `aggregate_cli`, `nxu_cli`, and 120 s of fuzzing per target with the
  dense and factored paths (51,165 and 1,807,215 runs, no crash). [`2026-11-30_092500Z_runtime_983efc5`](../../HistoryTest/runs/2026-11-30_092500Z_runtime_983efc5/RUN.md):
  full lib + bin suite, 717 passed, 0 failed.
