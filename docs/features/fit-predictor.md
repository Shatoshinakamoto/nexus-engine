# Fit predictor, recommender and Q8 kernel lab (experimental, `RTM-1`..`RTM-3`, `RTM-5`, `RTM-6`, arena `AR-19`)

## 1. Overview

Users ask "which model should I run on my machine, and how fast will it be?" The fit predictor answers from one
short memory-bandwidth probe and the model file's header, without loading or running the model. It is the
measured base of the Auto settings in section 2c ([runtime methods plan](../roadmap/RUNTIME-METHODS-PLAN.md)). The Q8
kernel lab measures how close the engine's main CPU kernel gets to the machine's memory ceiling.

Both are **experimental and opt-in**: `crates/nexus-runtime/src/bin/nexus-fit.rs` (a separate binary) and
`crates/nexus-ternary-kernels/examples/q8_kernel_lab.rs` (an example, not built by `cargo build`). Deleting either
file removes it; nothing imports them.

## 2. How it works

```mermaid
flowchart LR
  P[bandwidth probe: 1..N threads, capped buffer] --> BW[peak GB/s + thread knee]
  H[GGUF header + tensor table only] --> F[resident bytes, active bytes/token, KV bytes/token]
  BW --> R[roofline tok/s = BW / bytes per token]
  F --> R
  E[--eta from one real run] --> R
  R --> V[verdict: recommended / fits-but-slow / does-not-fit]
```

* **Layout-aware sizes.** `--layout nexus` (default) models what the engine does today on this computer: F32, F16, Q8_0,
  Q4_0 run zero-copy, and so do all types of a `Q2_K` file on a CPU with AVX2 and of a file whose copy does not fit in
  this computer's memory (`BML-12`); other K-quant, IQ and BF16 tensors are
  transcoded to Q8_0 (34 bytes per 32 weights); KV is f32. The choice comes from the loader's own code
  (`nexus-ollama` `native_weights.rs`) and follows the same two switches, so a prediction and a load agree. It assumes the
  default [direct-load settings](../configuration/direct-load-json.md): copies as `q8_0` and no `max_transcoded_mb`.
  `--layout as-stored` models a runtime that runs every type as stored, with f16 KV (what `NFL-2` and `RTM-8` aim at).
* **Bytes per token.** All weights except the embedding (one row per token unless the output head is tied to it,
  then the whole matrix too); routed experts (`*_exps`) scaled by used/total experts; plus the KV read at half the
  context on average.
* **Multi-token-prediction layers** (`<arch>.nextn_predict_layers`, the last blocks) are counted in the file size
  only: the engine does not load or run them.
* **KV per token.** Sum over attention layers of the K and V projection widths; fused `attn_qkv` uses the fused
  width minus `head_count x head_dim`. Mamba layers add no KV (their state is constant).
* **Fit.** `resident x 1.10 + KV(ctx) + 256 MiB <= 0.85 x available RAM`.
* **Recommendation (normative, stated).** Among models that fit and reach the speed floor (default 8 tok/s), the
  one with the most parameters. A quality probe replaces "most parameters" in `RTM-3`.

**How good is it?** [Measured against real runs](../reports/fit-predictor-measured.md): a page calculated from one
[sheet](../sheets/fit-predictor.nxs) that states the uncertainty and that you can fill with your own computer's row.

### 2b. Predict-then-confirm recommender (`RTM-3`, arena `AR-19`)

`crates/nexus-runtime/src/fit_recommend.rs`, driven by `nexus-fit --recommend` and `nexus-fit --confirm`. It works
only on verified [fit cards](../files/fit-cards.md), never on loose numbers.

```mermaid
flowchart LR
  MC[machine card] --> O[observe: eta = measured / roofline]
  MD[model cards = candidates] --> O
  ME[measured cards = evidence] --> O
  O --> PO[Gaussian posterior on ln eta: group -> machine -> prior]
  PO --> PR[prediction + 80 % interval + P speed >= floor]
  PR --> SL[eligible: fits RAM and P >= 0.9; rank by distance to knobs; shortlist 3]
  SL --> FP[frozen plan: baseline, nominee, discovery card hashes, pairs, margins; SHA-256 recorded]
  FP --> CF[confirm: fresh paired measured cards -> promote or keep baseline]
```

* **Posterior.** Prior ln(eta) ~ N(ln 0.45, 0.75^2). Each measured card gives one ln(eta) observation (sd 0.15). The
  group is (machine, architecture, main dtype); a group with no runs borrows the machine's pooled posterior widened
  by 0.25; a machine with no runs uses the prior. The `eta.level` field says which was used.
* **Eligibility.** Fits the RAM budget (`--ram-gb`, default half the card's RAM) and P(decode >= `--floor-tps`) >= 0.9.
* **Ranking.** Euclidean distance between the user's knobs (`--quality`, `--speed`, `--memory`, each 0..1) and each
  candidate's normalised (log parameters as the quality proxy, log predicted speed, memory headroom).
* **Frozen confirmation (`AR-19`).** `--plan-baseline SHA` writes a plan naming the baseline (today's model) and the
  nominee, the SHA-256 of every discovery card, an exact pair count, a 5 % median-gain margin and a 10 % worst-pair
  slowdown limit, and prints the plan's canonical SHA-256 *before* any confirmation run. `--confirm` promotes only if
  the plan hash matches, the pair count is exact, no card is reused (from discovery or twice), every card is a valid
  measured card for the plan's machine and models, the median ratio beats the margin and no pair breaks the slowdown
  limit. Anything else keeps the baseline.

### 2c. Auto settings (`RTM-16`)

`crates/nexus-runtime/src/auto_plan.rs` turns facts (physical cores, bandwidth knee, RAM, kernel pick, measured
efficiency) and the three knobs into settings, each with its reason: with speed >= 0.5 one thread per physical core,
minus one above 4 cores and never more than 8, otherwise the bandwidth knee; the timed exact kernel; prompt-lookup
drafting only when speed >= 0.5 and measured eta >= 0.65 (it measured 0.94-0.97x on the 4 vCPU cloud VM, 1.0-1.42x on
the memory-bound PC); a 60 % RAM residency budget when memory >= 0.5. Missing facts leave the engine default and say
so. `nexus-fit --auto --emit env` prints them.

### 2d. Read-only HTTP route `GET /v1/nexus/fit` (2026-12-08)

For the P2P-AI-IDE context ring (HX-13). Off unless `NEXUS_FIT_ROUTE=1` (404 otherwise). The header facts moved from
the CLI into `crates/nexus-runtime/src/fit_facts.rs`, so the route and `nexus-fit` give the same numbers.

```
GET /v1/nexus/fit?model=<server model name>[&ctx=4096]
-> {"model", "source": "gguf|ollama|lmstudio|safetensors|native", "basis": "gguf-header|safetensors-header|nexus-manifest|nxm-card|nxm-manifest|file-size",
    "facts": {"arch", "params", "resident_bytes", "active_bytes_per_token", "kv_bytes_per_token", "moe_used_of_total"} | null,
    "fit": {"verdict": "fits|tight|wont-fit", "ram_needed_bytes", "ram_available_bytes", "resident_bytes", "kv_bytes_at_ctx", "ctx"}}
```

Need = resident x 1.10 + KV at `ctx` + 256 MiB; `fits` up to 70 % of the RAM available now, `tight` up to 85 %,
`wont-fit` above. Since 2026-12-12 (`RTM-2`) GGUF files, safetensors files and folders (header plus `config.json`,
same transcode rules as the direct loader) and compiled `.nexus` files (manifest) all get header facts. `.nxm`
containers use an embedded fit model card when one is present and verifies (`basis: nxm-card`, RTM-4), else the
`.nexus` manifest they embed (`basis: nxm-manifest`, PRC-39b, after the container's Merkle check); a card that fails
its checks, an `.nxm` with no `.nexus` payload and unreadable files use the file or folder size with KV 0
(`basis: file-size`). Errors: 400 bad name or `ctx` outside 1..=1,048,576; 404 not listed (or route off).

### 2e. Why two places can give different answers for the same model

Four places answer "does this model fit". They ask different questions, so their numbers differ:

| Where | Question | Memory needed | Limit |
|---|---|---|---|
| `GET /v1/nexus/fit` and the badge in Discover (`fit_facts.rs`, `hub::fit_verdict`) | Does it fit next to the programs open now? | weights x 1.10 + chat memory (KV) + 256 MiB | 70 % (`fits`) and 85 % (`tight`) of the memory that is **free now** |
| `nexus-fit MODEL...` | Does it fit now, and is it fast enough? | the same | 85 % of the memory that is free now; `--floor-tps` 8 tokens per second marks a fitting model as slow |
| `nexus-fit --recommend` (`fit_recommend.rs`) | Which of my models should I use? | from the model cards | `--ram-gb`, else half of the memory; `--floor-tps` 5 tokens per second, reached with a probability of 0.9 |
| Model details (`lineage_and_fit.rs` in `nexus-detect`, `/nexus/models/explain` and `/nexus/models/fit`) | Could this computer run it, if need be with weights read from the drive? | weights + chat memory (KV) + the larger of 128 MiB and 1/12 of the weights | 85 % of the memory that is free now (and 90 % of the graphics memory, when its size is known; the server does not pass one); up to 115 % counts as "needs offload", above that as "too large" |

All of them are estimates from the file header; none loads the model.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Malicious model header (huge counts, overflowing shapes, out-of-file offsets) | Parsing only through the bounded, byte-budgeted `nexus_detect::gguf` reader; tensor data never read; checked/saturating arithmetic | CWE-125, CWE-190, CWE-400, ASVS V5 |
| Probe exhausting memory or threads | Buffer clamped to 16..1024 MiB and to 1/8 of available RAM; threads capped at 64; 5 repeats | CWE-400, CWE-770, NIST SC-5 |
| Paths or user names leaking into output | Reports name files by base name only | CWE-200, CWE-532 |
| Command injection in the real-run harness | `subprocess.run` with argument lists, no shell, timeouts | CWE-78, CWE-400 |
| Bad numeric flags | Allow-list ranges for every numeric flag | CWE-20 |
| Tampered or forged fit cards steering the recommendation | Every card size-capped (64 KiB) and passed through `fit_card::parse_and_verify` (schema allow-list + Ed25519 signature when signed); a bad card stops the command instead of being skipped | CWE-345, CWE-20, NIST SI-7 |
| Cherry-picking or peeking during confirmation | Plan hash fixed before the runs; exact pair count; discovery cards and duplicates refused; any refusal keeps the baseline | NIST SI-7, AU-10; arena ch.52 |
| Oversized inputs | At most 256 candidates, 1,024 observations, 64 pairs; non-finite numbers refused | CWE-400, CWE-1284 |
| Predictions mistaken for measurements | Output carries a `note` and intervals; predictions are never written into measured cards (`RTM-D1`) | SA-11 |
| Fit route naming arbitrary files | Off by default; names validated and resolved only through the server's listing or the contained models folder; parse on a blocking thread; answer holds no paths | CWE-22, CWE-59, CWE-200, CWE-400; NIST AC-3 |
| Auto output pasted into a shell | `--emit env` prints only allow-listed `NEXUS_*` names with digits or fixed words; reasons are comments with control characters removed | CWE-78, CWE-117 |
| Unsafe SIMD in the lab | Buffer sizes asserted before loops; features detected at runtime | CWE-119 |

## 4. How to use it

```sh
cargo build --release -p nexus-runtime --bin nexus-fit
target/release/nexus-fit --ctx 4096 models/*.gguf          # probe + table
target/release/nexus-fit --json --eta 0.21 models/*.gguf   # calibrated predictions as JSON
target/release/nexus-fit --bw-gbs 60 --layout as-stored m.gguf   # skip the probe, model native K-quants
cargo run --release -p nexus-ternary-kernels --example q8_kernel_lab -- 1024   # kernel lab, 1 GiB
python3 -I tests/real/runtime/fit_predict_real.py --models DIR \
  --runtime target/release/nexus-runtime --fit target/release/nexus-fit --out results.json
```

Recommender (cards from `nexus-fit --card ... --sign`, see [fit cards](../files/fit-cards.md)):

```sh
nexus-fit --recommend --with-card machine.json --with-card model_a.json --with-card model_b.json \
  --with-card measured_a.json --speed 0.8 --quality 0.6 --memory 0.3 --floor-tps 20 \
  --plan-baseline <sha of today's model> --pairs 3 > rec.json     # prints plan + plan_sha256
# run 3 fresh benches of each model, make measured cards, then:
nexus-fit --confirm plan.json --plan-sha <plan_sha256> --pair base1.json,nom1.json --pair base2.json,nom2.json --pair base3.json,nom3.json
python3 -I tests/real/runtime/fit_recommend_real.py --bin target/release --work out \
  --model a=PATH --model b=PATH ... --discovery a,b --discovery a     # whole check, with tamper cases
```

All flags: [command page](../commands/nexus-fit.md). To get `--eta` for a machine: run
`nexus-runtime bench MODEL --tokens 64 --json`, compute decode tok/s = (generated - 1) / (total - ttft), divide by
the predictor's roofline for that model.

## 5. Dependencies

No new third-party crates. `nexus-detect` (workspace, bounded GGUF reader), `serde_json` (workspace),
`nexus_runtime::hardware` (RAM probe). Python harness uses the standard library only. CVE check: not applicable
(no new dependency); workspace audit unchanged.

## 6. Limitations and known risks

* How far a prediction can be off, measured on one 4 vCPU cloud VM with 8 model files: `eta` was taken from one model
  and used to predict the other seven. The median error was 16 to 43 %, depending on the model that `eta` came from
  (16 to 19 % for the Qwen files and Granite 4.0 H 1B, 36 to 43 % for the two SmolLM2-135M files). The worst single
  prediction was 112 % too high, which is 2.1 times the measured speed (SmolLM2-135M, predicted from Phi-4-mini).
  Very small models have a high fixed cost per token. The F16 file was left out because it used a slower kernel. On
  the owner's PC the same test with 4 files stayed within 5.2 %. Use a prediction to screen, then measure.
* Recommender (cloud, 7 small models): 19 of 21 measurements fell inside the 80 % interval; held-out point error
  mean 15.5 to 28 %, worst 51 % (SmolLM2-135M F16, a tiny model that is not memory-bound, is underpredicted). The
  quality axis is a parameter-count proxy until a quality probe exists. On the owner's PC the recommended model was
  the best measured one in 9 of 9 cases (21 December 2026, row `PRC-40` of the
  [closure page](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md); that record is not in `HistoryTest/`).
* Header facts cover GGUF, safetensors and `.nexus` (2026-12-12). `.nxm` v2 containers use an embedded model card
  when there is one, else the embedded `.nexus` manifest (2026-12-13); only `.nxm` files without a `.nexus` payload
  (metadata-only Micro-Cell containers) fall back to file size. The function stays in `nexus-runtime`, not `nexus-detect`: it needs the `nexus-ollama` readers, and
  `nexus-ollama` already depends on `nexus-detect`, so moving it would create a crate cycle.
* MLA (DeepSeek) KV is not modelled; KV for those models is overstated or missed (measured sizes:
  [kv-store.md](kv-store.md), BML-6).
* Prefill speed is not predicted (compute-bound; needs a FLOP probe).
* The bandwidth probe measures read bandwidth with summing threads; other loads on the machine lower it.
* The lab uses synthetic weights; its speedups are kernel-level, not end-to-end.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `skip: NAME: not a readable GGUF file` | Not a GGUF, a v1 GGUF, or truncated. Use the original file. |
| `kv_bytes_per_token` is 0 | Architecture without `attn_k`/`attn_v`/`attn_qkv` tensors (pure SSM) or unknown fused naming. |
| Roofline far above the measured speed | Expected when the CPU, not the memory, is the limit. Measured `eta`: about 0.2 on the cloud VM on 5 December 2026, 0.54 there on 7 December, and 0.71 to 0.75 on the owner's PC. Take `--eta` from a run on your own machine. |
| Probe numbers jump between runs | Shared VM or background load; use `--bw-gbs` with a quiet-machine value. |

## 8. Test evidence

* [`2026-12-05_142513Z_runtime-fit_66f341b`](../../HistoryTest/runs/2026-12-05_142513Z_runtime-fit_66f341b/RUN.md): 9 model files, predictions vs native decode, leave-one-out on 8 of them, width curve.
* [`2026-12-07_193650Z_runtime-pc-pass_975f1bb`](../../HistoryTest/runs/2026-12-07_193650Z_runtime-pc-pass_975f1bb/RUN.md): the same test on the owner's PC (step 7 of the log): `eta` 0.71 to 0.75, worst leave-one-out error 5.2 %.
* [`2026-12-07_223442Z_runtime-recommend_5eb6b2d`](../../HistoryTest/runs/2026-12-07_223442Z_runtime-recommend_5eb6b2d/RUN.md): recommender on 7 real models (3 discovery sets), frozen confirmation honest run plus 4 tamper cases (all kept the baseline).
* [`2026-12-07_224417Z_runtime-fitfacts_a53e1e7`](../../HistoryTest/runs/2026-12-07_224417Z_runtime-fitfacts_a53e1e7/RUN.md): header-only resident and KV bytes equal the engine's after a real load on 9 GGUF files.
* [`2026-12-07_231548Z_runtime-auto_eb32c5b`](../../HistoryTest/runs/2026-12-07_231548Z_runtime-auto_eb32c5b/RUN.md): Auto settings A/B on 3 models (0.99-1.20x after gating drafting; 0.94-0.97x before), same tokens.
* [`2026-12-08_084744Z_runtime-fitroute_9af8d86`](../../HistoryTest/runs/2026-12-08_084744Z_runtime-fitroute_9af8d86/RUN.md): `GET /v1/nexus/fit` live HTTP test (off by default, facts, refusals); real Qwen2.5 0.5B / Qwen3.5 0.8B answers in [`2026-12-08_083853Z_runtime-fitroute_9af8d86`](../../HistoryTest/runs/2026-12-08_083853Z_runtime-fitroute_9af8d86/RUN.md) results.
* [`2026-12-12_130900Z_runtime-fitfacts_31341e8`](../../HistoryTest/runs/2026-12-12_130900Z_runtime-fitfacts_31341e8/RUN.md): synthetic safetensors (dense, MoE, sharded) and `.nexus` facts equal the loader's numbers (3 tests).
* [`2026-12-12_130957Z_runtime-fitfacts_31341e8`](../../HistoryTest/runs/2026-12-12_130957Z_runtime-fitfacts_31341e8/RUN.md): real SmolLM2-135M BF16 safetensors and its Q8 `.nexus`: resident and KV bytes equal the engine after a real load (0 % error).
* [`2026-12-12_132624Z_runtime-nxmcard_3b0ff79`](../../HistoryTest/runs/2026-12-12_132624Z_runtime-nxmcard_3b0ff79/RUN.md): `.nxm` embedded model card round trip, signed and edited cards, refusals (10 tests incl. route and compile suites); CLI end to end in [`2026-12-12_132634Z_runtime-nxmcard-cli_3b0ff79`](../../HistoryTest/runs/2026-12-12_132634Z_runtime-nxmcard-cli_3b0ff79/RUN.md).
* [`2026-12-13_115743Z_runtime-nxmfacts-real_81ae622`](../../HistoryTest/runs/2026-12-13_115743Z_runtime-nxmfacts-real_81ae622/RUN.md): real SmolLM2-135M `.nxm` (no card) gives the same facts as its `.nexus`; tests in [`2026-12-13_115742Z_runtime-nxmfacts_81ae622`](../../HistoryTest/runs/2026-12-13_115742Z_runtime-nxmfacts_81ae622/RUN.md).
* [`2026-12-05_143156Z_kernels-q8lab_66f341b`](../../HistoryTest/runs/2026-12-05_143156Z_kernels-q8lab_66f341b/RUN.md): kernel GB/s and error for the shipped kernel and variants A and B.
