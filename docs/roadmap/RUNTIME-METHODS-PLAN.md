# Runtime methods plan: faster, more parallel, smaller, and "Auto" with no hardware or model changes

Started 2026-12-05 at the owner's request (thread "Brainstorm faster parallel runtime methods"). The reasoning,
measurements and sources are in the [research page](../research/runtime-methods-brainstorm.md); this page is the
task list. It builds on, and does not duplicate, the
[Rubik's Cube](RUBIKS-CUBE-RUNTIME-PLAN.md) (`RCR`), [Neuro-Synaptic](NEURO-SYNAPTIC-PLAN.md) (`NNS`),
[mid-prompt](MID-PROMPT-INJECTION-PLAN.md) (`MPI`, [`MPX`](MID-PROMPT-EXTENSIONS-PLAN.md)),
[native format loading](NATIVE-FORMAT-LOADING-PLAN.md) (`NFL`) and [sweep](SWEEP-MODES-ROADMAP.md) (`SWP`) plans.

Ids in this plan: tasks `RTM-<n>`, decisions `RTM-D<n>`, rules `RTM-SR-<n>`.

**Owner rule for this work (2026-12-05):** commit directly to `main`; keep unstable code in separate opt-in files
that can be removed by deleting one file or one line. Every speed or quality row is **done** only when a native
NEXUS run on a real model file shows it, archived in `HistoryTest/`.

---

## 1. Starting point (measured 2026-12-05)

| Fact | Number | Run |
|---|---|---|
| Decode efficiency versus the memory-bandwidth ceiling | `eta` median 0.21 (0.12 to 0.26) over 8 models | [runtime-fit](../../HistoryTest/runs/2026-12-05_142513Z_runtime-fit_66f341b/RUN.md) |
| Shipped Q8_0 kernel | 8.9 to 9.1 GB/s of weights vs a 36 to 39 GB/s probe | [kernels-q8lab](../../HistoryTest/runs/2026-12-05_143156Z_kernels-q8lab_66f341b/RUN.md) |
| Kernel variants | A (exact) 1.53 to 1.60x, B (int8 dot) 1.81 to 1.83x | same |
| Batched width cost (Qwen2.5 0.5B) | 2 tokens 1.31x, 4 tokens 2.04x, 8 tokens 2.31x one step | runtime-fit |
| Cross-model prediction from one `eta` | median error 16 to 18 %, worst 2.1x | runtime-fit |
| F16 kernel | 3.9x slower than Q8_0 on the same model | runtime-fit |

The constraint today is the CPU kernel, not memory. Order of work follows from that: kernel, then width-aware
parallelism, then memory, then Auto on top of measured numbers.

## 2. Decisions

| Id | Decision | Why |
|---|---|---|
| `RTM-D1` | Auto predicts to **shortlist** and measures to **decide**. A prediction is never shown as a measurement. | One `eta` is off by up to 2x across architectures (measured). |
| `RTM-D2` | Exact methods (kernel A, shared-prefix attention, KV f16) may become defaults after their real runs; lossy ones (kernel B, KV Q8, F16 to Q8 transcode, 1-bit deltas, superposed drafts) stay opt-in switches with their measured quality cost shown. | Same rule as `NNS-SR-1` (gates off by default). |
| `RTM-D3` | No layer pipelining on one CPU. | Measured slower (`RCR-2`, `RCR-10`). |
| `RTM-D4` | Parallel methods (speculation depth, batch width, parallel drafts) are chosen from the measured width cost `c(W)`, not fixed defaults. | Width is not free on CPU (measured). |
| `RTM-D5` | Experimental code lives in its own file (`src/bin/nexus-fit.rs`, `examples/q8_kernel_lab.rs`, new modules behind one `mod` line and an env switch). | Owner rule: one line from removal. |

## 3. Tasks

| Id | Task | Acceptance | Status |
|---|---|---|---|
| `RTM-0` | This plan and the research page, registered in the master roadmap. | Both pages linked from the master roadmap; `master-roadmap-check.py` passes. | done |
| `RTM-1` | Bandwidth probe by thread count with the knee (fewest threads reaching 90 % of peak). Prototype in `nexus-fit`; then into `HardwareProfile` (cached, at most once per process, capped buffer) and used by `auto_configure` / `evaluate_device_tune` instead of assumed bandwidth. | Probe in `HardwareProfile` with unit tests on the knee rule; `evaluate_device_tune` reports measured bandwidth; PC and cloud runs archived. | partial: probe in `HardwareProfile` (`mem_bandwidth`, opt-in `NEXUS_BANDWIDTH_PROBE=1` / `with_measured_bandwidth()`), knee rule unit-tested, `evaluate_device_tune` reports `dram_bandwidth_source`; cloud 38.9 GB/s knee 4 of 4; PC value next pass |
| `RTM-2` | Header-only model facts per file in the NEXUS layout: resident bytes, active bytes per token (tied embeddings, MoE used/total), KV bytes per token (separate and fused QKV), dtype mix. Prototype in `nexus-fit`; then a `nexus-detect` function shared with the desktop and the swarm advert. | Facts match the engine's own `estimated_ram_footprint_bytes` and `kv_cache_bytes` within 5 % on 6 real models. | partial: bar MET for GGUF 2026-12-07: resident and KV bytes match the engine exactly on 9 files (llama, qwen2, qwen35 with its MTP layer now skipped, granitehybrid incl. MoE, phi3; F16/Q8_0/K-quants) (`2026-12-07_224417Z_runtime-fitfacts_a53e1e7`, `tests/real/runtime/fit_facts_check.py`); left: `.nexus`/`.nxm`/safetensors and moving the function into `nexus-detect` |
| `RTM-3` | Predict-then-confirm recommender: Gaussian posterior on `eta` per (machine, architecture, dtype); recommend when P(speed >= floor) >= 0.9; Euclidean distance to the user's three-knob target; confirm top three with a 30 to 60 s real run; store measured profiles; update `eta` from every real run. | On 8 models, the recommender's pick equals the best measured pick under each of three knob settings; predictions shown with intervals. | partial: posterior + recommender + AR-19 frozen confirmation built (`fit_recommend.rs`, `nexus-fit --recommend/--confirm`); cloud 7 models: 19/21 measurements inside the 80 % interval, held-out error mean 15.5-28 %, tamper cases refused (`2026-12-07_223442Z_runtime-recommend_5eb6b2d`); PC 2026-12-07: eta 0.71-0.75 (cloud 0.21), one-model calibration within 5.2 %. Left: pick-equals-best check on 8 models x 3 knob settings (PC) |
| `RTM-4` | Shareable fit format: `machine`, `model`, `measured` JSON cards with hashes; schema in `docs/files/`; signed with the `.nxu` key for swarm sharing; optional `model` card in `.nxm` metadata. | Schema with validation tests; a card made on the PC verifies in the cloud. | partial (2026-12-07, cloud): `fit_card.rs` + `nexus-fit --card machine/model/measured --sign` and `--verify-card`; schema `docs/files/fit-card-v1.schema.json`; measured card carries AR-08 identities and raw runs; 6 tests incl. signed fixtures; tamper refused. Open: PC-made card verifies in the cloud (PC pass), `.nxm` model card |
| `RTM-5` | Faster Q8_0 matvec: (A) vector accumulation across blocks, one horizontal sum per row (exact to f32 rounding); then f32 scales pre-decoded at load; then AVX-512 VNNI and NEON `sdot` paths; (B) opt-in int8 activation path (`NEXUS_Q8_ACT=1`). | Lab: A >= 1.5x; end-to-end decode >= 1.3x on Qwen2.5 0.5B and Phi-4-mini with identical greedy text (A) or perplexity within 0.5 % (B), cloud and PC. | partial (2026-12-05): `fast_kernels.rs` landed. `exact` (default, bit-identical) 1.03-1.25x decode; opt-in `fast` 1.55x Qwen2.5 0.5B, 1.59x Phi-4-mini with identical greedy tokens (cloud); `int8` 1.7-1.95x, tokens differ on 4 of 6. 2026-12-06 transposed 8-way hsum: `exact` decode another 1.22-1.48x, prompt 1.19-1.30x, same tokens. Decode variant `NEXUS_EXACT_TRANSPOSED_HSUM` 1 (default) / rows: rows +12-60 % on cloud, -6-8 % on PC 5900X, per-machine pick: `NEXUS_EXACT_TRANSPOSED_HSUM=auto` and `nexus-fit --kernel-pick` (2026-12-07, cloud picks rows; PC check pending). Open: NEON/VNNI, decide `fast` default. [Feature](../features/cpu-kernel-modes.md) |
| `RTM-6` | Width cost `c(W)` measured at load (7 short passes) and stored in the fit profile; the scheduler picks draft depth `k` by maximising `E[A(k)] / c(k+1)` with online acceptance `alpha`, and batch width by Fibonacci search on measured throughput. | Prompt-lookup speculation never runs slower than plain decoding on the test set; throughput with 8 chats >= fixed-width baseline. | partial (2026-12-05): batched Q8_0 kernel decodes each block once for up to 8 items (bit-identical per mode); Qwen2.5 0.5B batch of 8 now 1.63x one step (was 2.98x), 32 tokens 629 -> 360 ms. Transposed hsum (2026-12-06) also covers the batched kernel. Open: `c(W)` in the fit profile and the scheduler. 2026-12-07: scheduler part as opt-in `NEXUS_SPEC_ADAPTIVE=1` (`spec_adaptive.rs`): draft length per round from decayed acceptance and measured pass time per width; SmolLM2 1.28-1.36x, matching or beating the best fixed k with 97 % of drafts accepted; same tokens. Open: `c(W)` stored in the fit profile, batch-width choice for parallel chats. |
| `RTM-7` | F16 on CPU: fix the F16 kernel (F16C conversion, vector accumulation) or transcode F16 to Q8_0 at load behind a switch. | F16 model decodes within 1.3x of its Q8_0 twin, or the switch shows the measured speed and quality. | done (2026-12-05, cloud): F16C kernel, bit-identical; SmolLM2 135M F16 7.5 -> 30.6 tok/s, now faster than its Q8_0 twin (28.1). |
| `RTM-8` | KV cache dtype: f16 (exact enough for default after tests) and Q8_0 (opt-in), page-compatible with prefix sharing, fork and rollback. | Greedy text unchanged on 6 models with f16 KV for 512 tokens; RSS drop measured; MPI/MPX/RCR tests pass. | **done (opt-in)** 2026-12-06: `NEXUS_KV_DTYPE=f16` same greedy tokens on 12 prompts, KV 50%; in-place kernel (AR-21b) brings long-prompt decode to 0.79-1.03x of f32; default stays f32 until a PC run confirms. See features/kv-store.md. |
| `RTM-9` | Multi-model residency manager: one page budget across loaded models via `memory_arbiter`; hot set pinned, cold weights mapped; fit arithmetic from `RTM-2` decides what can co-reside. | Two models loaded in one process answer alternately with no reload; RSS within the predicted budget. | partial (2026-12-07, cloud): `residency.rs` + server cache: `NEXUS_RESIDENCY_BUDGET_MB`, LRU idle unload, pins, in-use never unloaded; models that fit alternate with no reload (integration tests, [run](../../HistoryTest/runs/2026-12-07_220732Z_runtime-residency_e24cdee/RUN.md)). Open: RSS vs budget on real models (PC check) |
| `RTM-10` | Shared-prefix attention (Hydragen-style): sessions forked from one prefix compute prefix attention once per step (stacked queries) and merge with their suffix by log-sum-exp. | Bit-for-bit or within 1e-5 of per-session attention; 8 sessions on a 4,096-token shared prefix at least 1.5x faster per step. | research (2026-12-07, cloud lab): `examples/shared_prefix_attn_lab.rs`; outputs match within 1.1e-7; 8 sessions x 4,096 prefix 1.13-1.29x, 16 sessions 1.17-1.49x, 2 sessions ~1.0x (cloud VM is compute-bound, [run](../../HistoryTest/runs/2026-12-07_221322Z_runtime-prefix-attn_6021057/RUN.md)). Below the 1.5x bar, so no engine change yet; the memory-bound PC decides |
| `RTM-11` | 1-bit delta models over a shared base (BitDelta-style sign + per-matrix scale), loaded as a session overlay like adapters; converter in `nexus-runtime`. | A fine-tune and its base served from one base in one process; quality within the BitDelta paper's reported envelope on a small eval; RAM per extra model measured. | todo |
| `RTM-12` | Tensor dedup across loaded models by SHA-256 of tensor bytes; identical tensors mapped once. Measure the dedup ratio over the owner's model folders first. | Report of identical-tensor bytes across the owner's catalog; if >= 5 %, dedup in the loader with a test. | partial (2026-12-07, cloud): `examples/tensor_dedup.rs`; cloud catalog (9 GGUF, 10 GiB) 3.0 % identical, only between quantisations of one model ([run](../../HistoryTest/runs/2026-12-07_214541Z_runtime-dedup_a9de22c/RUN.md)); below 5 %, loader dedup not built; owner catalog on the PC decides |
| `RTM-13` | Superposed drafts for "give me k alternatives" and short completions, gated by `RTM-6` width cost. | k=3 alternatives cost < 1.5x one answer on CPU after `RTM-5`; quality judged on a small set. | research |
| `RTM-14` | Threads at the bandwidth knee and an "Eco" mode reporting joules per token where Linux powercap or Windows energy counters are readable (read-only). | Same tok/s with fewer threads on the PC, energy per token reported. | partial (2026-12-07, cloud): `energy.rs` (Linux powercap, read-only), `bench` reports `energy_j` / `joules_per_token` / `matvec_threads`, `NEXUS_ECO=1` = knee threads; cloud knee = all 4 vCPUs and no RAPL ([run](../../HistoryTest/runs/2026-12-07_220100Z_runtime-eco_4b9792b/RUN.md)). Open: PC curve (Windows energy counter not readable without a driver IOCTL) |
| `RTM-15` | Workflow stations (assembly line): planner model, writer model and test runner as stations with work-in-progress limits sized by Little's law; one item flows while the next is written. | End-to-end tasks per hour beat the sequential loop on the `RTM-17` task set. | research |
| `RTM-16` | Auto surface: desktop "Auto" switch and CLI `--auto` read the fit profile and the three knobs; every chosen setting is shown with its reason. Coordinate with the desktop thread. | Click-through on cloud and PC. | todo |
| `RTM-17` | Rewind-and-inject repair and best-of-N forks: checkpoint before an edit, tests after the answer, rollback + inject failure, N forks from one checkpoint batched. | On 20 small repository tasks with tests, a 1 to 4B model passes more tasks per hour than plain re-prompting on the same machine. | todo |
| `RTM-18` | Re-measure the speculation rows (`RCR-8` early exit, prompt lookup) after `RTM-5`, with `RTM-6` choosing `k`. | Archived runs; rows updated with the new numbers either way. | done (2026-12-07, cloud): same tokens in all 56 cases. Prompt lookup never slower: SmolLM2 copy/summary 1.13-1.36x (k=4-8), Qwen2.5 0.5B 1.04-1.08x; early exit still 0.19-0.22x (3-6 % acceptance), stays off. Candidate: lookup on by default with `k` from `RTM-6`. |
| `RTM-19` | Fit cards in swarm and P2P-AI adverts so gateways route heavy jobs to nodes whose fit card says the big model fits and is fast, light jobs to small brute-force models (see `arena-nexus-engine/P2P-AI/08-runtime-fit-routing-and-assembly-lines.md`). Coordinate with the P2P-AI restructure thread. | A signed fit card appears in the node advert and the gateway's routing score uses it in a test. | todo |

## 4. Rules

| Id | Rule | Standard |
|---|---|---|
| `RTM-SR-1` | Probes are bounded: capped buffers (at most 1 GiB and 1/8 of available RAM), capped threads, bounded repeats. | CWE-400, CWE-770, NIST SC-5 |
| `RTM-SR-2` | Model files are untrusted: header parsing only through the bounded `nexus-detect` readers; no tensor data read for prediction. | CWE-125, CWE-190, ASVS V5 |
| `RTM-SR-3` | Shared fit cards carry no usernames, paths or hostnames; machine identity is a salted hash; cards are signed before they enter the swarm. | CWE-200, NIST AU-9, SI-7 |
| `RTM-SR-4` | Lossy speed switches are off by default and show their measured quality cost. | NIST SA-11 (evidence), `NNS-SR-1` |
| `RTM-SR-5` | GPU work in any row follows the GPU safety rules (`docs/security/gpu-safety-rules.md`): no device creation without the owner's yes. | owner rule 2026-12-01 |

## 5. PC checks for the later full local pass

First full pass done 2026-12-07 ([run](../../HistoryTest/runs/2026-12-07_193650Z_runtime-pc-pass_975f1bb/RUN.md)). Decisions from it: `auto` stays opt-in (pick was noise on the PC; tie guard now 15 %, re-check stability next pass); adaptive draft length stays opt-in (trailed the best fixed `k` in some rows); prompt lookup with `k=4` is the default-on candidate (never slower on cloud or PC).

PC runs are paused (owner, 2026-12-07); these go into the one full local test pass on the owner's PC (A: drive, CPU
only, no GPU work). Each must archive a `HistoryTest/runs/...` folder with `--machine pc`.

| Check | Command (from the repository root, release build) | Pass condition |
|---|---|---|
| Kernel modes on real models (`RTM-5`, `RTM-7`) | `python3 -I tests/real/runtime/cpu_kernels_real.py --models <models> --runtime <target>/release/nexus-runtime --out r.json` | `exact` tokens equal `classic` on every model; speeds recorded |
| Auto exact pick (`RTM-2` part) | `nexus-fit --kernel-pick --json` three times, then `python3 -I tests/real/runtime/exact_hsum_ab.py --models <models> --runtime ... --out r.json --settings 0,1,auto --no-prefill` | pick is stable 3 of 3 and `auto` decode is within 3 % of the fastest fixed setting; if so, make `auto` the default |
| Speculation (`RTM-18`) | `python3 -I tests/real/runtime/spec_remeasure.py --models <models> --runtime ... --out r.json --reps 3 --modes lookup-k2,lookup-k4,lookup-k8` | same tokens; lookup never slower than plain (decides default-on); also `--modes lookup-k4,lookup-k8,lookup-adaptive` (decides adaptive default) |
| Topology + bandwidth (`RTM-1`, `MDC-1`) | `nexus-fit --hardware` twice | 1 socket / 12 physical / 24 logical, 1 NUMA node, L3 64 MiB on the 5900X; peak within 10 % across the two runs; record the knee |
| Matvec thread curve (`MDC-2`) | `python3 -I tests/real/runtime/thread_curve.py --models <models> --runtime ... --out r.json --threads 1,4,8,11,12,16,24,topology --reps 3` | same tokens; if `topology` (11 on the 5900X) beats 8 by more than 5 % on decode and prefill for both models, make it the default |
| Fit cards (`RTM-4`) | `nexus-fit --card machine --sign --out m.json`, same for `--card model --model <Qwen Q8_0>` and `--card measured` from 3 bench reports; copy the three cards to the cloud and run `nexus-fit --verify-card` | all three verify in the cloud; no path, user or host name in any card |
| Tensor dedup (`RTM-12`) | `target/release/examples/tensor_dedup --json A:\<model folders>` (LM Studio + Ollama blobs; read-only) | report archived; if `dedup_saved_pct` >= 5, build loader dedup |
| Eco threads (`RTM-14`) | `thread_curve.py ... --threads default,eco --reps 3` (and `nexus-fit --hardware` for the knee) | Eco decode within 3 % of default with fewer threads; if so, recommend Eco on laptops / quiet mode |
| Residency budget (`RTM-9`) | server with `NEXUS_RESIDENCY_BUDGET_MB` = size of two of three Q8_0 models; chat with A, B, A, C, A and record process peak working set | A/B alternate with no reload; C unloads B; peak working set within 15 % of the budget plus one model |
| Shared-prefix attention (`RTM-10`) | `target/release/examples/shared_prefix_attn_lab --sessions 8 --prefix 4096 --reps 5 --json` (also 16 x 4096, 8 x 8192) | if 8 x 4096 >= 1.5x, build it into batched decode (Arc-shared prefix KV pages + stacked queries + LSE merge) |
| Fit predictor (`RTM-1`..`RTM-3`) | `python3 -I tests/real/runtime/fit_predict_real.py ...` (see `docs/commands/nexus-fit.md`) | prediction error recorded per model |
| Model facts vs engine (`RTM-2`) | `python3 -I tests/real/runtime/fit_facts_check.py --bin <target>/release <PC GGUF files incl. a DeepSeek/GLM with MTP layers and a 26B+ MoE>` | every row within 5 % |
| Recommender + frozen confirm (`RTM-3`, `AR-19`) | `python3 -I tests/real/runtime/fit_recommend_real.py --bin <target>/release --work A:\nexus-tests\rtm3 --model k=PATH` x 8 (Q8_0/Q4_K_M, 0.5B-14B) `--discovery <2 keys> --discovery <1 key>`; then the three knob settings by hand | >= 80 % of measurements inside the interval; held-out mean error <= 15 %; tamper cases keep the baseline; shortlist head equals the best measured model for each knob setting |

## 6. Progress log

| Date | Rows | What happened | Evidence |
|---|---|---|---|
| 2026-12-05 | `RTM-0`, `RTM-1`..`RTM-3` part, `RTM-5` part, `RTM-6` part | Research page and plan; `nexus-fit` prototype (probe + header facts + prediction); `q8_kernel_lab`; real check on 9 model files; width curve. | [runtime-fit](../../HistoryTest/runs/2026-12-05_142513Z_runtime-fit_66f341b/RUN.md), [kernels-q8lab](../../HistoryTest/runs/2026-12-05_143156Z_kernels-q8lab_66f341b/RUN.md) |
| 2026-12-05 | `RTM-5`, `RTM-6`, `RTM-7` | `NEXUS_CPU_KERNELS` (classic/exact/fast/int8, default exact) in `fast_kernels.rs`; batched Q8_0 multi kernel in `matvec_tensor_batch`; 6 real models; runtime suite 1248 passed, 3 pre-existing failures (same with classic). | [runtime-cpu-kernels](../../HistoryTest/runs/2026-12-05_201459Z_runtime-cpu-kernels_03f4022/RUN.md), [runtime suite](../../HistoryTest/runs/2026-12-05_203546Z_runtime_03f4022/RUN.md), [classic re-run](../../HistoryTest/runs/2026-12-05_204149Z_runtime_03f4022/RUN.md) |
| 2026-12-06 | `RTM-5`, `RTM-6` | Transposed 8-way horizontal sums in the `exact` Q8_0 kernels (single and batched), bit-identical, `NEXUS_EXACT_TRANSPOSED_HSUM=0` A/B switch; 5 real models same tokens. | [hsum A/B](../../HistoryTest/runs/2026-12-06_201938Z_runtime-cpu-kernels_c2d67a3/RUN.md), [runtime suite](../../HistoryTest/runs/2026-12-06_204815Z_runtime_c2d67a3/RUN.md) |
| 2026-12-07 | `RTM-2` part, `RTM-5` | Per-machine exact decode kernel pick: `calibrate_exact_hsum`, `NEXUS_EXACT_TRANSPOSED_HSUM=auto`, `nexus-fit --kernel-pick`; cloud picks `rows`, matching real decode, same tokens. | [auto pick](../../HistoryTest/runs/2026-12-07_032857Z_runtime-cpu-kernels_fbda864/RUN.md) |
| 2026-12-07 | `RTM-18` | Speculation re-measured on GGUF Q8_0 after RTM-5/6: prompt lookup 1.04-1.36x and never slower, early exit 0.19-0.22x; harness `tests/real/runtime/spec_remeasure.py`. | [single pass](../../HistoryTest/runs/2026-12-07_062920Z_runtime-spec_763d3c7/RUN.md), [3 repetitions](../../HistoryTest/runs/2026-12-07_063944Z_runtime-spec_7ad7a61/RUN.md) |
| 2026-12-07 | `RTM-6` part | Adaptive prompt-lookup draft length (`NEXUS_SPEC_ADAPTIVE=1`); first version locked in at zero drafts, fixed with a one-draft probe. | [first](../../HistoryTest/runs/2026-12-07_065857Z_runtime-spec_d6352ea/RUN.md), [fixed](../../HistoryTest/runs/2026-12-07_071159Z_runtime-spec_3c8c7fb/RUN.md) |
| 2026-12-07 | PC pass (`RTM-1`..`RTM-3`, `RTM-5`..`RTM-7`, `RTM-18`) | Ryzen 9 5900X at main 975f1bbe: exact/fast same tokens; F16 3.5x; batched 8 tokens 1.58x; auto pick unstable (tie guard raised to 15 %); prompt lookup k=4 never below 1.0x (up to 1.42x), adaptive 1.02-1.49x but below best fixed k in some rows; early exit 0.22-0.28x; fit eta 0.71-0.75 with <= 5.2 % calibrated error. | [PC pass](../../HistoryTest/runs/2026-12-07_193650Z_runtime-pc-pass_975f1bb/RUN.md) |
