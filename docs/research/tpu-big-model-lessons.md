# Lessons for big models from the "321B on a free TPU" video (BML study, 2026-12-22)

Study page, no code change. Asked by the owner on 2026-12-22: analyse the video
<https://youtu.be/vW4OnCrUDWo> ("I Ran a 321B AI Model on a 128MB Laptop for FREE", Outskill, 28 min 19 s,
watched through its full transcript) and say what NEXUS should learn from it for big models and tokens per second.
Row ids `BML-n`. Owner rule 2026-12-06 applies: list, test, build only what measures as a win (speed, accuracy or
usage, the 2026-12-13 triangle).

## 1. What the video really shows

The title and the "little to no resources" claim are misleading. The laptop (128 MB of graphics memory) is only a
browser. All the work runs on rented-for-free Google hardware:

| Level | Where it runs | Model | Measured in the video |
|---|---|---|---|
| 1 | Kaggle notebook, 2x Tesla T4 (15 GB each) | Qwen 3.6 35B (coding), ~22 GB, Ollama | ~80 tok/s |
| 2 | Kaggle **TPU v5e-8**: 8 chips x 16 GB HBM, ~378 GB host RAM, 9 h sessions, queue (they waited ~16 h) | GLM-5.3-Flash, 320B MoE, **18B active**, ~110 GB of 3-bit weights | ~82 tok/s, 110 GB loaded in 3.2 min |
| 3 | Own PC, 12 GB gaming GPU | Qwen 3.8 27B "squeezed" (~10 GB quant), Ollama + Claude Code | ~15 tok/s; one fix took 23 min |
| Bonus | NVIDIA hosted API (build.nvidia.com) via Kilo Code | GLM, Nemotron, MiniMax | ~40 requests/min |

So the speed comes from **~128 GB of HBM at ~6.5 TB/s across eight chips** plus a model that only touches 18B of
its 320B parameters per token. Nothing about it is "little resources". The video itself is a how-to; the real
engineering is in the engine it uses, which we read in full:

- **kaggle-tpu-lab**, <https://github.com/ARahim3/kaggle-tpu-lab> (MIT, commit `9a31b851`, 2026-10-07),
  folder `glm53-flash/`: about 5,400 lines of JAX + Pallas written for this one model. Its own measured numbers:
  ~75 tok/s plain decode, **~165 tok/s with speculative decoding**, 1,700-1,950 tok/s prefill, 262k context,
  three concurrent streams. The video's ~82 tok/s matches the plain or a lighter configuration.
- Model facts: [GLM-5.3-Flash on Hugging Face](https://huggingface.co/zai-org/GLM-5.3-Flash) (MIT),
  [architecture card](https://sebastianraschka.com/llm-architecture-gallery/models/glm-5-3-flash.md):
  320B total / 18B active, 288 routed experts (8 per token) + 1 shared, 34 Kimi-Delta-Attention (linear) layers +
  11 MLA layers with a DeepSeek sparse-attention indexer, 1 MTP layer.

Speed sanity check: 18B active at ~3.5 bits for experts and int8 elsewhere is roughly 9-10 GB read per token. At
6.5 TB/s that is a ceiling of several hundred tok/s, so 75-165 tok/s is believable and still bandwidth-bound.
The same model on the owner's Ryzen 5900X (DDR4, ~45 GB/s measured class) would have a ceiling near **4-5 tok/s
even if all 110 GB fit in RAM**. The lessons below are about getting NEXUS close to its own ceiling, not about
matching a TPU.

## 2. The techniques that make it fast (from the engine source)

1. **Experts stay at 3 bits in memory; dequant happens inside the matvec.** Routed experts are 95 % of the
   weights. They keep Unsloth's UD-IQ3_XXS GGUF blocks (IQ2_S / IQ3_S / IQ4_XS by layer) and decode them inside a
   fused Pallas kernel. Nothing is ever expanded to int8 or float in memory (`resident.py`, `pallas_moe.py`).
2. **A "planar" repack of the GGUF blocks.** Each block field (codes, signs, high bits, scales, `d`) becomes its
   own dense 32-bit array, transposed so a vector lane = a matrix row (`planes.py`). No unaligned byte slicing in
   the hot loop; the bytes are identical to the GGUF, only reordered once at load.
3. **Pay per distinct expert, not per token.** For prefill and for verifying a speculative block, the kernel groups
   the routed rows and decodes each *distinct* expert once (`group_plan`). Consecutive tokens share many experts, so
   a 4-token verify costs far less than 4 single-token steps.
4. **Speculative decoding that survives MoE.** DFlash 2 (block-diffusion drafter, 5 layers, fed by the big model's
   own hidden states) proposes 4-8 tokens in one forward; one batched verify accepts ~2.6 tokens per step with
   exact rejection sampling. Block size and on/off are chosen **from measured step costs** and fall back to plain
   decode when acceptance is low (`scheduler.py`). That is what turns 75 into 165 tok/s.
5. **Tensor-parallel over 8 chips.** Heads and expert intermediate columns are split across chips; each chip reads
   only its slice, so bandwidth adds up. Attention caches are sharded by position.
6. **Cheap long context.** MLA latent cache stored int8 with a per-token scale; prefill in 1024-token pieces into
   donated buffers so nothing grows with the prompt; KDA layers keep a fixed recurrent state (no KV cache).
7. **Agent-friendly prefix caching.** A finished conversation stays resident; when room is needed it is parked in
   host RAM as a compact snapshot and restored on its next turn (27k tokens resume in about a second). System
   prompts are pinned.
8. **Startup engineering.** Weights are read from 33 files in parallel and packed in 8 threads (110 GB in 3.2 min);
   compiled programs are shipped as a cache so warm-up drops from 27 min to under 1 min.
9. **Serving niceties.** OpenAI + Anthropic APIs, thinking budget that closes reasoning and forces an answer,
   keep-alive pings every 15 s so a tunnel does not drop long tool calls, bounded queue with 503/429.

## 3. What NEXUS has today (checked on main `9a996f11`)

| Technique | NEXUS today | Gap |
|---|---|---|
| Low-bit experts kept packed | IQ1..IQ4 decoders are exact and ggml-oracle checked (`nexus-ollama/src/iq_dequant.rs`), but direct GGUF loading **transcodes IQ* and Q2_K/Q3_K to Q8_0 at load** (`direct.rs` default `QuantPolicy::Q8_0`; `compiler.rs::engine_dtype_for` only keeps F32/F16/Q8_0/Q4_0, and Q4_K/Q5_K/Q6_K/BF16 behind `NEXUS_KQUANT_NATIVE=1`) | A 3-bit expert becomes 8.5 bits: **~2.6x more RAM and ~2.6x more bytes read per token**. GLM-5.3-Flash would need ~290 GB instead of 110 GB. This is the biggest gap. |
| Fused dequant-matvec | `kquant.rs` `matvec_q4_k/q5_k/q6_k/bf16` | No Q2_K / Q3_K / IQ2_S / IQ3_S / IQ3_XXS / IQ4_XS kernels |
| Distinct-expert grouping | `batch_moe_block` with parallel experts (#415/#438); `moe_union_experts` estimate (BSL-12) | Need to confirm each distinct expert is read once per batched step and per speculative verify, and measure it |
| Speculation | draft-model speculation, lookup (k4 up to 1.42x on PC), adaptive (RTM-16 `auto_plan`), MTP self-drafter opt-in (BSL-4), early-exit (slower on CPU) | No hidden-state block drafter (DFlash/EAGLE class); MoE verify cost not tied to distinct experts |
| Multi-device split | `placement.rs` plans (advisory only), swarm slices/experts over peers | No tensor-parallel execution on one box or across peers |
| Linear attention | Qwen3.5 Gated DeltaNet native | KDA (Kimi Delta Attention) and the DSA sparse indexer not supported, so GLM-5.3-Flash cannot load |
| Prefix caching | prefix cache default (LC-40), disk prefix (NXDB-32), media prefix (BSL-17) | Host-RAM parking of whole sessions + pinned system prompt: check against LC-40 before building |
| KV compression | per-model | int8 latent KV with per-token scale for MLA |
| Hot experts | DRV-5 hot expert cache, NNS-9 elastic precision, BSL-9 tier policy plan | fine |
| Parallel load | sliced loads, `big_model.rs` | measure parallel file reads + repack threads on PC A: |

## 4. Ranked ideas (BML rows)

Order = expected tokens/s gain for big models on the owner's hardware, per unit of work. Every row needs a measured
win before it becomes a default (owner rule). Accuracy must stay bit-identical to the reference dequant (the oracle
tests already exist).

| Id | Idea | Expected effect | Proof needed |
|---|---|---|---|
| `BML-1` | **Keep IQ2_S / IQ3_S / IQ3_XXS / IQ4_XS / Q2_K / Q3_K tensors in place** (new `NexusTensorDtype`s) with fused AVX2 dequant-matvec kernels in `nexus-ternary-kernels`, opt-in like NFL-2 | ~2.6x less RAM and bytes per token for 2-3 bit GGUFs; models like Qwen3-235B-A22B or GLM-5.3-Flash IQ3 become loadable on 128 GB machines; decode speed up to ~2x where memory-bound (PC), maybe slower where compute-bound (cloud 4 vCPU) | Bit-identical outputs vs transcoded path on a real IQ3 GGUF; tok/s and peak RAM cloud + PC (A:), LiveCodeBench smoke unchanged |
| `BML-2` | **Planar repack at load** for those blocks (fields split into aligned u32 planes, same bytes) | Lets BML-1 kernels use straight SIMD loads; worth it only if BML-1 is compute-bound | **Not worth building for `IQ3_S` (measured 2026-12-26):** its indices are already whole bytes. Unpacking is about half of the kernel, and that half is table lookups ([run](../../HistoryTest/runs/2026-12-26_224010Z_runtime-bml_f3749b5/RUN.md)). Still open: do the lookup inside the multiply |
| `BML-3` | **Distinct-expert grouping in batched steps and speculative verify**: decode each distinct expert once, multiply all rows routed to it | Verify of a k-token draft costs ~union of experts instead of k x top-k; makes speculation pay off on MoE (today early-exit and drafts were break-even or slower on CPU) | Count expert reads per verify (target = `moe_union_experts` bound), tok/s with lookup/draft spec on a real MoE (Granite/Qwen3-30B-A3B) |
| `BML-4` | **Spec policy from measured step costs**: extend RTM-16 `auto_plan` to pick draft block size per model and fall back to plain decode online when acceptance drops | Avoids the slow-down cases already seen (0.94-0.97x) | Mostly there already, not built twice: `NEXUS_SPEC_ADAPTIVE=1` (RTM-6) picks the draft length from live acceptance and measured pass time, and drafting stops by itself when too few drafts pass (AR-10). Open: the replay on the PC, never below 1.0x |
| `BML-5` | **Hidden-state block drafter** (DFlash/EAGLE style) as an optional drafter type, loading published drafter checkpoints | The engine's 75 -> 165 tok/s jump came from this | Only after BML-3; check each drafter's licence (GLM's DFlash 2 drafter is CC BY-NC-ND, research only) |
| `BML-6` | **int8 latent KV with per-token scale** for MLA models (DeepSeek, GLM) | Halves KV RAM at long context | Needle test + LCB unchanged vs f16/f32 KV |
| `BML-7` | **Session parking**: keep a long history's KV for the next turn | Agent tools (Claude Code, nexus CLI) resume long sessions in ~1 s | Part built 2026-12-26: the server's prefix cache is sized from the memory ([how](../features/serving-runtime.md#8-prefix-sharing-nexus_prefix_cache---implemented-tested-with-a-real-model)). Open: a compact disk snapshot by default and pinned system prompts (NXDB-32 keeps reused beginnings on disk, opt-in) |
| `BML-8` | **KDA + DSA indexer** support so GLM-5.3-Flash loads natively (reuse the Gated DeltaNet code) | One more top open 320B model on the native runtime | Float64 reference on a tiny config, then a real run from A: (110 GB) on PC |
| `BML-9` | **Tensor-parallel split** of heads / expert columns across devices (one PC GPU + CPU, or swarm peers on a fast LAN) | Bandwidth adds up across devices; this is the TPU's real trick | Belongs to MDC-9 executor and swarm; needs owner GPU consent (gpu_safety rules) |
| `BML-10` | **Parallel multi-file load + threaded repack** for sharded GGUF / safetensors | Shorter time to first token on 100+ GB models | Load time on A: before/after |
| `BML-11` | **Serving**: keep-alive pings during long tool-call generation and a thinking budget that forces an answer, on `/v1/messages` and `/v1/chat/completions` (check what nexus-proxy / router9 already do first) | Fewer dropped agent calls behind tunnels | Check existing code; test through a Cloudflare tunnel |
| `BML-12` | **No copy that does not fit**: when the Q8_0 copy of a K-quant or low-bit GGUF is larger than the computer can hold, run the file in place instead of failing (found while doing `BML-1`) | A 100-billion-weight `Q4_K_M` file loads on a 96 GB PC without a switch; it needs its own size in page cache instead of a 106 GB copy | A real model whose copy does not fit in the test computer |
| `BML-13` | **Read long prompts faster.** A lead from the "Bring LTX Desktop ideas into NEXUS" thread (2026-12-22): reading a prompt in batches was far from what the processor can do. Lay the inputs out for the cache, calculate with whole numbers, and take as many tokens per pass over the weights as the model needs | The first token of a long prompt comes in a half to a fifth of the time, and sooner still for models larger than the memory | Same bits, or a measured difference; timings on real models in the cloud, then on the PC (`BML-PC-5`) |
| `BML-14` | **Latent attention for whole prompt blocks**: DeepSeek and Kimi models calculated one head of one token at a time with scalar loops (found while measuring `BML-13`) | Faster first token, and faster writing after a long prompt | Same bits as the old step; timings on DeepSeek-V2-Lite |
| `BML-15` | **The memory limit of a container or service counts** (found while trying `BML-12` and `BML-13` in one): Linux shows all the memory of the computer there, so NEXUS planned a copy that was larger than the container | A model that ended with "killed" before runs from its file, without a switch | A real model in a container that is smaller than its copy |
| `BML-16` | **Kept prompts per tenant**: store each kept prompt under the tenant and workspace of its request, so that each caller reuses only its own | Today the first request that names a tenant ends reuse for every caller until restart | The tenant travels with the request into every session path (serial, batched, pictures); a second tenant gets no reuse, the first still does |

## 5. Cross-repo notes

- **nexus-p2p-network / nexus-p2p-private:** the "free cloud notebook + tunnel + API key" pattern is how many
  users will reach big models. A NEXUS node could run in such a session and advertise itself to the swarm for its
  session length. Check each provider's terms first (Kaggle allows one account per person; free tiers are not
  private), and treat such nodes as untrusted compute (existing receipt / verification rules apply).
- **9router-nexus:** add a provider preset for an OpenAI/Anthropic-compatible endpoint whose URL changes per
  session (tunnels), with key handling that never writes the key into chats or logs (the video's own rule 3).
- **nexus-database:** no direct lesson.
- **The video's advice to paste errors back to the agent** is what LRN experience memory and the self-testing loops
  already do; nothing new.

## 6. Recommendation

Start with **BML-1 + BML-3**. They are pure CPU work (no GPU consent needed), use the oracle tests NEXUS already
has, and attack the two reasons big MoE models are slow or impossible on the owner's PC today: 3-bit weights are
inflated to 8.5 bits, and speculative verification of MoE models reads too many experts.

## 7. Status (2026-12-26)

- `BML-1` **built; the default for `Q2_K` files since 2026-12-22**, a switch for the other low-bit files
  (`NEXUS_LOWBIT_NATIVE`): ten low-bit formats can stay in place. The PC check `BML-PC-1` below decided the default. First
  cloud results, before `BML-1b`: 2.26x less weight RAM, 13x closer to the F16 weights, decode 0.45-0.48x for IQ3_XS and
  0.15-0.21x for Q2_K (compute-bound box); LiveCodeBench smoke unchanged (IQ3_XS 6/20 and Q2_K 8/20 both ways, same
  problems; peak RAM 2.4 -> 1.1 GiB), see [the feature page](../features/native-lowbit-kernels.md). Not bit-identical to
  the transcoded path, by design: the transcode is the lossy one.
- `BML-3` **built, opt-in** (`NEXUS_BATCHED_VERIFY=1`): short verify windows of models larger than RAM/2 take the
  batched pass; bit-identical, 16 -> 5 expert passes for a 4-token window on the synthetic MoE. Wall time needs the PC.
  Longer chains of such models take it by themselves since `BML-13`.
  Wall time, cloud under a 6 GiB limit (DeepSeek-V2-Lite): with 4 drafts a round, 0.80 tok/s with the switch against
  0.73 to 0.78 without it, and 0.82 with no drafting at all, so it stays opt-in
  ([run](../../HistoryTest/runs/2026-12-26_225943Z_runtime-bml_583d058/RUN.md)).
- `BML-6` **built, opt-in** (`NEXUS_KV_DTYPE=int8c` or `f16`, now also for MLA models): int8 latents with one scale per
  token and 64 values, centred on the first page. The latent row was being stored twice, so the default `f32` cache also
  halves, with the same results. Per token and layer (512 + 64): 4,608 -> 2,304 bytes (`f32`) -> 612 (`int8c`).
  On DeepSeek-Coder-V2-Lite `int8c`
  held 27% of the `f32` bytes, kept the same top token on 97.7-99.2% of steps (mean KL 0.002-0.004) and ran at the
  same speed within noise. See [the feature page](../features/kv-store.md). Needle test and LiveCodeBench on this model wait on the PC.
- `BML-1b` **built**: AVX2 kernels for all ten kinds, bit-identical to decode-then-dot. One thread, before -> after in
  Gweights/s: Q2_K 0.95 -> 6.58, Q3_K 0.83 -> 6.40, IQ4_XS 1.27 -> 7.17, IQ1_S 0.96 -> 4.79, IQ1_M 0.72 -> 3.89. Real Q2_K
  decode is 6x faster and now 0.78-0.91x of Q8_0 on a quiet cloud box (was 0.12-0.21x). On the PC it is 2.1x of Q8_0.
- `BML-12` **built, on by default** (2026-12-22): a GGUF whose copy would take more than the installed memory less one eighth
  less 2 GiB (82 GiB on a 96 GiB PC) stays in place, whatever its main type. Before, such a load failed or paged unless
  the user knew the two switches. See [the feature page](../features/native-lowbit-kernels.md#1-overview).
- `BML-10` **built, on by default** (2026-12-26): weights that have to be rewritten at load, or by `nexus-ollama compile`, are
  rewritten by all processor threads in pieces of 16,384 weights. The pieces of all files of a sharded model are in one queue, so
  several files are read at once. Same bytes as before. Loading, model in memory, cloud with 4 vCPU: Qwen2.5-Coder-1.5B `Q3_K_M`
  (all weights copied to Q8_0) 13.5 and 13.1 s before, 1.7 s now; DeepSeek-V2-Lite `Q4_K_M` in place (2.6 billion `Q5_0`
  weights copied) 24.9 and 18.4 s before, 2.6 and 2.7 s now. With one thread it is already three times as fast, because each
  piece stays in the processor's cache. Compiling the 1.5B model to `q8_0` takes 10.6 and 10.8 instead of 24.9 and 25.9 s, with 1.6
  instead of 2.2 GiB of memory. See [direct loading](../features/direct-model-loading.md). Open: the time on drive A: (`BML-PC-5`, step 4).
- `BML-15` **built, on by default on Linux** (2026-12-26): every decision about memory now uses the smallest limit of the control
  groups around the process. In a group with 1.5 GiB the kernel ended Qwen2.5-Coder-1.5B `Q3_K_M` after 2 s before; now it runs
  from its file at 9.3 and 9.6 tokens per second. See [memory limits](../features/memory-limits.md).
- `BML-2` (planar repack) **not started**, and now lower on the list. An estimate from the PC's decode speed and the bytes
  each token reads: the Q8_0 copy moves about 22 GB/s through memory, `Q2_K` in place already 19 to 20 GB/s, so a faster
  kernel could win about 15 % there at most. `IQ3_XS` in place moves only 9 to 12 GB/s, so its decoder is still the limit: a
  repack or a faster decoder is worth trying for the `IQ3_*` kinds. Measured later the same month: the repack would not help `IQ3_S` (see the table above).
- `BML-11` **built** (2026-12-22), on by default where a client asks for it. Thinking cap: `nexus_max_think_tokens`, and
  `thinking.budget_tokens` on `/v1/messages`, close the model's thinking block at the cap, so it answers. Keep-alives:
  `/v1/chat/completions` already sent one every 15 s; `/v1/messages` and `/v1/responses` had the code but never sent
  one, which is fixed. Measured on Qwen3-0.6B with a prompt that took 119 s to read: a `/v1/messages` client got nothing
  in that time before the fix, and seven keep-alives after it. The Ollama-shaped streams have none, because their format
  has no room for it. See [mid-prompt extensions](../features/mid-prompt-extensions.md). The
  [9router gateway](../features/router9.md) hands the budget of Claude-style, Gemini and OpenAI-style clients on. Open: a
  check through a real Cloudflare tunnel.

- `BML-13` **built** (2026-12-26). DeepSeek-V2-Lite (`Q4_K_M` in place, 289 tokens, cloud, 4 vCPU) needed 53 s to its first
  token before, and needs 27 s now, 16 s with the exact panels and 11 s with whole numbers. Five parts:
  - **A fault, fixed.** Since 2026-12-06 (`LAT-5`) all expert work of a prompt block ran on one core
    ([what happened](../features/latency-fast-paths.md#6-limitations-and-known-risks)). `PRC-17` on the PC shows it as well: on
    2026-12-22 the experts of Gemma 4 26B-A4B took about 41 s in blocks and token by token alike, although a block needs
    only a seventh of the expert passes.
  - **Exact panel kernels, opt-in** (`NEXUS_PANEL_KERNELS=1`): the inputs are laid out for the cache. Same bits, about twice as
    fast for K-quants in place.
  - **Whole-number kernels, opt-in** (`NEXUS_CPU_KERNELS=int16`): inputs rounded to 16 bits, products off by about 0.003 %, two
    to four times as fast. Both kernel families: [CPU kernel modes](../features/cpu-kernel-modes.md).
  - **Passes over the weights, on by default.** A model larger than half the memory reads a prompt in blocks as soon as that
    halves the reading from the disk, with up to 512 tokens per pass; models with experts get the long passes in memory
    too. With 6 GB of memory for the 10.4 GB file, 289 tokens take 17 to 26 s (the speed of the machine changes); one
    token at a time they would take almost 4 minutes (estimated from 69 tokens). Rule, numbers and the way back:
    [how prompts are read](../features/prompt-blocks.md).
  - **Reading ahead on Linux, on by default for models larger than half the memory.** Writing with 6 GB goes from 1.23
    to 1.29 up to 1.39 to 1.55 tokens per second. In memory a reader that never rests made writing 8 % slower, so the reader now
    [rests](../features/prompt-blocks.md#24-reading-ahead) while it finds nothing to fetch, and then costs nothing that
    could be measured.
- `BML-14` **built, on by default** (2026-12-26): the attention step of DeepSeek and Kimi models serves all tokens of a block
  at once and leaves the key and value weights packed, with the same bits. First token after 949 tokens 117 to 72 s,
  writing after them 4.0 to 4.9 tokens per second (`int16`: 54 to 35 s, 4.6 to 7.1). `NEXUS_MLA_BLOCK=0` is the way back. See
  [latency fast paths](../features/latency-fast-paths.md).

### PC checks for these rows

| Id | What | Steps | Pass bar |
|---|---|---|---|
| `BML-PC-1` | In-place low-bit decode on the 5900X | Qwen2.5-Coder-1.5B `IQ3_XS` and `Q2_K`, 128 greedy tokens, two rounds, default vs `NEXUS_LOWBIT_NATIVE=1 NEXUS_KQUANT_NATIVE=1`; record decode tok/s, peak memory, time to first token | Native decode at least 1.0x of default on both files (then propose default-on); memory about a third. **Passed 2026-12-22**, see [the result](#bml-pc-1-result) |
| `BML-PC-2` | Batched short verify | A MoE larger than half the RAM with speculative decoding, `NEXUS_BATCHED_VERIFY=1` vs off; tok/s and `expert_passes` (`NEXUS_LAYER_PROFILE=1`) | Same tokens; tok/s not below off. Blocked until such a model is on the PC |
| `BML-PC-3` | Compressed latent KV on an MLA model: does `NEXUS_KV_DTYPE=f16` or `int8c` lose facts or code quality against `f32`? | DeepSeek-Coder-V2-Lite-Instruct `Q4_K_M`, three settings, needle check (9 cases each) and LiveCodeBench v6 smoke set. Exact commands: [BML-PC-3 steps](#bml-pc-3-steps) | Needle: `f16` and `int8c` find every needle that `f32` finds. LCB: no more than one problem below `f32`, and not below it on a rerun. KV bytes about 50 % (`f16`) and about 27 % (`int8c`) of `f32` |
| `BML-PC-4` | Which other low-bit formats are faster in place on the PC? (In the cloud `IQ4_XS` and `Q3_K_M` are, `IQ2_M` is not: [numbers](#bml-pc-4-files)) | Files `Q3_K_M`, `IQ4_XS`, `IQ2_M` and again `IQ3_XS` and `Q2_K` of the model of `BML-PC-1` ([list](#bml-pc-4-files)); the copy (`NEXUS_LOWBIT_NATIVE=0`) against in place (both switches at `1`); a short prompt and one of about 1,000 tokens; 128 greedy tokens; two rounds. Record load time, first token, decode tok/s, peak memory and the hash of each output. Then once, for `BML-12`: any `Q4_K_M` file with `NEXUS_DIRECT_MAX_RAM_MB=1024` and no switch | A format becomes a default when, in both rounds, decode is at least 1.10x of the copy, an answer of 256 tokens to the long prompt is complete no later than from the copy, and peak memory is below half. `BML-12`: the log says that every tensor that can run as it is stored stays in the file, and the model answers |
| `BML-PC-5` | `BML-13` and `BML-14` on the 5900X: kernels, prompt blocks, the attention step, and reading ahead on Windows | The kernel lab, DeepSeek-Coder-V2-Lite and Gemma 4 26B-A4B in memory, and a cold start of the first one. Exact commands: [BML-PC-5 steps](#bml-pc-5-steps) | The same token hash wherever this page says same bits. The panels or `int16` become a default when, in both rounds and on both models, the first token comes at least 1.10x as fast and writing is not slower (0.97x or better); `int16` also needs a LiveCodeBench score no more than one problem below the default. The reader starts by itself on Windows for models larger than half the memory when, in both rounds, it makes the first token after a cold start come sooner. It cannot rest there yet (that needs a count of the thread's waits for the disk, which only the Linux version has), so it must also cost less than 3 % when the model is in memory |

### BML-PC-1 result

Reported by the PC test pass on 2026-12-22 (Ryzen 5900X, Windows 11, engine `089cf17a`, quiet, two rounds), run
[`162617Z`](../../HistoryTest/runs/2026-12-22_162617Z_runtime-lowbit-pc_089cf17/RUN.md). Every output
is byte for byte the output of the first run at `9cc0d4cb8`.

| | Decode, copy | Decode, in place | Peak memory, copy / in place |
|---|---|---|---|
| `Q2_K` | 13.5 / 13.8 tok/s | 29.4 / 28.3 tok/s (2.18x / 2.05x) | 2,355 / 728 MiB |
| `IQ3_XS` | 11.0 / 12.9 tok/s | 12.7 / 16.7 tok/s (1.15x / 1.29x) | 2,407 / 781 MiB |

Both files pass the bar. What follows from it:

- **`Q2_K` files run in place by default** on a CPU with AVX2. `NEXUS_LOWBIT_NATIVE=0` goes back to the copy.
- **`IQ3_XS` files are still copied.** Their gain is small and varies between rounds. The bar said nothing about long prompts, so
  those were measured in the cloud afterwards: `Q2_K` in place reads 1,236 tokens as fast as the copy, `IQ3_XS` 1.2x to 1.5x
  slower. On the PC in place saves about 12 to 18 ms per written token for `IQ3_XS`, so several seconds of extra reading
  need an answer of hundreds of tokens to pay off.
- **The first token** comes 35 to 92 ms later for `Q2_K` and 126 to 249 ms later for `IQ3_XS` after a short prompt.

All numbers and the reason for the later first token: [the feature page](../features/native-lowbit-kernels.md#6-measured-results).

### BML-PC-4 files

All from `bartowski/Qwen2.5-Coder-1.5B-Instruct-GGUF` (Apache-2.0), revision `1af47f78b1f9b0c242fabe43f7a365d5a67f3207`. Sizes and
SHA-256 are from the Hugging Face record, read on 2026-12-22. The first two files are already on the PC; the other three are
2.3 GB of downloads that need a go-ahead first.

| File (`Qwen2.5-Coder-1.5B-Instruct-…`) | Bytes | SHA-256 |
|---|---|---|
| `Q2_K.gguf` | 676,305,184 | `f2fb79a783a0ee3fc7175b750c94649cc942bf98e8fd35587812be8b191b5c23` |
| `IQ3_XS.gguf` | 731,699,488 | `5ebc644352f2832e3904b7d6d014fe659d89b98f19a95f83a33ee2a71bcff8b9` |
| `Q3_K_M.gguf` | 824,178,976 | `0136801c84c9bb39f2e028a069f6b02a0a284073363550cea1a2ae5f2900c4d3` |
| `IQ4_XS.gguf` | 895,732,000 | `aef1c721b1624ccce701144d6908f01ac24cd17e33dc70a47ab37a3417458750` |
| `IQ2_M.gguf` | 601,055,008 | `2b00b44724cb877ee442a190bec473eb7c50c5837ecf19fdd9fc3f0f48d94c39` |

The long prompt must be a new text in every run, because the server keeps the prefix of earlier prompts.

What the cloud measured on 2026-12-22 with these files (4 vCPU, two rounds, a prompt of 1,236 tokens; copy / in place, all
numbers in [the feature page](../features/native-lowbit-kernels.md#three-more-formats)):

| File | Decode against the copy | Reading time against the copy | Peak memory | On this evidence |
|---|---|---|---|---|
| `IQ4_XS` | 1.35x / 1.27x | 1.00x / 1.02x | 40 % | passes the bar in the cloud; first candidate |
| `Q3_K_M` | 1.54x / 1.41x | 1.16x / 1.26x | 38 % | passes the bar in the cloud; ahead after 120 to 230 written tokens |
| `IQ2_M` | 0.96x / 0.94x | 1.31x / 1.29x | 32 % | does not pass; memory only |

### BML-PC-3 steps

CPU only: no step uses the GPU. Everything stays on the A: drive. The commands are PowerShell, one window, from top to
bottom. `needle_check.py` is described in [its command page](../commands/needle-check.md), the LiveCodeBench harness in
[nexus-lcb](../commands/nexus-lcb.md), the settings in [KV store](../features/kv-store.md).

**Fixed choices**

| What | Value |
|---|---|
| Model | `bartowski/DeepSeek-Coder-V2-Lite-Instruct-GGUF`, file `DeepSeek-Coder-V2-Lite-Instruct-Q4_K_M.gguf`, 10,364,416,768 bytes, SHA-256 `603bd3f8a0281d16571da7c08bd661ee17ff0d1be6fcbd1b42242da257ef0bb8` (file and Hugging Face record compared 2026-12-22) |
| Licence | DeepSeek Model License (the model card says `other`, `deepseek-license`): use-based restrictions. Used here for testing only, never bundled |
| Settings under test | `NEXUS_KV_DTYPE` = `f32` (the default, baseline), `f16`, `int8c` |
| Same for all three | `NEXUS_KQUANT_NATIVE=1` (Q4_K_M stays in place, so the load is quick and small), nothing else set |
| Needle check | contexts 2,000, 8,000 and 16,000 tokens; depths 10, 50 and 90 %; greedy; 32 tokens: 9 cases per setting |
| LiveCodeBench | release v6 (`test6.jsonl`, SHA-256 `bb4c364f71921c4495a6ad15abe1a927350b720009f4933e2e71f8af0f6fd1f5`), 20 easy problems, seed 1, greedy, 768 tokens, one sample each |

**1. Prepare.** Use the worktree of the commit under test. If the model is not on the PC yet, it is a 10.4 GB download
that needs a go-ahead first; LM Studio may already hold the same file.

```powershell
$R = "A:\nexus-tests\bml\nexus-engine"      # worktree of the commit under test, with nexus-database beside it
$W = "A:\nexus-tests\bml\pc3"               # results of this check
$M = "DeepSeek-Coder-V2-Lite-Instruct-Q4_K_M"
New-Item -ItemType Directory -Force "$W\models" | Out-Null
# Put $M.gguf into $W\models (copy or hard link), then compare the hash with the table above.
(Get-FileHash "$W\models\$M.gguf" -Algorithm SHA256).Hash.ToLower()

Set-Location $R
$env:RUST_MIN_STACK = "67108864"             # release builds on Windows need a larger compiler stack
cargo build --release -p nexus-runtime --bin nexus-runtime --example bsl16_kv_fidelity
python -I scripts\lcb\nexus_lcb.py fetch  --file test6.jsonl --out-dir $W
python -I scripts\lcb\nexus_lcb.py select --release "$W\test6.jsonl" --difficulty easy --count 20 --seed 1 --out "$W\smoke.jsonl"
```

**2. Run the three settings, one after the other.** Nothing else heavy may run on the PC meanwhile.

```powershell
$env:NEXUS_KQUANT_NATIVE = "1"
foreach ($kv in "f32", "f16", "int8c") {
  $env:NEXUS_KV_DTYPE = $kv
  $srv = Start-Process -PassThru -NoNewWindow "$R\target\release\nexus-runtime.exe" `
    -ArgumentList "serve", "--models-dir", "$W\models", "--host", "127.0.0.1", "--port", "11500" `
    -RedirectStandardOutput "$W\serve_$kv.out.log" -RedirectStandardError "$W\serve_$kv.err.log"
  for ($i = 0; $i -lt 120; $i++) {
    try { Invoke-RestMethod http://127.0.0.1:11500/api/tags | Out-Null; break } catch { Start-Sleep 1 }
  }
  python -I scripts\real\needle_check.py run --endpoint http://127.0.0.1:11500 --model $M --label $kv `
    --out "$W\needle_$kv.json"
  python -I scripts\lcb\nexus_lcb.py gen --problems "$W\smoke.jsonl" --out "$W\lcb_$kv.samples.jsonl" `
    --endpoint http://127.0.0.1:11500 --model $M --temperature 0 --max-tokens 768
  $srv.Refresh(); "$kv peak MiB: $([math]::Round($srv.PeakWorkingSet64 / 1MB))" | Add-Content "$W\peak.txt"
  Stop-Process -Id $srv.Id; $srv.WaitForExit()
}
Remove-Item Env:NEXUS_KV_DTYPE
```

**3. Verdict of the needle check.** Exit code 0 and `PASS` is the pass bar; the last column shows the KV size.

```powershell
python -I scripts\real\needle_check.py compare --base "$W\needle_f32.json" --cand "$W\needle_f16.json" "$W\needle_int8c.json"
```

**4. Decode speed and closeness at 8,192 tokens of context** (all formats in one run; the text is the needle document,
34,415 bytes, SHA-256 `7fcde05e3d4d06024e9657ce65e4f2d3636a921fc54b7b289cb4880979e1a312`; the first command prints both,
and they must match):

```powershell
python -I scripts\real\needle_check.py prompt --lines 400 --depth 50 --out "$W\text.txt"
& "$R\target\release\examples\bsl16_kv_fidelity.exe" "$W\models\$M.gguf" "$W\text.txt" 8192 128 | Tee-Object "$W\fidelity.txt"
```

The text is long enough: the tool first checks that it holds the prefix plus the steps, and it accepted this text for
8,192 + 2,048 tokens of this model.

**5. Grade the LiveCodeBench answers in the cloud, not on the PC.** The answers are model-written programs, and the
sandbox of the grader (`unshare`) does not exist on Windows. Add the three `lcb_*.samples.jsonl` files to the run
record. The thread that owns this row grades them in the cloud sandbox, in the folder that holds them and `smoke.jsonl`
(made again with the two commands of step 1: same release file, same seed, same problems):

```bash
for kv in f32 f16 int8c; do
  python3 -I scripts/lcb/nexus_lcb.py eval --problems smoke.jsonl --samples "lcb_$kv.samples.jsonl" --out "lcb_$kv.results.jsonl"
  python3 -I scripts/lcb/nexus_lcb.py score --results "lcb_$kv.results.jsonl" --out "lcb_$kv.score.json"
done
python3 -I scripts/lcb/nexus_lcb.py compare --a lcb_f32.results.jsonl --b lcb_f16.results.jsonl
python3 -I scripts/lcb/nexus_lcb.py compare --a lcb_f32.results.jsonl --b lcb_int8c.results.jsonl
```

If `eval` prints the warning that it runs without network isolation, stop: that machine must not run model-written code.

**6. Record.** Files to archive: the three `needle_*.json`, the three `lcb_*.samples.jsonl`, `peak.txt`, `fidelity.txt`,
the server logs, and the output of step 3. Use
`python -I scripts\history_test.py add --area runtime-bml-pc --kind eval --machine pc`; the model file is recorded by
name, size and SHA-256 only.

**Time on the PC.** One setting reads about 78,000 prompt tokens. At the reading speed before `BML-13` that is about 3 to
4 hours for all three settings; with only the 50 % depth at 16,000 tokens (7 cases per setting) about 2.3 hours. From
`BML-13` and `BML-14` on it should take less than half of that, because both repair the reading of prompts for exactly
this kind of model.

**Tried once in the cloud** (2026-12-22, 4 vCPU, 15.7 GB, beside other builds, so its times say nothing). A short form of
every step ran for all three settings: one needle case (1,993 tokens, depth 50 %), one LiveCodeBench problem with 256
tokens, the grading, and step 4 with 512 + 16 tokens. This shows that the commands work. It is no result for the pass bar.

| | `f32` | `f16` | `int8c` |
|---|---|---|---|
| Needle at 1,993 tokens | found | found | found |
| KV of that case | 119.1 MiB | 59.8 MiB (50.2 %) | 32.5 MiB (27.3 %) |
| Next-token distribution against `f32`, mean KL | 0 | 0.000006 | 0.000396 |
| Same top token in 16 steps | 16 | 16 | 16 |
| LiveCodeBench problem 3704 | cut at 256 tokens | same text as `f32` | same text as `f32` |

The evidence is in [the trial's run folder](../../HistoryTest/runs/2026-12-22_153300Z_runtime-bml_c75a02b/RUN.md).

**Reading the result.** Both parts pass: `f16` and `int8c` stay opt-in but are marked as checked on long contexts, and
`int8c` can be proposed for MLA models that do not fit otherwise. A lost needle or two lost problems under `int8c` only:
`int8c` stays a memory-saving option with that loss written into [KV store](../features/kv-store.md), and `f16` is the
one to recommend. If `f32` itself misses a needle, that case says nothing about the other two.

### BML-PC-5 steps

CPU only: no step uses the GPU. Everything stays on the A: drive, and nothing is downloaded. The commands are PowerShell, one
window, from top to bottom. The tools are described on their own pages: [latency_lab and
panel_kernel_lab](../commands/latency-lab.md), [switch_fidelity](../commands/switch-fidelity.md), [nexus-lcb](../commands/nexus-lcb.md).
Nothing else heavy may run on the PC meanwhile.

**Fixed choices**

| What | Value |
|---|---|
| Model 1 | the file of `BML-PC-3` (`DeepSeek-Coder-V2-Lite-Instruct-Q4_K_M.gguf`, same SHA-256), with `NEXUS_KQUANT_NATIVE=1`: K-quant kernels, experts, latent attention |
| Model 2 | the 25 GB `.nexus` file that `PRC-17` kept: Gemma 4 26B-A4B, compiled to `q8_0` from bartowski's `Q4_K_M` file (revision `10f3b41b`, SHA-256 `a07f7222…`): Q8_0 kernels, experts |
| Prompts | the text that is built into `latency_lab`: about 950 tokens for model 1, about 650 for model 2, then 64 written tokens, greedy |
| Before | `PRC-17` (engine `3a67b478b`): model 2 needed 47.7 and 56.9 s to the first token after 646 tokens |

**1. Prepare.**

```powershell
$R  = "A:\nexus-tests\bml\nexus-engine"     # worktree of the commit under test, with nexus-database beside it
$W  = "A:\nexus-tests\bml\pc5"              # results of this check
$M1 = "A:\nexus-tests\bml\pc3\models\DeepSeek-Coder-V2-Lite-Instruct-Q4_K_M.gguf"
$M2 = "<the .nexus file of PRC-17>"
$B  = "$R\target\release\examples"
New-Item -ItemType Directory -Force $W | Out-Null
Set-Location $R
$env:RUST_MIN_STACK = "67108864"             # release builds on Windows need a larger compiler stack
cargo build --release -p nexus-runtime --bin nexus-runtime --example latency_lab --example switch_fidelity
cargo build --release -p nexus-ternary-kernels --example panel_kernel_lab
```

**2. The kernels alone** (a second each):

```powershell
foreach ($i in 1, 2) { & "$B\panel_kernel_lab.exe" | Tee-Object -Append "$W\kernels.txt" }
```

**3. Speed with the model in memory.** Two rounds with every setting. The first run of each model only brings it into memory and
does not count.

```powershell
function Lab($name, $model, $tokens, $switches) {
  foreach ($k in $switches.Keys) { Set-Item "Env:$k" $switches[$k] }
  $env:LAT_ONLY = "decode"; $env:LAT_TOKENS = "$tokens"
  $line = & "$B\latency_lab.exe" $model 1 2>> "$W\messages.txt"
  foreach ($k in $switches.Keys) { Remove-Item "Env:$k" }
  "$name $line" | Tee-Object -Append "$W\speed.txt"
}
$settings = [ordered]@{
  "default"  = @{}
  "panels"   = @{ NEXUS_PANEL_KERNELS = "1" }
  "int16"    = @{ NEXUS_CPU_KERNELS = "int16" }
  "passes64" = @{ NEXUS_PREFILL_SUBCHUNK = "64" }
  "reader"   = @{ NEXUS_ORDERED_READER = "1" }
}
$env:NEXUS_KQUANT_NATIVE = "1"
Lab "model1 warmup" $M1 900 @{}
foreach ($round in 1, 2) {
  foreach ($s in $settings.Keys) { Lab "model1 round$round $s" $M1 900 $settings[$s] }
  Lab "model1 round$round old-attention" $M1 900 @{ NEXUS_MLA_BLOCK = "0" }
}
Lab "model2 warmup" $M2 600 @{}
foreach ($round in 1, 2) {
  foreach ($s in $settings.Keys) { Lab "model2 round$round $s" $M2 600 $settings[$s] }
}
```

Compare `ttft_ms` (time to the first token) and `decode_short_tok_s` (tokens per second while writing). `ids_fnv1a` must be the
same for all settings of a model except `int16`, which may write other words.

**4. A cold start with and without reading ahead.** Model 1 only: loading a `.nexus` file reads all of it to check it, so it is
never cold. `LAT_COLD=1` makes Windows forget the file first, and the tool then checks that it did: `cold` must be `true` in the
first four lines. If it is `false`, another program has the file open; close it and run the step again. The runs with one
loading thread show what `BML-10` brings: compare `load_ms` of the last two lines.

```powershell
$env:LAT_COLD = "1"
foreach ($round in 1, 2) {
  Lab "cold round$round without" $M1 250 @{ NEXUS_ORDERED_READER = "0" }
  Lab "cold round$round reader"  $M1 250 @{ NEXUS_ORDERED_READER = "1" }
}
Remove-Item Env:LAT_COLD
Lab "warm one-loading-thread" $M1 250 @{ NEXUS_LOAD_THREADS = "1" }
Lab "warm" $M1 250 @{}
```

**5. How far are the answers from the default ones?** `same_bits` must be 512 for the panels.

```powershell
foreach ($m in $M1, $M2) {
  & "$B\switch_fidelity.exe" $m docs\research\tpu-big-model-lessons.md 512 save "$W\plain.bin" | Tee-Object -Append "$W\fidelity.txt"
  $env:NEXUS_PANEL_KERNELS = "1"
  & "$B\switch_fidelity.exe" $m docs\research\tpu-big-model-lessons.md 512 compare "$W\plain.bin" | Tee-Object -Append "$W\fidelity.txt"
  Remove-Item Env:NEXUS_PANEL_KERNELS
  $env:NEXUS_CPU_KERNELS = "int16"
  & "$B\switch_fidelity.exe" $m docs\research\tpu-big-model-lessons.md 512 compare "$W\plain.bin" | Tee-Object -Append "$W\fidelity.txt"
  Remove-Item Env:NEXUS_CPU_KERNELS
}
Remove-Item "$W\plain.bin"                   # 200 and 540 MB of scores
```

**6. LiveCodeBench for `int16`.** The problems are those of `BML-PC-3` (`smoke.jsonl` from its step 1). When `BML-PC-3` ran at the
same commit, its `f32` answers are the baseline; otherwise run the loop with `@("exact", "int16")`.

```powershell
foreach ($k in @("int16")) {
  $env:NEXUS_CPU_KERNELS = $k
  $srv = Start-Process -PassThru -NoNewWindow "$R\target\release\nexus-runtime.exe" `
    -ArgumentList "serve", "--models-dir", "A:\nexus-tests\bml\pc3\models", "--host", "127.0.0.1", "--port", "11500" `
    -RedirectStandardOutput "$W\serve_$k.out.log" -RedirectStandardError "$W\serve_$k.err.log"
  for ($i = 0; $i -lt 120; $i++) {
    try { Invoke-RestMethod http://127.0.0.1:11500/api/tags | Out-Null; break } catch { Start-Sleep 1 }
  }
  python -I scripts\lcb\nexus_lcb.py gen --problems "A:\nexus-tests\bml\pc3\smoke.jsonl" --out "$W\lcb_$k.samples.jsonl" `
    --endpoint http://127.0.0.1:11500 --model "DeepSeek-Coder-V2-Lite-Instruct-Q4_K_M" --temperature 0 --max-tokens 768
  Stop-Process -Id $srv.Id; $srv.WaitForExit()
}
Remove-Item Env:NEXUS_CPU_KERNELS, Env:NEXUS_KQUANT_NATIVE
```

The answers are graded in the cloud, as in step 5 of [BML-PC-3](#bml-pc-3-steps).

**7. Record.** Files to archive: `kernels.txt`, `speed.txt`, `fidelity.txt`, `messages.txt`, the `lcb_*.samples.jsonl` and the
server logs, with `python -I scripts\history_test.py add --area runtime-bml-pc --kind bench --machine pc`. The models are
recorded by name, size and SHA-256 only.

**Time on the PC:** about one hour, by estimate: a quarter for the build, 20 minutes for the speed runs, 10 for steps 4 and 5, and
15 for LiveCodeBench.
