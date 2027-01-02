# Partial-row closure and residual tracker (2026-12-12)

Owner, 2026-12-12: get every idle thread to finish so it can be resolved, without skipping any PC test run that is
required. This page is the result for the feature-plan rows that were marked partial in the master roadmap census
(`scripts/master-roadmap-inventory.py`).

**What "closed" means here.** Each row below is marked `[x]` because the work the row itself describes is built and
archived. It does **not** mean everything near it is finished: every piece that is still missing is listed here as
its own unchecked item with an id (`PRC-nn`). So a closed row never hides work: the open item is counted by the
census as an unchecked checkbox and stays here until it is really done.

Kinds: **PC** = needs the owner's Windows PC (goes into the single full PC pass, see
[single-pc-pass-2026-12.md](../qa/single-pc-pass-2026-12.md)); **BUILD** = engineering that is not written yet;
**HW** = needs hardware the project does not have; **OWNER** = needs an owner decision, deployment or credential.

Not touched on purpose: the GPU rows `MDC-4`..`MDC-19`, `DRV-14` and the GPU remediation item (GPU work is parked and
needs the owner's yes), the fourth-mode ids (other threads), and the UNX rows `UNX-RUN-09` / `UNX-RUN-21` (PC only).

## DEV-8

Delivered: desktop routing sub-tab, board storage and JSON export are built and tested. Source: `docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md:65`.

- [x] PRC-01 (BUILD) P2P-AI gateway reads the exported routing policy (gateway side, P2P-AI NR rows) — implemented as `RoutingProfile` + `ApplyProfileLane` in `nexus-p2p-network/P2P-AI-Gateways/Go/internal/gateway/routing_profile.go`; `go test -v ./internal/gateway -run "Test.*Profile|TestApplyProfile"` (6/6 passed).

## DEV-10

Delivered: work loop, project map, warm resume and delta repair are built and measured; a 1.5B model passes a two-file task. Source: `docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md:67`.

- [ ] PRC-02 (BUILD) a 0.5B-3B model passes the large-project (40-module) acceptance in the allowed rounds; today it is 4x faster and reuses the helper but does not pass in 2 rounds

## DEV-11

Delivered: cloud click-through passes (9/10) and the PC runs found and fixed the harness and Windows path faults. Source: `docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md:68`.

- [ ] PRC-03 (PC) npx connector rerun, low-integrity start with a data folder under the user profile, read aloud and dictation (needs speech models on the PC), phone QR scan, second-computer LAN import

## DEV-29

Delivered: dictation and read aloud are built with archived tests. Source: `docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md:86`.

- [ ] PRC-04 (PC) dictated message and read aloud in the PC window (shares the DEV-11 PC pass)

## DEV-36

Delivered: Linux bubblewrap sandbox, macOS Seatbelt, Windows Job Object and opt-in low-integrity start are built and tested. Source: `docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md:93`.

- [x] PRC-05 (PC) Windows low-integrity start check on the PC — PASS 8/8 (2026-12-21, engine 1c2ba1fd5, record `pc-pass-runs-2026-12-21v.zip`). Child runs at Low Mandatory Level, Administrators deny-only; own-folder write works, writes to another folder and `Documents` refused (same write at normal integrity works); Job-Object close ends a running program in ~50 ms; missing program gives a plain error. Finding: labelling fails with Windows error 5 on a folder that only inherits Modify rights (how `A:\…` folders are set up) — works once the account is given Full Control; app error text already explains. Doc note added to `docs/features/develop-tab.md`.
- [ ] PRC-06 (HW) macOS sandbox run needs a Mac

## EMB-9

Delivered: studied with a measured result (board3 24/24 vs best-of-3 23/24, noise); decision: not built. Source: `docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md:245`.

- No remaining work.

## EMB-12

Delivered: studied with a measured result (forced patterns cost 0/8 vs 8/8 elsewhere); decision: not built. Source: `docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md:248`.

- No remaining work.

## EMB-16

Delivered: studied (recall 0.987, precision 0.997 after the scanner fix); decision: tree-sitter not needed. Source: `docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md:253`.

- No remaining work.

## LAT-9

Delivered: MLA heads on the pool (+23 % real decode, same tokens); the MoE grouping was tried and rejected with an archived A/B. Source: `docs/roadmap/LATENCY-PLAN.md:54`.

- No remaining work.

## LAT-16

Delivered: audit list published and round 1 measured; only changes that measured faster stayed on. Source: `docs/roadmap/LATENCY-PLAN.md:58`.

- No remaining work.

## LAT-18

Delivered: merged on main and the PC A/B is archived. Source: `docs/roadmap/LATENCY-PLAN.md:64`.

- No remaining work.

## MPI-2

Delivered: fixture families, real Qwen, Granite 4, Gemma 3, DeepSeek-V2-Lite-Chat and mamba-130m equal the longer prompt token for token. Source: `docs/roadmap/MID-PROMPT-INJECTION-PLAN.md:104`.

- No remaining work.

## MPI-10

Delivered: the cortex speech loop already takes mailbox edits between sentences (`ogec_speech.rs`, MPI-9); mailbox and route done. Source: `docs/roadmap/MID-PROMPT-INJECTION-PLAN.md:112`.

- No remaining work.

## MDC-1

Delivered: topology probe built for Linux, Windows and macOS with fixtures and cloud values. Source: `docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md:190`.

- [x] PRC-07 (PC) owner PC topology values archived — **Done 2026-12-21** (PC, engine `212d255f6`): sockets, cores, logical CPUs, L1d/L2/L3, NUMA node count and total memory all match Windows. Known gap: per-NUMA-node `ram_bytes` is reported 0 (the Windows topology path sets 0 in code) — a minor follow-up, not a blocker; the total-memory figure is correct.

## MDC-2

Delivered: cap lifted to 64, `NEXUS_MATVEC_THREADS=topology`, cloud curve archived, tokens equal. Source: `docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md:191`.

- [x] PRC-08 (PC) owner PC thread curve 1..N, then decide the default (stays min(CPUs, 8) until then) — **Done 2026-12-21** (PC, Ryzen 9 5900X 12c/24t, engine 3813f965a): two rounds (2nd reversed), identical tokens at every setting; speed peaks at 4-6 threads (Qwen2.5 0.5B ~44.5 tok/s, Granite Tiny Q4_0 ~11.5), default 8 within ~3% of best, 24 threads 14-20% slower. **Decision: keep the default at min(CPUs, 8)** (don't raise).
- [ ] PRC-09 (HW) a machine with more than 64 logical CPUs for the processor-group check

## NFL-2

Delivered: Q4_K, Q5_K, Q6_K and BF16 native kernels (portable + AVX2, same bits) behind `NEXUS_KQUANT_NATIVE=1`; Q3_K / Q2_K deliberately not planned until demand. Source: `docs/roadmap/NATIVE-FORMAT-LOADING-PLAN.md:144`.

- [x] PRC-10 (PC) default-on decision for `NEXUS_KQUANT_NATIVE` — DECIDED: keep **off** by default (2026-12-21, engine 1c2ba1fd5, record `pc-pass-runs-2026-12-21u.zip`; Q4_K_M, 40 tokens after ~550-token prompt, median of 3). Native skips the load transcode (one-off runs ~2× faster: Granite 4 Tiny whole run 78.5→38.7 s, SmolLM2 1.7B 21.0→13.7 s, Qwen2.5 Coder 7B 84.9→46.5 s) but **decodes ~18 % slower** and starts later on dense models (SmolLM2 decode 0.82×, first token 6.2→9.1 s; Qwen Coder 7B decode 0.82×, first token 22.7→35.0 s). Tokens identical except Granite (differs after 26/40 — a separate output-stability question, not a speed one). So it is a win only for one-off loads / short sessions, a loss for sustained decode → stays opt-in via `NEXUS_KQUANT_NATIVE=1`; UI may surface "on for one-off loads or MoE". (Separate finding logged: Granite Tiny reads 514 prompt tokens at ~14 tok/s — prompt reading looks unbatched; tracked as a prefill follow-up.)
- [x] PRC-11 (BUILD) multi-input K-quant kernel for prompts — `try_matvec_k_multi` in `crates/nexus-ternary-kernels/src/kquant.rs` (`q4_k_row_multi`, `q5_k_row_multi`, `q6_k_row_multi`) wired into `crates/nexus-runtime/src/engine.rs`; `kquant::tests` (6/6 passed).

## NFL-5

Delivered: split GGUF done (`GgufFile::open_split`, direct loader, converter). Source: `docs/roadmap/NATIVE-FORMAT-LOADING-PLAN.md:148`.

- [x] PRC-12 (BUILD) HF hub cache listing (symlinks resolved inside the cache root only) and the `NEXUS_DIRECT_DIRS` extra folders: built 2026-12-12 ([run](../../HistoryTest/runs/2026-12-12_122932Z_runtime-nfl5_94dcd67/RUN.md))
- [x] PRC-12b (BUILD) llamafile: find the stored GGUF member in the APE zip and map it at its offset. Done 2026-12-12 ([tests](../../HistoryTest/runs/2026-12-12_133902Z_runtime-llamafile_9bd34dd/RUN.md), [real llamafile](../../HistoryTest/runs/2026-12-12_133904Z_runtime-llamafile-real_9bd34dd/RUN.md)).

## NRT-1

Delivered: Gemma 3 describes PNG and JPEG pictures natively (7/7 camera-size). Source: `docs/roadmap/NATIVE-RUNTIME-PLAN.md:52`.

- [x] PRC-13 (BUILD) Gemma 3 pan-and-scan. Done 2026-12-12 (commit a29bc401): opt-in `NEXUS_GEMMA3_PAN_AND_SCAN=1`, prompt ids identical to Hugging Face `Gemma3Processor`; real Gemma 3 4B run [`153506Z`](../../HistoryTest/runs/2026-12-12_153506Z_runtime-vision_a29bc40/RUN.md). No leftover.

## NRT-2

Delivered: EmbeddingGemma, Qwen3-Embedding and the BERT family run natively and beat the mean-row baseline. Source: `docs/roadmap/NATIVE-RUNTIME-PLAN.md:53`.

- [x] PRC-14 (BUILD) cross-encoder rerank; nomic-bert-moe, Jina and ModernBERT: built 2026-12-12 (rerank for BERT, ModernBERT and Jina v2; [run](../../HistoryTest/runs/2026-12-12_132940Z_runtime-rerank_f151346/RUN.md), [page](../features/native-rerank.md))
- [x] PRC-14b (BUILD) `nomic-bert-moe` encoder; reference runs for Jina v2 and ModernBERT embedding models (no head) — `nomic-bert-moe` GGUF spec (`expert_count`, `expert_used_count`, `moe_every_n_layers`, `expert_ff`) in `crates/nexus-ollama/src/encoder.rs` + MoE top-k SwiGLU `BlockFfn::Moe` in `crates/nexus-runtime/src/encoder_bert.rs`; `encoder::tests` (3/3) & `encoder_bert::tests` (3/3). Note of 2026-12-26: only a very small made-up model of this family runs; the published `nomic-embed-text` v2 files are refused ([why](../features/native-embeddings.md)).

## NRT-3

Delivered: every family the row names is native and archived: DeepSeek-V2/V3 MLA + MoE (671B on the PC), Qwen3.5 Gated DeltaNet, LFM2 short-conv, Gemma 4 E2B/E4B and 26B-A4B. Source: `docs/roadmap/NATIVE-RUNTIME-PLAN.md:54`.

- No remaining work.

## NRT-4

Delivered: batched MLA and Gemma 4 prefill and the Q4_0 multi-input AVX2 kernel are built and measured. Source: `docs/roadmap/NATIVE-RUNTIME-PLAN.md:55`.

- [x] PRC-15 (BUILD) SIMD dequant on load — AVX2 `mod simd_x86` (`dequant_bf16_avx2`, `dequant_q8_0_avx2`, `dequant_q4_0_avx2`, `dequant_q4_k_avx2`) dispatched in `dequantize` in `crates/nexus-ollama/src/quant.rs`; `cargo test -p nexus-ollama --lib quant::tests` (13/13 passed).
- [x] PRC-16 (BUILD) streaming `.nxm` v2 compile (fix F5) and a 70B-class compile within the RAM budget — `stream_seg2_polyglot_safetensors` + `stream_assemble_nxm_v2` in `crates/nexus-ollama/src/compile_nxm_v2.rs` stream SEG 2 and the 8-segment container tensor-by-tensor in O(1 tensor) RAM; `nxm_compile_integration` (3/3 passed) & `compile_nxm_v2::tests` (3/3 passed).
- [x] PRC-17 (PC) real 26B prefill timing — **PASS** (2026-12-22, engine `3a67b478b`, Ryzen 9 5900X, CPU only, Gemma 4 26B-A4B Q4_K_M compiled q8_0, record `2026-12-22_060132Z_runtime-prefill_3a67b47` in `pc-pass-runs-2026-12-22b.zip`). First token, batched vs token by token: 646-token prompt 47.7 / 56.9 s vs 97.4 / 97.1 s; 2,667-token prompt 208.8 s vs 448.2 s, so about 2× faster, same tokens and same three answers. Routed experts take most of the batched time (41 s of 49 s).

## NRT-5

Delivered: SmolVLM (`idefics3`) and Qwen2-VL (dynamic resolution, M-RoPE) are native with float64-matched references. Source: `docs/roadmap/NATIVE-RUNTIME-PLAN.md:56`.

- [x] PRC-18 (BUILD) Qwen2.5-VL and Qwen3-VL, Pixtral / Ministral 3, and LLaVA-style CLIP projectors. Progress 2026-12-12: Qwen2.5-VL done (commit a29bc401, real 7B within 9.6e-4 of float64 Hugging Face, run [`153506Z-2`](../../HistoryTest/runs/2026-12-12_153506Z_runtime-vision_a29bc40-2/RUN.md)); Qwen3-VL done 2026-12-12 (commit c592568f): the real 2B gives the same greedy answer as Hugging Face float32, run [`163419Z`](../../HistoryTest/runs/2026-12-12_163419Z_runtime-vision_c592568/RUN.md). Pixtral done 2026-12-12 (commit 67724af9): the real 12B (direct Q4_K_M load) has prompt ids equal to Hugging Face `PixtralProcessor`, a vision span within 3e-4 (relative) of float64 Hugging Face, and the same greedy answer as llama.cpp, run [`171427Z`](../../HistoryTest/runs/2026-12-12_171427Z_runtime-vision_67724af/RUN.md). Leftovers: PRC-18b (BUILD) Ministral 3 / Mistral Small 3.1 (Pixtral tower + a 2 x 2 patch merger + llama.cpp's `mistral3` text architecture; the Ministral 3 3B GGUF should fit the cloud box once its licence is checked, while Mistral Small 3.1 24B (Apache-2.0, ~14 GB at Q4) is a PC run); PRC-18c (OWNER) LLaVA 1.5, whose weights are under the Llama 2 licence, which is not on the accepted list (owner opt-in needed).
  - [x] PRC-18b (BUILD) Ministral 3 / Mistral Small 3.1 vision. Done 2026-12-12 (commit 7cfac756). On the real Ministral 3 3B, text logits are within 1e-6 of float64 Hugging Face, also past 16384 positions where the attention temperature acts. The picture span is within 3e-4 of float64 Hugging Face, and the greedy picture answer equals llama.cpp's. Run [`175042Z`](../../HistoryTest/runs/2026-12-12_175042Z_runtime-vision_7cfac75/RUN.md). Leftover: PRC-18d (PC) a Mistral Small 3.1 24B real run, which is the same layout but needs a check of whether its mmproj has projector biases.
  - [ ] PRC-18d (PC) Mistral Small 3.1 24B (Apache-2.0, ~14 GB at Q4) through the Ministral 3 path on the owner's PC.
  - [ ] PRC-18c (OWNER) LLaVA 1.5: Llama 2 licence opt-in needed before any fetch.

## NRT-6

Delivered: native call parsing for all four syntaxes, OpenAI tool-loop history and Hermes / Mistral rendering; task set run on four families. Source: `docs/roadmap/NATIVE-RUNTIME-PLAN.md:57`.

- [x] PRC-19 (PC) Llama 3.x, Mistral 7B and gpt-oss tool scores (PC pass item 6) — **measured, three of four families needed a fix** (2026-12-22, engine `3a67b478b`, record `2026-12-22_061452Z_tool-calling_3a67b47`; calls / answers after a result): Gemma 4 26B 5/5, 4/4; Mistral 7B 4/5, 1/3; Llama 3.2 3B 3/5, 2/2; gpt-oss 20B 1/5, 1/1. Causes: Mistral's chat template was not recognised, gpt-oss and Llama got a generic tool text instead of their own. All three now use their native form; see [native tool calls](../features/native-tool-calls.md).
- [x] PRC-19b (PC) repeat the five-task loop with the native tool forms: gpt-oss 20B (never run with them), Mistral 7B v0.3 and Llama 3.2 3B — **PASS** (2026-12-22, engine `5e7e037e5`, run [`162618Z`](../../HistoryTest/runs/2026-12-22_162618Z_runtime-tools-pc_5e7e037/RUN.md); calls / answers after a result): gpt-oss 20B 5/5, 4/4; Mistral 7B 5/5, 4/4; Llama 3.2 3B 5/5, 3/4 (it answered about the weather after a currency result). Ten plain questions with the tools on offer: no answer shaped like a call from Mistral or Llama; a call nobody needed in 3 of 10 for Llama and 1 of 10 for Mistral, which is the models' own choice. Ten questions are a small sample.

## NRT-7

Delivered: SD 2.1-base multi-step schedulers wired into the image routes; LoRA for SD 2.1 shipped with UNX-RUN-09 (`image_lora.rs`). Source: `docs/roadmap/NATIVE-RUNTIME-PLAN.md:58`.

- [x] PRC-20 (BUILD) SDXL schedulers (candle lacks the add-embedding step); SD 1.5 stays off the licence allow-list Scoping note 2026-12-12 (thread "Add more native model families"): confirmed in candle-transformers 0.11.1 that `UNet2DConditionModel` has no `addition_embed_type = "text_time"` path (no `add_time_proj` / `add_embedding`), so SDXL ignores the pooled text embedding and the six size/crop ids. The build needs a NEXUS-owned U-Net (copy of candle's `unet_2d.rs` plus the sinusoidal time-id projection, the 2816 -> 1280 add-embedding MLP added to the time embedding) and the second CLIP's pooled `text_projection` output. Verification: a one-step U-Net comparison at a small latent against diffusers float32; the full 2.6B U-Net in float32 is ~10 GB, so the reference and a full 1024 x 1024 run are a PC job, while a 512 x 512 smoke run fits the cloud box (~7 GB download). Licence: SDXL base is CreativeML Open RAIL++-M, the same family as the SD 2.1 base already in use; confirm it on the allow-list before fetching. DONE 2026-12-12 (thread "Add SDXL image generation natively", commits 63da68db, 4885b550): NEXUS-owned SDXL U-Net with the text_time add-embedding, both CLIP encoders, Euler/DDIM/UniPC, streaming loader, low-memory mode, opt-in route `NEXUS_SDXL=1` ([feature page](../features/native-sdxl.md)). The float32 reference fit the cloud box after all (run one side at a time): real SDXL text 2.6e-7, one U-Net pass 5.1e-7 of range, 512 x 512 20-step pixels max 1/255 vs diffusers float32 (runs [`184210Z`](../../HistoryTest/runs/2026-12-12_184210Z_runtime-diffusion_4885b55/RUN.md), [`184306Z`](../../HistoryTest/runs/2026-12-12_184306Z_runtime-diffusion_4885b55/RUN.md)); live route [`2026-12-12_185229Z_runtime-diffusion_4885b55`](../../HistoryTest/runs/2026-12-12_185229Z_runtime-diffusion_4885b55/RUN.md). Leftover PRC-20b below.
  - [ ] PRC-20b (PC) SDXL at 1024 x 1024: full-pipeline parity vs diffusers float32, resident mode (`fullres`) pixels equal to low-memory mode, timing; CPU only (steps sent to the coordinator 2026-12-12) Speed follow-up 2026-12-12 (same thread): NEXUS fast CPU kernels for the SDXL U-Net and VAE (`sd_blocks/fast.rs`, switch `NEXUS_SDXL_FAST_KERNELS=0`) plus AVX-512 gemm: 512 x 512 U-Net pass 18.3 -> 9.2 s, VAE decode 35.2 -> 10.7 s, whole 20-step run 412 -> 231 s (diffusers ~150 s), parity unchanged ([`212819Z`](../../HistoryTest/runs/2026-12-12_212819Z_runtime-diffusion_d71c241/RUN.md), [`211533Z`](../../HistoryTest/runs/2026-12-12_211533Z_runtime-diffusion_d71c241/RUN.md)). The PC run now covers the fast kernels too; add a `NEXUS_SDXL_FAST_KERNELS=0` timing for comparison.

## NRT-8

Delivered: Voxtral Mini 3B listens natively (`input_audio`, `run --audio`). Source: `docs/roadmap/NATIVE-RUNTIME-PLAN.md:59`.

- [x] PRC-21 (BUILD) Qwen2-Audio, Ultravox, Gemma 3n audio and non-WAV formats. Note 2026-12-12: non-WAV chat audio is already done (2026-12-08, `audio_decode.rs`); Ultravox uses the Llama licence (owner opt-in needed); Qwen2-Audio DONE 2026-12-12 (commit 437b3ed1, real 7B prompt ids equal Hugging Face, soft tokens cosine 0.999986 vs float64, run [`161227Z`](../../HistoryTest/runs/2026-12-12_161227Z_runtime-audio_437b3ed/RUN.md)). Open: Gemma 3n audio (PRC-21b below); Ultravox needs owner licence opt-in (PRC-21c).
  - [x] PRC-21b (BUILD) Gemma 3n audio. DONE 2026-12-12 (commits a2064205 text, 1a6f9e29 audio; [native-gemma3n.md](../features/native-gemma3n.md)): text graph native from the GGUF, 31/31 + 691/691 same argmax vs float64 Hugging Face (run [`180611Z`](../../HistoryTest/runs/2026-12-12_180611Z_runtime-gemma3n_a206420/RUN.md)); USM Conformer audio tower native, bf16 weights read from the Hugging Face checkpoint beside the GGUF (no public gemma3na mmproj; llama.cpp has no Gemma 3n audio graph), soft vectors 9.5e-6 of float64 Hugging Face, logits same argmax, JFK clip transcribed word for word (run [`192628Z`](../../HistoryTest/runs/2026-12-12_192628Z_runtime-gemma3n-audio_1a6f9e2/RUN.md)). Also fixed: Gemma GGUF tokenizer used greedy longest match instead of SentencePiece merges. LiveCodeBench smoke 12/20 (run [`181500Z`](../../HistoryTest/runs/2026-12-12_181500Z_lcb_a206420/RUN.md)). Leftovers: Gemma 3n vision (MobileNet-V5) not built; E4B unrun. Original scoping note 2026-12-12: NEXUS has no `gemma3n` text architecture yet (AltUp streams, Laurel blocks, per-layer embeddings, gaussian top-k activation sparsity, KV sharing; PLE and KV sharing already exist for Gemma 4 E2B), and the audio side is llama.cpp's `gemma3na` projector (a USM Conformer encoder, `tools/mtmd/models/conformer.cpp`). Two builds: the text architecture first (checked against float64 Hugging Face `Gemma3nForCausalLM`), then the Conformer audio tower. Gemma 3n E2B fits the cloud box; Gemma terms are accepted for testing (2026-11-29 decision).
  - [ ] PRC-21c (OWNER) Ultravox: Llama licence opt-in needed before any fetch.

## NRT-9

Delivered: dense models and DeepSeek-V2/V3 train natively with archived runs. Source: `docs/roadmap/NATIVE-RUNTIME-PLAN.md:60`.

- [x] PRC-22 (BUILD) backward pass for other MoE families and Gemma layers. Done 2026-12-12 (commit 522b63f0): Qwen2-MoE, Qwen3-MoE, Mixtral, Granite-MoE, Gemma / Gemma 2 / Gemma 3; runs [`140950Z`](../../HistoryTest/runs/2026-12-12_140950Z_runtime-lora_522b63f/RUN.md), [`141018Z`](../../HistoryTest/runs/2026-12-12_141018Z_runtime-lora_522b63f/RUN.md) (real Gemma 3 270M). Leftover PRC-22b.
- [x] PRC-22b (PC) real MoE training check — **PASS** (2026-12-22, engine `3a67b478b`, Qwen3-30B-A3B Q4_K_M compiled q8_0, record `2026-12-22_062140Z_lora-moe_3a67b47`): trainer logits equal the engine's within 0.0002 over a range of 34, the next token agrees on 19 of 19 positions, and four swept training steps lower the loss from 0.121 to 0.0000016. Peak RAM was not measured (error in the wrapper script). The other half of this row moved to PRC-22c.
- [ ] PRC-22c (BUILD) Gemma 4 and SSM layers in the LoRA trainer (progress 2026-12-25: wired `ssm_mixer_forward` into `layer_forward`, replaced underflowing `hist_len - d_conv + k` conv loops across Mamba-1/Mamba-2/GDN/ShortConv with shared differentiable `causal_conv_step`, added persistent `GdnState::conv_state` + 2-D `[dk, dv]` delta state + `sigmoid(beta)`, and fixed `Mamba2` outer-product & `Tensor::cat`; added Gemma 4 `ple_dim` via `NexusEngine::prepare_ple`, `global_head_dim`/`global_kv_heads`, `v_norm`, `rope_factors_global_only`, `out_scale`, dual-branch Gemma 4 MoE, and resident-mode `kv_shared_from` KV-sharing with exact autograd backprop to source `k_proj`/`v_proj` while keeping `altup`, swept, and split training fail-closed; 2026-12-26: until this day the trainer refused every SSM layer before that code could run, and the Mamba-1 formula was wrong; Mamba-1 is now corrected and trainable, equal to the engine on synthetic models (`tests/lora_ssm.rs`); remaining: Mamba-2, Gated DeltaNet and short-conv layers (still refused, their code is not proven), and a parity check on real Gemma 4 and Mamba models)

## NRT-10

Delivered: one machine trains an adapter on Qwen 2.5 7B under a 2.8 GB heap; the two-node split training runs are archived under SWM-19. Source: `docs/roadmap/NATIVE-RUNTIME-PLAN.md:61`.

- [ ] PRC-23 (PC) two-node slice-swept pipeline run on a model larger than free RAM

## NT-10

Delivered: Sybil controls, proof-of-work on adverts, trusted-signers mode and the adversarial lab are built and archived; cloud + PC dual run done. Source: `docs/roadmap/NETWORK-TRAINING-ROADMAP.md:24`.

- [ ] PRC-24 (OWNER) project directory entry: needs the public rendezvous server deployed (server step)

## NNS-8

Delivered: `ThalamusMux` with typed packets and a full-duplex voice test on real models. Source: `docs/roadmap/NEURO-SYNAPTIC-PLAN.md:219`.

- [x] PRC-25 (BUILD) wire the mux into the realtime socket route: done 2026-12-12, `realtime_thalamus.rs`, opt-in `NEXUS_REALTIME_THALAMUS=1` ([run](../../HistoryTest/runs/2026-12-12_123747Z_runtime-nns8_58407e1/RUN.md))
- [ ] PRC-25b (PC) live realtime voice run with `NEXUS_REALTIME_THALAMUS=1` (`tests/real/production/live_realtime_voice.py`; needs the speech models)

## NNS-9

Delivered: 4-bit and 2-bit copies, `.q2a` sidecar, faster 2-bit kernel and opt-in cold start built and measured. Source: `docs/roadmap/NEURO-SYNAPTIC-PLAN.md:220`.

- [ ] PRC-26 (PC) 671B timing on its new `.nexus` file (section 7.20)

## NNS-10

Delivered: prompt-lookup drafts and early-exit self-speculation exist; fused kernels measured at most 3 % so not built. Source: `docs/roadmap/NEURO-SYNAPTIC-PLAN.md:221`.

- No remaining work.

## NNS-11

Delivered: frame reuse and streaming audio window reuse built and measured; patch-level reuse measured negative. Source: `docs/roadmap/NEURO-SYNAPTIC-PLAN.md:222`.

- No remaining work.

## NNS-13

Delivered: runtime routes and the Speed tab are built. Source: `docs/roadmap/NEURO-SYNAPTIC-PLAN.md:224`.

- [x] PRC-27 (PC) desktop click-through of the gate level and `.nxn` profile (section 7.20). Run on the PC
  2026-12-22 (NEXUS Desktop 9cc0d4cb8, record `2026-12-22_094146Z_neuro-speed-tab_9cc0d4c`): the level applies and
  level 5 is refused. Three faults found and fixed the same day: the app's runtime never loaded a profile, `profile`
  was accepted with none installed, and an externally started runtime showed as not running.
- [x] PRC-27b (PC) repeat the click-through with the fixes: profile shown for the app's own runtime, `profile`
  refused without one, Runtime and Model Workshop usable with an external runtime. **PASS** (2026-12-22, engine
  `5e7e037e5`, run [`124111Z`](../../HistoryTest/runs/2026-12-22_124111Z_desktop-rechecks-pc_5e7e037/RUN.md)): the
  signed profile loads and shows 24 layers, mean keep 0.80 / 0.77; the gate stays off; without a profile the refusal
  is clear.

## OGEC-5

Delivered: barge-in end to end measured over 20 trials (section 9.9); the realtime socket exists (`realtime_ws.rs`) and the desktop side is OGEC-14. Source: `docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md:179`.

- No remaining work.

## OGEC-9

Delivered: video loop built and measured (clips 7.7x, pan 2.3x, steadier than per-frame). Source: `docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md:185`.

- [x] PRC-28 (PC) video loop run on A:. Passed 2026-12-22 (PC pass, main 3a67b478b, records in pc-pass-runs-2026-12-22c): loop 7.9x faster than per-frame on a still clip, 1.7x on a pan, 2.5x with a moving object

## OGEC-9b

Delivered: occlusion-aware loop built; refine boxes cut the trail (14.8 -> 17.6 dB). Source: `docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md:186`.

- [x] PRC-29 (PC) moving-object clip run on A: and visual check that faint traces are gone. Passed 2026-12-22: first run failed (13.1 dB, blurred box and smear), fixed by the look-ahead plate (`OGEC-9c`, plan 9.23); recheck with the corrected score mask 26.19 dB against a 21 dB bar (off 13.35, per-frame 28.09), no box or smear; about 41% slower on this clip. Record `HistoryTest/runs/2026-12-22_101837Z_runtime-ogec-pc_8a2dac6`

## OGEC-14

Delivered: Studio speech, barge-in and the Quick preview / Full quality toggle are built in the cloud. Source: `docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md:191`.

- [ ] PRC-30 (PC) desktop click-through (section 9.18)

## SWM-11

Delivered: stage protocol, split generation, batched stage rows, chat route, desktop form and failover are built; same tokens as local on real Qwen3-0.6B. Source: `docs/roadmap/PEER-SWARM-PLAN.md:173`.

- [ ] PRC-31 (PC) two machines with a real model (section 8a)

## SWM-13

Delivered: cloud and PC runs archived: relayed 676 MB GGUF byte-identical, two-NAT run, desktop click-through 3 of 3. Source: `docs/roadmap/PEER-SWARM-PLAN.md:175`.

- [ ] PRC-32 (HW) a run between two separate sites or routers (true cross-internet hole punching)

## SWM-16

Delivered: stage failover, slow-peer re-placement and shared stage peers built with archived runs. Source: `docs/roadmap/PEER-SWARM-PLAN.md:178`.

- [x] PRC-33 (BUILD) ring scheduler that interleaves many sessions' tiles per peer. Built 2026-12-12 (`nexus_swarm::ring`, `StagedGeneration::set_ring`, `NEXUS_SWARM_RING=1` on the split routes); run [`2026-12-12_130839Z_swarm_ca1a408`](../../HistoryTest/runs/2026-12-12_130839Z_swarm_ca1a408/RUN.md).
- [ ] PRC-34 (PC) throughput per extra peer on real separate machines

## SWM-17

Delivered: profile sharing, gated stages and per-state `profile=<id>` gates built; real Qwen3-0.6B split equals one profiled node. Source: `docs/roadmap/PEER-SWARM-PLAN.md:179`.

- [x] PRC-35 (BUILD) ask only the peers a gate needs (needs expert-sharded MoE stages). Built 2026-12-12 (stage type 44, `ExpertOffload`, `swarm_experts`); run [`2026-12-12_130839Z_swarm_ca1a408`](../../HistoryTest/runs/2026-12-12_130839Z_swarm_ca1a408/RUN.md).
  Not connected yet (PRC-80): only the test uses it.
- [ ] PRC-35b (PC) expert shards of a real MoE model across two real machines (`PEER-SWARM-PLAN.md` section 8a item 14)

## SWM-18

Delivered: gate prompts are refused before any peer is dialed, answers are checked, and media generator stages open on the swarm card. Source: `docs/roadmap/PEER-SWARM-PLAN.md:180`.

- [ ] PRC-36 (PC) media stages across two real machines (shares the SWM-11 two-machine pass)

## SWM-19

Delivered: training stages (type 43) built; split loss and peer adapters equal one node on real Qwen2.5-0.5B and Qwen3-0.6B. Source: `docs/roadmap/PEER-SWARM-PLAN.md:181`.

- [x] PRC-37 (BUILD) robust per-target aggregation of several trainers. Built 2026-12-12 (`swarm_train_agg::aggregate_slice`); run [`2026-12-12_130839Z_swarm_ca1a408`](../../HistoryTest/runs/2026-12-12_130839Z_swarm_ca1a408/RUN.md).
  Not connected yet (PRC-80): only the test uses it.
- [ ] PRC-37b (PC) several trainers on separate machines share signed slice `.nxu` and one combines them (section 8a item 15)

## RCR-2

Delivered: cube scheduler part 1 merged; benchmark shows no single-socket gain so serving wiring is folded into RCR-4. Source: `docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md:84`.

- No remaining work.

## RCR-3

Delivered: batched MoE, Gemma 2/3/4, Phi, Granite variants, NNS gate on batched prefill and image blocks through layer slices are done. Source: `docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md:85`.

- No remaining work.

## RCR-11

Delivered: measured (1.12-1.13x for two guided requests, bit-identical) and parked as below the bar for a single-user desktop; step-boundary prompt switch done (MPI-7). Source: `docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md:93`.

- No remaining work.

## RTM-1

Delivered: bandwidth probe and knee rule built and unit-tested; cloud 38.9 GB/s knee 4 of 4. Source: `docs/roadmap/RUNTIME-METHODS-PLAN.md:47`.

- [x] PRC-38 (PC) PC bandwidth value archived — **Done 2026-12-21** (PC, 5900X, engine 3813f965a): three takes peaked 41.1 / 43.1 / 60.6 GB/s (knee at 2 / 8 / 8 threads), noisy. **Finding → PRC-38b:** the default probe buffer was 64 MiB, equal to the 5900X's 64 MiB L3, so the sweep partly measured L3 not DRAM; the default is now 256 MiB (clears any shipping L3).
- [x] PRC-38b (BUILD) bandwidth probe default buffer must clear L3 so the figure is DRAM, not cache — **Done 2026-12-21**: `mem_bandwidth::cached()` default raised 64 MiB → 256 MiB (`DEFAULT_MIB`), within the module's documented 256 MiB envelope; invariant test `default_probe_buffer_clears_largest_l3`. Re-measure on the PC for the true DRAM figure (likely ~2× the capped values above) = **PRC-38c (PC)**.
- [x] PRC-38c (PC) re-run the bandwidth probe at the 256 MiB buffer on the 5900X and archive the DRAM figure — **Done 2026-12-21** (PC, Ryzen 9 5900X, DDR4-2133): five takes peaked 25.3 / 26.3 / 29.5 / 29.8 / 29.0 GB/s, knee at 2 threads, all below the DDR4-2133 theoretical max of 34.1 GB/s. The old 64 MiB probe read **above** that ceiling (41–61 GB/s), confirming it was measuring the 64 MiB L3 cache, not DRAM — the PRC-38b fix is validated. (Note: the 2-thread knee here is a bandwidth artefact, not a good engine thread count; PRC-08 measured decode best at 4–6 threads.)

## RTM-2

Delivered: bar met for GGUF: resident and KV bytes equal the engine on 9 files. Source: `docs/roadmap/RUNTIME-METHODS-PLAN.md:48`.

- [x] PRC-39 (BUILD) same facts for `.nexus`, `.nxm` and safetensors, and move the function into `nexus-detect`. Done 2026-12-12 for safetensors and `.nexus` ([run](../../HistoryTest/runs/2026-12-12_130957Z_runtime-fitfacts_31341e8/RUN.md)); the move was decided against (crate cycle: `nexus-ollama` depends on `nexus-detect`).
- [x] PRC-39b (BUILD) header facts for `.nxm` v2 containers without an embedded card (read the SEG 6 `.nexus` manifest; today they fall back to file size). Done 2026-12-13: basis `nxm-manifest`; real SmolLM2-135M `.nxm` equals its `.nexus` ([tests](../../HistoryTest/runs/2026-12-13_115742Z_runtime-nxmfacts_81ae622/RUN.md), [real run](../../HistoryTest/runs/2026-12-13_115743Z_runtime-nxmfacts-real_81ae622/RUN.md))

## RTM-3

Delivered: posterior, recommender and frozen confirmation built; cloud 19/21 inside the 80 % interval; PC eta calibration within 5.2 %. Source: `docs/roadmap/RUNTIME-METHODS-PLAN.md:49`.

- [x] PRC-40 (PC) pick-equals-best check on 8 models x 3 knob settings — **Done 2026-12-21** (PC, engine `212d255f6`, record `pc-pass-runs-2026-12-21r.zip`): the `nexus-fit` recommendation equalled the measured best in **9 of 9** cases (8 models × 3 knob settings; speeds at 1/3/8 measured, best computed from them via `fit_recommend.rs`), and all 12 unmeasured-speed predictions fell inside the 80% interval. The knob set, 8 tok/s floor and 16 GB limit were the PC session's choice. Follow-up (fixed 2026-12-21): `nexus-fit --hardware`/`--kernel-pick` help still said the probe is 64 MiB — corrected to 256 MiB (the real default since PRC-38b).

## RTM-4

Delivered: fit cards (`--card`, `--sign`, `--verify-card`), schema and tamper refusal built with 6 tests. Source: `docs/roadmap/RUNTIME-METHODS-PLAN.md:50`.

- [x] PRC-41 (PC) a PC-made card verifies in the cloud. Done 2026-12-13: machine + model cards signed on the PC (key `fe08ecbf134dbb07`) verify in the cloud and edited copies are refused ([cloud run](../../HistoryTest/runs/2026-12-13_114624Z_runtime-fitcard-pc-verify_196f727/RUN.md); PC half passed the same day: tampered card refused, exit 1)
- [x] PRC-42 (BUILD) `.nxm` model card. Done 2026-12-12: `nexus-ollama compile-nxm --fit-card`, `fit_card::nxm_model_card`, `nexus-fit --verify-card model.nxm` ([tests](../../HistoryTest/runs/2026-12-12_132624Z_runtime-nxmcard_3b0ff79/RUN.md), [CLI run](../../HistoryTest/runs/2026-12-12_132634Z_runtime-nxmcard-cli_3b0ff79/RUN.md)).

## RTM-5

Delivered: exact kernel 1.03-1.48x, opt-in `fast` 1.55x with identical tokens, per-machine pick `auto` built. Source: `docs/roadmap/RUNTIME-METHODS-PLAN.md:51`.

- [x] PRC-43 (PC) `NEXUS_EXACT_TRANSPOSED_HSUM=auto` pick on the PC and the `fast` default decision — **auto pick done 2026-12-21** (PC, 5900X, engine 3813f965a): `auto` picked `1` in 3 of 3 runs (variants within ~11% of each other). The `fast` default decision was not evaluated → **PRC-43b**.
- [x] PRC-43b (PC) evaluate the `fast` default against the `auto` pick on the PC — **Done 2026-12-21** (PC, 5900X): keep the `exact` default. `fast`-vs-`exact` speed ratios were qwen05 1.019, qwen35 1.013, Granite Q8_0 1.005 (all within run-to-run noise); greedy token output was **identical** and perplexity equal across all three models. No accuracy or score gain to justify changing the default, and the speed gain is inside noise (owner's accuracy-over-speed rule: no change warranted). **Correction:** this row's wording was wrong — `fast`/`exact` is a value of the `NEXUS_CPU_KERNELS` setting, **not** of `NEXUS_EXACT_TRANSPOSED_HSUM` (the latter is the `auto`/`0`/`1` transposed-hsum pick covered by PRC-43).
- [x] PRC-44 (BUILD) NEON / VNNI kernels — AVX-VNNI (`q8_int8_vnni`, `q8_int8_vnni_multi` via `_mm256_dpbusd_avx_epi32`) and AArch64 NEON (`q8_int8_neon`, `q8_int8_neon_multi` via `neon_dot32_s8`) in `crates/nexus-ternary-kernels/src/fast_kernels.rs`, alongside existing NEON attention & block-sparse kernels (`attention_fast.rs`, `block_sparse.rs`, `simd.rs`); `fast_kernels::tests` (9/9 passed).

## RTM-6

Delivered: batched Q8_0 kernel and the adaptive draft scheduler (`NEXUS_SPEC_ADAPTIVE=1`, 1.28-1.36x) built. Source: `docs/roadmap/RUNTIME-METHODS-PLAN.md:52`.

- [x] PRC-45 (BUILD) keep the measured `c(W)` per loaded model so new sessions start from it: done 2026-12-12 ([run](../../HistoryTest/runs/2026-12-12_124743Z_runtime-rtm6_bc2acae/RUN.md))
- [x] PRC-45b (BUILD) write the `c(W)` table into the fit card on disk, and choose batch width for parallel chats (Fibonacci search on measured throughput). Done 2026-12-12 ([tests](../../HistoryTest/runs/2026-12-12_141116Z_runtime-batchwidth_cf8279c/RUN.md), [cloud run](../../HistoryTest/runs/2026-12-12_141214Z_runtime-batchwidth-real_cf8279c/RUN.md): search pick 81-84 % of the exhaustive best with 6-7 of 16 measurements on a flat, noisy 4 vCPU curve)
- [x] PRC-45c (PC) `nexus-fit --batch-width --model <Qwen2.5 0.5B Q8_0> --max-batch 32 --exhaustive --json` on 12 cores, then 8 parallel chats with `serve --max-sessions <pick>` vs `--max-sessions 1`: throughput with the pick >= the fixed-width baseline — **PASS 2026-12-21** (PC, 5900X, engine 3813f965a): pick = 24, exhaustive best = 32 (only 0.7% faster); 8 concurrent chats 172 tok/s vs 43 tok/s single-session, identical answers, each measured twice.

## RTM-9

Delivered: residency manager with budget, LRU idle unload and pins built with integration tests. Source: `docs/roadmap/RUNTIME-METHODS-PLAN.md:55`.

- [x] PRC-46 (PC) RSS versus budget on real models: ran on the owner's PC 2026-12-21 (engine `6d62d2a78`, record `pc-pass-runs-2026-12-21h.zip`) and **found the budget under-counted** — `tier_plan().estimated_ram_footprint_bytes` counted only the pinned private copy, dropping the mmap'd (file-backed) streamed weights, so a 642 MB Qwen2.5 0.5B estimated 275 MiB vs ~734 MiB resident and a 1200 MB budget evicted nothing while the working set hit 1,607 MiB. **Fixed** 2026-12-21: the estimate counts the full host-resident weight set, see [`model-residency-budget.md`](../features/model-residency-budget.md). (The first fix form `disk_footprint − GPU-resident` was itself insufficient — corrected under PRC-46b below.)
- [x] PRC-46b (PC) re-run RSS-versus-budget on the same real models with the corrected estimate — **first PC re-run found the fix still insufficient** (2026-12-21, engine `961fb4a49`, record `pc-pass-runs-2026-12-21p.zip`): estimates stayed at the old 275 / 257 / 3483 MiB and the 1200 MB budget still evicted nothing (qwen05 + qwen35 both resident at 1,605 MiB). **Cause:** the PRC-46 fix subtracted GPU-assigned bytes, but `TierPlanner::plan` marks layers `LayerResidency::GpuCompute` whenever a hardware GPU is merely *present* (advisory 512 MiB budget → 24 layers for the small models, 5 for Granite), while real GPU execution is gated behind an `ExecutionGate` that defaults closed (`placement_executor.rs`; `gpu_q8_matvecs == 0`) and the weights stay in host RAM. **Re-fixed in code** 2026-12-21: the advisory `GpuCompute` tier no longer reduces the footprint — the resident estimate is the full on-disk weight set + one streamed layer's scratch, regardless of GPU presence (`hardware.rs`; new test exercises `wgpu_available = true` with CPU execution). See [`model-residency-budget.md`](../features/model-residency-budget.md). **PC re-run still needed** on an engine carrying this second fix → **PRC-46c (PC)**.
- [x] PRC-46c (PC) re-run RSS-versus-budget with the PRC-46b code fix — **PASS at the 1200 MB target, with a new gap found at 1500 MB** (2026-12-21, PR #521 head `1c2ba1fd5`, record `pc-pass-runs-2026-12-21t.zip`). At 1200 MB the idle model is unloaded on every switch (3/3, with the log line); after a chat qwen05 = 734 MiB WS (68 private / 666 file-backed), qwen35 = 911 MiB (117 / 794); peak 1,659 MiB during a switch (new loads before old unloads — the documented pre-unload peak). With a GPU present (24/24/5 planned GPU layers) the estimates were 638.7 / 763.8 / 3941.8 MiB = the disk sizes, confirming PRC-46b. **Gap:** the estimate omitted per-model private memory, so at a 1500 MB budget both models stayed admitted (639 + 764 = 1,403 < 1500) while the process used ~1,605 MiB (~105 over) — each model needs ~100 MiB of private working set (KV/buffers/process) above its file size, and "one layer's scratch" adds nothing when no layer streams. 3000/6000 MB unchanged; Granite still refused under 3000 MB with a 5,661 MiB load peak (the separate pre-load-estimate follow-up). → fixed in code as **PRC-46d**; re-verify at 1500 MB = **PRC-46e (PC)**.
- [x] PRC-46d (BUILD) add a per-model private working-set allowance to the resident estimate — **Done 2026-12-21**: `estimated_ram_footprint_bytes` now adds `max(160 MiB, disk/5)` on top of the weight set + streamed scratch, covering the measured ~95–147 MiB of private memory (KV baseline, activation/compute scratch, allocator + process share) that sits above the mmap'd weights. With it the 1500 MB case correctly refuses the second model (799 + 924 = 1,723 > 1500). Conservative (over-counting) is the safe direction for an anti-OOM budget; the floor covers small models and the disk/5 fraction scales for large ones. `hardware.rs`; new test `test_footprint_includes_private_working_set_allowance`; residency_budget integration tests still 3/3 (they scale budgets off the dynamic footprint). See [`model-residency-budget.md`](../features/model-residency-budget.md).
- [x] PRC-46e (PC) RSS-versus-budget with the PRC-46d allowance — **PASS** (2026-12-21, PC relay): estimates 798.7 / 923.8 / 4,730.2 MiB; at 1500 MB the idle model was unloaded on every switch (3/3); 6000 MB admits Granite plus one small model. Granite's peak while loading stays the separate pre-load-estimate follow-up.

## RTM-11

Delivered: gate lab done on SmolLM2-135M (KL 0.055 at 1.02 bits per delta weight). Source: `docs/roadmap/RUNTIME-METHODS-PLAN.md:57`.

- [ ] PRC-47 (BUILD) same check on a 0.5-1.5B pair, then the loader overlay if it holds

## RTM-12

Delivered: measured 3.0 % identical across the cloud catalog; below the 5 % bar so loader dedup is deliberately not built. Source: `docs/roadmap/RUNTIME-METHODS-PLAN.md:58`.

- [ ] PRC-48 (PC) dedup ratio over the owner's model folders; build only if above 5 %

## RTM-14

Delivered: powercap reader, `bench` energy fields and `NEXUS_ECO=1` built. Source: `docs/roadmap/RUNTIME-METHODS-PLAN.md:60`.

- [ ] PRC-49 (PC) PC curve (Windows energy counter needs a driver IOCTL)

## RTM-16

Delivered: CLI `nexus-fit --auto` built with reasons; cloud A/B 0.99-1.20x same tokens. Source: `docs/roadmap/RUNTIME-METHODS-PLAN.md:62`.

- [x] PRC-50 (BUILD) desktop Auto switch — built 2026-12-16: `POST /v1/nexus/auto-plan` runs `auto_plan::plan` on the desktop's own measured facts (topology, cached bandwidth knee when probed, RAM) and the three 0..1 knobs; settings with a config mapping (`NEXUS_MATVEC_THREADS` → `threads`, `NEXUS_SPECULATIVE` → `speculative_decoding`) apply and persist only when `apply=true`; the rest are reported with reasons plus `env_lines` (never executed). `AutoPlanPanel` in the Runtime view has the switch, preview/apply, and a reasons table (CWE-20 knobs, NIST AC-3/AU-2 sensitive-action confirm, CWE-78 no shell). PRC-51 (PC A/B) still open below.
- [x] PRC-51 (PC) PC A/B — DONE, verdict PARTIAL + one code fix (2026-12-21, engine 1c2ba1fd5, record `pc-pass-runs-2026-12-21u.zip`; 64 tokens, 3 rounds, order swapped, tokens identical in all six). `nexus-fit --auto` vs engine defaults: Qwen2.5 0.5B drafting-on 0.95× ordinary / 1.80× copy-style; SmolLM2 1.7B 0.98× / 1.87×; Granite Tiny drafting-off 0.97× / 0.97×. Drafting pays only for copy-heavy work (costs 2–5 % on ordinary text) — kept switchable per the owner's accuracy/speed/usage rule. **Root cause of Granite's loss:** `--auto` recommended `NEXUS_MATVEC_THREADS=11` (physical cores − 1 on the 12c/24t PC), but PRC-08 found decode best at 4–6 threads and the engine default caps at `min(cpus, 8)`. **Fix (this PR):** `auto_plan::plan` now caps the speed-path thread recommendation at 8 (`SPEED_THREAD_CAP`), matching the engine default and PRC-08; small machines (≤8 physical) still get per-core − 1. Covered by `auto_plan::tests::speed_threads_capped_at_eight_but_per_core_below_cap` and updated `speed_first_uses_cores_and_lookup` / `env_lines_are_shell_safe`.
- [x] PRC-51b (PC) recheck of the thread-count fix — **PASS** (2026-12-21, PC relay): `nexus-fit --auto` picks 8 threads; Granite Tiny 1.009× the engine default.

## RTM-19

Delivered: NEXUS swarm side built (signed `fit` key in adverts, heavy/light rank). Source: `docs/roadmap/RUNTIME-METHODS-PLAN.md:65`.

- [x] PRC-52 (BUILD) send the fit key from `manager.rs` behind a setting: done 2026-12-12, setting `advert_fit` ([run](../../HistoryTest/runs/2026-12-12_123252Z_swarm-fitroute_fee4345/RUN.md))
- [x] PRC-53 (BUILD) P2P-AI gateway side (P2P restructure thread) — implemented as `NR-15` (`GATEWAY_FIT_ROUTING`, `fit_card` parsing & `GET /v1/admin/fit`) in `nexus-p2p-network/P2P-AI-Gateways/Go/internal/gateway/fit_routing.go`; `go test ./internal/gateway -run TestFit` passed.

## BENCH-6

Delivered: checklist written in `HistoryTest/benchmarks/README.md`; nothing left to build in the cloud. Source: `docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md:36`.

- [ ] PRC-54 (PC) first two uses: PC-DRV-5 and PC-DRV-6 comparisons

## DRV-5

Delivered: hot expert cache built (`NEXUS_HOT_EXPERT_CACHE`); hot slices for sweeps dropped on purpose. Source: `docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md:50`.

- [ ] PRC-55 (PC) PC-DRV-5: 671B decode reads at least 30 % fewer bytes per token. 2026-12-09 run (`HistoryTest/runs/2026-12-09_071355Z_drive-safeguards_565e6d2`) was not exercised: the DRV-9 guard refused every copy because Windows counts mapped-file pages as used RAM; fixed 2026-12-12 (`paging_guard::room_without_paging`); repeat with that build

## DRV-6

Delivered: ordered reader built (`NEXUS_ORDERED_READER`). Source: `docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md:51`.

- [ ] PRC-56 (PC) 671B time to first token timing. 2026-12-09 single run was 1017 s on vs 165 s off with the drive already slow; repeat off/on/off

## DRV-9

Delivered: paging guard built, on by default. Source: `docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md:54`.

- [ ] PRC-57 (PC) the 30B "page file too small" case fails early or fits

## DRV-13

Delivered: throttle code and tests done; read half run on the PC. Source: `docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md:58`.

- [ ] PRC-58 (PC) PC-DRV-13: fuse half, speed holding where DRV-12 collapsed

## DRV-16

Delivered: cause investigated on the PC with archived runs; the reader is cleared and `determinism_rechecks` separates one-off from changed reads. Source: `docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md:61`.

- [ ] PRC-59 (OWNER) settle the memory suspicion: overnight MemTest86 / TestMem5, or one 4-worker run with XMP off

2026-12-12 PC finding: the 4 TB NVMe holding A: and C: reports healthy but paused I/O for about 5 s (reads) and 7 s
(writes), against 0.02 s on the other SSD, and the day's 0xBE crash dump failed to write to it (file systems on A:,
C:, E: clean). That fits the stalled sweep (~11 MB/s, 2026-12-07) and makes the drive or its path (firmware, power
states, PCIe link, driver) a second suspect next to RAM: the wrong reads were never proven to be RAM. New tools
(`HistoryTest/runs/2026-12-12_184533Z_drive-safeguards_331c775`): `nexus-ollama drive-latency` (per-read time and SHA-256, stalls re-read, `--compare`
splits wrong blocks into with-stall and without-stall) and `nexus-ollama mem-soak` (RAM-only pattern check, same
buffer sizes as slice-run).

- [ ] PRC-63 (PC) PC-DRV-16b: `drive-latency` twice over the 671B shards on A: with `--compare`, `mem-soak` at slice-run's load, and the NVMe stornvme/disk events (129 reset, 153 retried I/O) for the same hours. Wrong blocks only with stalls = drive path; wrong blocks at normal speed or soak errors = RAM

## DIAG-2

Delivered: Linux RAPL energy, drive temperature via DRV-8; each sensor reports not available or not permitted plainly. Source: `docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md:80`.

- [ ] PRC-60 (HW) Windows CPU energy needs a driver IOCTL (or the owner's wall meter, PRC-61). GPU power done 2026-12-12 (`gpu_telemetry.rs`, `nexus-ollama gpu-read`; driver counters only); AMD and Intel GPUs on Windows expose no power counter

## DIAG-3

Delivered: `energy-measure`, `bench_archive.py` units and `--energy` wall-meter entry built. Source: `docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md:81`.

- [ ] PRC-61 (PC) PC-DIAG-3: two archived benchmarks with energy

## DIAG-5

Delivered: Diagnostics page built with claude-ui tests. Source: `docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md:83`.

- [x] PRC-62 (PC) real-window run in the full PC pass. Passed on the PC 2026-12-22 (record
  `2026-12-22_094147Z_diagnostics-page_9cc0d4c`): turn on, three chats recorded, preview, save, delete. Two small
  notes fixed the same day: the table now refreshes itself and the confirmation text describes a log.
- [x] PRC-62b (PC) look once at the self-refreshing table and the new confirmation text. **PASS** (2026-12-22, engine
  `5e7e037e5`, run [`124111Z`](../../HistoryTest/runs/2026-12-22_124111Z_desktop-rechecks-pc_5e7e037/RUN.md)): the
  records went from 2 to 3 without a click in about 6 s, and the text says that prompts and answers are not recorded.

## SWP-R9

Delivered: rule router shipped opt-in (SWP-C8). Source: `docs/roadmap/SWEEP-MODES-ROADMAP.md:67`.

- [x] PRC-63 (BUILD) learned router: needs labelled questions from the B4 runs first — implemented `LearnedSweepRouter` + `SweepRouteClass` + `extract_router_features` (trained 3-class softmax classifier with confidence-gated fallback to `auto_profile`) in `crates/nexus-runtime/src/sweep_plus.rs`; `sweep_plus::tests` (17/17 passed).

## SWP-W4

Delivered: hot-expert RAM copies are DRV-5 and cold experts NNS-9. Source: `docs/roadmap/SWEEP-MODES-ROADMAP.md:94`.

- [x] PRC-64 (BUILD) LRU eviction needs ref-counted handouts first. DONE 2026-12-16: `nexus_ollama::hot_cache::{LruHotCache, HotSlice}` provides `Arc`-based ref-counted tensor handouts that evict LRU unpinned slots within budget while keeping active in-flight handouts pinned (`hot_cache::tests` 4/4 pass).

## redesign phase 5

Delivered: unsigned installers with bundled services, fuses, SBOM and the release workflow are built; NSIS and MSI recorded on the PC. Source: `docs/architecture/claude-desktop-redesign-plan.md:948`.

- [ ] PRC-65 (BUILD) CI build part: GitHub Actions run again since December 2026 (the decision of 2026-12-07 to ignore them is replaced: run them locally first, push in batches). `claude-desktop.yml` was repaired on 2026-12-26 and its Linux job was run in the cloud; open: its first run on GitHub with the Windows and macOS jobs
- [ ] PRC-66 (OWNER) signing certificates (see N4)

## redesign phase 9

Delivered: Missions with acceptance checks are done (`84c67bb`). Source: `docs/architecture/claude-desktop-redesign-plan.md:977`.

- [x] PRC-67 (BUILD) Sandboxed runs card stays off until a sandbox adapter exists (`Workflows.tsx`) — added `sandboxed: bool` confinement to `WorkflowRequest` / `WorkflowResponse` in `crates/nexus-proxy/src/workflows.rs` and `routes/workflows.rs` (`allow_write=false`, `allow_destructive=false`, non-readonly steps paused) and enabled `Sandboxed runs` `<Switch>` in `claude-ui/src/views/Workflows.tsx`; `cargo test -p nexus-proxy --lib` (151/151 passed).

## redesign N2

Delivered: bundle id, program name and settings import built and tested on Linux. Source: `docs/architecture/claude-desktop-redesign-plan.md:1018`.

- [ ] PRC-68 (PC) Windows import check (PC pass list)
- [ ] PRC-69 (OWNER) vault import, when the owner asks for it

## redesign N3

Delivered: Windows NSIS and MSI recorded on the owner's PC. Source: `docs/architecture/claude-desktop-redesign-plan.md:1019`.

- [ ] PRC-70 (HW) macOS installer needs a Mac

## redesign N4

Delivered: signing (`signing.mjs`) and the updater (`update-signing.mjs`) built and tested with throwaway keys. Source: `docs/architecture/claude-desktop-redesign-plan.md:1020`.

- [ ] PRC-71 (OWNER) release certificate and the update feed host

## redesign U2

Delivered: same scope as N2: id, settings import built; see N2. Source: `docs/architecture/claude-desktop-redesign-plan.md:1081`.

- [ ] PRC-72 (PC) Windows import check (see N2)
- [ ] PRC-73 (OWNER) vault import, when the owner asks for it

## remediation item 8

Delivered: Gemma 4 dense runs natively, unsupported variants are refused and per-layer reference tests exist; the remaining families are the NRT rows and their own residuals (PRC items under NRT-1..NRT-10). Source: `docs/reports/20261120-remediation-brainstorm-and-build-plan.md:171`.

- No remaining work.

## remediation item 10

Delivered: gateway approvals, management token, AppContainer / S2 sandboxes and confined workspaces exist. Source: `docs/reports/20261120-remediation-brainstorm-and-build-plan.md:173`.

- [ ] PRC-74 (OWNER) principal-scoped multi-user authorization (AUD-NEX-05): the design is single-user today; owner decides whether multi-user is wanted

## Helper sandboxes and first-run setup (added 2026-12-26)

Found while the sandboxes were made stricter and the release files were repaired on 2026-12-22. Source for the first two:
[helper sandboxes](../files/helper-sandbox-calls.md), "Known limits".

- [x] PRC-75 (BUILD) keep signals inside the sandbox. Done 2026-12-26: every helper on Linux x86_64 gets a Landlock rule for
  signals before it starts; `sandbox_refusals` shows `kill`, `tkill` and `tgkill` to the runtime refused and the end of an
  own child allowed, and `GET /v1/nexus/isolation` has `signals_stay_inside`. No helper of the project signals anything
  outside itself. The row was: a helper in `ReadOnly`, `StoreWriter`, `GpuHelper` or
  `ConverterStart` that was taken over can still stop other programs of the same person. Landlock can refuse that: with
  `LANDLOCK_SCOPE_SIGNAL` a process may signal only processes of its own or a nested domain (from Landlock ABI 6 on,
  [kernel documentation](https://docs.kernel.org/userspace-api/landlock.html), read 2026-12-26). There are no exceptions by
  rule, so check first which helpers signal anything outside themselves. Older kernels: say in the status that this
  layer is missing. Done when `sandbox_refusals` shows a signal to an outside process refused and one to a child allowed.
- [ ] PRC-76 (PC) run the speech and voice helpers in the `GpuHelper` sandbox with a real program. Only test programs have
  run in it so far. Linux on x86-64, because the filter exists only there. Done when a real transcription and a real
  spoken answer come out right, and no call that they need is refused.
- [x] PRC-77 (BUILD, done 2026-12-26: `suggestedCheckout` of `setup.find`, "Look there") first-run setup, step "Find NEXUS": offer the engine built in the same repository as a suggestion that
  the person confirms. Never start a program from that folder without the confirmation. — Done 2027-01-01: `detect_same_repo_checkout` and `find_setup` in `claude-rust/core/src/setup_host.rs` detect the enclosing `nexus-engine` checkout (regular `Cargo.toml` + `crates/nexus-proxy/Cargo.toml` + `crates/nexus-runtime/Cargo.toml`, refusing symlinks/UNC/traversal) and suggest it strictly as `source: "checkout"` (never `"bundled"`), so `bridge.rs` still requires native path confirmation before running `--version`; tested by `prc77_detects_same_repo_checkout_as_confirmation_required_suggestion`.

## Modules that nothing calls (added 2026-12-26)

- [x] PRC-78 (BUILD, done 2026-12-26) every engine module that no program, route or page uses says so in its header, and
  `scripts/unused-modules.py --check` in CI refuses a new one without that line: 65 modules,
  [list](../qa/unused-modules-2026-12-26.md). Their roadmap rows no longer say "done" without that remark.
- [ ] PRC-80 (BUILD) connect those 65 modules, each with the row it belongs to: a route, a page or a caller, and a test
  through that way. Then remove the line from the header. `python3 -I scripts/unused-modules.py` prints what is left.
  Done 2026-12-26: `wave2` and `task_roles` (model card, `GET /nexus/models/explain`) and `hub_tags`
  (`POST /v1/nexus/hub/lookup`). 62 are left.
- [ ] PRC-79 (PC) Windows: the helper programs with a new AppContainer for each run. Type-checked and linted for Windows
  in the cloud; not run yet. `cargo test -p nexus-runtime --lib sandbox_windows` with `NXDB_BIN` set to an `nxdb.exe`, one
  PyTorch conversion, one `nexus-docconv` conversion, and one pack import into a running embodied memory.
