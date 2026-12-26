# LTX Desktop and Lightricks concepts for NEXUS, P2P-AI-IDE and TandemForge (LTX ids)

**Requested by:** the project owner, 2026-12-22 ("go over and brainstorm on how we can improve nexus-engine and our
nexus-p2p-ide or tandemforge as well utilizing these": LTX-Desktop, every Lightricks repository, ltx.io).
**Status:** plan written 2026-12-22; first rows built the same day (section 6).
**Same file in three repositories:** `nexus-engine/docs/roadmap/LTX-CONCEPTS-PLAN.md` (master copy),
`nexus-p2p-ide/docs/roadmap/LTX-CONCEPTS-PLAN.md` and `TandemForge/docs/ltx-concepts-plan.md`. Edit the master,
then copy. The new public website prototype (`sites2/`) is a separate thread and is not part of this plan.

## 1. Sources and licences

Everything below was read at the source on 2026-12-22. Code licences and model-weight licences are different
things here, and they decide what NEXUS may bundle, fetch on request, or only learn from.

| Source | What it is | Licence (file checked) | What NEXUS may do |
|---|---|---|---|
| [Lightricks/LTX-Desktop](https://github.com/Lightricks/LTX-Desktop) v1.3.4, commit 3755938 | Electron + React front end, Python FastAPI back end, local video generation with LTX models | **Apache-2.0** (`LICENSE.txt`) | Copying with notice would be allowed. We take **concepts only**, written clean-room, as in the Sheprd and omasheet plans |
| [Lightricks/LTX-2](https://github.com/Lightricks/LTX-2) (`ltx-core`, `ltx-pipelines`, `ltx-trainer`, `ltx-kernels`) | Inference, pipelines and LoRA trainer | Code **Apache-2.0** (`LICENSE`) | Could run as a separate helper process that the person installs. Not vendored |
| LTX-2.5 weights (Hugging Face, gated) | 22B audio-video transformer, VAEs, upscalers, LoRAs | **LTX-2.x Community License** (`LICENSE-2_x`, 2026-08-11, amended 2026-11-11) | **Never bundle.** Fetch only after the person accepts the licence. Free for entities under USD 10,000,000 annual revenue; a paid agreement above that. Use restrictions (Attachment A) and an acceptable-use policy must be passed on with every copy. Fine-tunes, LoRAs and models trained on outputs are "Derivatives" and may be shared only under the same agreement |
| LTX-2.3 weights | Previous generation | **LTX-2 Community License** (`LICENSE-2`, 2026-01-05) | Same handling |
| Gemma text encoder used by LTX | Gemma 4 12B fine-tuned for LTX (2.5), Gemma 3 (2.3) | Gemma Terms of Use | Opt-in fetch, own licence id |
| [Lightricks/ComfyUI-LTXVideo](https://github.com/Lightricks/ComfyUI-LTXVideo) | ComfyUI nodes (tiled and looping samplers, IC-LoRA, HDR) | Repository `LICENSE` is the **LTX-2 Community License**, not Apache | **Ideas only.** No code |
| [Lightricks/LTX-Video](https://github.com/Lightricks/LTX-Video) (legacy), [LTX-Video-Trainer](https://github.com/Lightricks/LTX-Video-Trainer) | Older model and its community trainer | Code Apache-2.0; older weights have their own terms | Ideas only; check weights before any use |
| [Lightricks/LTX-Video-Q8-Kernels](https://github.com/Lightricks/LTX-Video-Q8-Kernels) | FP8 CUDA kernels | **No licence file** | All rights reserved: ideas only, no code |
| [Lightricks/LongAnimateDiff](https://github.com/Lightricks/LongAnimateDiff) | Motion module for 16 to 64 frame clips on Stable Diffusion 1.5 | Apache-2.0 (`LICENSE`); the base model keeps its own licence | Candidate for a measured test (row LTX-E18) |
| [Lightricks/Kintsugi](https://github.com/Lightricks/Kintsugi) | Resolves Git conflicts in Xcode project files by re-applying the change | MIT | Concept only (row LTX-X1) |
| [Lightricks/ltx-cursor-plugin](https://github.com/Lightricks/ltx-cursor-plugin) | Cursor Directory listing for the hosted LTX MCP server (configuration only) | MIT | Concept only (row LTX-X5) |
| Other original repositories: `freeze`, `fox`, `cohort-based-2D-time-series`, `lottie-ios-binaries`, `dropbox-ios-sdk`, `mobile-ffmpeg-ios`, `.github` | Small utilities and mobile build helpers | mixed | Nothing to take |
| 138 forks (Objective-C 50, C++ 17, Swift 15, ...) | Third-party mobile and C++ libraries the company pins | upstream | Nothing to take |
| Models LTX Desktop fetches besides LTX: Z-Image-Turbo (Alibaba Tongyi, 6B, 8 steps), DPT-Hybrid MiDaS depth, DWPose, YOLOX | Image model and control pre-processors | **Apache-2.0** each (LTX `NOTICES.md`; Z-Image model card) | Permissive: candidates for native support (rows LTX-E22, LTX-E27) |
| VideoSeal and AudioSeal (Meta), used by `ltx-pipelines` marking | Invisible marks in pixels and sound | Code **MIT** (`LICENSE` in each repository); weight terms to check | Candidate, opt-in (row LTX-E25) |
| [ltx.io](https://ltx.io/) | Product site | n/a | Product facts only |

The Lightricks organisation has 154 public repositories: 16 original and 138 forks (GitHub API, 2026-12-22).

Credit: `CREDITS.md` in each repository, as "ideas only".

## 2. What Lightricks built, in one page

**LTX Desktop** opens on a gallery of ready-made tools. Each tool (text, image or audio to video, Retake, Extend,
every LoRA style, every in-context LoRA effect) is one entry with its own inputs. All of them feed **one queue**
and land in **one Assets library**. The ideas worth studying:

| Id | Concept | Where LTX documents it |
|---|---|---|
| C1 | **Tool gallery and recipes as data.** Styles and effects are records in shared JSON lists (id, mode, devices, listed), each shown as its own tool with quick search and a deep link (`ltxdesktop://fetcher/<tool>`) | `README.md`, `shared/lora-recipes.json`, `shared/ic-lora-recipes.json` |
| C2 | **Queue lanes.** A lane is a pool for one resource or provider, never for a feature. The local lane runs one job (it owns the GPU); provider lanes run beside it. The lane is fixed when the job is queued; an unknown lane falls back to local; a kill switch runs everything one at a time | `docs/generation-queue-lanes.md` |
| C3 | **Provider job id and orphan cancel.** A job sent to a third party stores that party's id. After a crash the next boot cancels what the provider still runs (and bills). A retry never loses an id that was not cancelled | same |
| C4 | **Never-wait GPU lease.** A short side step (a prompt rewrite) may borrow the GPU only if nothing runs or waits; otherwise it uses another path. The resident model is evicted first | same |
| C5 | **"Will it run on my machine?"** Every job is priced in tokens (32 x 32 pixel patches x time layers). A memory law fitted to real runs predicts the peak. The app picks the cheapest way that fits: all weights resident, weights streamed layer by layer (same pixels, 10 to 25% slower), time windows with carry frames, then frame tiles. Options that cannot run are greyed out **with the reason and the numbers** | `docs/hardware-compatibility.md` |
| C6 | **Cautious and Brave modes.** Cautious runs only what was measured to fit. Brave lets the person try over-budget or unmeasured jobs after a question, with a memory meter. Hard limits are never lifted | same |
| C7 | **Proof frontier.** What this device has run cleanly is kept as a Pareto frontier of job shapes; a job at or under a proven point counts as measured. A calibration epoch number invalidates old proofs when the engine changes | `backend/runtime_config/device_calibration.py` |
| C8 | **Staged time estimate.** Load + steps x (fixed + per token) + decode per token, fitted per platform. Their own report shows what goes wrong: one machine factor swung between 0.25 and 1.2 and missed by 31% on average because an 18 s load constant dominated short clips; refitting the stages gave 7%. The button and the queue showed different clocks | `docs/desktop-eta-calibration-report.md` |
| C9 | **Measuring is a written procedure.** Find the true limit by deliberately giving the job too little memory; close background users; stay on mains power; block sleep; separate cold from warm runs. The compatibility table is generated, never hand-edited | `docs/skills/measuring-hardware-cells.md`, `docs/local-compat-matrix.md` |
| C10 | **LAN Remote.** A phone browser uses the same queue and GPU. A second port is the boundary, with a fail-closed allow-list. Pairing is a one-time grant (5 minutes, single use) in a QR code, exchanged for a device session; no cookies; 8 failed exchanges in 60 s give 429; devices are listed and revocable; media uses short-lived signed URLs scoped to one asset; the phone never sees a file path; keep-awake only on mains power; event streams end themselves after a revoke | `docs/remote-lan.md` |
| C11 | **Assistant as a queue client.** A chat that only queues jobs through typed tools: job numbers 1..N, stable ids plus an input-equality check so a retry returns the original job, at most 12 jobs per request, dependent edits wait for their source, the model is pinned per queued message, and it says what it cannot do | `docs/desktop-assistant.md` |
| C12 | **Prompt enhancement with rules.** Auto or manual; the LoRA trigger phrase is kept and checked again after the rewrite; a prompt the person already enhanced is not rewritten twice; a locked seed gives the same rewrite; a failed rewrite falls back to the typed prompt; a table says which rewriter runs when | `docs/tools-and-options.md` |
| C13 | **Model management.** Gated models need sign-in and licence acceptance; each tool fetches its adapter on first use; a models folder can be moved with guards; own LoRA files go in one folder. Weak point: a LoRA that does not match the model is **skipped silently** | `docs/models-and-loras.md` |
| C14 | **Hardware floor.** Below the floor only the generation tools are replaced by a notice; assets, settings and the editor stay | `README.md` |
| C15 | **Telemetry discipline.** On by default (we differ), but: fixed-label allow-lists shared as JSON and checked by both processes, one sending process, no third-party kit, no prompts or paths, a way to switch it off before first launch | `docs/TELEMETRY.md` |
| C16 | **Updates.** Check at start and every 4 hours; never restart while a generation runs | `README.md` |
| C17 | **Back-end contract.** Thin routes, handlers hold logic and state, services are the only place for heavy side effects and the only thing tests fake; state machines as unions; lock to plan, unlock for heavy work, lock again and re-check; one place logs tracebacks; temporary patches state their removal condition and assert the patched symbol exists | `backend/architecture.md` |
| C18 | **Generated contracts.** The API schema is exported and turned into front-end types; a check fails when the generated files differ from the committed ones. Shared JSON lists are read by both processes. One set of screens serves desktop and phone through a host adapter, and a lint rule forbids direct host calls | `package.json` (`openapi:check`), `docs/remote-lan.md` |

**LTX-2 and the ComfyUI nodes** add the model-side ideas:

| Id | Concept | Where |
|---|---|---|
| C19 | **Time windows with three anchors.** Each window gets its slice of the guide video, the carry frames of the window before, and one reference still. Plain text-to-video drifts over many windows; guided jobs barely do. Peak memory plateaus from the third window | `docs/hardware-compatibility.md`, ComfyUI `looping_sampler.md` |
| C20 | **Frame tiles inside every denoise step**, blended on overlaps; only works with a guide; tiled decode | same, ComfyUI `tiled_fusion_sampler.md` |
| C21 | **One file per component**, so a pipeline downloads only what it needs; FP8 cast on load; streaming with identical output | `LTX-2/README.md`, `optimization.md` |
| C22 | **Two stages.** A small first pass, a latent x2 upscaler and a short refine pass; an optional time upscaler doubles the frame rate; "Diffusion Fidelity Rendering" spends compute where the scene is complex | `LTX-2/README.md` |
| C23 | **Few-step tricks.** 8 fixed steps; negative prompts without classifier-free guidance by steering the text cross-attention output (NAG study); a gradient-estimation loop that cuts 40 steps to 20-30 | `optimization.md`, `nag-negative-prompt-phase0-findings.md` |
| C24 | **Duration head.** The clip length is predicted from the prompt | `LTX-2/README.md` |
| C25 | **Invisible marks.** Opt-in VideoSeal on pixels and AudioSeal on sound, with a detect call. Their note: these are not cryptographic signatures | `ltx-pipelines/docs/marking.md` |
| C26 | **Many GPUs.** Sequence-parallel, tiled data-parallel, distributed decoder, a controller | `ltx-pipelines/docs/multigpu/` |
| C27 | **Training modes as config files** (text, image, audio, in-context, inpainting, outpainting, extend), a low-memory preset, dataset preparation, agent-assisted training | `ltx-trainer/configs`, `ltx-trainer/docs` |
| C28 | **In-context LoRA.** The adapter is conditioned on reference tokens (a source video, a look image), which is what makes effects keep motion and framing | ComfyUI `README.md` |

**Other repositories:** C29 **Kintsugi**: do not edit the conflict; understand the change each side made, reset the
file and apply both changes again. C30 **Hosted MCP listing**: the plugin repository holds install configuration
only; sign-in is discovered from the server; a local image is uploaded with a one-time ticket and larger media
through a drop-zone link, because the server cannot read the disk.

**ltx.io** adds product facts only: LTX-2.5 claims multi-shot scenes, automatic duration, native 4K and HDR/EXR
tools, "minimum 16 GB VRAM", and open weights "free under $10M ARR"; the API is billed per second of video.

## 3. What we already have (so we grow on it, not beside it)

Checked on `main` on 2026-12-22.

| LTX idea | Closest existing piece | Gap |
|---|---|---|
| One queue (C2, C3) | engine `crates/nexus-runtime/src/jobs.rs`: records, progress, cooperative cancel, resume after restart as `interrupted`, one queue per device (`acquire`, `release_and_promote`), parent and child jobs | No lanes for providers, no provider job id, no orphan cancel, no time estimate on a job |
| Lanes (C2) | engine `qos.rs` (chat preempts background sweeps at layer boundaries) | Not a queue concept; media and provider work have no lane |
| Will it run (C5, C6, C7) | engine `nexus-fit` and `GET /v1/nexus/fit` for language-model files; `ram_ceiling.rs` (70% of available RAM for slice plans); residency budget RTM-9 | **Nothing for picture and video jobs.** They use fixed limits (for video: frames x latent area <= 16,384) on every machine; nothing reads free memory first; no proof of what ran |
| Time estimate (C8) | none on jobs; fit predictor estimates tokens per second | No estimate for image, video or audio jobs |
| Windows and tiles (C19, C20) | engine banded VAE decode (OGEC-1b), TAESD preview, SDXL one-component-at-a-time mode, OGEC video loop with look-ahead plate | No carry-frame windows for the Text2Video-Zero clip (2 to 16 frames only) |
| Learned motion | engine native video is Text2Video-Zero on SD 2.1 (camera-like motion, GIF) | No learned object motion |
| Marks (C25) | engine provenance mark, Ed25519 signed mark, C2PA page | No mark that survives re-encoding |
| Tool gallery (C1) | Desktop Studio pages (speech, image), model Discover; `nexus://add_mcp` is the only deep link | No recipe records, no per-tool entry, no asset library page |
| Remote (C10) | LAN discovery, TOFU pinning, settings share codes with QR (`settings_pack::qr_rows`), peer swarm | No phone surface for the desktop or the IDE |
| Assistant (C11) | `nexus` agent, held tool calls (NTI-86), Develop board | No job numbers or input-equality retries on queued work |
| Prompt rewrite (C12) | none found in `docs/features` | Missing |
| Telemetry (C15) | public diagnostics, **off by default**; telemetry stream is local | Keep off by default; adopt the allow-list discipline if ever needed |
| Updates (C16) | Desktop `updates.rs` (signed feed, manual and on-start check) | No periodic check, no "not while a job runs" rule (to verify) |
| Conflict mending (C29) | none; threads note the same conflicts in `CHANGELOG.md`, `SECURITY-LOG.md` and the HistoryTest index on every merge, and conflict markers were committed twice | Missing |
| IDE lanes, estimates | IDE `long_run.rs`, `budgets.rs`, `bandwidth_fit_advisor.rs`, `dev_orch.rs` | No lane per gateway, no cancel of gateway work after a crash, no time estimate before a mission |
| TandemForge "smallest capable model" | `crates/core/src/missions.rs`, Model Registry | No record of which model finished which step cleanly on this machine |

## 4. Rows

Status key: `[ ]` open, `[~]` partial, `[x]` done with archived test evidence. Repo: **E** nexus-engine runtime,
**D** NEXUS Desktop (`claude-ui`, `claude-rust`), **I** nexus-p2p-ide, **T** TandemForge, **N** nexus-p2p-network.
Rank: A = build first (large win, small risk), B = next, C = later, needs a decision or needs a measured gain
first (owner rule 2026-12-06, amended 2026-12-13: build what the benchmarks show to help speed, accuracy or
resource use).

### 4.1 Will it run, and how long
| Id | Rank | Repo | Row | Status |
|---|---|---|---|---|
| LTX-E1 | A | E | **Media job planner.** A new opt-in module prices a picture or video request in latent cells (width/8 x height/8 x frames), predicts peak memory from a law fitted to measured runs, reads the memory that is free now, and walks a ladder: the job as asked, the banded decoder (same picture), the tiny decoder (only when the request allows a preview), then refuse and name the largest size that fits. Answer: fits, fits with a named change, over budget (with both numbers), will not fit, or unmeasured. Read-only route `POST /v1/nexus/media/plan`; it runs nothing | [~] built, opt-in, SD-Turbo law measured in the cloud and confirmed on a Windows PC (sections 6.2, 6.5); runs around real pictures since LTX-E30. Video has no law yet |
| LTX-E2 | A | E | **Cautious and Brave.** Cautious (our default; LTX defaults to Brave) admits only measured jobs that fit. Brave may try over-budget or unmeasured jobs and needs `confirmed: true`. Schema limits and safety gates are never lifted | [x] built and tested (section 6.2); in force around real pictures through the opt-in hook of LTX-E30 (section 6.3) |
| LTX-E3 | A | E | **Proof frontier.** Per machine and engine bucket, keep the job shapes that finished cleanly as a Pareto frontier (machine-local file, mode 0600, bounded). A job at or under a proven point is "measured here". An epoch number drops old proofs when an engine changes | [x] built and tested: proofs, failures, recovery of killed attempts (section 6.2); filled by real pictures through the hook of LTX-E30 (section 6.3); separate proofs per kernel set since LTX-E32 |
| LTX-E4 | A | E | **Staged time estimate.** Load + steps x (fixed + per cell) + decode per cell, each stage corrected separately from this machine's finished jobs, never by one global factor. One number for the planner and the job record | [x] built (section 6.2). Its gain is measured on a second machine (section 6.5): 8.3 % mean error with one factor per stage, 20.4 % with one for everything, 64.4 % without |
| LTX-E5 | B | E | **Measured-cell harness.** A script runs real jobs under a hard memory cap and binary-searches the limit, records peak memory and stage times, and writes `registry/media-cells.json`; the compatibility page is generated from it | [~] first version: `scripts/real/media_plan_cells.py` and the probe measure a grid, hold cells back for checking and fit the law. The memory cap, the search for the limit and the registry file are open (section 6.2) |
| LTX-E6 | B | E | **Evict and retry once.** On an allocation failure in a media engine, unload idle residents (RTM-9), retry one rung lower on the ladder, never loop | [x] built 2026-12-26 with the opt-in hook of LTX-E30, as room made once before a refusal: a picture that was refused is now made (section 6.6) |
| LTX-E7 | B | D | Studio shows the plan: sizes and frame counts that do not fit are greyed out with the reason and the numbers; a memory meter; a question before a Brave job | [x] built 2026-12-26, with `NEXUS_MEDIA_PLAN_ROUTE=1` on the runtime: sizes with needed and free memory and the time, greyed out with the numbers, a question for a tight one; no frame counts, because the planner has no law for the clip engines yet ([page](../features/studio-recipes.md)) |
| LTX-E8 | C | E | Join the frontier with `nexus-fit`: proven model loads and context sizes for language models | [ ] |

### 4.2 Queue and lanes
| Id | Rank | Repo | Row | Status |
|---|---|---|---|---|
| LTX-E9 | B | E | **Lanes on the job registry.** A lane per resource or provider (local CPU, local GPU, each provider); set once from the stored spec; unknown lane falls back to local; `NEXUS_PARALLEL_LANES=0` runs one job at a time; the active set is a list | [ ] |
| LTX-E10 | B | E | **Provider job id and orphan cancel** for jobs sent to a gateway, a peer or a 9router provider: store the id when the provider accepts, cancel on the next boot what a crash left running, bounded network time, safe to repeat | [ ] |
| LTX-E11 | B | E | **Never-wait device lease** for short side steps (prompt rewrite, thumbnail, classifier) on top of `gpu_safety::lock()`; on refusal use a CPU path | [ ] |
| LTX-N1 | B | N | The same id and cancel contract on gateway jobs, with the id in the receipt, so a client that crashed does not leave paid work running | [ ] |

### 4.3 Tools, recipes and the assistant
| Id | Rank | Repo | Row | Status |
|---|---|---|---|---|
| LTX-E12 | B | E | **Recipes as data.** `registry/media-recipes.json` with a schema: id, mode, engine, adapter, trigger phrase, strength range, required inputs, devices, licence id. Adapters are fetched on first use behind the licence gate | [~] built 2026-12-26 as opt-in `NEXUS_MEDIA_STUDIO=1`: file, schema, lists with licences and what is missing ([page](../features/media-recipes.md)). Left: fetching with one click |
| LTX-D1 | B | D | Studio home becomes a tool gallery: one entry per recipe, quick search, deep link `nexus://studio/<tool>` (allow-listed like `nexus://add_mcp`) | [x] built 2026-12-26 with the switch of LTX-E12: gallery, search, form, jobs with results, `nexus://studio/<recipe>` ([page](../features/studio-recipes.md)) |
| LTX-E13 | B | E | **Prompt rewrite with rules.** Off, auto or manual; local model by default; trigger phrase kept and re-checked; no second rewrite; same seed gives the same rewrite; a failure uses the typed prompt. The content gate checks the typed **and** the rewritten prompt | [x] built, measured and **left out** 2026-12-26: with a 2B chat model pictures match the request less (section 6.6). To be tried again only with a better model and a gain on the same 48 prompts |
| LTX-E14 | B | E | **Assistant as a queue client.** Job numbers per turn, stable ids with input equality so a retry returns the first job, a cap per turn, dependent jobs wait for their source; tools state what they cannot do | [x] built 2026-12-26 with the switch of LTX-E12: `nexus --media URL` and `POST /v1/nexus/jobs/media-turn` ([page](../features/media-assistant-queue.md)) |
| LTX-E15 | C | E | An adapter that does not match the model is **reported**, never skipped silently (check `image_lora.rs` first) | [x] built 2026-12-26: an adapter with layers the engine cannot apply is refused with their number, and the answer names what was applied |
| LTX-D2 | C | D | Assets page over the output registry: path-free ids, thumbnails, "ask about this" | [x] built 2026-12-26 as the card "Stored files" in Studio: list with small pictures, filter, search, open, "Ask about this" in Chat, "Change this picture" with a recipe ([page](../features/studio-assets.md)). No delete button: the runtime has no route for it |

### 4.4 Remote from a phone
| Id | Rank | Repo | Row | Status |
|---|---|---|---|---|
| LTX-E16 | B | E | **LAN Remote core.** One-time grant (5 minutes, single use) exchanged for a device session; revoke list; failed-exchange limit; no cookies; signed media URLs scoped to one asset in 5-minute buckets (expired gives 403, not 401); a separate listener with a fail-closed allow-list; path-free answers; keep-awake only on mains power | [ ] |
| LTX-D3 | B | D | Desktop Remote page: QR (reuse `settings_pack::qr_rows`), device list, revoke | [ ] |
| LTX-N2 | C | N | Beyond the LAN (LTX's stated non-goal): carry the Remote surface over the peer swarm's end-to-end channel, so no central relay is needed | [ ] |

### 4.5 Models and pipelines
Rows here touch files of the "omnimodal generative cortex" (OGEC) and native runtime (NRT) threads. This thread
does not edit those files; the rows were handed to the coordinator for their owners.

| Id | Rank | Repo | Row | Status |
|---|---|---|---|---|
| LTX-E17 | B | E | Windows with carry frames and a reference still for the native clip, to pass 16 frames under the same memory; measure drift with the existing trail score before keeping it | [ ] OGEC |
| LTX-E18 | B | E | Learned motion: test a motion module of the AnimateDiff family (LongAnimateDiff, 16 to 64 frames) against Text2Video-Zero on the same prompts; keep only with a measured gain; check weight licences first | [ ] NRT |
| LTX-E19 | B | E | Negative prompts for few-step models by steering the cross-attention output (NAG idea): measure prompt adherence against the cost of one more attention pass | [ ] NRT |
| LTX-E20 | C | E | Gradient-estimation denoise loop (fewer steps): benchmark on SD 2.1 and SDXL | [ ] NRT |
| LTX-E21 | C | E | Two stages: small first pass, latent upscale, short refine: benchmark on SDXL | [ ] NRT |
| LTX-E22 | B | E | **Permissive fast picture model.** Study Z-Image-Turbo (Apache-2.0, 6B, 8 steps) as the licence-clean partner of SD-Turbo (Stability community licence): size, text encoder, CPU cost, what a native loader needs. Checked 2026-12-22: the weights are 22.9 GiB, so it cannot load on the 15 GB cloud machine (section 4.5.1) | [ ] |
| LTX-E23 | C | E | LTX-2.x through a **separate helper process** (their Apache-2.0 pipelines), for machines with a 16 to 24 GB GPU: text, image and audio to video with sound. Weights only with `--accept-licence`. It is GPU work, so the GPU safety rule applies in full. A helper is a bridge, not the native runtime | [ ] |
| LTX-E24 | C | E | Research: what a native LTX-class engine needs (22B transformer, Gemma 4 12B encoder, video and audio VAE). Needs the GPU path, which is parked (MDC) | [ ] |
| LTX-E25 | C | E | Invisible marks (VideoSeal, AudioSeal) beside the signed mark, opt-in, with a detect route; documented as "not a signature" | [ ] |
| LTX-E26 | B | E | Licence ids `ltx-2-community` and `ltx-2x-community` in licence detection and pools (LIC): opt-in, not permissive, revenue notice shown at accept, derivatives inherit the licence, hub items carry the licence text | [x] built 2026-12-26, in the engine and NEXUS Desktop: detection, pools, model card names and the revenue notice before a licence is ticked ([page](../features/licence-detection-and-pools.md)). P2P-AI's own list does not have the two ids yet and refuses them as unknown |
| LTX-E27 | C | E | Control pre-processors with permissive weights (depth, pose) and training recipes as data for native LoRA training | [ ] |
| LTX-E28 | A | E | **Load SD-Turbo without the 3 GiB bump** (found by the planner's measurement, section 6.2). The engine kept 4.70 GiB but peaked at 7.74 GiB while loading, so a machine with 8 GiB free could not start. The U-Net is now read one tensor at a time | [x] built, on by default: load peak 7.74 to 5.01 GiB, median load time 7.5 to 6.4 s, same weights, model hash and pixels; `NEXUS_SD_LOAD=buffered` is the old loader (section 6.3) |
| LTX-E29 | B | E | **Sliced attention for large pictures** (same measurement). The denoiser's working memory grew with the square of the cells: 0.85 GiB at 512 pixels, 3.50 GiB at 768. The attention can now be computed 64 rows at a time. Tolerance against the default picture: no colour value more than 1 of 255 away | [x] built, opt-in (`NEXUS_SD_ATTENTION=sliced`, or by the planner when allowed): 3.50 to 0.50 GiB at 768 pixels, steps about 10 to 25 % faster; largest difference in 7 real pictures 1 of 255 (section 6.3) |
| LTX-E30 | B | E | **Let the planner pick the decoder and guard a real job** (same measurement). The banded decoder is exact and uses less than half the working memory, but it is slower than the full one up to 640 pixels (about equal at 768). With the hook on, the planner uses the full decoder when it fits, falls back to banded, refuses a job that cannot fit before anything is loaded, and learns from every finished job | [x] built, opt-in (`NEXUS_MEDIA_PLAN_HOOK=1`), SD-Turbo text-to-image only; the default path is unchanged; pictures through the hook are bit-identical to the default path (section 6.3) |
| LTX-E31 | B | E | **Native diffusion transformer engine with flow-matching samplers** (asked by the coordinator 2026-12-22; `OGEC-8` waits on it). The runtime makes pictures with U-Net models only (SD 2.1, SD-Turbo, SDXL). Three steps, each kept only with a measured gain: (0, done) run the reference pipeline of Sana-Sprint 0.6B and Sana 0.6B on the cloud machine against SD-Turbo on the same prompts and record time, peak memory and a CLIP score; (1) build a Sana-class engine: transformer with linear attention, the 32x autoencoder decoder, Gemma-2 2B hidden states as the text encoder, a velocity (flow-matching) sampler and the few-step consistency sampler; (2) wire the Z-Image, FLUX.1 and SD3 model code that the tensor library already ships, for machines with more memory. Size, candidates and verdict: section 4.5.1 | [~] NRT, OGEC. Step 0 done 2026-12-22 (section 4.5.2): Sana-Sprint passes the gate at 1,024 pixels (28 s against 46 s for SD-Turbo, one correct picture instead of copies) and ties at 512. **Step 1 done 2026-12-26** (section 4.5.3), opt-in `NEXUS_SANA=1`: a native Sana-Sprint engine paints 1,024 pixels in 26 s where the reference needs 40 s, with 7.4 GiB at the peak. `OGEC-8` has its flow model. Step 2 is open and needs a machine with more memory |
| LTX-E32 | A | E | **Give SD-Turbo the convolution kernel SDXL already has** (found by step 0 of LTX-E31). On the same machine and weights PyTorch needs 2.1 s for a step and 6.1 s for the decoder at 512 pixels; our engine needs 7.1 to 9.5 s and 28 to 34 s. `sd_blocks/fast.rs` holds a faster 3x3 convolution that took SDXL's decoder from 35.2 to 10.7 s and its U-Net pass from 18.3 to 9.2 s (2026-12-12), but SD-Turbo still runs on the tensor library's kernel. Same tolerance as LTX-E29 (at most 1 of 255), opt-in first, memory of the re-laid kernels measured. A Sana engine needs this kernel too, because its decoder is almost all convolutions | [x] opt-in `NEXUS_SD_KERNELS=fast` (section 6.4): 512 pixels in 10.5 instead of 40 s, 768 in 24.7 instead of 83.5 s, at most 1 of 255 apart, no extra memory for weights |
| LTX-E33 | B | E | **The planner knows Sana-Sprint** (found by step 1 of LTX-E31: its first picture loads 6 GiB, and nothing stopped it on a machine without them). Limits, a memory law and stage times fitted to real pictures; the hook of LTX-E30 guards the job | [x] built 2026-12-26 with the opt-in hook of LTX-E30: refused before anything is loaded, same pixels when it runs (section 4.5.3) |
| LTX-E34 | B | E | **The accepted-licence list holds for media models** (found by LTX-E26: only chat models went through the licence gate, so a list set by the operator did not stop a picture, music or speech model). Every media loader asks the gate before it reads a weight, also for text models inside picture models and for adapters | [x] built 2026-12-26: 403 outside the list, nothing changes without one ([page](../features/licence-detection-and-pools.md)) |
| LTX-N3 | C | N | Research: spread guided tiles or decode bands of one job over peers (their "tiled data-parallel" and "distributed decoder"), blended by the requester | [ ] |

### 4.5.1 LTX-E31: candidates, size and verdict (written before step 0; its result is in 4.5.2)

Checked 2026-12-22 at source: the model cards and file lists on the model hub, and the source of the tensor
library in the Cargo registry. No weights were fetched and no code was written for this row.

**What is already there.** The tensor library the runtime uses (`candle-transformers` 0.11.1, MIT or Apache-2.0,
already in `Cargo.lock`) ships model code for Z-Image (transformer, 16-channel autoencoder, Qwen3 text encoder,
flow-matching scheduler; 2,801 lines), for FLUX.1 (also GGUF-quantised) and for the SD3 and SD3.5 transformer.
The runtime uses none of it: `image_diffusion_candle.rs` imports only the Stable Diffusion U-Net, CLIP and
autoencoder. The library has no code for Sana, for its 32x autoencoder (DC-AE), or for Wan and its UMT5 encoder.

**Candidates.** Sizes are the published files; "f32" and "f16" say how the file stores the numbers. On a CPU the
engine computes in f32, so an f16 file takes twice its size in memory.

| Model | Licence on the model card | Gated | Published weights | Fits the 15 GB cloud machine | Code in the tensor library |
|---|---|---|---|---|---|
| Sana 0.6B, 512 pixels (NVIDIA), 20 steps | Apache-2.0; the Gemma Terms of Use apply to its Gemma-2 2B text encoder | no | transformer 2.20 GiB (590M parameters, f32), autoencoder 1.16 GiB, text encoder 4.87 GiB | **yes**: 8.2 GiB with everything loaded | no |
| Sana-Sprint 0.6B, 1,024 pixels, 1 to 4 steps | same | no | transformer 1.11 GiB (f16), same autoencoder and text encoder | **yes** | no |
| Z-Image-Turbo, 8 steps | Apache-2.0 | no | transformer 22.9 GiB (f32), text encoder 7.5 GiB | no | yes |
| FLUX.2 klein 4B, 4 steps | Apache-2.0 | no | transformer 7.22 GiB (f16, so 14.4 GiB in memory), text encoder 7.5 GiB | no | no (FLUX.1 only) |
| FLUX.1-schnell, 4 steps | Apache-2.0 | yes (accept on the hub) | transformer 22.1 GiB (f16); a third-party GGUF file is 11.8 GiB; T5 text encoder 8.9 GiB | no in practice: the quantised transformer leaves about 3 GiB for everything else | yes, also quantised |
| Lumina-Image 2.0 | Apache-2.0; Gemma text encoder | no | transformer 9.72 GiB (f32), text encoder 9.74 GiB | one part at a time only, and too slow (2.6B parameters, many steps with guidance) | no |
| SD3 Medium, SD3.5 Medium | Stability licences (card tags `stabilityai-nc-research-community`, `stabilityai-ai-community`) | yes | transformer 3.9 and 4.6 GiB (f16) | yes without the T5 encoder, but gated, so no unattended fetch | yes |
| Wan 2.1 T2V 1.3B (video) | Apache-2.0 | no | transformer 5.29 GiB (f32), UMT5 text encoder 21.2 GiB (f32), autoencoder 0.47 GiB | transformer yes, text encoder no | no |
| LTX-Video and LTX-2.x (video) | Lightricks licences (section 1) | no | 8.73 GiB and up | not considered: these weights are never fetched without the owner | no |

**Why Sana first.** It is the only candidate that has open terms, is not gated and fits the cloud machine with
room. Its autoencoder shrinks the picture 32 times a side, not 8, so the transformer sees 256 tokens for a
512 pixel picture and 1,024 tokens for a 1,024 pixel picture. SD-Turbo's U-Net works on 4,096 cells at 512 pixels.

**Expected cost on the 4-core cloud machine. These are estimates, not measurements.** They scale the measured
SD-Turbo step (8.0 s at 512 pixels, table in `docs/features/media-job-planner.md`) by the count of multiply-adds:
about 3.4 x 10^11 for one pass of the SD U-Net at 512 pixels (the figure usually quoted for it) against 590M
parameters times the token count for Sana.

| Job | Passes | Estimated denoise time | Note |
|---|---|---|---|
| SD-Turbo, 512 pixels, 1 step (measured) | 1 | 8.0 s | decoding adds 30.9 s with the full decoder, 2.3 s with the tiny one |
| Sana 0.6B, 512 pixels, 20 steps with guidance | 40 | about 140 s | slower than SD-Turbo at this size |
| Sana-Sprint 0.6B, 512 pixels, 2 steps | 2 | about 7 s | trained for 1,024 pixels; quality at 512 unknown |
| Sana-Sprint 0.6B, 1,024 pixels, 2 steps | 2 | about 28 s | SD-Turbo cannot do this size here: the fitted law puts its working memory near 10.5 GiB at 1,024 pixels (outside the measured range) |

Not estimated: the 32x autoencoder's decode time and the text encoder's time for Sana's long prompt template. Step
0 measures both. For SD-Turbo on this machine the decoder, not the denoiser, is the larger part, so the new
autoencoder's decode time may decide the result. The claimed gain is therefore: 1,024 pixel pictures on a 15 GB
machine at all, a text encoder that follows prompts better (the authors' claim, not ours), and weights under
Apache-2.0. The plain 20-step Sana model does not beat SD-Turbo on speed.

**Honest size.**

- Step 0, reference run in Python: half a working session. It needs a yes to fetch the Sana weights with
  `--accept-licence` (about 8.3 GiB per model; the text encoder falls under the Gemma terms), as was done for
  SD-Turbo.
- Step 1, Sana-class engine on `candle-core` and `candle-nn`, no new crate: transformer with linear attention and
  a convolution feed-forward (about 700 lines), autoencoder decoder (about 600), Gemma-2 hidden states and the
  prompt template (about 150), samplers in `ogec_sampler.rs` (about 250: velocity model with Euler and a
  second-order solver for Sana, the consistency sampler for Sana-Sprint), loader, switch, safeguards, planner law
  and route (about 500), tests and layer-by-layer comparison scripts against the reference (about 600). About
  2,800 lines and three to five working sessions of one thread. The long part is proving every layer equal to the
  reference, not writing the code.
- Step 2, wiring the shipped Z-Image, FLUX.1 and SD3 code: about 800 lines and one to two sessions. Its real
  pictures cannot be made on the cloud machine, because none of those weights fit. Proof would be a tiny
  random-weight model in the cloud plus a run on the owner's PC: Z-Image needs about 32 GB of memory on the CPU,
  and on the GPU it is GPU work under the display-safety rule, which needs the owner's yes.

**Verdict.** Worth doing in this order, with step 0 as the gate.

1. Do step 0 first. It is cheap and decides the rest. Keep going only if Sana-Sprint beats SD-Turbo on at least
   one of speed, accuracy (CLIP score, text in the picture) or memory at a size both can make.
2. If it does, step 1 is worth its size: it gives the runtime its first transformer picture engine and the
   flow-matching sampler `OGEC-8` waits on, on a model that fits the cloud machine, so every claim can be measured
   here. `OGEC-8`'s token-skipping test can then run on Sana. FLUX.1-schnell itself stays out of reach of the
   cloud machine.
3. Step 2 is small but cannot be proved in the cloud. Do it after step 1, when a PC slot is free.
4. Not worth doing now: FLUX-class models on the CPU (12B parameters is about 25 minutes of denoising for a 512
   pixel picture on 4 cores, by the same estimate), Lumina-Image 2.0 (hours per picture), and SD3 (gated,
   restricted licence).
5. This row does not deliver LTX's own video models. They need this engine plus a video autoencoder and a much
   larger text encoder (row LTX-E24). The smallest open video transformer found is Wan 2.1 T2V 1.3B (Apache-2.0);
   its 21.2 GiB text encoder is what keeps it off the cloud machine.

### 4.5.2 LTX-E31 step 0: Sana against SD-Turbo, measured (2026-12-22)

The owner agreed to fetch and measure the Sana models. Method: the authors' reference code (diffusers 0.43.0, torch
2.16.0) for all three models on the 4-core cloud machine, numbers in f32 (Sana's text encoder in bf16, as stored),
eight prompts, seed 7, every part in its own process. Script and manual:
[`ltx-e31-sana-step0`](../commands/ltx-e31-sana-step0.md). Pictures and raw numbers: `HistoryTest/runs/2026-12-22_151440Z_runtime-ltx-sana_488b82f`.

Seconds are medians of eight pictures with the model already loaded:

| Model | Pixels | Steps | Text | Denoise | Decode | **Whole picture** | CLIP score | Hard prompts right, of 5 |
|---|---|---|---|---|---|---|---|---|
| SD-Turbo | 512 | 1 | 0.1 | 2.2 | 6.1 | **8.4** | 0.347 | 2 |
| SD-Turbo | 512 | 2 | 0.1 | 4.1 | 6.1 | **10.3** | 0.342 | 2 |
| SD-Turbo | 512 | 4 | 0.1 | 8.3 | 6.1 | **14.5** | 0.340 | 2 |
| Sana-Sprint 0.6B | 512 | 2 | 1.0 | 1.7 | 5.6 | **8.4** | 0.346 | 3 |
| Sana 0.6B | 512 | 20 | 1.7 | 30.4 | 5.5 | **37.5** | 0.349 | 5 |
| SD-Turbo | 1,024 | 2 | 0.1 | 19.7 | 26.2 | **46.1** | 0.341 | 0 |
| Sana-Sprint 0.6B | 1,024 | 1 | 1.0 | 2.5 | 22.5 | **26.0** | 0.357 | 4 |
| Sana-Sprint 0.6B | 1,024 | 2 | 1.0 | 4.6 | 21.9 | **27.6** | 0.350 | 4 |

"Hard prompts right" was judged by eye by one judge (Claude), so it is an opinion with the pictures to check it: exactly three
blue cups; the word HELLO spelled right; one black cat on an open book beside a lit candle; one small red boat; a
yellow robot with a sunflower. No Sana-Sprint picture spells HELLO right (it writes "helo", "hebo"); Sana with 20 steps
does. SD-Turbo at 1,024 pixels paints copies: six foxes for one, dozens of cups for three.

Peak memory of each part alone, the Python libraries (about 0.4 GiB) included:

| Model | Text encoder | Denoiser | Decoder |
|---|---|---|---|
| SD-Turbo, 512 / 1,024 pixels | 1.5 GiB | 3.9 / 4.5 GiB | 1.5 / 4.4 GiB |
| Sana-Sprint, 512 / 1,024 pixels | **4.5 GiB** | 2.7 / 2.7 GiB | 1.7 / 3.4 GiB |

**What it says.**

* **Speed.** At 512 pixels the two are equal. At 1,024 pixels Sana-Sprint takes 40 % less time. For the
  same number of steps its denoiser is 2.4 times as fast as SD-Turbo's at 512 pixels and 4.3 times as fast at 1,024.
  At 1,024 pixels the decoder takes about 80 % of its time.
* **Accuracy.** The CLIP score does not separate the models: all eight means lie between 0.340 and 0.357, and single
  prompts scatter more than that. The pictures do. Sana follows the hard prompts better at both sizes.
* **Resource use.** The denoiser needs about 30 % less memory and hardly more at 1,024 pixels than at 512. The text
  encoder needs 3 GiB more than SD-Turbo's, so everything loaded at once is about 8 GiB against 5.
* **The estimates of 4.5.1 were too high for Sana**: 7 and 28 s of denoising were expected for two steps at 512 and 1,024
  pixels, scaled from our own engine's step; the reference needs 1.7 and 4.6 s. The larger part of that difference is
  not Sana. It is our engine.

**The finding that matters most: our engine is 3 to 5 times slower than the reference on the same model.** Same
machine, same weights, both f32, 512 pixels:

| Part of SD-Turbo | PyTorch | NEXUS now | |
|---|---|---|---|
| One denoiser step | 2.1 s | 9.5 s, sliced attention 7.1 s | 3.4 to 4.6 times |
| Full decoder | 6.1 s | 28.4 s | 4.7 times |
| One-step picture | 8.4 s | about 38 s with the full decoder | 4.6 times |

A Sana engine built on the same kernels would inherit that gap: its 22 s of decoding could become well over a minute.

**Verdict.** The gate of 4.5.1 is passed, on speed and on following the prompt, at 1,024 pixels. The order changes:

1. **LTX-E32 first** (done the same day, section 6.4: a step now takes 2.6 to 2.8 s and the full decoder 3.9 to 4.2 s). Give SD-Turbo the convolution kernel SDXL already uses. It is small, it helps the model people
   have today, and a Sana engine needs it anyway.
2. **Then step 1**, the Sana-Sprint engine, aimed at 1,024 pixels, with the text encoder released before denoising so
   that its 4.5 GiB never stand beside the rest. Its decoder decides the speed, so that is the part to write first.
3. Sana with 20 steps is the best at following prompts and spelling, and 4.5 times slower than SD-Turbo at 512 pixels.
   It shares every part with Sana-Sprint except the sampler, so it comes almost free as an "exact prompt" choice.

**Limits.** Eight prompts and one seed, one judge for the pictures, one machine. Resident memory of the reference is
not our engine's memory. No weights are shipped: Sana is Apache-2.0 by its model card, its Gemma-2 text encoder is under the Gemma
Terms of Use, and a product that downloads it would have to show those terms first.

### 4.5.3 LTX-E31 step 1: the native Sana-Sprint engine (2026-12-26)
Built, opt-in with `NEXUS_SANA=1`. Page: [`native-sana`](../features/native-sana.md). Run: [`2026-12-26_125700Z_runtime-ltx-sana_1c78f1d`](../../HistoryTest/runs/2026-12-26_125700Z_runtime-ltx-sana_1c78f1d/RUN.md).

Same machine as 4.5.2 (4 cores, 15 GiB, no graphics card), same weights, two steps, transformer and decoder in f32. Seconds
are medians of three rounds after loading, both programs measured in one session:

| Part, seconds | Reference, 1,024 px | NEXUS, 1,024 px | Reference, 512 px | NEXUS, 512 px |
|---|---|---|---|---|
| Read the prompt | 3.2 | 0.9 | 1.6 | 0.8 |
| Two denoising steps | 8.7 | 9.4 | 2.9 | 2.9 |
| Decode | 28.5 | 15.9 | 8.1 | 4.4 |
| **Whole picture** | **40.4** | **26.2** | **12.6** | **8.1** |

| Question of 4.5.1 | Answer |
|---|---|
| **Speed** | Two thirds of the reference's time at both sizes. The decoder is 1.7 to 1.8 times as fast as PyTorch's; the denoising steps are equal at 512 pixels and 10 to 30 % slower at 1,024. Against SD-Turbo with the fast kernels of LTX-E32 (512 px, two steps, 10.5 s on 22 December) it is the faster one too |
| **Accuracy** | From the same text states and noise 290 of 3.1 million colour values differ, by 1 of 255. The 8-bit text model moves details of the picture (32 dB at 1,024 px, 36 dB at 512); the authors' own `bf16` setting moves them too, a little less (37 dB) |
| **Resource use** | 5.9 GiB loaded, 7.4 GiB at the highest point of a 1,024-pixel picture. The reference holds about 8 GiB of weights |

**What made the difference.**

* The decoder works in planes and in bands that fit a core's cache. Its enlarging step repeats every value four times, so
  the convolution behind it needs 9 of 16 products.
* Inside the decoder SiLU returned numbers near 1e-35. The next convolution then computed with subnormal numbers, 10 times
  slower. The exponent is held at 40 now; no result moves by more than a rounding step.
* The fixed instruction of about 200 tokens in front of every prompt is read once, when the model loads.

**What the work found on the way**, and fixed for every model:

* Models that are copied to 8 bits when they load were packed on one core. All cores do it now, with the same bytes: converting Qwen 2.5 0.5B to `q8_0` takes 3.9 instead of 7.8 s, to `q4_0` 4.8 instead of 7.7 s.
* Gemma 2 loads from Hugging Face folders. The test of that showed an older fault: word lists of the SentencePiece kind
  (Gemma, Llama 2, TinyLlama, Phi-3, Mistral) in a `tokenizer.json` were read as GPT-2 lists. Prompts were split into the
  wrong pieces and answers showed `▁` in place of spaces. Four public lists are now split exactly as Hugging Face does it.

**The job planner knows the engine (LTX-E33, same day).** Its memory law was fitted to seven real pictures and is at most 0.3 % off for three others; the time is 0.4, 1.4 and 13 % off. With the hook of LTX-E30 on, a picture that would not fit is refused before the model is loaded. Section 2l of the
[planner page](../features/media-job-planner.md) has the table.

**Not built, with the reason.** Releasing the text model before denoising, as 4.5.2 proposed, would save 2.6 GiB between two
pictures and cost about 16 s of loading for each one; the whole engine is released after the idle time instead. Sana with 20
steps shares every part except the sampler, but it is slower than Sana-Sprint and needs a second pass per step: it waits
until somebody needs its spelling. Step 2 (Z-Image, FLUX.1, SD3 for bigger machines) needs a machine with more memory.
**Open:** a check on Windows and on a processor without AVX-512 (`LTX-PC-5`).

### 4.6 Engineering habits
| Id | Rank | Repo | Row | Status |
|---|---|---|---|---|
| LTX-X1 | A | E, I, T | **Conflict mender.** For the append-only project logs, keep both sides' entries in order and remove the markers; refuse every other file; a check that fails when any conflict marker is left in a tracked text file | [x] section 6.1 |
| LTX-X2 | B | E, I | Generated contracts with a drift check: the route list becomes front-end types, and CI fails when the generated file differs from the committed one | [ ] |
| LTX-X3 | C | E, I, T | Write the service-boundary rule into the contributor guides: tests fake only at the side-effect boundary; one place logs tracebacks | [~] in this repository since 2026-12-26 (`CONTRIBUTING.md`, section 5); the IDE and TandemForge follow |
| LTX-X4 | C | E | A "measuring cells" page for PC runs (mains power, sleep block, background users, cold and warm) used by every thread that measures on the owner's PC | [x] 2026-12-26: [measuring on a PC](../guides/measuring-on-a-pc.md) |
| LTX-X5 | C | E | Listing pattern for the NEXUS MCP gateway in editor directories: install configuration only, sign-in discovered from the server, one-time upload tickets | [ ] |
| LTX-X6 | C | D | Updates: a periodic check and "never restart while a job runs" | [x] 2026-12-26: "Look once a day" (off until turned on), and an install waits for running replies, downloads and runtime jobs ([page](../features/claude-desktop.md)). Tried with fakes for the feed and the runtime only: no build with an update feed exists yet |
| LTX-X7 | C | D, I | Hardware floor notice: replace only the tools that cannot run; keep the rest of the app | [ ] |

### 4.7 nexus-p2p-ide
| Id | Rank | Repo | Row | Status |
|---|---|---|---|---|
| LTX-I1 | A | I | Conflict mender and marker check in the repository (LTX-X1), then a "Mend log conflicts" action in Source Control and in agent-worktree merges (SHP-3) | [~] script, tests and manual are in the repository; the Source Control action is open (section 6.1) |
| LTX-I2 | B | I | **Lanes for agent work.** One local lane (the local model and sandbox), one lane per gateway; fixed at enqueue; after a crash the next start cancels gateway work that is still running | [ ] |
| LTX-I3 | B | I | **Before a mission starts:** will it fit and how long, with numbers; joins `budgets.rs` (SHP-14) and `bandwidth_fit_advisor.rs` | [ ] |
| LTX-I4 | B | I | Recipe gallery for development tasks: each recipe names its inputs, has quick search and a deep link | [ ] |
| LTX-I5 | B | I | Phone approvals: pair by QR over the LAN Remote core and allow or decline held runs and writes from the phone; revoke per device | [ ] |
| LTX-I6 | C | I | Numbered, idempotent mission steps: a retry returns the first step instead of running it twice | [ ] |
| LTX-I7 | C | I | One set of screens for the desktop app and the VS Code extension through a host adapter, with a lint rule that forbids direct host calls in shared screens | [ ] |

### 4.8 TandemForge
| Id | Rank | Repo | Row | Status |
|---|---|---|---|---|
| LTX-T1 | A | T | Conflict mender and marker check (LTX-X1) | [x] section 6.1 |
| LTX-T2 | B | T | **Proof frontier for models.** Record which local model and context size finished which kind of step cleanly on this machine; "smallest capable model" picks from proofs, not guesses | [ ] |
| LTX-T3 | B | T | Lanes: one local-model lane (memory), provider lanes beside it, never-wait lease for small steps | [ ] |
| LTX-T4 | B | T | Staged time estimate and budget check before a mission, corrected per machine and model | [ ] |
| LTX-T5 | C | T | Refusals with numbers in the Model Registry ("needs 15.8 GB, this machine has 12.0 GB") | [ ] |
| LTX-T6 | C | T | Approvals page reachable from a paired phone | [ ] |

Totals: 60 rows (LTX-E 34, LTX-D 3, LTX-N 3, LTX-X 7, LTX-I 7, LTX-T 6): 21 done, 6 partial, 33 open (2026-12-26). One of the 21, LTX-E13, is closed because the measurement spoke against it.

## 5. Decisions taken (owner standing rule: go with the recommended option)

1. **Concepts, not code.** Nothing is copied from any Lightricks repository, although Apache-2.0 would allow it for
   LTX-Desktop and LTX-2. ComfyUI-LTXVideo and the Q8 kernels could not be copied anyway.
2. **LTX weights are never bundled** and never fetched without the person's acceptance of the LTX licence. LTX
   stays optional; NEXUS must work without it.
3. **Cautious is our default** budget mode. NEXUS often shares the machine with other work, and the GPU rule of
   2026-12-01 says the display must never be disturbed. Brave needs `confirmed: true` on each request.
4. **Telemetry stays off by default.** We take the allow-list discipline, not the default.
5. **Video-model rows belong to their threads** (OGEC, native runtime). This thread builds the planner, the queue
   rows and the tooling, and leaves the sampler and engine files alone.
6. **A helper process is a bridge.** Running LTX through its Python pipelines does not count as native support
   (owner, 2026-11-30).

## 6. Build log

### 6.1 LTX-X1 conflict mender (2026-12-22)

**What was built.** `scripts/mend_conflicts.py` (Python standard library only), the same file in all three
repositories, with 25 tests and a manual (`docs/commands/mend-conflicts.md`; in TandemForge
`docs/mend-conflicts.md`). After a merge that conflicts in the append-only logs it reads Git's three versions of
each log (base, ours, theirs), keeps every entry of both sides in order (ours first), removes exact duplicates, and
rebuilds the HistoryTest index with the recorder. It refuses anything it is not sure about: both sides changed the
same entry, one side edited what the other deleted, a version is missing, a version already holds markers, a
symlink, a file that is not UTF-8, a file over the size cap. `--check` fails when any tracked text file still holds
conflict markers; the engine's CI runs it in the `e2e-validate` job.

**Why.** Every merge of main conflicts in `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md` and the HistoryTest index,
because every thread adds an entry at the top. In December conflict markers were committed and pushed in the changelogs of two sibling repositories. The
idea comes from Lightricks' Kintsugi (resolve what is safe, flag the rest) and from LTX Desktop's rule that the
repository checks itself.

**Measured.**

| Check | Result |
|---|---|
| Unit tests (real Git merges in temporary repositories) | 25 of 25 pass in 3.3 s |
| A real two-sided merge of the engine's logs in a scratch worktree (each side adds one changelog entry, one security entry and one HistoryTest run; logs of 1.2 MiB with 961 entries and 1.3 MiB with 845 entries; 2,665 run folders) | Git stopped with 4 conflicted files; the mender fixed all 4 and staged them in 1.14 s; both sides' entries are present once; `--check` then found 0 markers; the recorder's `verify` accepted both new runs |
| `--check` over the whole engine tree (26,851 tracked files) | 1.18 s |

By hand the same merge takes several minutes and is the step where markers slipped through.

**Evidence.** HistoryTest run `2026-12-22_113601Z_tools-mender_b080736` in nexus-engine (unit tests, the real merge and the marker check in one log). The copies in nexus-p2p-ide and TandemForge have their own runs, named in each repository's security log.

**Used for real, and one fix (2026-12-22).** The tool has mended the real merges of main in all three
repositories since: four files of the IDE in 0.56 s, and the engine's logs against 17 new commits from main in
1.7 s. No entry was lost. The roadmap table and the two generated census files are not logs; the tool leaves them,
and they were resolved by hand and regenerated.

On the IDE's second merge the report said "1 removed" although the merged file was right. The other side had added
a new entry and one blank line after an old entry, and the tool counted the old entry as removed and added again.
Entries in a replaced run are now paired by their heading line, so that case reads "1 edited, 0 removed". A
whitespace edit against a real edit of the same entry is refused as "both sides changed the entry". Three new
tests (28 in all). Replaying the real merge with the fixed tool gives the same file. Evidence: nexus-p2p-ide run
`2026-12-22_121201Z_tools-mender_3f9d90a` (tests, marker check and the replay), TandemForge run
`2026-12-22_121233Z_tools-mender_45a68d5`; the engine's run is linked from its changelog entry.

**Open.** A "Mend log conflicts" action in the IDE's Source Control (LTX-I1). The Windows check LTX-PC-1 passed on 2026-12-22.

### 6.2 LTX-E1 to LTX-E5 media job planner (2026-12-22)

**What was built.** `crates/nexus-runtime/src/media_plan.rs` (pure logic: price, memory law, verdicts, ladder,
proofs and failures, staged time estimate, state file), `media_plan_route.rs` (`POST /v1/nexus/media/plan`, off
unless `NEXUS_MEDIA_PLAN_ROUTE=1`), the probe `examples/media_plan_probe.rs` and the script
`scripts/real/media_plan_cells.py` that measures real pictures and fits the law. Manual:
`docs/features/media-job-planner.md` and `docs/commands/media-plan-cells.md`.

**Measured** (cloud container, 4 cores, 15 GiB; SD-Turbo on the CPU; 26 real pictures, one process each, none
failed; 16 used for the fit, 10 held back):

| | Mean error | Worst error |
|---|---|---|
| Peak memory, held-out pictures | 0.1 % | 0.4 % |
| Total time, held-out pictures | 5.8 % (median 4.4 %) | 21.3 % |

Three findings from the measurement became rows LTX-E28 to LTX-E30: loading peaks 3 GiB above what the engine
keeps (7.74 against 4.70 GiB); from 704 pixels up the denoiser, not the decoder, sets the peak (3.50 GiB at 768);
the banded decoder is slower than the full one at every size while using less than half the working memory.

**Judged on speed, accuracy and resource use.** Speed: a plan is arithmetic on a few numbers and one small file
read; it adds no measurable time to a job. Accuracy: the tables above. Resource use: no memory beyond a state
file of at most 256 KiB; its purpose is to stop jobs that would exhaust the machine.

**Evidence.** HistoryTest runs `2026-12-22_104600Z_runtime-media-plan_b080736` (the measurement and the fit report) and `2026-12-22_113707Z_runtime-media-plan_b080736` (15 unit tests, the live route test, 13 script tests; all pass).

**Not done, said plainly.**

* On this date the planner was not yet called by the production image path. It is since LTX-E30 (section 6.3), opt-in.
* One engine and one machine. `video-zero` answers `unmeasured`.
* LTX Desktop reports that one factor per stage cut their time error from 31 % to 7 % across machines. We could
  not test that claim with one machine. LTX-PC-2 tested it: 20.4 % to 8.3 % (section 6.5).

### 6.3 LTX-E28 to LTX-E30 picture engine (2026-12-22)

**What was built.** The streamed load and the second attention kernel in `image_diffusion_candle.rs` and
`sd_blocks/fast.rs`; a planner that knows decoders that are not loaded yet and the sliced kernel (`media_plan.rs`); the
opt-in hook `media_plan_hook.rs`, called from one branch in `image_produce.rs`; the comparison tool
`examples/sd_turbo_paths.rs`. Manual: `docs/features/media-job-planner.md` sections 2i and 2j.

**Measured** (cloud container, 4 cores, 15 GiB; SD-Turbo on the CPU; real pictures):

| | Before | After |
|---|---|---|
| Peak while loading | 7.74 GiB | 5.01 GiB |
| Load time (median, file cached) | 7.5 s | 6.4 s |
| Denoiser working memory at 768 x 768 | 3.50 GiB | 0.50 GiB with sliced attention |
| One step at 768 x 768 | 20.3 s | 15.2 s with sliced attention |
| Planner's need, cold 512 x 512 picture (banded, with margin) | 8.1 GiB | 5.8 GiB |
| Planner's need, cold 768 x 768 picture (banded, with margin) | 8.6 GiB | 6.4 GiB with sliced attention, 8.6 GiB without |
| Free memory at which Cautious starts a cold 512 x 512 picture (need is at most 70 % of it) | 11.6 GiB | 8.3 GiB |

**Same picture?**

| Comparison | Pictures | Result |
|---|---|---|
| Old loader against new loader | 2 | bit-identical, same model hash |
| Banded decoder against full decoder | 3 | bit-identical |
| Default path against the hook | 2 (cold and warm) | bit-identical |
| Whole attention against sliced attention | 7 | at most 1 of 255 per colour value; 0.038 % of the values differ in the worst case; 82 to 91 dB |

The planner's law was fitted again to 25 new pictures, because the engine changed. On the 7 held-out pictures
peak memory is off by 0.1 % on average and 0.3 % at worst, total time by 7.9 % and 15.3 %.

**Judged on speed, accuracy and resource use.** Speed: loading and, with sliced attention, every step got faster.
Accuracy: tables above. Resource use: that is the gain. Sliced attention stays opt-in all the same, because the rule is
that a default picture never changes, and it changes last bits.

**Evidence.** `HistoryTest/runs/2026-12-22_135100Z_runtime-media-plan_061f08b` (memory, times, pictures) and `HistoryTest/runs/2026-12-22_151053Z_runtime-media-plan_27b659c` (all tests of the crate, a
real request through the hook, end-to-end tiers 1 and 2).

**Not done, said plainly.**

* On this date the picture engine had not run on Windows. It has since: LTX-PC-2 (section 6.5).
* Image-to-image, SD 2.1 multi-step, SDXL and video are not planned by the hook, and SD 2.1 still loads the old way.
* The decoder's weight file is still read whole (0.3 GiB for a moment). That is what is left of the bump.

### 6.4 LTX-E32 fast kernels for SD-Turbo (2026-12-22)

**What was built.** `NEXUS_SD_KERNELS=fast`, read once when SD-Turbo loads. `sd_blocks/conv.rs` (new) holds one convolution
type for 3x3 and 1x1 kernels with three ways to compute it: one product (small planes), the same product in bands that fit
a core's cache, and Winograd's F(2x2, 3x3) for planes of 2,048 pixels and more. `sd_blocks/par.rs` (new) runs normalisation,
activations, additions and upsampling on all cores in one pass. The kernels read the model's own tensors: the first version
kept a re-laid copy of every convolution, as SDXL does, and was changed because the copy was not needed. Manual:
`docs/features/media-job-planner.md` section 2k.

**Where the time was.** The row expected the convolution alone to close the gap. It did not. Profiling the first version showed four more
parts, each measured before and after:

| Finding | Before | After |
|---|---|---|
| Large planes: the unfolded input, up to 2.4 GB for one decoder layer, went to main memory and back | the cores waited for memory | bands of 2 MiB per core, then Winograd |
| 1x1 convolutions in the decoder used the tensor library's general path | 430 and 277 ms per picture | 58 and 45 ms |
| Element-wise layers ran on one core, up to nine passes each | a quarter of a step, a third of the decoder | all cores, one pass |
| The vectorised exponential ran with narrow instructions, because the closure given to the CPU dispatch was not inlined | normalisation with SiLU 110 ms (62 ms with the plain exponential) | 45 ms, with a macro that compiles the whole function per instruction set |

**Measured** (cloud, 4 cores with AVX-512, 15 GiB; real pictures, 2 steps, no loading, one process each):

| Picture | Default before this row | Default now, same bits | `fast` | PyTorch, same machine |
|---|---|---|---|---|
| One step, 512 pixels | 7.1 to 9.5 s | 6.7 to 7.7 s | **2.6 to 2.8 s** | 2.1 s |
| Full decoder, 512 pixels | 28.4 s | 24.3 s | **3.9 to 4.2 s** | 6.1 s |
| Whole picture, 512 pixels, full decoder | about 45 s | 40.0 s | **10.5 s** | 10.3 s |
| Whole picture, 768 pixels, full decoder | about 124 s | 83.5 s | **24.7 s** | not measured |
| Peak while making 768 pixels, full decoder | 8.3 GiB | 8.35 GiB | **6.60 GiB** | not measured |
| Kept after loading, full decoder | 4.83 GiB | 4.83 GiB | 4.83 GiB | |

**Same picture?** Default before against default now: bit-identical (the archived SHA-256). Default against `fast`: five pictures from 256 to 768 pixels, each with the banded and the full decoder: at most 1 of 255 per colour value, 0.06 % of the values differ in the worst case, 80 to 87 dB.

**Judged on speed, accuracy and resource use.** Speed: 3.3 to 3.8 times faster with the full decoder. Accuracy: inside the tolerance of LTX-E29.
Resource use: nothing extra kept, up to 2.7 GiB less at the peak. It stays opt-in, because a default picture never
changes and this one changes last bits. Making it the default is a decision for the owner, best taken after LTX-PC-4.

**Evidence.** `HistoryTest/runs/2026-12-22_182555Z_runtime-media-plan_66a80cc` (pictures, times, memory, comparisons, tests).

**Not done, said plainly.**

* One processor type when this was written. AVX2 and Windows were measured on 2026-12-26 (LTX-PC-4 in the table of PC checks).
* SDXL keeps its own kernels. They got the cache-sized bands (same bits, unit-tested); its times were not measured again. Winograd and the 1x1 path would
  probably help it as well and need their own picture check.
* F(4x4, 3x3) was tried in isolation: about 25 % off the decoder's convolutions for twenty times the rounding error. Not built.
* The U-Net's three stride-2 convolutions keep the tensor library's kernel.

### 6.5 LTX-PC-2: the planner on the owner's Windows PC (2026-12-22)

25 pictures on a 12-core Ryzen 9 5900X with 96 GiB and Windows 11, engine at `e31bc6121` (before LTX-E32), against the law
fitted in the cloud. Nothing was refitted.

| Question | Result |
|---|---|
| Does the memory law carry over? | Yes. Without its margin it is 1.7 % below to 2.5 % above the measured peak in 24 pictures, 8.6 % above in one; with the 5 % margin never below. Kept after loading: within 0.02 GiB |
| Does the time estimate carry over? | Not by itself: 64.4 % mean error on the 7 held-out pictures |
| One factor for everything | 20.4 % mean, 75.5 % worst |
| One factor per stage (LTX-E4) | **8.3 % mean, 30.8 % worst** |
| Streamed load (LTX-E28) | peak 2.73 GiB lower than the old loader (the bar was 2), 4.3 against 4.9 s, same picture |
| Sliced attention (LTX-E29) | at most 1 of 255 apart in 2 pictures (118 and 306 values); 768 pixels in 76 instead of 88 s, working memory 0.54 instead of 3.35 GiB |
| The hook (LTX-E30) | 2 pictures bit-identical to the default path |
| Same pixels as in the cloud? | No: 0 of 25 SHA-256 values are equal. Another processor rounds other last bits; the same was expected between two processor types. Within the PC the comparisons above hold |

The PC's full decoder takes 0.48 of the cloud's time and its step 0.75. No single number describes such a machine, and LTX Desktop's
own report (31 % to 7 % with one factor per stage) is confirmed in kind.

**Limits.** One run per picture; other programs used about a tenth of the processor just before. LTX-PC-1's run shared the
PC with two small model servers, which does not matter for a merge tool.

**Evidence.** `HistoryTest/runs/2026-12-22_160500Z_runtime-media-plan_e31bc61`.

### 6.6 LTX-E6 and LTX-E13, measured (2026-12-26)

**LTX-E6, room before a refusal: kept.** After one SD-Turbo picture the old engine refused a 1,024-pixel Sana-Sprint picture, every
time. The new one drops the idle SD-Turbo and makes it in 64 s with loading. With a chat model in the way it still refuses by
default, and makes the picture in 57 s when the operator allows unloading chat models. Numbers and limits:
[section 2m of the planner's page](../features/media-job-planner.md).

**LTX-E13, details for a short prompt: left out.** 48 typed prompts (objects, animals, places, scenes with counts), SD-Turbo at
512 pixels in 2 steps, seed 1, Gemma 2 2B as the chat model. Every picture is scored with CLIP ViT-B/32 against the **typed**
prompt, because the question is whether it shows better what the person asked for. Same prompt and seed are compared in pairs;
the intervals are bootstrap 95 % intervals of the mean difference.

| Prompt sent to the picture model | CLIP score | Difference to the typed prompt | Better | Worse |
|---|---|---|---|---|
| as typed | 0.318 | | | |
| with the chat model's words behind it | 0.310 | **-0.007** (-0.013 to -0.002) | 18 | 30 |
| with the same fixed words behind every prompt ("soft natural light, sharp focus, detailed, photograph") | 0.312 | **-0.006** (-0.011 to -0.002) | 22 | 26 |

* Both ways lose a little, and the interval leaves zero out. In the pictures, an astronaut on a horse becomes a soldier in armour and
  a bear on a swing sits in the grass: the added words take attention from the typed ones.
* It also costs 3 to 7 s of a chat model per prompt, and the memory of that model. So it loses on accuracy, speed and resource use.
* A free rewrite ("improve this prompt") was read, not measured in pictures: with the usual instruction the small model put people
  into 14 of the first 15 prompts ("John paints a red apple on a wooden table") and lost a count ("three candles" became "Sarah,
  candles"). A stricter instruction stopped that in the 48 answers read; its pictures were not made.
* **Limits.** One picture model, one chat model, one seed, one score. CLIP measures how well a picture fits the words, not how
  pretty it is. The code was taken out before the pull request; prompts, answers, scores and scripts are in the run.

**Evidence.** `HistoryTest/runs/2026-12-26_174500Z_runtime-ltx-studio_465aee1`.

## 7. PC checks

| Id | Check on the owner's Windows PC (A: drive) | Status |
|---|---|---|
| LTX-PC-1 | Mender on a Windows checkout with CRLF settings: same result as on Linux | **passed 2026-12-22**: 28 tests, and the replay of a real merge leaves the same four blob ids as on Linux; run `2026-12-22_153041Z_tools-mender_e31bc61` |
| LTX-PC-2 | Planner cells on the 12-core PC: run `scripts/real/media_plan_cells.py run` with the same grid, then compare. Expected: peak memory within a few percent of the cloud law without refitting; time off by one factor per stage. Record how far one factor for everything and one factor per stage each close the gap (this is the measured gain row LTX-E4 still owes) | **passed 2026-12-22**, section 6.5; run `2026-12-22_160500Z_runtime-media-plan_e31bc61` |
| LTX-PC-3 | LAN Remote pairing from a real phone (after LTX-E16) | open |
| LTX-PC-4 | Fast SD-Turbo kernels on the PC (a processor without AVX-512): speed against the default, and at most 1 of 255 apart. Exact steps: `pc-pass/ltx-pc-4-steps.md` of the project files | **passed 2026-12-26** at engine `fcc344719` ([run](../../HistoryTest/runs/2026-12-26_133200Z_runtime-media-plan_fcc3447/RUN.md)): faster in all twelve pairs. Full decoder 1.9 to 2.5 times (512 pixels 26.4 to 11.3 s and 28.5 to 12.4 s, 768 pixels 56.2 to 26.2 s and 72.3 to 29.5 s), banded decoder 1.4 to 2.4 times. At most 1 of 255 apart in ten comparisons. At 768 pixels the peak falls from 8.2 to 6.7 GiB (full) and from 8.1 to 5.9 GiB (banded). Other programs used 20 to 28 % of the processor |
| LTX-PC-5 | Sana-Sprint on the PC (Windows, a processor without AVX-512): the time of a 1,024-pixel picture, the comparison with the reference numbers part by part, and peak memory against the planner's law. Needs the owner's yes to 7.7 GB of models on the A: drive (Gemma Terms of Use for the text model) | open |
