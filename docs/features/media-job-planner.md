# Media job planner: will this picture run here, and how long will it take? (experimental, `LTX-E1`..`LTX-E4`, `LTX-E28`..`LTX-E30`)

## 1. Overview

Before NEXUS starts a picture or a video it cannot say today whether the job fits in this machine's memory or how
long it will take. A job that is too large is found out the hard way: the operating system kills the process, or
the machine swaps until it is unusable. The media job planner answers both questions first, without touching an
engine and without running anything:

* **Will it run?** It prices the job, predicts its peak memory from a law fitted to real measured runs, and
  compares that with the memory that is free right now.
* **How long?** It gives a time estimate built from the stages of the job (load, text encoding, denoising steps,
  decoding), with a range.
* **What else would work?** When the job does not fit it names a cheaper way to make the same picture, or the
  largest size that would fit.
* **What has this machine already proven?** It keeps a small record of job shapes that really finished here and
  job shapes that really died here. A proof on this machine beats the general law.

The ideas come from LTX Desktop by Lightricks (Apache-2.0): price a job in cells, fit a memory law to measured
cells, a Cautious and a Brave mode, a Pareto proof frontier, and a time estimate corrected stage by stage. Only the
ideas are used; no LTX code is in NEXUS. See `CREDITS.md` and the
[LTX concepts plan](../roadmap/LTX-CONCEPTS-PLAN.md).

The planner is **experimental and opt-in**, in two separate switches:

* **Ask only:** `NEXUS_MEDIA_PLAN_ROUTE=1` opens a route that answers "would this run?". It starts and stops nothing.
* **Plan real jobs (`LTX-E30`):** `NEXUS_MEDIA_PLAN_HOOK=1` puts the planner around every SD-Turbo text-to-image
  request. It picks the decoder, refuses a job that would not fit before anything is loaded, and learns from every
  finished job (section 2i).

With both switches off, which is the default, no planner code runs and a picture request takes the path it always
took. The code lives in `crates/nexus-runtime/src/media_plan.rs` (the logic), `media_plan_route.rs` (the route) and
`media_plan_hook.rs` (the hook, called from one branch in `image_produce.rs`).

This page also covers the two engine changes the measurements led to. They work with or without the planner:

* **SD-Turbo loads its largest file one tensor at a time (`LTX-E28`).** On by default; same picture, bit for bit.
* **Sliced attention (`LTX-E29`).** Off by default; far less memory for large pictures, the same picture up to float
  rounding (section 2j).

## 2. How it works

```mermaid
flowchart LR
  J[job: engine, width, height, frames, steps, decoder, attention] --> V[check against the engine's own limits]
  V --> C[price: latent cells and output pixels]
  C --> L[memory law fitted to measured runs]
  M[memory free now] --> B[cautious budget 70 %, hard wall 92 %]
  S[this machine's state file: proofs, failures, stage factors] --> A
  L --> A[assess: proven here, failed here, or by the law]
  B --> A
  A --> R[ladder: as asked, banded decoder, sliced attention only if allowed, tiny decoder only if allowed]
  R --> P[plan: verdict, admit, reasons, time estimate, largest size that fits]
  P -->|route: NEXUS_MEDIA_PLAN_ROUTE| Q[answer the question]
  P -->|hook: NEXUS_MEDIA_PLAN_HOOK| H[refuse with 503, or load what is missing and make the picture]
  H -->|proof and stage times| S
```

### 2a. Price

A job is priced in two numbers: **latent cells** (`width / 8 x height / 8 x frames`, what the denoiser works on) and
**output pixels** (`width x height x frames`, what the decoder works on). Requests outside an engine's own limits are
refused before any arithmetic. The limits are copied from the engines:

| Engine | Sides | Frames | Steps | Decoders | Law |
|---|---|---|---|---|---|
| SD-Turbo on the CPU (`sd-turbo`) | 64 to 768, multiples of 64 | 1 | 1 to 8 | `banded` (default), `full`, `tiny` | measured, below |
| Zero-shot video on the CPU (`video-zero`) | 64 to 512, multiples of 64 | 2 to 16 | 1 to 100 | none | none yet: answers `unmeasured` |

### 2b. Memory law

For an engine with a law the planner predicts the free memory a job needs:

```
work  = max( denoise_extra(attention, cells), decode_extra(decoder, pixels) )
load  = max( work, decoder_load(decoder) )                while a decoder still has to be loaded
need  = work                                              engine and decoder are already loaded
need  = decoder_weights(decoder) + load                   engine loaded, this decoder not yet
need  = max( load_peak, resident(decoder) + load )        cold start
need  = need x (1 + margin)
```

`denoise_extra` and `decode_extra` are curves with no negative term (constant, linear and square part), so a larger
job never gets a smaller answer. The two parts are joined with `max`, not added, because the engine frees the
denoiser's working memory before it decodes. A decoder that is not in memory yet is loaded before the first denoising
step, so its weights count for the whole job.

### 2c. Verdict

The planner compares the need with the memory that is free now (`avail`):

| Verdict | Meaning | Started by |
|---|---|---|
| `fits` | need is at most 70 % of `avail` (same fraction as the [RAM ceiling](ram-ceiling.md)), or a proof says so | Cautious and Brave |
| `fits_with_change` | the job as asked does not fit, a cheaper rung of the ladder does | Cautious and Brave |
| `over_budget` | need is above 70 % but at most 92 % of `avail` | Brave only, and only with `confirmed: true` |
| `unmeasured` | the engine has no law and no proof | Brave only, and only with `confirmed: true` |
| `wont_fit` | need is above 92 % of `avail`, or the same job already failed here | nobody |

`basis` says what the verdict rests on: `proven_here`, `failed_here`, `law` or `none`. `admit` is the one field a
caller acts on. **Cautious is the default.** LTX Desktop ships with Brave as the default; NEXUS does not, because a
wrong guess on a shared desktop costs the user their other programs.

### 2d. Ladder

When the job as asked does not fit, the planner tries cheaper ways in a fixed order and takes the first that fits:

1. The job as asked.
2. The banded decoder in place of the full one. The picture is the same; only the memory differs.
3. Sliced attention, **only when the request says `allow_sliced: true`**, first with the decoder that was asked for
   and then with the banded one. The picture is the same up to float rounding (section 2j).
4. The tiny preview decoder, **only when the request says `allow_preview: true`**. This is a different, lower
   quality picture, so the planner never picks it on its own. `exact: false` marks such a plan.

`closeness` says how near the planned picture is to the one that was asked for: `identical` (the same pixels),
`rounding` (sliced attention was chosen for a job that did not ask for it) or `preview` (the tiny decoder).

When nothing fits, `largest_square_fit` names the largest square size that would.

### 2e. Proofs on this machine

The state file keeps, for each engine, decoder and attention kernel, two short lists of points (cells, pixels,
frames, memory free before the job, engine loaded or not, decoder loaded or not, measured peak):

* A job is **proven** when a job at least as large in every size finished here with no more free memory than now and
  no larger head start (engine or decoder already in memory).
* A job is **doomed** when a job no larger in any size failed here with at least as much free memory as now and at
  least the same head start.

Only the points that are not covered by another point are kept (a Pareto frontier), at most 32 per list. A caller
brackets a real run with `begin` and `finish`; an attempt that never reports back before its deadline is turned
into a failure by `recover`, so a process that was killed still teaches the planner. A later success at the same
shape removes a wrong failure. Raising `EPOCH` in the source drops all old proofs when an engine's memory behaviour
changes.

### 2f. Time estimate

```
total = load (cold start only) + text encoding + steps x step(cells) + decode(decoder, pixels)
```

Each stage has its own correction factor for this machine, learned from real runs with a moving average (weight
0.3 for the newest run, clamped to 0.02 to 50). A machine with a fast disk and a slow processor is then corrected
in the right stage instead of by one factor for everything. Until a stage has been seen once the estimate carries a
range of plus or minus 50 %; afterwards the range follows the spread that was seen, never below plus or minus 10 %.

### 2g. The law that ships (SD-Turbo on the CPU)

Fitted on 2026-12-22 in the cloud container (4 cores, 15 GiB of memory) to 25 real pictures, one process per
picture: 18 for the fit and 7 held back to check it. No picture failed. This is the second law of that day: the first
one described the engine before `LTX-E28`.

| Kept by the engine after loading | full | banded | tiny |
|---|---|---|---|
| GiB | 4.83 | 4.70 | 4.52 |

Peak while loading: **5.01 GiB** with the banded decoder, 5.14 GiB with the full one (7.74 GiB before `LTX-E28`).
Margin: 5 %.

| Side (square) | Denoiser: whole / sliced attention | Decode: full | Decode: banded | Decode: tiny | One step: whole / sliced | Decode time: full / banded / tiny |
|---|---|---|---|---|---|---|
| 256 | 0.19 / 0.19 GiB | 0.42 GiB | 0.25 GiB | 0.13 GiB | 3.5 / 3.2 s | 8.4 / 8.1 / 0.6 s |
| 384 | 0.37 / 0.23 GiB | 0.86 GiB | 0.43 GiB | 0.25 GiB | 5.2 / 4.4 s | 15.5 / 18.6 / 1.2 s |
| 512 | 0.84 / 0.30 GiB | 1.47 GiB | 0.67 GiB | 0.41 GiB | 8.1 / 6.5 s | 28.4 / 34.0 / 2.2 s |
| 640 | 1.79 / 0.38 GiB | 2.26 GiB | 0.98 GiB | 0.62 GiB | 12.8 / 9.9 s | 50.1 / 54.9 / 3.5 s |
| 768 | 3.49 / 0.50 GiB | 3.22 GiB | 1.36 GiB | 0.88 GiB | 19.9 / 15.0 s | 84.3 / 82.1 / 5.2 s |

What that means for a cold start (engine not loaded yet, margin included):

| Side (square) | Need: banded, whole | Need: banded, sliced | Need: full, whole | Free memory at which Cautious starts the cheapest of the three |
|---|---|---|---|---|
| 256 | 5.4 GiB | 5.4 GiB | 5.5 GiB | 7.7 GiB |
| 512 | 5.8 GiB | 5.6 GiB | 6.6 GiB | 8.1 GiB |
| 640 | 6.8 GiB | 6.0 GiB | 7.4 GiB | 8.5 GiB |
| 768 | 8.6 GiB | 6.4 GiB | 8.7 GiB | 9.1 GiB |

How well the law predicts pictures it was **not** fitted to (7 held-out cells: 512 x 768 and 384 x 384 with 4 steps in
both attention kernels, 576 x 704 with the full decoder, 704 x 576 with the tiny one, 768 x 768 sliced with the full one):

| | Mean error | Worst error |
|---|---|---|
| Peak memory | 0.1 % | 0.3 % |
| Total time | 7.9 % | 15.3 % (704 x 576 with the tiny decoder: 2.3 s) |

### 2h. What the first measurement found, and what came of it

The first law (26 pictures, earlier the same day) described an engine that needed 8.1 GiB for every cold picture. Three
of its numbers pointed at faults in the engine, and each became a row of the plan:

1. **Loading cost 3 GiB more than running** (7.74 GiB for a moment, 4.70 GiB kept). Solved by the streamed load
   (`LTX-E28`): the load now peaks at 5.01 GiB.
2. **From 704 pixels up the denoiser, not the decoder, was the peak** (3.50 GiB of working memory at 768 pixels against
   0.85 GiB at 512). Sliced attention (`LTX-E29`) brings it to 0.50 GiB.
3. **The banded decoder was slower than the full one** while using less than half the working memory. The hook
   (`LTX-E30`) now uses the full decoder when it fits and the banded one when it does not.

### 2i. The hook around a real picture (`LTX-E30`)

With `NEXUS_MEDIA_PLAN_HOOK` set, an SD-Turbo text-to-image request goes like this. The prompt gate before it and the
picture gate, the mark and the record after it are the same as always.

1. Read the free memory, which decoders the engine holds, and this machine's state file. Attempts whose process died
   are turned into failures.
2. Ask for the **full** decoder: the same pixels, faster up to 640 pixels and about equal at 768. The planner falls back to banded
   when full does not fit. A decoder named with `NEXUS_SD_DECODE` is respected, and a preview request asks for the
   tiny decoder.
3. Not admitted: answer **503** with `media-plan-refused:<verdict>` and, when a smaller square would fit,
   `:fits-<side>`. Nothing was loaded.
4. Admitted: open an attempt in the state file, load the engine without a decoder if it is not loaded, load the one
   chosen decoder, make the picture.
5. Report back: a finished picture becomes a proof and its stage times correct the estimates. An engine error only
   closes the attempt. A process that dies leaves the attempt open, and it counts as a failure after its deadline
   (four times the estimate, at least 15 minutes).

`NEXUS_MEDIA_PLAN_ALLOW_SLICED=1` also allows rung 3 of the ladder. The hook never turns a picture into a preview.
Image-to-image requests are not planned (encoding the start picture was not measured) and run as before.

### 2j. Sliced attention and the streamed load (`LTX-E28`, `LTX-E29`)

**Streamed load.** The old loader read the whole 3.5 GB U-Net file into memory and then copied every tensor out of it,
so both were held at once. The new loader reads one tensor at a time with the reader the SDXL engine already used, and
computes the same SHA-256 of the file on the way. A file with a tensor type that reader does not convert is loaded the
old way. `NEXUS_SD_LOAD=buffered` selects the old loader.

**Sliced attention.** The default kernel builds the score matrix of all positions against all positions at once, which
grows with the square of the picture's cells. The sliced kernel works on 64 query rows at a time and never builds that
matrix. It is a second model over the **same** weight tensors, so offering it costs no extra memory for weights.
`NEXUS_SD_ATTENTION=sliced` makes it the default for every picture.

**Tolerance.** Sums are added in another order, so the last bits can differ. The stated tolerance is: **no colour value
more than 1 of 255 away from the default picture.** Seven real pictures were compared (sizes from 256 x 256 to 768 x 768, 1 to 4 steps).

The full and the banded decoder gave bit-identical pictures in all three comparisons (256 x 256, 512 x 512, 512 x 768).

| Picture | Values that differ | Largest difference | PSNR |
|---|---|---|---|
| 256 x 256, 1 step | 42 of 196,608 | 1 | 84.8 dB |
| 256 x 256, 4 steps | 38 of 196,608 | 1 | 85.3 dB |
| 384 x 384, 2 steps | 94 of 442,368 | 1 | 84.9 dB |
| 512 x 512, 1 step | 137 of 786,432 | 1 | 85.7 dB |
| 512 x 512, 4 steps | 38 of 786,432 | 1 | 91.3 dB |
| 512 x 768, 2 steps | 263 of 1,179,648 | 1 | 84.7 dB |
| 768 x 768, 1 step | 672 of 1,769,472 | 1 | 82.3 dB |

**Speed.** In the grid of 2g one step took 7.1 instead of 9.5 s at 512 pixels, 9.2 instead of 11.5 s at 640 and 15.2
instead of 20.3 s at 768. An earlier pair of runs gave 11 % and 18 % at 512 and 768 pixels, so read "about 10 to 25 %
faster", not one exact number. At 128 pixels there is no difference.

## 3. How it is secure

Trust boundary: the job description comes from a client and is untrusted. The memory reading and the state file
come from this machine.

| Threat | Control | Reference |
|---|---|---|
| A job that cannot fit is started and the machine is starved | The planner refuses with numbers before anything is loaded; Cautious is the default; Brave never passes the hard wall or a known failure | CWE-400, CWE-770, NIST SP 800-53 SC-5 |
| Hostile sizes (zero, huge, overflow) | Every field is checked against the engine's own limits first; arithmetic is `u64` on range-checked `u32` values | CWE-20, CWE-190, NIST SI-10, OWASP ASVS V5.1 |
| Unknown or extra request fields change behaviour | `deny_unknown_fields` on the request and the job; unknown engines are refused | CWE-20, OWASP API Security API3:2023 |
| The request is echoed back in an error | A body that does not parse gets the fixed text `invalid request body`; range errors name the limit, never the request text | CWE-209, CWE-116 |
| The route is an unexpected attack surface | Off unless `NEXUS_MEDIA_PLAN_ROUTE=1` (404); read-only | NIST CM-7 |
| A web page on another origin calls the route through the user's browser | The path is under the runtime's management guard (`/v1/nexus/media/`): a foreign `Origin` gets 403, a foreign `Host` is refused when no token is set, and the management token is required when one is configured | CWE-352, CWE-346, CWE-306, NIST AC-3 |
| A changed picture is produced without consent | The tiny decoder is used only with `allow_preview: true`, sliced attention only with `allow_sliced: true` (hook: `NEXUS_MEDIA_PLAN_ALLOW_SLICED`); `exact` and `closeness` report it | fail closed |
| A planned job quietly runs another way than planned | The engine refuses a decoder or kernel it cannot serve (`tiny-decoder-missing`, `sliced-attention-unavailable`) and never substitutes one | fail closed, NIST SC-24 |
| The hook weakens the picture gates | It replaces only the generation call; the prompt gate runs before it and the picture gate, the mark and the record after it, unchanged. The end-to-end test checks this on a real picture | NIST AC-3, OWASP ASVS V1 |
| A refusal tells an attacker about the machine | Fixed code, one of five verdict words, and at most one picture size; no byte counts, no path. The numbers go to the server's own log | CWE-200, CWE-209 |
| Weight files that lie about their contents | The streamed reader caps file and header size, allows three tensor types, and requires the tensors to fill the data section exactly; anything else is refused with a fixed code | CWE-20, CWE-119, CWE-502 |
| Brave is switched on by accident | Brave alone admits nothing extra; it also needs `confirmed: true` in the same request | NIST AC-6 |
| A damaged or planted state file steers the planner | At most 256 KiB, parsed strictly, wrong `epoch` or bad content means "no proofs" (fail safe); lists are bounded | CWE-502, CWE-400 |
| The state file is read or swapped by another user | Written with mode 0600 to a new temporary file and moved into place | CWE-732, CWE-367 |
| The plan leaks paths or prompts | The plan holds numbers and fixed sentences only; the planner never sees a prompt | CWE-200 |
| The handler blocks the server | File reading and planning run on the blocking pool | CWE-400 |

No cryptography, no network access and no GPU work are involved. The planner creates no GPU device and lists no
adapter, so the GPU display-safety rule is not touched.

## 4. How to use it

Start the runtime with the route switched on:

```bash
NEXUS_MEDIA_PLAN_ROUTE=1 nexus-runtime serve
```

Ask for a plan (the `Authorization` line is needed only when a management token is configured):

```bash
curl -s -X POST http://127.0.0.1:11436/v1/nexus/media/plan \
  -H 'content-type: application/json' \
  -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" \
  -d '{"job": {"engine": "sd-turbo", "width": 512, "height": 512, "steps": 2}}'
```

Request fields:

| Field | Type | Default | Meaning |
|---|---|---|---|
| `job.engine` | text | required | `sd-turbo` or `video-zero` |
| `job.width`, `job.height` | number | required | pixels, inside the engine's limits |
| `job.frames` | number | 1 | frames (video engines) |
| `job.steps` | number | required | denoising steps |
| `job.decode` | `full`, `banded`, `tiny` or absent | the engine's default | decoder |
| `job.attention` | `whole`, `sliced` or absent | the engine's default (`whole`) | attention kernel; refused for an engine without it |
| `mode` | `cautious` or `brave` | `cautious` | see 2c |
| `confirmed` | true or false | false | the explicit yes that Brave needs |
| `allow_preview` | true or false | false | lets the ladder use the tiny decoder |
| `allow_sliced` | true or false | false | lets the ladder use sliced attention |
| `resident` | true or false | false | the engine is already loaded in the process |
| `decoders_loaded` | three true/false values: full, banded, tiny | absent: the job's decoder is loaded | which decoders a loaded engine holds; read only with `resident: true` |

To have the planner run real pictures, start the runtime with the hook and make pictures as usual:

```bash
NEXUS_MEDIA_PLAN_HOOK=1 NEXUS_MEDIA_PLAN_ALLOW_SLICED=1 nexus-runtime serve
```

A real answer for the request above with 15 GiB free (shortened: numbers rounded, empty fields left out):

```json
{
  "verdict": "fits", "basis": "law", "mode": "cautious", "admit": true, "exact": true, "closeness": "identical",
  "job": {"engine": "sd-turbo", "width": 512, "height": 512, "frames": 1, "steps": 2, "decode": "banded"},
  "cells": 4096, "need_bytes": 6241370040, "available_bytes": 16059715584,
  "cautious_budget_bytes": 11241800908, "hard_wall_bytes": 14774938337,
  "eta": {"load_s": 6.4, "encode_s": 0.7, "denoise_s": 16.2, "decode_s": 34.0,
          "total_s": 57.3, "low_s": 38.2, "high_s": 85.9, "calibrated": false},
  "reasons": ["15.0 GiB is free now; the cautious budget is 10.5 GiB and the hard wall is 13.8 GiB.",
              "The job needs about 5.8 GiB of free memory including loading the engine (measured law with a 5 % margin).",
              "No job this large has finished on this machine yet, so the answer rests on the measured law."]
}
```

The same picture, measured on that machine, took 59.5 s (6.8 s of it loading). The process peaked at 5.01 GiB while
loading and at 5.54 GiB while making the picture.

Errors: 400 for a body that does not parse or a job outside the limits, 401 without the management token when
one is configured, 403 for a call from another web origin, 404 when the route is off.

From Rust, the same logic is `nexus_runtime::media_plan::plan(&job, options, available_bytes, &state)`. A caller
that runs jobs brackets them so the machine learns:

```rust
let mut state = State::load(&path);
let id = state.begin(&job, avail, resident, deadline_unix);
state.save(&path)?;
// ... run the job, measure its stages and its peak ...
state.finish(id, Outcome::Finished { peak });
state.observe(&law, &job, &times);
state.save(&path)?;
```

To refit the law on another machine see [media-plan-cells](../commands/media-plan-cells.md).

Configuration:

| Name | Where | Default | Effect | Security note |
|---|---|---|---|---|
| `NEXUS_MEDIA_PLAN_ROUTE` | environment | off | `1`, `true` or `on` mounts the answers of `POST /v1/nexus/media/plan`; anything else gives 404 | keep off where the route is not used (NIST CM-7) |
| `NEXUS_MEDIA_PLAN_HOOK` | environment | off | `1`, `true`, `on` or `cautious`: Cautious; `brave`: Brave with the operator's standing yes; anything else: off | Brave still never passes the hard wall or a known failure (CWE-400) |
| `NEXUS_MEDIA_PLAN_ALLOW_SLICED` | environment | off | `1`, `true` or `on`: the hook may use sliced attention | pictures may then differ by float rounding |
| `NEXUS_SD_LOAD` | environment, read at load | `streamed` | `buffered`: the old whole-file loader, about 2.7 GiB more memory while loading, no sliced attention | keep the default (CWE-400) |
| `NEXUS_SD_ATTENTION` | environment, read at load | `whole` | `sliced`: sliced attention for every picture | pictures may differ by float rounding |
| `<models folder>/media_plan/state.json` | file | absent | proofs, failures and stage factors of this machine | mode 0600; delete it to forget everything |

## 5. Dependencies

No new dependency. The planner uses `std`, `serde` and `serde_json`; the route uses `axum` and `tokio`. All were
already in `crates/nexus-runtime` at the versions pinned in `Cargo.lock`. The measuring script uses the Python
standard library only. No vulnerability look-up was needed for this change because no package or version was added
or changed.

## 6. Limitations and known risks

* **The hook covers one kind of job.** SD-Turbo text-to-image and previews. Image-to-image, the multi-step SD 2, SDXL
  and the video engine run unplanned.
* **A full decoder stays loaded.** Once the hook has loaded the full decoder it is kept beside a banded one that was
  loaded earlier (about 0.2 to 0.3 GiB each) until the idle release drops the engine.
* **The estimate does not count loading a second decoder** into a loaded engine (under a second here).
* **The SD 2.1 multi-step engine still loads the old way.** Only SD-Turbo was changed.
* **One engine, one machine.** The law is for SD-Turbo on the CPU, measured on one 4-core cloud machine. Memory
  should carry over to other machines (it is set by the model and the picture size); **time will not**. The stage
  factors are built for exactly that, but how well they close the gap on the owner's PC is not measured yet
  (`LTX-PC-2` in the plan).
* **Video is unmeasured.** `video-zero` has limits but no law, so it answers `unmeasured`.
* **The free-memory reading is a snapshot.** Another program can take memory between the plan and the run. The 70 %
  budget and the 5 % margin leave room; they are not a guarantee.
* **Time is estimated less well than memory.** The worst of the 25 pictures was 16 % off (384 x 384, 4 seconds), while
  memory was never more than 0.4 % off.
* **The estimate assumes a quiet machine.** In the first grid, three cells measured while another build was running were up to 40 %
  slower in single stages and were measured again.
* **Brave can still fail.** That is its meaning. A failure is recorded and the same job is then refused.

## 7. Troubleshooting

| What you see | Cause | Fix |
|---|---|---|
| 404 from the route | the switch is off | start the runtime with `NEXUS_MEDIA_PLAN_ROUTE=1` |
| 400 `invalid request body` | unknown field, wrong type, or the job is not inside `"job": {...}` | send exactly the fields of section 4 |
| 400 naming a limit | size, frames or steps outside the engine's limits | use a multiple of 64 inside the table in 2a |
| `wont_fit` on a cold start although the picture is small | loading the engine alone needs about 5.01 GiB | free memory, or keep the engine loaded and ask with `resident: true` |
| 503 `media-plan-refused:wont_fit` (or `over_budget`) from a picture request | the hook is on and the job does not fit in the memory that is free now | free memory, ask for the size after `fits-`, set `NEXUS_MEDIA_PLAN_ALLOW_SLICED=1`, or switch the hook off |
| `sliced-attention-unavailable` | sliced attention was asked for while `NEXUS_SD_LOAD=buffered` is set | unset `NEXUS_SD_LOAD` |
| `unmeasured` | the engine has no law | Brave with `confirmed: true`, or measure it with the cells script |
| A job is refused with `failed_here` that should work now | an old failure with as much free memory as now | run it once in Brave mode; a success removes the failure. Or delete the state file |
| The time estimate is far off | first runs on this machine; factors not learned yet (`calibrated: false`) | it corrects itself once runs are fed to `observe` |

## 8. Test evidence

* [`2026-12-22_104600Z_runtime-media-plan_b080736`](../../HistoryTest/runs/2026-12-22_104600Z_runtime-media-plan_b080736/RUN.md): the 26 measured pictures, both passes of the three cells that were measured again, the cells used for the fit and the fit report with every predicted and measured value.
* [`2026-12-22_113707Z_runtime-media-plan_b080736`](../../HistoryTest/runs/2026-12-22_113707Z_runtime-media-plan_b080736/RUN.md): 15 planner unit tests, the live route test (18 requests: off by default, cross-origin refused, a plan, 10 refused bodies, a body that is not JSON, the unmeasured engine in Cautious and Brave, a proof from the state file) and the 13 tests of the measuring script. All pass.
* [`2026-12-22_122805Z_runtime-media-plan_46ef1b5`](../../HistoryTest/runs/2026-12-22_122805Z_runtime-media-plan_46ef1b5/RUN.md): the same tests again after four lint-only edits and after merging main (15 planner unit tests, the live route test, 13 fit-script tests), clippy with warnings as errors and the format check on the planner's targets, the coverage audit, and end-to-end tiers 1 and 2 (100 of 100 each). Pass.
* [`2026-12-22_135100Z_runtime-media-plan_061f08b`](../../HistoryTest/runs/2026-12-22_135100Z_runtime-media-plan_061f08b/RUN.md): the changed engine (`LTX-E28` to `LTX-E30`): 25 measured pictures and the fit report behind the law on this page, old loader against new loader, banded against full decoder, whole against sliced attention (7 pictures) and the hook against the plain path. Pass.
* [`2026-12-22_151053Z_runtime-media-plan_27b659c`](../../HistoryTest/runs/2026-12-22_151053Z_runtime-media-plan_27b659c/RUN.md): every test of `nexus-runtime` on the changed engine (3,472 passed; 5 more need chat models that were not on the machine), clippy with warnings as errors, one real SD-Turbo request through the hook in the optimised build, and end-to-end tiers 1 and 2 (100 of 100 each). Pass.

Not run: the test suites of the other crates, and any test on Windows (`LTX-PC-2` in the plan).
