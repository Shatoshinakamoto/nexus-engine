# Media job planner: will this picture run here, and how long will it take? (experimental, `LTX-E1`..`LTX-E4`)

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

The planner is **experimental and opt-in**. It lives in two files that nothing else imports
(`crates/nexus-runtime/src/media_plan.rs`, `crates/nexus-runtime/src/media_plan_route.rs`). The route answers 404
unless `NEXUS_MEDIA_PLAN_ROUTE=1` is set. **It is not yet wired into the production image path**: today it only
answers questions (see section 6).

## 2. How it works

```mermaid
flowchart LR
  J[job: engine, width, height, frames, steps, decoder] --> V[check against the engine's own limits]
  V --> C[price: latent cells and output pixels]
  C --> L[memory law fitted to measured runs]
  M[memory free now] --> B[cautious budget 70 %, hard wall 92 %]
  S[this machine's state file: proofs, failures, stage factors] --> A
  L --> A[assess: proven here, failed here, or by the law]
  B --> A
  A --> R[ladder: as asked, banded decoder, tiny decoder only if allowed]
  R --> P[plan: verdict, admit, reasons, time estimate, largest size that fits]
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
work  = max( denoise_extra(cells), decode_extra(decoder, pixels) )
need  = work                                              when the engine is already loaded
need  = max( load_peak, resident(decoder) + work )        on a cold start
need  = need x (1 + margin)
```

`denoise_extra` and `decode_extra` are curves with no negative term (constant, linear and square part), so a larger
job never gets a smaller answer. The two parts are joined with `max`, not added, because the engine frees the
denoiser's working memory before it decodes.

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
3. The tiny preview decoder, **only when the request says `allow_preview: true`**. This is a different, lower
   quality picture, so the planner never picks it on its own. `exact: false` marks such a plan.

When nothing fits, `largest_square_fit` names the largest square size that would.

### 2e. Proofs on this machine

The state file keeps, for each engine and decoder, two short lists of points (cells, pixels, frames, memory free
before the job, engine loaded or not, measured peak):

* A job is **proven** when a job at least as large in every size finished here with no more free memory than now.
* A job is **doomed** when a job no larger in any size failed here with at least as much free memory as now.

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

Fitted on 2026-12-22 in the cloud container (4 cores, 15 GiB of memory) to 26 real pictures, one process per
picture: 16 for the fit and 10 held back to check it. No picture failed.

| Kept by the engine after loading | full | banded | tiny |
|---|---|---|---|
| GiB | 4.83 | 4.70 | 4.52 |

Peak while loading: **7.74 GiB** for every decoder. Margin: 5 %.

| Side (square) | Denoiser working memory | Decode: full | Decode: banded | Decode: tiny | One step | Decode time: full / banded / tiny |
|---|---|---|---|---|---|---|
| 256 | 0.21 GiB | 0.48 GiB | 0.27 GiB | 0.13 GiB | 3.7 s | 7.0 / 7.4 / 0.7 s |
| 384 | 0.37 GiB | 0.87 GiB | 0.43 GiB | 0.28 GiB | 5.8 s | 14.0 / 18.9 / 1.4 s |
| 512 | 0.85 GiB | 1.49 GiB | 0.69 GiB | 0.41 GiB | 8.0 s | 30.9 / 34.6 / 2.3 s |
| 640 | 1.79 GiB | 2.26 GiB | 0.97 GiB | 0.61 GiB | 11.4 s | 47.8 / 53.4 / 3.3 s |
| 768 | 3.50 GiB | 3.22 GiB | 1.37 GiB | 0.89 GiB | 20.3 s | 75.8 / 84.2 / 9.2 s |

How well the law predicts pictures it was **not** fitted to (10 held-out cells: four non-square sizes, 448 x 448,
4 steps, 1 step, and one each with the full and the tiny decoder):

| | Mean error | Worst error |
|---|---|---|
| Peak memory | 0.1 % | 0.4 % |
| Total time | 5.8 % | 21.3 % (640 x 384; median 4.4 %) |

### 2h. What the measurement found

Three facts came out of the measurement that are worth more than the planner itself. They are rows `LTX-E28` to
`LTX-E30` in the plan, for the threads that own the image engine.

1. **Loading costs 3 GiB more than running.** The engine keeps 4.7 GiB but needs 7.74 GiB for a moment while it
   loads. So on a cold start every picture up to 704 pixels needs the same 8.1 GiB of free memory, and a machine
   with 8 GiB free cannot start at all, although a 512 pixel picture would need only 5.8 GiB if the load did not
   hold two copies. A load that streams tensor by tensor would lower the entry bar by about 2.3 GiB.
2. **At the largest sizes the denoiser, not the decoder, is the peak.** Its working memory grows with the square
   of the cells (3.5 GiB at 768 pixels against 0.85 GiB at 512). From 704 pixels up, changing the decoder saves
   almost nothing. Splitting the attention into slices is the lever there.
3. **The banded decoder is slower than the full one here** (34.6 s against 30.9 s at 512 pixels) while using less
   than half the working memory. It stays the right default for memory; when memory is plentiful the full decoder
   is the faster exact choice. The planner can make that choice once it is wired in.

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
| A changed picture is produced without consent | The tiny decoder is used only with `allow_preview: true`; `exact` reports it | fail closed |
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
| `mode` | `cautious` or `brave` | `cautious` | see 2c |
| `confirmed` | true or false | false | the explicit yes that Brave needs |
| `allow_preview` | true or false | false | lets the ladder use the tiny decoder |
| `resident` | true or false | false | the engine is already loaded in the process |

A real answer for the request above with 16 GiB free (shortened):

```json
{
  "verdict": "fits", "basis": "law", "mode": "cautious", "admit": true, "exact": true,
  "job": {"engine": "sd-turbo", "width": 512, "height": 512, "frames": 1, "steps": 2, "decode": "banded"},
  "cells": 4096, "need_bytes": 8727419904, "available_bytes": 17179869184,
  "cautious_budget_bytes": 12025908428, "hard_wall_bytes": 15805479649,
  "eta": {"load_s": 7.5, "encode_s": 0.7, "denoise_s": 15.3, "decode_s": 33.5,
          "total_s": 57.0, "low_s": 38.0, "high_s": 85.5, "calibrated": false},
  "reasons": ["16.0 GiB is free now; the cautious budget is 11.2 GiB and the hard wall is 14.7 GiB.",
              "The job needs about 8.1 GiB of free memory including loading the engine (measured law with a 5 % margin).",
              "No job this large has finished on this machine yet, so the answer rests on the measured law."]
}
```

The same picture really took 52.0 s on that machine (7.5 s of it loading), and the process peaked at 7.74 GiB
while loading and at 5.55 GiB while making the picture.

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
| `<models folder>/media_plan/state.json` | file | absent | proofs, failures and stage factors of this machine | mode 0600; delete it to forget everything |

## 5. Dependencies

No new dependency. The planner uses `std`, `serde` and `serde_json`; the route uses `axum` and `tokio`. All were
already in `crates/nexus-runtime` at the versions pinned in `Cargo.lock`. The measuring script uses the Python
standard library only. No vulnerability look-up was needed for this change because no package or version was added
or changed.

## 6. Limitations and known risks

* **Not wired in yet.** The production image path (`image_diffusion_candle.rs`, `image_produce.rs`) belongs to the
  threads for the generative cortex and the native runtime. The proposed hook (ask the planner before loading,
  bracket the run with `begin` and `finish`, feed the stage times to `observe`) is theirs to take. Until then the
  proof lists stay empty on a user's machine and every answer rests on the law.
* **One engine, one machine.** The law is for SD-Turbo on the CPU, measured on one 4-core cloud machine. Memory
  should carry over to other machines (it is set by the model and the picture size); **time will not**. The stage
  factors are built for exactly that, but how well they close the gap on the owner's PC is not measured yet
  (`LTX-PC-2` in the plan).
* **Video is unmeasured.** `video-zero` has limits but no law, so it answers `unmeasured`.
* **The free-memory reading is a snapshot.** Another program can take memory between the plan and the run. The 70 %
  budget and the 5 % margin leave room; they are not a guarantee.
* **Short pictures are estimated less well.** With the tiny decoder small pictures were off by up to 19 % in time
  (about one second); the worst held-out cell was 21 % off.
* **The estimate assumes a quiet machine.** Three cells measured while another build was running were up to 40 %
  slower in single stages and were measured again.
* **Brave can still fail.** That is its meaning. A failure is recorded and the same job is then refused.

## 7. Troubleshooting

| What you see | Cause | Fix |
|---|---|---|
| 404 from the route | the switch is off | start the runtime with `NEXUS_MEDIA_PLAN_ROUTE=1` |
| 400 `invalid request body` | unknown field, wrong type, or the job is not inside `"job": {...}` | send exactly the fields of section 4 |
| 400 naming a limit | size, frames or steps outside the engine's limits | use a multiple of 64 inside the table in 2a |
| `wont_fit` on a cold start although the picture is small | the load peak (7.74 GiB) is the need | free memory, or keep the engine loaded and ask with `resident: true` |
| `unmeasured` | the engine has no law | Brave with `confirmed: true`, or measure it with the cells script |
| A job is refused with `failed_here` that should work now | an old failure with as much free memory as now | run it once in Brave mode; a success removes the failure. Or delete the state file |
| The time estimate is far off | first runs on this machine; factors not learned yet (`calibrated: false`) | it corrects itself once runs are fed to `observe` |

## 8. Test evidence

* [`2026-12-22_104600Z_runtime-media-plan_b080736`](../../HistoryTest/runs/2026-12-22_104600Z_runtime-media-plan_b080736/RUN.md): the 26 measured pictures, both passes of the three cells that were measured again, the cells used for the fit and the fit report with every predicted and measured value.
* [`2026-12-22_113707Z_runtime-media-plan_b080736`](../../HistoryTest/runs/2026-12-22_113707Z_runtime-media-plan_b080736/RUN.md): 15 planner unit tests, the live route test (18 requests: off by default, cross-origin refused, a plan, 10 refused bodies, a body that is not JSON, the unmeasured engine in Cautious and Brave, a proof from the state file) and the 13 tests of the measuring script. All pass.
* [`2026-12-22_122805Z_runtime-media-plan_46ef1b5`](../../HistoryTest/runs/2026-12-22_122805Z_runtime-media-plan_46ef1b5/RUN.md): the same tests again after four lint-only edits and after merging main (15 planner unit tests, the live route test, 13 fit-script tests), clippy with warnings as errors and the format check on the planner's targets, the coverage audit, and end-to-end tiers 1 and 2 (100 of 100 each). Pass.

Not run: the workspace-wide test suite (only the new tests and the checks named in the plan's build log), any test
on Windows, and any test of the planner inside a real image job (it is not wired in).
