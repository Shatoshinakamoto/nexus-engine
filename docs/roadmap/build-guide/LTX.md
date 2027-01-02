# Full build steps: LTX concept rows

Written 2027-01-02. Rows and acceptance text: [LTX-CONCEPTS-PLAN.md](../LTX-CONCEPTS-PLAN.md) (section 4). Rules and the
completion check: [BUILD-GUIDE.md](../BUILD-GUIDE.md) sections 0 and 1. Every row below was open (`[ ]` or `[~]`) in the
plan on `main` on 2027-01-02. **Re-read the status cell before you start**, and do not change a state without the check.

The same rows appear in `nexus-p2p-ide` (target I) and `TandemForge` (target T); this page is the one to follow for all.

Standing rules for every row here: concepts only, copy no Lightricks code; never bundle or silently fetch LTX weights;
off by default; GPU work only after the person's yes and through `gpu_safety`; unknown input is refused.

## Order

1. Queue basics, because later rows need them: `E9`, `E10`, `E11`, `E6`.
2. Remote core, because three screens wait for it: `E16`, then `D3`, `I5`, `T6`.
3. Studio and recipes: `E12`, `D1`, `E7`, `D2`, `E13`, `E15`, `E26`.
4. IDE and TandemForge rows. Then the measured model rows. Research rows last.

## Will it run

### E1 video has no memory law yet (partly done)
Where: `media_plan.rs` (`Law`, `EngineSpec`). Steps: measure the video engine with `E5`, add its law, keep two cells back
to check it. Check: the held-back cells are predicted within the tolerance the picture law meets (plan section 6.2).

### E5 finish the measured-cell harness (partly done)
Where: `scripts/real/media_plan_cells.py` and `crates/nexus-runtime/examples/media_plan_probe.rs`.
Steps: (1) run each job under a hard memory cap; (2) binary-search the largest size that passes; (3) record peak memory
and stage times and write `registry/media-cells.json`; (4) generate the compatibility page from it.
Check: a run under a small cap finds the limit without harming the machine; the page is never edited by hand.

### E6 evict and retry once
Where: `crates/nexus-runtime/src/media_plan_hook.rs` (wraps real jobs), `image_video_production_backend.rs`.
1. Find how an allocation failure surfaces today (error text or type). Make it one typed error.
2. On that error: unload idle resident models (residency budget, `RTM-9`), go one rung down the planner's ladder
   (`media_plan.rs`), run again.
3. Keep a per-job flag so there is never a second retry. Record both attempts on the job.
Check: a test injects the failure once (job succeeds on the lower rung) and twice (job fails with one clear message).

### E7 Studio shows the plan
Steps and mock-up: [BUILD-GUIDE.md section M](../BUILD-GUIDE.md).

### E8 join the proven frontier with nexus-fit
Where: `media_plan.rs` (`State`, `Point`: the proven points), the `nexus-fit` predictor behind `GET /v1/nexus/fit`.
1. Record each clean language-model load (file, context size, peak) as a proven point in the same state format.
2. In the fit answer, say "proven on this computer" for a request at or under a proven point.
3. An engine change must bump the calibration epoch so old proofs stop counting.
Check: a proof is recorded, used, and discarded after an epoch change.

## Queue and lanes (`crates/nexus-runtime/src/jobs.rs`: `JobRegistry`, `acquire`, `release_and_promote`)

### E9 lanes
1. Add `lane` to `JobRecord`, set once in `create` from the spec (local CPU, local GPU, or one per provider). An unknown
   value becomes local. Old snapshots without the field load as local.
2. Let `acquire` / `release_and_promote` queue per lane. Local GPU stays one job at a time.
3. `NEXUS_PARALLEL_LANES=0` runs one job at a time in total.
Check: two lanes run side by side, one lane does not, the switch works, a restart keeps the lane.

### E10 provider job id and orphan cancel, and N1 on the gateway
1. Add `provider_job` to `JobRecord`; save the snapshot as soon as the provider accepts.
2. On boot, for each job that was running with a provider id, send cancel with a short time limit. Keep the id until the
   cancel is confirmed; repeating it must be safe.
3. `N1` (`nexus-p2p-network`): the gateway returns a job id on accept, offers cancel by id for the same caller only, and
   puts the id in the receipt.
Check: a fake provider; kill the runtime mid-job; on restart one cancel is sent. Another account cannot cancel it.

### E11 never-wait device lease
Where: `crates/nexus-ternary-kernels/src/gpu_safety.rs` (`lock()` waits today).
1. Add a `try_lock` that returns nothing at once when a job holds or waits for the lock.
2. Short side steps (prompt rewrite, thumbnail) call it and use the CPU path on refusal.
Check: a unit test holds the lock and sees an immediate refusal. No GPU is touched by the test.

## Tools, recipes, assistant

### E12 recipes as data
Where: `registry/` (add `media-recipes.json` and a schema under `registry/schemas/`).
1. Fields as the row lists. Unknown field refused, size and count capped.
2. The runtime reads it and offers only recipes whose engine and devices exist here.
3. An adapter is fetched only on first use, after the licence gate (`licence_gate.rs`), with a checked SHA-256.
4. Add the file to `registry/REGISTRY_MANIFEST.json` and document it in `docs/files/`.
Check: valid and broken files; a recipe with an unaccepted licence fetches nothing.

### D1 tool gallery, D2 assets page
Steps and mock-ups: [BUILD-GUIDE.md section M](../BUILD-GUIDE.md). For `D2` use `media_output_registry.rs`, which is
the output record the row means.

![The Studio page today (browser preview with demo data)](now-studio.png)

### E13 prompt rewrite with rules
Where: a new module beside `image_produce.rs`; content gate `media_content_gate.rs`.
1. Modes off (default), ask, auto. Local model by default, fixed seed from the job seed.
2. Keep the recipe's trigger phrase and check it is still there after the rewrite. Never rewrite a rewritten prompt.
3. Run the content gate on the typed **and** the rewritten text. On any failure use the typed prompt and say so.
4. In Studio show both texts before use.
Check: same seed gives the same rewrite; a dropped trigger falls back; a blocked rewrite never reaches the model.

![Mock-up, not the real app: a suggested prompt to accept or refuse](mock-ltx-e13-rewrite.png)

### E14 assistant as a queue client
Where: the chat tool layer and `jobs.rs` (`create_child`, `children_of`).
1. Typed tools that only queue jobs. Number them per turn; cap the count per turn.
2. Give each call a stable id and compare the input: the same id and input returns the first job.
3. A dependent job waits for its source and is cancelled if the source fails.
4. The tool descriptions say what cannot be done.
Check: a retried call makes no second job; over the cap is refused; a failed source cancels the dependent job.

![Mock-up, not the real app: queued jobs shown in chat](mock-ltx-e14-jobs.png)

### E15 say when an adapter does not match
Where: `image_lora.rs` (`merge_into`, `has_lora_keys`).
1. First check in code what happens today with keys that match nothing; write the finding in the row.
2. If any are skipped silently, count matched and unmatched; zero matches is an error, some unmatched is a warning on
   the job.
Check: a fixture with wrong keys is refused; a partly wrong one names the count.

### E26 LTX licence ids
Where: `crates/*/src/licence_detect.rs`, `licence_pool.rs`, `crates/nexus-runtime/src/licence_gate.rs`.
1. Add `ltx-2-community` and `ltx-2x-community`: not permissive, opt-in.
2. Show the revenue limit and the use restrictions at accept. Derivatives inherit the id; hub items carry the text.
3. Licence text changes in `LICENSE` or `NOTICE` need the owner's yes.
Check: a default policy refuses both; accepting one does not accept the other; a derived model keeps the id.

![Mock-up, not the real app: accepting the licence before a download](mock-ltx-e26-licence.png)

## Remote from a phone

### E16 LAN Remote core (build before D3, I5, T6)
New module in `nexus-runtime`; QR from `qr_rows` in `claude-rust/core/src/settings_pack.rs`.
1. Write the threat model first in `docs/features/`: other machines on the network, a stolen code, a lost phone.
2. A second listener, off by default, with its own allow list of routes. Everything else is "not found". TLS through
   `nexus_tls`.
3. Pairing: a random single-use grant valid 5 minutes, exchanged for a device session stored hashed. No cookies.
4. More than 8 failed exchanges in 60 seconds give 429. List and revoke devices; open event streams end on revoke.
5. Media through signed addresses for one asset in 5-minute buckets; expired gives 403. Answers hold no file paths.
Check: one test per point above, plus: the switch off means no port is open. Real phone: `LTX-PC-3`.

### D3, I5, T6
Steps and mock-ups: [BUILD-GUIDE.md section M](../BUILD-GUIDE.md). `I5` uses the same phone page with IDE held runs.

### N2 beyond the LAN
Only after `E16` and `SHP-N3` (end-to-end tunnel). Carry the Remote routes inside that tunnel; no central relay may read
the content. Check: the relay sees only encrypted bytes; a revoked device is refused.

## Models and pipelines (measure first: off and on, cold and warm, five runs, archived)

| Row | Where | Steps | Check |
|---|---|---|---|
| `E17` longer clips (OGEC thread's files) | `video_zero.rs`, `ogec_video.rs` | windows with carry frames and one reference still; keep peak memory flat from window 3 | drift by the trail score, over 16 frames, same memory; agree with the OGEC thread first |
| `E18` learned motion | `video_zero.rs` | check the weight licence; run AnimateDiff-class motion outside the product on the same prompts | numbers beside Text2Video-Zero; build only on a gain |
| `E19` negative prompts for few steps | `image_diffusion_sd.rs` | steer the cross-attention output, behind a switch | prompt adherence against the extra pass time |
| `E20` fewer denoise steps | `ogec_sampler.rs` | gradient-estimation loop on SD 2.1 and SDXL | time and CLIP score at equal seeds |
| `E21` two stages | `image_diffusion_sdxl.rs` | small pass, latent upscale, short refine | time, memory, picture quality |
| `E22` Z-Image-Turbo | plan section 4.5.1 | 22.9 GiB weights do not fit the cloud machine: write what a loader needs; run only on the owner's PC with `--accept-licence` | written study with sizes |
| `E25` invisible marks | `media_provenance.rs`, `media_signing.rs` | check code and weight licences; opt-in; a detect route; say "not a signature" | mark survives re-encoding; detection rate recorded |
| `E27` control pre-processors | `registry/`, `lora_train.rs` | permissive depth and pose weights as recipes | licence recorded per weight; outputs checked against a reference |
| `E31` transformer engine (step 1) | plan sections 4.5.1, 4.5.2 | Sana-Sprint on `candle-core`: autoencoder decoder first, then transformer, then text encoder released before denoising | each layer equals the reference within tolerance; 1,024 pixel time and memory archived |

`E23` (LTX through a helper process) and `E24` (native LTX study) need a 16 to 24 GB GPU. `E23`: only a separate
process the person installs, weights only with `--accept-licence`, GPU rules in full, and ask the owner before any GPU
run. `E24` is a written study; build nothing.

`N3` (spread tiles over peers): study only. Measure how much time is network against compute on two machines first.

## Engineering habits

| Row | Where | Steps | Check |
|---|---|---|---|
| `X2` generated route types | `claude-ui/src/bridge`, `scripts/` | generate the route list as TypeScript from the Rust routes; commit it; CI fails on a difference; same in the IDE | remove a route in Rust: the check fails |
| `X3` service boundary rule | contributor guides | write: tests fake only at the side-effect boundary; one place logs tracebacks | the text is in all three repositories |
| `X4` measuring cells page | `docs/qa/` | one page: mains power, sleep blocked, background users closed, cold and warm kept apart | other measuring pages link to it |
| `X5` MCP directory listing | `docs/`, MCP gateway | an install configuration only, sign-in found from the server, single-use upload tickets | a reused ticket is refused; publishing the listing needs the owner |
| `X6` periodic update check | `claude-rust/core/src/updates.rs` | check at start and every 4 hours if the person allows; never restart while `JobRegistry` has a running job | a running job delays the restart (test) |
| `X7` hardware floor notice | `claude-ui` Studio; IDE | replace only tools that cannot run, with the numbers; keep the rest | low-memory fixture: video replaced, assets work |

![Mock-up, not the real app: one tool replaced by a notice](mock-ltx-x7-floor.png)

For `X6` the screen exists:

![The Settings page today (browser preview with demo data)](now-settings.png)

## nexus-p2p-ide (code in that repository, `core/src`)

### I1 mend log conflicts (partly done: the script exists)
1. Add "Mend log conflicts" in Source Control and in agent-worktree merges (`agent_worktrees.rs`).
2. Only the append-only log files; refuse others. Show what changed before writing.
Check: both sides' entries kept in order; a source file is refused.

### I2 lanes, and T3
One local lane and one lane per gateway, fixed at enqueue (same shape as `E9`). After a crash the next start cancels
gateway work still running (as `E10`). Where: `dev_orch.rs`, `gateways.rs`. Check: kill mid-run; one cancel per gateway job.

### I3 will it fit, and T4 staged estimate
Join `budgets.rs` and `bandwidth_fit_advisor.rs`. Show before a mission: fits or not with numbers, and time as load +
steps + output, corrected per machine and model from finished runs. Check: with recorded runs the estimate moves toward
the measured time; unknown model says "not measured".

The IDE screen this extends is the missions page; its picture is in `nexus-p2p-ide`, `docs/images/missions.png`.

### I4 recipe gallery
Recipes as data (same rules as `E12`): name, inputs, quick search, deep link from an allow list that only opens the
form. Check: an unknown link id is refused; a link never starts a run.

### I6 numbered, idempotent mission steps
Give each step `mission id + number`; a retry with equal input returns the first step. Where: `dev_orch.rs`.
Check: a retried step runs once.

### I7 one set of screens for app and VS Code extension
Put host calls (files, dialogs, process) behind one adapter used by `app/` and `vscode-extension/`; add a lint rule
that forbids direct host calls in shared screens. Check: the lint fails on a direct call.

## TandemForge (private; code in that repository)

### T2 proof frontier for models
Record, per local model and context size, which step kind finished cleanly on this machine; "smallest capable model"
picks from these proofs and says when there is none. Where: `crates/core/src/missions.rs`, Model Registry.
Check: a failed step is not a proof; a model change drops the proofs.

### T5 refusals with numbers
Model Registry says "needs 15.8 GB, this machine has 12.0 GB" instead of a plain refusal. Check: fixture sizes, both sides
of the limit.
