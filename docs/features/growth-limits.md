# Growth limits (maximum model size)

Owner request, 2026-11-30: models that grow (and train in the background) must have a user-settable maximum size,
both as a parameter count and as physical disk space. This page describes how that works.

## 1. Overview

A **growth limits policy** has three settings:

| Setting | Meaning | Default |
|---|---|---|
| `max_parameters` | The most parameters a grown or merged model may have. | none (no cap) |
| `max_storage_bytes` | The most disk bytes a grown or merged model may use. If the model is added to a `.nxm` composite, this counts the whole composite (the container plus every linked file). | none (no cap) |
| `min_free_disk_bytes` | Free space that must stay on the output drive, before and during growth. | 10 GiB |

You can set them in a policy file, with environment variables, with `nexus-runtime` command-line flags, or in the
desktop app (**Model Workshop → Growth limits**). Growth that would pass a cap is refused before anything is written.

## 2. How it works

```mermaid
flowchart LR
  F[growth-limits.json] --> R[resolve]
  E[NEXUS_GROWTH_* env] --> R
  C[CLI flags] --> R
  R --> G[nexus-runtime grow]
  F --> S[runtime server at start]
  UI[Desktop: Model Workshop] -- growthLimitsSet --> S
  S -- saves --> F
  S --> L[live growth routes]
  S --> T[train / fine-tune jobs]
  S --> M[merge / fuse jobs]
  S --> P[passive and network training]
```

Precedence, lowest to highest: built-in defaults, the policy file, `NEXUS_GROWTH_*` environment variables, then
command-line flags (`grow` only). The runtime server reads the file and environment once at start; the desktop
changes it through `POST /v1/nexus/growth/limits`, which also saves the file, so the next `nexus-runtime grow` uses
the same limits.

Where the limits are enforced (code in `crates/nexus-runtime/src/growth_limits.rs`):

| Growth path | What is checked, and when |
|---|---|
| `nexus-runtime grow` (depth, widen, MoE; `grow_native.rs`) | Parameter cap as soon as the output tensor list is planned. Storage cap and free-space floor against the exact output size before the output file is created. Free-space floor again between tensors while writing (at most twice a second); a drop below it stops the grow and deletes the partial file. |
| `grow --into family.nxm` (`grow_nxm.rs`) | The storage cap counts what the `.nxm` already uses (`composite_footprint_bytes`). A `--replace`d component still counts, because its file is not deleted. |
| Live in-use growth, `POST /v1/nexus/grow/determined-size` with `sweep_id_to_expand` | Parameter cap on the projected size before the sweep changes (`ProgressiveModelCycler::apply_live_model_growth_within`). |
| Live distributed growth, `POST /v1/nexus/distributed/grow` | Parameter cap on the projected size before any counter changes (`apply_network_live_model_growth_within`). |
| Expert mitosis in a Cell Allocation Table (library) | `CellAllocationTable::trigger_expert_mitosis_within` with a `CatGrowthCap`: total parameters and cell payload bytes. |
| Train and fine-tune production jobs (`POST /v1/nexus/jobs/production`, native jobs) | The job's checkpoint disk budget (`caps.disk_mb`) must fit under the storage cap and above the free-space floor on the models drive. While the job runs, the existing disk limit (`production_limits.rs`) stops it at that budget. |
| Merge, fuse and LoRA-merge jobs (`POST /v1/nexus/jobs/fuse`, `/jobs/merge` with the `nexus-native` backend, `/jobs/native`; since 2026-12-26) | Parameter cap, storage cap and free-space floor against the size of the result, before anything is written. The size is read from the tensor table of the first input: a safetensors result keeps its dtypes; a GGUF result holds matrices as F16 and vectors as F32. `/jobs/fuse` and `/jobs/native` answer 422; the job runner checks again, so a merge job made on another route fails with the same reason. |
| Big-model fuse in the desktop (`POST /v1/nexus/tasks/slice-fuse`; since 2026-12-26) | The same three checks against the size with the chosen output type, before the output folder is created. |
| `update sign`, `update aggregate`, `update pack`, `update unpack`, `train-lora` (command line, `main.rs`) | The free-space floor on the drive of the output, before the file is written (`train-lora` also before the training). A refusal starts with `disk-floor:` and leaves no file. |
| Passive training (`passive_train.rs`) and network training (`network_training.rs`) | The parameter cap and the disk budget before a run, and the free-space floor while it trains. A broken policy skips every run. |

## 3. How it is secure

Threat model: growth and training can fill a disk (denial of service for the whole machine) or grow without bound.
The policy file and the HTTP body are untrusted input.

| Control | Where | Standard |
|---|---|---|
| Every check runs before the action and refuses (fail closed); live growth leaves state unchanged on refusal | `growth_limits.rs`, `fourth_mode.rs`, `safetensors_nx.rs` | CWE-400, CWE-770, NIST SP 800-53 SC-5 |
| Free space is re-checked while a grow writes and while passive training runs | `DiskWatch`, `run_grow_capped` | CWE-400 |
| Free space that cannot be read counts as a refusal while a floor is set | `check_free`, `DiskWatch` | CWE-636 |
| A broken policy file blocks growth and training until it is fixed; it never turns into "no caps" | `load_policy`, server start-up | CWE-636 |
| Range checks: parameters 1 to 10^15, bytes 1 to 2^60; unknown keys refused; file at most 64 KiB, regular file only | `GrowthLimits::validate`, `load_policy` | CWE-20, CWE-59, ASVS V5.1 |
| Policy file written atomically (temp file with `create_new`, then rename), never through a link | `save_policy` | CWE-367, CWE-59 |
| Changing the limits over HTTP needs the management token; each change is a security event | `MANAGEMENT_PREFIXES`, `security_events::record` | CWE-306, NIST AC-3, AU-2 |
| In the desktop, saving is a sensitive action: native confirmation and audit; only the four policy keys are forwarded | `SENSITIVE_RUNTIME_ACTIONS`, `endpoints.rs` / `endpoints.ts` | NIST AC-3, AU-2, CWE-20 |
| Errors carry numbers only, never host paths | throughout | CWE-209 |

Formal compliance with these standards needs an assessment. This page lists the controls the code applies.

## 4. How to use it

**Desktop.** Open **Model Workshop**, choose **Growth limits**, enter a parameter cap in billions (for example
`600`), a disk cap in GiB (for example `400`) and the free space to keep (for example `10`), then **Save limits**.
Leave a cap blank (or 0) for no cap. **Reset to defaults** removes both caps and keeps 10 GiB free.

**Command line.**

```
# Show the policy (file location, stored values, effective values with env overrides)
nexus-runtime growth-limits

# Never grow past 600B parameters or 400 GiB, keep 10 GiB free
nexus-runtime growth-limits --set-max-params-b 600 --set-max-storage-gib 400 --set-min-free-gib 10

# A one-off stricter limit for one grow (flags override the file)
nexus-runtime grow --plan moe.json --out A:/nexus-tests/grow/moe.gguf --max-params-b 120 --max-storage-gib 80
```

**Environment.** `NEXUS_GROWTH_MAX_PARAMS_B=600`, `NEXUS_GROWTH_MAX_STORAGE_GIB=400`, `NEXUS_GROWTH_MIN_FREE_GIB=10`
(`none` clears a cap). See [`configuration/growth-limits.md`](../configuration/growth-limits.md).

## 5. Dependencies

No new crates are downloaded. `libc =0.2.191` (already in `Cargo.lock` through tokio and pinned the same way in
`claude-rust`) gives `statvfs` on Unix; on Windows the existing `windows-sys =0.61.2` dependency gains the
`Win32_Storage_FileSystem` feature for `GetDiskFreeSpaceExW`. Both are first-party bindings to the OS. The CVE check
for this change: `cargo audit` is not installed in this container, so no live advisory lookup was run; run
`cargo audit` (RustSec) before release.

## 6. Limitations and known risks

- **The size of a merge counts its tensors.** The file header is not counted (a few megabytes for a GGUF model with
  a tokenizer). A merge checks the free-space floor once, before it starts; it does not poll it while it writes. The
  drive safeguards have their own free-space check for the write.
- **The command line `nexus-ollama slice-fuse` does not read this policy.** It has `--min-free-gib`. A merge by an
  outside tool (`mergekit`) is not checked either: no outside tool is bundled, so such a job fails before it writes.
- **Live growth on the server is bookkeeping.** `determined-size` and `distributed/grow` change size counters and
  slice maps, not weight files, so they have no byte figure; only the parameter cap applies to them.
- **Expert mitosis is a library function.** No server route calls `trigger_expert_mitosis` today; callers must use
  `trigger_expert_mitosis_within` to get the caps.
- **The runtime reads the policy at start.** A file edited by hand while the server runs is picked up at the next
  start; changes through the desktop or `POST /v1/nexus/growth/limits` apply at once.
- **`POST /v1/nexus/grow/determined-size` is not a management route** (pre-existing). Its sweep expansion now
  respects the caps, but it does not need the token. `TODO(security)`: make sweep expansion a management action.
- **The free-space check is per drive of the output.** Sources on another drive are only read.

## 7. Troubleshooting

| Error | Cause and fix |
|---|---|
| `growth refused: ... over the ...B parameter cap` | The plan makes a bigger model than your cap. Use fewer experts or layers, or raise the cap. |
| `growth refused: ... over the ... GiB storage cap` | The output (plus the `.nxm` it joins) is too big. Raise the cap, use a different `--into`, or compact the `.nxm`. |
| `growth refused: needs ... GiB plus ... GiB kept free` | Not enough free space on the output drive. Free space or pick another drive (PC runs go on A:). |
| `growth stopped: free disk space fell below the growth limit floor` | Something else filled the drive during the grow. The partial file was removed. |
| `growth refused: free disk space could not be read` | The OS call failed (unusual file system). Set the floor to 0 to skip it, knowing the disk is then unguarded. |
| `growth refused: the growth limits policy is invalid` | The policy file is broken. Fix it, or save new limits in the desktop (that replaces it), or run `nexus-runtime growth-limits --reset`. |
| `merge refused: the merged model would have ... parameters` or `... would use ... GiB on disk` | The result of the merge is over your cap. Raise the cap, or merge smaller models. |
| `merge refused: needs ... GiB plus ... GiB kept free` | Not enough free space on the models drive for the result. Free space, or lower the free-space floor. |
| `training refused: the job's ... disk budget is over the ... storage cap` | Lower the job's `caps.disk_mb` or raise the storage cap. |

## 8. Test evidence

All in the cloud container on 2026-11-30, commit `e1e2514`:

- [`2026-11-30_050953Z_growth-limits_e1e2514`](../../HistoryTest/runs/2026-11-30_050953Z_growth-limits_e1e2514/RUN.md): policy, live-growth, route, training and capped-grow tests: 22 passed.
- [`2026-11-30_050954Z_growth-limits_e1e2514`](../../HistoryTest/runs/2026-11-30_050954Z_growth-limits_e1e2514/RUN.md): CAT expert mitosis under caps: 2 passed.
- [`2026-11-30_051021Z_growth-limits_e1e2514`](../../HistoryTest/runs/2026-11-30_051021Z_growth-limits_e1e2514/RUN.md): full nexus-runtime lib and integration suite: 760 passed, 0 failed, 6 ignored.
- [`2026-11-30_051103Z_growth-limits_e1e2514`](../../HistoryTest/runs/2026-11-30_051103Z_growth-limits_e1e2514/RUN.md): CLI smoke with the real binary: 9 checks passed.
- [`2026-11-30_051103Z_growth-limits_e1e2514-2`](../../HistoryTest/runs/2026-11-30_051103Z_growth-limits_e1e2514-2/RUN.md): claude-ui typecheck and tests: 188 passed, 0 failed, 1 skipped.
- [`2026-11-30_051114Z_growth-limits_e1e2514`](../../HistoryTest/runs/2026-11-30_051114Z_growth-limits_e1e2514/RUN.md): claude-rust core and parity: 176 passed.

These runs are older than the merge checks of 2026-12-26. The tests of those checks are
`the_growth_limits_bind_a_merge_before_anything_is_written` (`crates/nexus-runtime/tests/fuse_native.rs`),
`merged_models_obey_both_caps_and_the_floor` (`growth_limits.rs`) and
`growth_limits_bind_merges_and_nothing_else_here` (`native_work.rs`); no archived run of them is linked here yet.

Not yet run on the Windows PC; the Windows free-space call was compile-checked for `x86_64-pc-windows-gnu`.
