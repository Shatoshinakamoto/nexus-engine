# Passive (background) training

Roadmap row **NT-03** of [`NETWORK-TRAINING-ROADMAP.md`](../roadmap/NETWORK-TRAINING-ROADMAP.md); design section 4 of
[`network-training-design.md`](../architecture/network-training-design.md). Code:
`crates/nexus-runtime/src/passive_train.rs`. Command: [`commands/passive.md`](../commands/passive.md). Config:
[`configuration/passive-training.md`](../configuration/passive-training.md).

## 1. Overview

Passive training lets a model you choose keep learning from data you approve, in the background, without ever
overwriting the model. Each run trains a candidate adapter; it is kept only when it measurably helps on held-out data,
and a kept adapter becomes a signed `.nxu` generation next to the base.

**Built now (NT-03a):** the policy file (off by default), the scheduling gate (idle, mains power, daily budget,
generation limit), one-run training under the growth limits, the keep-or-drop rule, signed and verified generations,
and `nexus-runtime passive status / enable / disable / run-once`.

**Not yet:** the background loop inside the runtime server and its HTTP routes (NT-03b), the desktop Training card
(NT-09), LLM training (NT-07: today only the native small-MLP LoRA job exists, `kind: mlp_lora`), serving with a kept
generation applied, and differential privacy (NT-06).

## 2. How it works

```mermaid
flowchart TB
  P[passive-training.json<br/>nothing enabled by default] --> G{gate: listed, enabled,<br/>idle, mains, budget, gen limit}
  G -->|scheduled run, NT-03b| R
  U[passive run-once] --> R[run_once]
  L[growth-limits.json] -->|check_training_disk, check_live_b| R
  R --> T[train_native::run_finetune<br/>train split only]
  T --> K{keep rule on held-out split}
  K -->|kept| S[sign .nxu, full verify<br/>local norm cap 25%]
  S --> GEN[(gen-NNNN.nxu + state.json)]
  K -->|dropped| D[decision code in report]
```

1. The run checks the model is listed and enabled, validates both files, the daily budget and the generation limit.
2. It sizes the job from the base shapes and checks the growth limits (storage cap, free-space floor, parameter cap)
   before any work.
3. It fine-tunes a LoRA adapter on the training split (4 of every 5 rows) with a stop callback for the free-space floor
   and the remaining daily minutes.
4. **Keep rule:** held-out accuracy must not drop below the base or the best kept generation, and held-out loss must
   improve by at least 1 % over both. NaN never passes.
5. A kept adapter is signed into a `.nxu` (parent = best generation's id) and must pass the full verifier, including a
   relative-norm cap of 25 % (configurable), before it is written. The run counter and minutes are saved even when the
   run fails, so a failing job cannot loop past its budget.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Training a model the user did not choose | Empty policy by default; listed AND enabled required; broken policy = nothing trains | NIST AC-3, CISA Secure by Design |
| Filling the disk or growing past the user's caps | Growth limits checked before work; floor polled during training; daily minutes; generation limit; trainer compute cap | CWE-400, CWE-770, NIST SC-5 |
| A harmful or useless change | Held-out gate on rows never trained on; relative-norm cap; signed and verified before storing; base never modified | NIST SI-7 |
| Path tricks in the policy | Absolute paths, no `..`, regular files, no symlinks, extension and size caps; ids allow-listed so state stays under its root | CWE-22, CWE-59 |
| Unsafe file formats | Only `.safetensors`, `.jsonl`, `.nxu` | CWE-502 |
| Draining a laptop | Mains power required by default; unknown power counts as not on mains | fail closed |
| Leaking data | Datasets are local and never copied into outputs; outputs hold only adapter numbers and measured metrics | CWE-200 |

## 4. How to use it

```bash
nexus-runtime passive enable classifier --base /models/classifier.safetensors --dataset /data/approved.jsonl \
  --alpha 4 --epochs 4 --lr 0.005
nexus-runtime passive run-once classifier       # trains one candidate now
nexus-runtime passive status                    # generations, budget, power
nexus-runtime passive disable classifier
```

Dataset lines are `{"x":[f32,...],"y":int}` (see `train_native.rs`). Generations are in
`passive-training/<id>/gen-NNNN.nxu` next to the policy file and can be checked with `nexus-runtime update verify`.

## 5. Dependencies

No new crate: `serde`, `serde_json` (pinned in the workspace) and the crate's own `train_native`, `nxu`,
`growth_limits`, `media_signing`, `native_io`. CVE status: nothing new to check (2026-11-30).

## 6. Limitations and known risks

- Only the native small-MLP LoRA job exists. LLM passive training waits for NT-07 (native LLM training).
- Measured on the test model (2026-11-30): a useful adapter changed the weights by 7 % to 140 % of their norm depending
  on learning rate (lr 0.001 × 2 epochs: 7.7 %, loss -17 %; lr 0.02 × 15 epochs: 110-140 %, loss -97 %). The
  network default cap of 5 % would refuse all of these, so the network cap must be re-measured on real models before
  NT-08; local generations use 25 %.
- The idle check needs the runtime server's request tracking (NT-03b); `run-once` is manual.
- Mains power is only read on Linux; elsewhere it is unknown, so scheduled runs need `require_ac_power: false` there.
  `TODO(security)`: Windows `GetSystemPowerStatus`, macOS IOKit.
- Kept generations are stored, not yet applied when serving.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `this model is not listed in the passive training policy` | `passive enable ID ...` first. |
| `passive training is turned off for this model` | `passive enable` again. |
| `training refused: ... growth storage cap` / free space | Raise the cap or free space (`nexus-runtime growth-limits`). |
| `today's passive training budget for this model is spent` | Wait until the next UTC day or raise `max_minutes_per_day`. |
| `the generation limit is reached` | Delete old `gen-*.nxu` and their entries, or raise `max_generations`. |
| `kept: false`, `delta_too_large` | Lower `--lr`, `--epochs` or `--alpha`. |
| `kept: false`, `no_heldout_gain` | More or better data, or more epochs. |
| `the base is not a native MLP checkpoint` | Only `fc1` / `fc2` MLP bases are supported for now. |

## 8. Test evidence

- [`2026-11-30_074756Z_passive-training_9dee4dc`](../../HistoryTest/runs/2026-11-30_074756Z_passive-training_9dee4dc/RUN.md):
  5 unit tests (default trains nothing, broken policy refused, gate fails closed on unknown power, keep rule, a real
  training run kept as a verified `.nxu` with the base unchanged, caps refuse before work) and `tests/passive_cli.rs`
  (enable, run-once, `update verify`, broken limits file stops a run, disable). 7 passed with `nxu_cli`.
- [`2026-11-30_074823Z_runtime_9dee4dc`](../../HistoryTest/runs/2026-11-30_074823Z_runtime_9dee4dc/RUN.md): full
  `nexus-runtime` lib + bin suite, 672 passed, 0 failed.
