# Passive (background) training

Roadmap row **NT-03** of [`NETWORK-TRAINING-ROADMAP.md`](../roadmap/NETWORK-TRAINING-ROADMAP.md); design section 4 of
[`network-training-design.md`](../architecture/network-training-design.md). Code:
`crates/nexus-runtime/src/passive_train.rs`. Command: [`commands/passive.md`](../commands/passive.md). Config:
[`configuration/passive-training.md`](../configuration/passive-training.md).

## 1. Overview

Passive training lets a model you choose keep learning from data you approve, in the background, without ever
overwriting the model. Each run trains a candidate adapter; it is kept only when it measurably helps on held-out data,
and a kept adapter becomes a signed `.nxu` generation next to the base.

**Built now:** the policy file (off by default), the scheduling gate (idle, mains power, daily budget, generation
limit), one-run training under the growth limits, the keep-or-drop rule, signed and verified generations,
`nexus-runtime passive status / enable / disable / run-once` (NT-03a), and the background loop inside
`nexus-runtime serve` with its routes `GET/POST /v1/nexus/training/passive` and `GET /v1/nexus/training/runs`, where a
real request stops a running job (NT-03b). NEXUS Desktop shows the same state in Models › Model Workshop › Passive
training: the scheduler, the policy, each listed model, and why a model that is on does not start.

**Not yet:** passive training of language models (today only the native small-MLP LoRA job exists, `kind: mlp_lora`;
`train-lora` trains language models, but only when you start it), and serving with a kept generation applied.
Differential privacy (NT-06) is available per model: see [`differential-privacy.md`](differential-privacy.md).

## 2. How it works

```mermaid
flowchart TB
  P[passive-training.json<br/>nothing enabled by default] --> G{gate: listed, enabled,<br/>idle, mains, budget, gen limit}
  SRV[serve: request counter<br/>idle seconds] --> G
  G -->|tick, one run at a time| R
  SRV -.->|request arrives: stop| T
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

### Server loop (NT-03b)

Code: `crates/nexus-runtime/src/passive_scheduler.rs`, wired in `server.rs`.

- A middleware counts requests in flight and the time of the last one. `/health` and `/v1/nexus/training/*` are not
  counted, so a dashboard polling the training view does not keep training off.
- Every tick (60 s by default, `NEXUS_PASSIVE_TICK_SECONDS`) the loop re-reads the policy and the growth limits on a
  blocking thread and runs the first model whose gate says run. Only one run happens at a time.
- During a run the trainer polls the request counter with the disk floor and the daily minutes: when a real request
  arrives the run stops, nothing is kept, and the minutes are still charged (outcome `preempted`).
- Each outcome (`skipped` with a reason code, `kept`, `dropped`, `preempted`, `refused`) goes into a ring of the last 32
  runs; `refused` is also written to the runtime security events.
- The signing key is the one `passive run-once` uses (`NEXUS_UPDATE_KEY`, or the default next to the growth limits).

| Route | Auth | Returns / does |
|---|---|---|
| `GET /v1/nexus/training/passive` | none (loopback server) | Scheduler state (loop on/off, tick, running, idle seconds, requests in flight, mains power), the policy limits and, per listed model, `id`, `enabled`, `kind`, runs, generations and minutes used today. `waiting_for` says why the loop does not start the model now (see section 6); `null` means it may start. **No base or dataset paths.** |
| `POST /v1/nexus/training/passive` | management token | Body `{"id": "...", "enabled": true/false}` only (unknown keys refused). Turns a **listed** model on or off; an unlisted id is 404, so paths can only be set from the CLI. |
| `GET /v1/nexus/training/runs` | none (loopback server) | The last 32 outcomes, newest last. Refusal texts are fixed and hold no paths. |

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Training a model the user did not choose | Empty policy by default; listed AND enabled required; broken policy = nothing trains | NIST AC-3, CISA Secure by Design |
| Filling the disk or growing past the user's caps | Growth limits checked before work; floor polled during training; daily minutes; generation limit; trainer compute cap | CWE-400, CWE-770, NIST SC-5 |
| A harmful or useless change | Held-out gate on rows never trained on; relative-norm cap; signed and verified before storing; base never modified | NIST SI-7 |
| Path tricks in the policy | Absolute paths, no `..`, regular files, no symlinks, extension and size caps; ids allow-listed so state stays under its root | CWE-22, CWE-59 |
| Unsafe file formats | Only `.safetensors`, `.jsonl`, `.nxu` | CWE-502 |
| Draining a laptop | Mains power required by default; unknown power counts as not on mains | fail closed |
| Leaking data | Datasets are local and never copied into outputs; outputs hold only adapter numbers and measured metrics; the HTTP views carry ids, never file paths | CWE-200 |
| A web page or local program turning training on or pointing it at other files | `POST` needs the management token; it can only flip `enabled` on a model already listed; unknown keys refused | NIST AC-3, CWE-306, CWE-22 |
| Training slowing the user down | Runs only after the idle time with no request in flight; a request stops a running job; one run at a time | CWE-400, NIST SC-5 |

## 4. How to use it

To let the runtime choose and refine the learning rate, rank and alpha for each model, add `--auto-tune` to
`passive enable` (see [`auto-tuning.md`](auto-tuning.md)).

```bash
nexus-runtime passive enable classifier --base /models/classifier.safetensors --dataset /data/approved.jsonl \
  --alpha 4 --epochs 4 --lr 0.005
nexus-runtime passive run-once classifier       # trains one candidate now
nexus-runtime passive status                    # generations, budget, power
nexus-runtime passive disable classifier
```

With the runtime server running, the loop trains enabled models on its own when the machine is idle:

```bash
curl -s http://127.0.0.1:11436/v1/nexus/training/passive          # scheduler + models (no paths)
curl -s http://127.0.0.1:11436/v1/nexus/training/runs             # last 32 outcomes
curl -s -X POST http://127.0.0.1:11436/v1/nexus/training/passive \
  -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"id":"classifier","enabled":false}'
NEXUS_PASSIVE_SCHEDULER=0 nexus-runtime serve                    # loop off for this server
```

Use the port your server listens on (`--port`).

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
- Idle means "no request to this runtime server", not "the user is away from the computer": other heavy programs do
  not stop a run (the daily minutes and the trainer's compute cap still bound it).
- Preemption is checked every 16 training batches, so a request can wait for those batches to finish (well under a
  second on the small MLP job).
- Mains power is read on Linux (`/sys/class/power_supply`; batteries of a mouse or headset do not count) and on Windows
  (`GetSystemPowerStatus`; a desktop computer without a battery reports mains power). The Windows reading was added on
  2026-12-26 and has not been checked on a real Windows computer yet. Other systems, such as macOS, are not read:
  the power state is unknown there, nothing is guessed, and with the default settings no scheduled run starts. The
  status then says `power_unknown`. Set `require_ac_power` to `false` to allow runs there; that also allows runs on
  battery.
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
| Runs view shows nothing for a long time | Look at `loop_enabled` and at the model's `waiting_for` in `GET /v1/nexus/training/passive`. The codes are in the next rows. |
| `waiting_for: model_disabled` | The model is listed but off: `passive enable` or the switch in the desktop. |
| `waiting_for: busy` / `not_idle` | Normal: a request is running, or the runtime was used less than `idle_minutes` ago. |
| `waiting_for: on_battery` | Plug the computer in, or set `require_ac_power` to `false`. |
| `waiting_for: power_unknown` | This system does not report its power state (section 6). Set `require_ac_power` to `false` to train anyway. |
| `waiting_for: daily_budget_spent` / `generation_limit` | See the two rows above about the budget and the generation limit. |
| `skipped`, `growth_limits_invalid` | Fix `growth-limits.json` (`nexus-runtime growth-limits`); the loop restarts on the next tick. |
| `skipped`, `key_unavailable` / `no_key_location` | Set `NEXUS_UPDATE_KEY` to a writable path. |
| `preempted` | Normal: a request arrived. It runs again after the next idle period. |
| `POST` returns 401 / 404 | Send the management token; enable a new model with `passive enable` first. |

## 8. Test evidence

- [`2026-11-30_074756Z_passive-training_9dee4dc`](../../HistoryTest/runs/2026-11-30_074756Z_passive-training_9dee4dc/RUN.md):
  5 unit tests (default trains nothing, broken policy refused, gate fails closed on unknown power, keep rule, a real
  training run kept as a verified `.nxu` with the base unchanged, caps refuse before work) and `tests/passive_cli.rs`
  (enable, run-once, `update verify`, broken limits file stops a run, disable). 7 passed with `nxu_cli`.
- [`2026-11-30_074823Z_runtime_9dee4dc`](../../HistoryTest/runs/2026-11-30_074823Z_runtime_9dee4dc/RUN.md): full
  `nexus-runtime` lib + bin suite, 672 passed, 0 failed.
- [`2026-11-30_080916Z_passive-scheduler_a8432d5`](../../HistoryTest/runs/2026-11-30_080916Z_passive-scheduler_a8432d5/RUN.md) (NT-03b): 9 `passive_train` + `passive_scheduler`
  unit tests (incl. a stop hook preempting a run), `tests/passive_server.rs` (starts `serve`, checks the GET view has
  no paths, `POST` refused without the token, with unknown keys and for an unlisted model, then waits for the loop to
  keep `gen-0001.nxu` after one idle minute, and the disabled model never trains) and `passive_cli`. All passed.
- [`2026-11-30_081129Z_runtime_a8432d5`](../../HistoryTest/runs/2026-11-30_081129Z_runtime_a8432d5/RUN.md): full `nexus-runtime` lib + bin suite, 680 passed,
  0 failed.
