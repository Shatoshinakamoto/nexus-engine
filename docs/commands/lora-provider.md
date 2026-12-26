# `nexus-runtime lora-provider`

> Feature: [lora-training-service](../features/lora-training-service.md). Configuration:
> [lora-provider file](../configuration/lora-provider-json.md). Records:
> [distil-record-formats](../files/distil-record-formats.md). Security: CWE-862 (off by default, named requesters), CWE-400
> (caps), CWE-459 (plain data removed), NIST AC-3, AU-10, SC-5.

One step of a machine that trains LoRA adapters for others: remove what an interrupted job left, then train **one** job
whose data has arrived, or else claim **one** job from the inbox. Runs as an ordinary user, on the CPU, without network. No
administrator rights are needed; use an own account for a machine that works for strangers.

```text
nexus-runtime lora-provider --config FILE.json [--every-minutes N] [--growth-limits FILE]
```

| Flag | Default | What it does |
|---|---|---|
| `--config` | required | The [configuration](../configuration/lora-provider-json.md) (at most 1 MiB, links refused). Its `level` is `off` unless you set it |
| `--every-minutes` | run once | 1..=1440. Repeats the step; the file is read again each time. An error ends the loop, so a broken machine does not spin |
| `--growth-limits` | as the other commands | Parameter cap, storage cap and free-space floor ([growth limits](../configuration/growth-limits.md)) |

Environment: `NEXUS_REQUIRE_PQ=1` refuses jobs, packages and claims without an ML-DSA-65 signature; `NEXUS_GROWTH_LIMITS` as in the
growth limits page. Exit codes: 0 step done (also when a job failed: that is a signed result), 1 a problem of this machine
(folder, key, ledger), 2 wrong usage.

## Folders

| Path | Written by | Content |
|---|---|---|
| `inbox/*.json` | requesters | Signed jobs |
| `inbox/<job cid>.nxl` | the chosen requester | The sealed data. Removed after the job |
| `outbox/<job cid>/claim.json` | this program, last of its files | The claim. When it is there, the offer is complete |
| `outbox/<job cid>/data-key.json` | this program | The key the data must be sealed to |
| `outbox/<job cid>/<cid>.json` | this program | Benchmark proof, when the job asks for a score |
| `outbox/<job cid>/result.json` | this program | The signed result, for every claimed job whose data arrived |
| `outbox/<job cid>/adapter.nxu`, `adapter.nxr` | this program | The signed adapter and its replay receipt, only when `kept` |
| `outbox/offer.json` | this program | The signed offer for a training board, only with `board` in the file and while the level is not `off`. `p2pai train provide` (nexus-p2p-network) posts it and takes it back |
| `work/<job cid>/` | this program | Plain data while the job trains |

Copy a package to the inbox under another name first and rename it when it is complete. A package that is still arriving is
listed as refused (`bad_package`) and tried again at the next step.

Jobs and folders you no longer need in `inbox/` and `outbox/` are yours to delete. A deleted outbox folder does not come
back.

## Output

One JSON line per step: `state`, and as far as known `job_cid`, `claim_cid`, `result_cid`, `reason`, `folder` (send it back to
the requester) and `refused` (at most 20 files, each with a reason).

| State | Meaning |
|---|---|
| `off` | The level is `off`. Plain data of an interrupted job is removed all the same |
| `on_battery`, `power_unknown`, `daily_budget_spent` | Not now |
| `not_enough_disk` | Less is free than the [growth limits](../configuration/growth-limits.md) keep (10 GiB unless you change it), so nothing is claimed or trained. Claimed jobs wait |
| `nothing_to_do` | No open claim and no job this machine takes; see `refused` |
| `waiting_for_data` | Claims are open and their packages have not arrived |
| `claimed` | A job was claimed; send `folder` to the requester |
| `kept` | Trained, the held-out loss fell by at least 1 %, adapter signed |
| `dropped` | Trained, did not help enough (`loss_gain_too_small`), recorded |
| `failed` | Ended without numbers, recorded with its reason |

```json
{"state":"claimed","job_cid":"bafk...","claim_cid":"bafk...","result_cid":null,"reason":null,"folder":"outbox/bafk...","refused":[]}
```

## Reasons

Why a job was **not claimed** (`refused`, seen by you only):

| Reason | Fix, when you want the job |
|---|---|
| `local_job` | The requester did not allow another machine |
| `requester_not_admitted` | Add the key to `requesters`, or set `"level": "open"` for public jobs |
| `not_named` | The requester named other machines; give them your key |
| `job_expired` | Ask for a new job |
| `distil_job_not_supported`, `no_gpu_offered` | Not offered by this version |
| `no_heldout_rows` | The job must say how many of its last rows are held out; ask for a new job from a current program |
| `base_not_served` | Add the model, with its `cid`, to `models` |
| `licence_unknown`, `licence_forbids_service`, `licence_non_commercial` | The model's licence does not allow it |
| `price_too_low` | The job allows fewer credits than `board.price` |
| `data_too_large`, `too_many_hours`, `not_enough_memory` | Raise `max_data_mb`, `max_hours_per_job` or `max_ram_mb` if the machine can take it |
| `not_enough_disk` | The job does not fit above the free space that the [growth limits](../configuration/growth-limits.md) keep: free space, or lower it with `nexus-runtime growth-limits --set-min-free-gib N`. It is checked before a claim and again before the training; a claimed job waits for room |
| `over_the_growth_limits` | The model or the adapters are over a cap you set there |
| `settings_not_supported` | The trainer cannot run these settings |
| `base_not_usable` | The model file cannot be read or has no trainable language model |
| `no_host_card`, `card_not_live`, `no_result`, `below_minimum`, `not_confirmed` and other codes of the benchmark proof | The job asks for a score. Add this machine's signed card and results to `scores`, and for an open job a key that confirmed them to `admitted` |
| `too_many_open_claims` | Finish the open claims or raise `max_open_claims`. A job that was taken back or went to another machine counts until its file is removed from `inbox`; `p2pai train provide` does that by itself |
| `data_key_renewed_first` | The data key ends too soon; it is replaced once no claim is open |
| `requester_forked` | The requester signed two histories. Do not work for this key |

Why a **claimed job ended** (`reason`, signed for the requester): `kept`, `loss_gain_too_small`, `rows_differ` and `bad_rows`
(data and job do not fit, or a row is not a pair of texts), `data_refused` (child-safety rule), `row_too_long`,
`norm_too_large` (learning rate too high: an adapter may change a weight matrix by at most 5 %), `training_failed`,
`time_limit`, `provider_stopped` (switched off), `interrupted` (the program ended twice during this job), `claim_not_live`,
`job_expired`, `base_not_served`, `base_not_usable`, `over_the_growth_limits`, `requester_forked`.

## Examples

```bash
# Try the configuration once
nexus-runtime lora-provider --config provider.json
# Every five minutes; "level": "off" in the file pauses it, also during a job
nexus-runtime lora-provider --config provider.json --every-minutes 5
# With an own storage cap for adapters
nexus-runtime lora-provider --config provider.json --every-minutes 5 --growth-limits provider-limits.json
# For a training board: this program in one terminal, the carrier of nexus-p2p-network in another
nexus-runtime lora-provider --config provider.json --every-minutes 1
p2pai --url https://gateway.example train provide --inbox inbox --outbox outbox
```

For the whole way of a job with a real model see the gate
[`lts_service_real.sh`](lts-service-real.md).

## Limits

- Minutes are counted like those of [`distil-auto`](distil-auto.md#limits), in the same file, so both together stay under the
  day's limit when they share a ledger.
- Two programs on one ledger never train at once; the second one waits half a second and ends with `ledger_in_use`.
- A machine that loses power during a job starts it once more from the beginning; after the second time it is given up.
