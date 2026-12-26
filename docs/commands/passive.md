# `nexus-runtime passive`: passive (background) training

Feature: [`features/passive-training.md`](../features/passive-training.md). Config:
[`configuration/passive-training.md`](../configuration/passive-training.md).

```text
nexus-runtime passive [--policy FILE] [--state DIR] status
nexus-runtime passive [--policy FILE] [--state DIR] enable ID --base BASE.safetensors --dataset DATA.jsonl [--rank N] [--alpha A] [--epochs N] [--lr R] [--batch N] [--max-steps-per-run N] [--auto-tune] [--dp-noise S [--dp-clip C] [--dp-delta D] [--dp-max-epsilon E]]
nexus-runtime passive [--policy FILE] [--state DIR] tune ID [--reset]
nexus-runtime passive [--policy FILE] [--state DIR] disable ID
nexus-runtime passive [--policy FILE] [--state DIR] run-once ID [--growth-limits FILE] [--key FILE]
```

**Privileges:** a normal user; never root or administrator. Offline; no network access.

**Output:** JSON on stdout; exit code 0 on success, 1 with a one-line error on stderr otherwise. A candidate that does
not help is a success with `"kept": false` and a `decision` code.

**Environment:** `NEXUS_PASSIVE_TRAINING` (policy file), `NEXUS_GROWTH_LIMITS` (growth limits; its folder is also the
default place of the policy file and the key), `NEXUS_UPDATE_KEY` (signing key). Defaults are the per-user files
described in the config page.

## Global options

| Option | Type | Default | What it does |
|---|---|---|---|
| `--policy` | path | `NEXUS_PASSIVE_TRAINING` or per-user file | Policy file to read and write. |
| `--state` | path | `passive-training/` beside the policy | Where generations and `state.json` live. |

## `status`

Shows the policy, each model's runs, kept generations, today's minutes, and the mains-power reading (`on_ac_power`:
`true`, `false`, or `null` when this system does not report it).

`waiting_for` says per model why a scheduled run would not start: `model_disabled`, `on_battery`, `power_unknown`,
`daily_budget_spent` or `generation_limit`; `null` means none of these stops it. This command does not know how long the
server has been idle. The server's own view, `GET /v1/nexus/training/passive`, also reports `busy` and `not_idle`.

## `enable ID`

Adds or replaces the entry and turns it on. The base and dataset are checked now (absolute path, no `..`, regular file,
no symlink, extension and size cap; CWE-22, CWE-59).

| Option | Type | Default | Allowed |
|---|---|---|---|
| `--base` | path | required | absolute `.safetensors`, at most 2 GiB (native MLP: `fc1`, `fc2`) |
| `--dataset` | path | required | absolute `.jsonl`, at most 64 MiB |
| `--rank` | integer | 4 | 1-64 |
| `--alpha` | number | 8 | (0, 10000] |
| `--epochs` | integer | 20 | 1-2000 |
| `--lr` | number | 0.05 | (0, 10] |
| `--batch` | integer | 32 | 1-4096 |
| `--auto-tune` | flag | off | Let the runtime choose and keep improving the learning rate, rank and alpha for this model ([feature](../features/auto-tuning.md)). `--lr`, `--rank` and `--alpha` are then ignored; `--epochs` and `--batch` still apply. |
| `--dp-noise` | number | off | 0.3 to 20. Turns on differential privacy (DP-SGD) for this model with this noise multiplier ([feature](../features/differential-privacy.md)). Without it no DP is used and kept generations carry no DP claim, so a network that requires DP will refuse them. |
| `--dp-clip` | number | 1.0 | (0, 100]. Per-row gradient clip norm; only with `--dp-noise`. |
| `--dp-delta` | number | 1e-5 | (0, 0.001]. Target δ; keep it below 1 / rows. Only with `--dp-noise`. |
| `--dp-max-epsilon` | number | 10.0 | 0.1 to 100. Privacy budget for all runs on this model's data together; only with `--dp-noise`. |
| `--max-steps-per-run` | integer | none (no cap) | 1 to 1000000. Stop each run after N optimizer steps (short federated rounds). With DP, only the steps taken are counted in the budget. |

## `tune ID`

Shows the model's tuning profile: every trial (rate, rank, steps, held-out loss before and after, largest relative
weight change, outcome), the best setting, the current rate limit and the setting the next run will use. Reads only;
it hashes the base to find the profile that belongs to it.

| Option | Type | Default | What it does |
|---|---|---|---|
| `--reset` | flag | off | Deletes `tune.json`; the next auto-tuned run starts the sweep again. Use it after changing the dataset a lot, or if the profile file is reported invalid. |

## `disable ID`

Turns training off for the model. Its generations are kept.

## `run-once ID`

Trains one candidate now. It skips only the idle and power checks; it never skips the enabled switch, the daily budget,
the generation limit or the growth limits.

| Option | Type | Default | What it does / security note |
|---|---|---|---|
| `--growth-limits` | path | `NEXUS_GROWTH_LIMITS` or per-user file | Resolved first; a broken file stops the run (fail closed). |
| `--key` | path | `NEXUS_UPDATE_KEY` or per-user key | Signs kept generations. Keep it private. |

Decision codes: `improved_on_heldout` (kept), `no_heldout_gain`, `accuracy_regressed`, `non_finite_metrics`,
`delta_too_large` (over `local_max_rel_norm_milli`), `failed_verification`.

## Examples

```bash
# Basic: see what is allowed
nexus-runtime passive status

# Common: allow one model, train once, inspect the result
nexus-runtime passive enable classifier --base /models/classifier.safetensors --dataset /data/approved.jsonl \
  --alpha 4 --epochs 4 --lr 0.005
nexus-runtime passive run-once classifier
nexus-runtime update inspect ~/.config/nexus/passive-training/classifier/gen-0001.nxu

# Common: let the runtime pick and refine the settings, then look at what it learned
nexus-runtime passive enable toy --base /data/toy.safetensors --dataset /data/toy.jsonl --auto-tune
nexus-runtime passive run-once toy
nexus-runtime passive tune toy

# Advanced: a lab policy and state folder, a tight storage cap for this run
nexus-runtime passive --policy lab/passive.json --state lab/state run-once classifier --growth-limits lab/limits.json
```

## Desktop

NEXUS Desktop › Models › Model Workshop › **Passive training** (added 2026-11-30) shows `status` and turns a listed
model on or off (`POST /v1/nexus/training/passive`, confirmed and audited). Adding a model with `enable` stays on the
command line. See [`features/desktop-native-runtime.md`](../features/desktop-native-runtime.md).
