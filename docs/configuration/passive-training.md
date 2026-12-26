# Configuration: `passive-training.json`

The passive training policy (feature page: [`features/passive-training.md`](../features/passive-training.md); command:
[`commands/passive.md`](../commands/passive.md)). Read by `crates/nexus-runtime/src/passive_train.rs`.

## Location and load order

| Source | Location | Notes |
|---|---|---|
| Built-in default | nothing enabled | used when the file is missing |
| Policy file | `NEXUS_PASSIVE_TRAINING` if set; else `passive-training.json` in the folder of the growth limits file (`%APPDATA%\nexus\` on Windows, `$XDG_CONFIG_HOME/nexus/` or `~/.config/nexus/` elsewhere) | `--policy` on the command overrides. **Setting `NEXUS_GROWTH_LIMITS` moves this file too**: it is then looked for in the folder of the file you named ([details](growth-limits.md#files-that-move-with-it)) |
| State | `passive-training/<model id>/` next to the policy file (`state.json`, `gen-NNNN.nxu`) | `--state` overrides |

The file is read at every command. A file that is not a regular file, is over 256 KiB, has an unknown key or an
out-of-range value is an error: nothing trains (fail closed). It is written atomically by `passive enable / disable`.
Format: JSON (no comments), so the keys are documented here. No key holds a secret.

## Server loop environment variables (NT-03b)

Read once when `nexus-runtime serve` starts; restart the server to change them. The policy file itself is re-read at
every tick, so `passive enable / disable` and `POST /v1/nexus/training/passive` take effect without a restart.

| Variable | Type | Default | Allowed | Description | Security impact |
|---|---|---|---|---|---|
| `NEXUS_PASSIVE_SCHEDULER` | `0` or unset | unset (loop on) | `0` | `0` turns the background loop off for this server; the routes still answer | The loop still trains nothing unless a model is listed and enabled (deny by default) |
| `NEXUS_PASSIVE_TICK_SECONDS` | integer | `60` | 5 to 3600; anything else falls back to 60 | How often the loop checks the gate | Lower values only check more often; one run at a time either way (CWE-400) |
| `NEXUS_PASSIVE_TRAINING` | path | per-user file | absolute path | Policy file the loop reads | Same validation as the command |
| `NEXUS_UPDATE_KEY` | path | `update-signing/ed25519.pk8` next to the growth limits | writable path | Signing key for kept generations, created on first use | Keep it private to the user (file mode 0600 on Unix) |

## Top-level keys

| Key | Type | Default | Allowed | Required | Description | Security impact and recommended value |
|---|---|---|---|---|---|---|
| `idle_minutes` | integer | 10 | 1-1440 | no | Idle time before a scheduled run (scheduler: NT-03b). | Keeps training off while you work. 10 or more. |
| `require_ac_power` | bool | true | | no | Scheduled runs only on mains power. An unknown power state counts as not on mains. Linux and Windows report the state; macOS and other systems do not, so nothing starts there while this is `true`. `false` allows runs on battery and with an unknown state. | Battery and heat safety. Keep `true` on laptops; set `false` only on a computer that stays plugged in. |
| `max_minutes_per_day` | integer | 120 | 1-1440 | no | Training minutes per model per UTC day; a run stops when it is spent. | Resource cap (NIST SC-5, CWE-400). |
| `max_generations` | integer | 8 | 1-64 | no | Most kept generations per model; new runs are refused at the limit (nothing is deleted automatically). | Bounds disk use (CWE-770). |
| `local_max_rel_norm_milli` | integer | 250 | 1-1000 | no | Largest kept change, `||(alpha/r)·B·A|| / ||W||` × 1000, for local generations. | Bounds drift. Network sharing will use the stricter `.nxu` default (50). |
| `models` | array | `[]` | at most 64 | no | Models allowed to train. | Deny by default (NIST AC-3). |

## `models[]` keys

| Key | Type | Default | Allowed | Required | Description |
|---|---|---|---|---|---|
| `id` | string | | `[a-z0-9._-]`, 1-64, not starting with `.` | yes | Also the state folder name (cannot leave the state root, CWE-22). |
| `enabled` | bool | | | yes | Off switch that keeps the entry and its generations. |
| `kind` | string | | `mlp_lora` | yes | Native CPU LoRA fine-tune of a small MLP. LLM kinds come with NT-07. |
| `base` | string | | absolute path, `.safetensors`, at most 2 GiB, no `..`, no symlink | yes | Read only; never modified. |
| `dataset` | string | | absolute path, `.jsonl`, at most 64 MiB, no `..`, no symlink | yes | Your approved data: one `{"x":[...],"y":int}` per line. Never shared. |
| `rank` | integer | 4 | 1-64 | no | LoRA rank. |
| `alpha` | number | 8 | above 0, at most 10000 | no | LoRA alpha (scaling alpha / rank). |
| `epochs` | integer | 20 | 1-2000 | no | Passes over the training split. |
| `lr` | number | 0.05 | above 0, at most 10 | no | Learning rate. Large values make big changes that the norm cap then drops. |
| `batch` | integer | 32 | 1-4096 | no | Batch size. |
| `auto_tune` | boolean | `false` | `true`, `false` | no | Choose and keep improving `lr`, `rank` and `alpha` per model ([feature](../features/auto-tuning.md)); those three keys are then ignored. Security: the tuner only searches inside a fixed safe range and every run still meets the norm cap and growth limits. The profile is stored as `tune.json` in the model's state folder. |
| `max_steps_per_run` | integer or absent | absent (no cap) | 1-1000000 | no | Stop each run after this many optimizer steps, even if `epochs` is not done. Useful for short federated rounds (DiLoCo found plain averaging every 4 steps the best trade, see [research](../research/nt12-diloco.md)). With `dp`, the privacy accountant counts only the steps actually taken, so a cap also spends less budget. Security: bounded value (CWE-400); the norm cap and growth limits still apply to every run. |
| `dp` | object or absent | absent (no DP) | see below | no | Train this model with differential privacy (DP-SGD) and a privacy budget ([feature](../features/differential-privacy.md)). Unknown keys inside are refused. |

### `models[].dp` keys

| Key | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `noise_multiplier` | number | | 0.3 to 20 | yes | Gaussian noise relative to the clip norm. Higher means more privacy and slower learning. Recommended 0.8 to 2. |
| `clip_norm` | number | 1.0 | above 0, at most 100 | no | Largest gradient one row may contribute. Bounds each row's influence. |
| `delta` | number | 1e-5 | above 0, at most 0.001 | no | Chance the ε bound fails. Keep it below `1 / rows`. |
| `max_epsilon` | number | 10.0 | 0.1 to 100 | no | Privacy budget for all runs on this model together. A run that would pass it is not kept (`dp_budget_spent`), and runs stop once it is spent. Recommended 8 or lower (design default). The spent amount is kept in the model's local state. |

The growth limits (`growth-limits.json`) apply to every run as well.

## Example (placeholders)

```json
{
  "idle_minutes": 15,
  "require_ac_power": true,
  "max_minutes_per_day": 60,
  "max_generations": 8,
  "local_max_rel_norm_milli": 250,
  "models": [
    {
      "id": "support-classifier",
      "enabled": true,
      "kind": "mlp_lora",
      "base": "/home/<user>/models/classifier.safetensors",
      "dataset": "/home/<user>/data/approved-tickets.jsonl",
      "rank": 4,
      "alpha": 4,
      "epochs": 4,
      "lr": 0.005,
      "batch": 32
    }
  ]
}
```
