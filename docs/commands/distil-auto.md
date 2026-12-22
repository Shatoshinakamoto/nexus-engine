# `nexus-runtime distil-auto`

> Feature: [autonomous-distillation](../features/autonomous-distillation.md). Records:
> [distil-record-formats](../files/distil-record-formats.md). Security: CWE-636 (off by default, unknown means no), CWE-400
> (time, parameter, storage and free-space limits), CWE-345 (model files checked by content id), NIST AC-3, AU-10.

One autonomous step: read signed benchmark results, pick the lesson worth most, sign a plan, try up to three teachers
briefly, train, keep or drop the adapter, sign the result. Runs as an ordinary user, on the CPU, without network.

```text
nexus-runtime distil-auto --config FILE.json [--every-minutes N] [--growth-limits FILE]
```

| Flag | Default | What it does |
|---|---|---|
| `--config` | required | The file below (at most 1 MiB, links refused) |
| `--every-minutes` | run once | 5..=1440. Repeats the step; the file is read again each time, so changes and `"level": "off"` take effect. An error ends the loop |
| `--growth-limits` | as the other commands | Parameter cap, storage cap and free-space floor ([growth limits](../configuration/growth-limits.md)) |

## Configuration

| Key | Required | Default | Meaning |
|---|---|---|---|
| `level` | no | `off` | `off`; `suggest` (say what is next and which benchmarks are missing); `local` (train on this machine) |
| `results` | yes | | Signed `nexus-bench` result files, or folders of them |
| `ledger` | yes | | Ledger folder. It is locked during a step, so two steps never run at once |
| `keys` | yes | | Folder of the ledger key, created owner-only |
| `adapters` | yes | | Folder for kept adapters, named by plan id. Counts against the storage cap |
| `adapter_key` | yes | | Ed25519 key file that signs adapters, created owner-only |
| `models` | yes | | `path`, `cid`, `name`, `licence`, `rung`, `vocabulary` ([meaning](nexus-distil.md#model-list)) |
| `data` | yes | | Per skill: `train`, `heldout`, `benchmark` row files. A skill without rows is never trained |
| `demand` | no | every skill 1 | Share of your requests per skill, 0..1 |
| `believe` | no | own key | Other signers whose finished runs count as done |
| `require_ac_power` | no | `true` | No training on battery **or when the power state is unknown** (today every system but Linux) |
| `max_minutes_per_day` | no | 240 | 1..=1440, counted from this key's own signed results of the day; a run that reaches it is stopped |
| `pilot_steps` | no | 20 | Steps of each short trial when several teachers are allowed |
| `max_resident_mb` | no | 3/4 of free memory | Memory for the student's weights |
| `settings` | no | as [`distil`](distil.md) | `text`, `steps`, `batch`, `rank`, `alpha`, `lr`, `seed`, `top_k`, `max_seq`, `max_new`, `check_answers`, `lifetime_hours`. The plan decides `mode` |

No value is a secret. Key files are named, never contained.

```json
{
  "level": "local",
  "results": ["scores"],
  "ledger": "ledger",
  "keys": "keys",
  "adapters": "adapters",
  "adapter_key": "keys/adapter.pk8",
  "models": [
    {"path": "big.gguf", "cid": "bafy...", "name": "Big", "licence": "apache-2.0", "rung": 1, "vocabulary": "qwen2.5"},
    {"path": "small.gguf", "cid": "bafy...", "name": "Small", "licence": "apache-2.0", "rung": 0, "vocabulary": "qwen2.5"}
  ],
  "data": {"math": {"train": "math-train.jsonl", "heldout": "math-heldout.jsonl", "benchmark": "gsm8k-items.jsonl"}},
  "settings": {"text": "reference", "steps": 200}
}
```

## Output

One JSON line per step. `state` is one of:

| State | Meaning |
|---|---|
| `off`, `suggested` | The level allows no more |
| `on_battery`, `power_unknown`, `daily_budget_spent` | Not now |
| `nothing_to_do` | No proven pair that is allowed, has rows and was not tried. See `missing` |
| `kept` | The student improved; `adapter` names the file. It is not switched on |
| `dropped` | Trained, not better, recorded |

Exit codes: 0 step done, 1 refused or failed, 2 wrong usage.

## Limits

- "Idle" means mains power and the daily budget. The step does not watch other programs yet; run it when the machine is
  free.
- A run that hits the daily limit is lost, so the limit should be longer than one run.
- `level: network` does not exist yet (plan rows DST-9 and LTS-3).
