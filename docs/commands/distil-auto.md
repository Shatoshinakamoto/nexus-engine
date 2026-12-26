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
| `ledger` | yes | | Ledger folder. It is locked during a step, so two steps never run at once. A second step waits half a second for the lock, then reports `ledger_in_use` |
| `keys` | yes | | Folder of the ledger key, created owner-only |
| `adapters` | yes | | Folder for kept adapters, named by plan id. Counts against the storage cap |
| `adapter_key` | yes | | Ed25519 key file that signs adapters, created owner-only |
| `models` | yes | | `path`, `cid`, `name`, `licence`, `rung`, `vocabulary` ([meaning](nexus-distil.md#model-list)) |
| `data` | yes | | Per skill: `train`, `heldout`, `benchmark` row files. A skill without rows is never trained |
| `demand` | no | every skill 1 | Share of your requests per skill, 0..1 |
| `demand_file` | no | | What a gateway is asked for most, written by `p2pai train demand` ([how](#what-a-gateway-is-asked-for-most)). A skill in `demand` goes before it |
| `believe` | no | own key | Other signers whose finished runs count as done, and whose records are taken from peers when [records are shared](../features/training-record-swarm.md) |
| `require_ac_power` | no | `true` | No training on battery **or when the power state is unknown** (Linux and Windows report it; other systems, such as macOS, do not) |
| `idle_minutes` | no | 10 | 0..=1440. Only [inside the server](#inside-the-server): minutes without a request before a lesson may start. The command itself ignores it |
| `max_minutes_per_day` | no | 240 | 1..=1440 per UTC day. Counts every minute from the start of a lesson, also of one that was stopped, failed or killed; a lesson that reaches the limit is stopped |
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
  "settings": {"steps": 200}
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

A step that trained also carries `answers` (`better`, `worse` or `no_clear_difference`, unless `check_answers` is 0) and
`largest_change` (the largest share by which the adapter changes one weight matrix; the verifier allows 0.05). Their
meaning is on the page of [`distil`](distil.md#output). `kept` with `no_clear_difference` is a lesson that lowered the
loss and did no measurable harm; it is not proven better.

Exit codes: 0 step done, 1 refused or failed, 2 wrong usage.

## What a gateway is asked for most

When several skills have a proven teacher, the lesson that saves the most work goes first. A gateway of nexus-p2p-network with a
training board knows what its agents are asked for. Let a timer write that down, and name the file in `demand_file`:

```bash
p2pai train demand > demand.json.new && mv demand.json.new demand.json
```

| Task class of the gateway | Skill of the benchmarks |
|---|---|
| `code`, `test` | `coding` |
| `tool_call` | `agents` |
| `research` | `knowledge` |
| `docs`, `any` | none; their share counts for every skill that has no class of its own |

The file changes the order of lessons and nothing else: scores, licences and limits decide as before whether a pair may train.
`demand_file` in the output is `used` or `unusable`. It is unusable when it is missing, larger than 256 KiB
or lists no class yet; the step then goes on with `demand` alone.

## Inside the server

`nexus-runtime serve` takes the same steps by itself, so the command is not needed on a machine that runs the server. It
reads the file that `NEXUS_DISTIL_AUTO` names, else `distil-auto.json` in the NEXUS settings folder (the folder of
`growth-limits.json`). Without a file, or with the level `off`, nothing runs. Use absolute paths in the file: relative ones
start in the folder in which the server was started.

- The server looks every 30 seconds. It starts a step after `idle_minutes` without a request, and looks again after
  15 minutes when there was nothing to do.
- **A lesson waits while the server answers requests** and goes on 3 seconds after the last one. The waiting counts as
  time of the day (`max_minutes_per_day`). While the teacher or student is loaded, their memory stays in use.
- A lesson that ends early (daily limit, `off`, a restart) goes on with the next step instead of from the beginning, when the
  same pair is chosen with the same rows and settings. Until then `.unfinished` in the ledger folder keeps its finished parts,
  **with training text in the clear**, private to the user. It is removed when a lesson has its result. You may delete it.
- One training at a time: lessons and [passive training](../features/passive-training.md) never run together.
  `NEXUS_PASSIVE_SCHEDULER=0` switches both off.
- `off` ends a running lesson within one training step. So does a file that is gone or broken.
- After an error the server does not try again before the next UTC day, unless you ask for a lesson or change the level.
  When another program uses the ledger (`ledger_in_use`), it tries again after 15 minutes.
- The adapter of a kept lesson is stored for the student as a **switched-off** [generation](../features/network-training.md)
  when the student is in the server's models folder. You switch it on.
- The server's own limits apply: [growth limits](../configuration/growth-limits.md) and the drive safeguards, which keep
  16 GiB free on every drive that is written to.

| Route | What it does |
|---|---|
| `GET /v1/nexus/training/lessons` | Level, limits, names of models and skills, the running lesson, the last 16 outcomes, and in `sharing` the state of the [record exchange](../features/training-record-swarm.md#4-how-to-use-it). No path |
| `POST /v1/nexus/training/lessons` | Needs the management token. `{"level": "off"}`, `{"level": "suggest"}` or `{"level": "local"}` changes that one key in the file. `{"run": true}` takes a step now without waiting for the idle time; every other limit stays |

`POST` answers 202 when a step starts, 409 with `not_set_up`, `switched_off`, `training_already_running` or
`background_training_disabled`, 422 for a file with an error, 400 for a body with none or both of the keys. Models, folders
and limits can only be changed in the file.

NEXUS Desktop shows the same in **Model Workshop › Passive training › Lessons between your models**. Changing the level
and starting a lesson ask in a system dialog first.

```bash
curl -s http://127.0.0.1:11436/v1/nexus/training/lessons
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H "Content-Type: application/json" \
  -d '{"level": "suggest"}' http://127.0.0.1:11436/v1/nexus/training/lessons
```

## Gate with real models: `scripts/real/dst_distil_real.sh`

Runs the step on two real model files and checks every claim on the way: `off` touches nothing, `suggest` names the better
scored model as the teacher, `local` trains and signs, the same scores do not start the same lesson twice, the plan can be
recomputed from the scores, a report without a gain cannot be signed as kept, and a second ledger accepts the two records
and refuses a changed one. Needs no network, no GPU and no special rights. Keys are throwaway and removed at the end.

| Variable | Required | Meaning |
|---|---|---|
| `DST_STUDENT`, `DST_TEACHER` | yes | The two model files. Which one teaches is decided by the scores, not by these names |
| `DST_RESULTS` | yes | Folder with one signed `nexus-bench` result for each model, on the same items |
| `DST_TRAIN`, `DST_HELDOUT` | yes | Row files (`prompt`, `answer`), untrusted text |
| `DST_ITEMS` | yes | The benchmark's items, for the overlap check |
| `DST_STEPS` | no (120) | Training steps |
| `DST_CHECK_ANSWERS` | no (0) | Held-out answers the student writes before and after, compared row by row |
| `DST_OUT` | no | Folder that receives the two records, the step's output and a kept adapter |
| `NEXUS_RUNTIME_BIN`, `NEXUS_DISTIL_BIN` | no | Built programs (`target/release/nexus-runtime`, `target/debug/nexus-distil`) |

Prints one line per check and `PASS: dst_distil_real`. Exit code 0 only when every check held. `PASS` does not mean the
adapter was kept: a dropped adapter is a correct result too, and the line `local:` says which it was, with the answer
counts, their verdict and the adapter's largest change.

For one long lesson with a pass rule that is fixed beforehand, use [`dst_long_lesson.py`](dst-long-lesson.md); the rows
come from [`dst_rows_gsm8k.py`](dst-rows-gsm8k.md).

```bash
DST_STUDENT=models/qwen2.5-0.5b-instruct-q4_k_m.gguf DST_TEACHER=models/qwen2.5-1.5b-instruct-q4_k_m.gguf \
  DST_RESULTS=scores DST_TRAIN=train.jsonl DST_HELDOUT=heldout.jsonl DST_ITEMS=gsm8k/items.jsonl \
  DST_STEPS=60 DST_CHECK_ANSWERS=20 bash scripts/real/dst_distil_real.sh
```

## Limits

- For the command, "idle" means mains power and the daily budget. Inside the server it also means that nobody asked the
  server anything. Neither looks at other programs.
- A run that hits the daily limit stops, and its minutes stay used: the next start on the same day says
  `daily_budget_spent`. The lesson goes on the next day where it stopped.
- Free disk space is checked before a lesson and for every file it writes, both against the floor in the
  [growth limits](../configuration/growth-limits.md) (10 GiB unless you change it). When the drive fills up in between, the
  finished parts are kept and the next step goes on with them.
- The minutes are in the file `.minutes` in the ledger folder (`[{"day": "2026-12-22", "ms": 5400000}]`, the last eight
  days, UTC), written when a lesson starts, every 15 seconds while it runs, also while a model is loaded, and when it
  ends. A killed program loses only the time since the last write. The step uses the larger of this file and the signed
  results of the day. A clock that is wrong for a while does not erase the minutes of another day.
- If the file is damaged, for example after a full disk, the step counts the whole day as used and says
  `daily_budget_spent`; training goes on the next day by itself. To train earlier, delete the file. A link or a file over
  1 KiB in its place is refused and never replaced; remove it by hand.
- `level: network` does not exist: machines [share their records](../features/training-record-swarm.md), not their
  work. To train jobs of other people, use [`lora-provider`](lora-provider.md); with the same ledger folder both share one
  daily limit.
