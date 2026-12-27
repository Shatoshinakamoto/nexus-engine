# Configuration: `growth-limits.json`

The growth limits policy (feature page: [`features/growth-limits.md`](../features/growth-limits.md)).

## Location and load order

| Source | Location / name | Precedence |
|---|---|---|
| Built-in defaults | no caps, keep 10 GiB free | lowest |
| Policy file | `NEXUS_GROWTH_LIMITS` if set; else Windows `%APPDATA%\nexus\growth-limits.json`; else `$XDG_CONFIG_HOME/nexus/growth-limits.json` or `~/.config/nexus/growth-limits.json` | |
| Environment | `NEXUS_GROWTH_MAX_PARAMS_B`, `NEXUS_GROWTH_MAX_STORAGE_GIB`, `NEXUS_GROWTH_MIN_FREE_GIB` | |
| Command-line flags | `nexus-runtime grow --max-params-b / --max-storage-gib / --min-free-gib` | highest |

### Files that move with it

**`NEXUS_GROWTH_LIMITS` moves more than this file.** The runtime looks for several other files and folders next to the
policy file, so they move together when you point the variable at another folder. A file that has its own variable
stays where that variable says.

| In the same folder | What it is | Its own variable |
|---|---|---|
| `swarm.json` and `swarm/` | Peer swarm settings, and the folder with this computer's node key and shared packages ([`swarm-json.md`](./swarm-json.md)) | `NEXUS_SWARM_SETTINGS` (moves both) |
| `network-training.json` | Network training policy ([`network-training.md`](./network-training.md)). Its received updates are in the models folder and do not move | `NEXUS_NETWORK_TRAINING` |
| `passive-training.json` and `passive-training/` | Passive training policy, kept generations and used minutes ([`passive-training.md`](./passive-training.md)) | `NEXUS_PASSIVE_TRAINING` (moves both) |
| `update-signing/` | The two keys that sign your `.nxu` updates | `NEXUS_UPDATE_KEY` (names the first key; the second is in the same folder) |
| `dp-ledger/` | The record of privacy spent on your training data | none |
| `lora-tune/` | The learned LoRA settings | none |
| `distil-auto.json` | Lessons between your models ([`distil-auto`](../commands/distil-auto.md)). The folders it names do not move | `NEXUS_DISTIL_AUTO` |
| `lora-orders/` | Your LoRA jobs for other machines, with their key and records ([page](../features/lora-training-service.md)) | `NEXUS_LORA_ORDERS` |

A file you leave behind is not deleted, but the runtime no longer reads it. It then starts with the defaults: the
swarm and both kinds of training are off, it makes a **new** node key and **new** signing keys, so peers who trusted
the old ones do not know the new ones, and it starts an **empty** privacy ledger, so earlier privacy spending is no
longer counted. If you change the variable, stop the runtime and move the whole folder with it. Treat the folder as
private: it holds private keys.

A missing file means the defaults. A file that is not a regular file, is over 64 KiB, has an unknown key or an
out-of-range value is an error: `grow` stops, and the runtime server blocks growth and training until a valid policy
is saved (fail closed). The server reads the file at start; the desktop and `POST /v1/nexus/growth/limits` change it
at once and save it. Edits by hand apply at the next server start.

Format: JSON. JSON has no comments, so the keys are documented here.

## Keys

| Key | Type | Default | Allowed | Required | Description | Security impact and recommended value |
|---|---|---|---|---|---|---|
| `max_parameters` | integer or `null` | `null` | 1 to 10^15 | no | Most parameters a grown or merged model may have. `null` = no cap. | Bounds growth (CWE-770). Set it to the largest model you mean to build, for example `600000000000`. |
| `max_storage_bytes` | integer or `null` | `null` | 1 to 2^60 | no | Most disk bytes for a grown or merged model; for a grow, including the whole `.nxm` it is added to; also the most a train / fine-tune job's checkpoint budget may be. `null` = no cap. | Stops one model filling a drive (CWE-400, NIST SC-5). Set it below the drive's size, for example `429496729600` (400 GiB). |
| `min_free_disk_bytes` | integer | `10737418240` (10 GiB) | 0 to 2^60 | no | Free space that must stay on the output drive before and during growth, and before a training or merge job starts. `distil-auto`, `lora-provider` and `lora-accept` keep it before the work and for every file they write. 0 = off. | Keeps the OS and other apps working (CWE-400). Keep at least 10 GiB; 0 removes the guard and is not recommended. |

No key holds a secret.

## Environment variables

| Variable | Unit | Meaning |
|---|---|---|
| `NEXUS_GROWTH_LIMITS` | path | Policy file location. Its folder also holds the files listed under "Files that move with it". |
| `NEXUS_GROWTH_MAX_PARAMS_B` | billions | Overrides `max_parameters`; `none` or `0` clears it. |
| `NEXUS_GROWTH_MAX_STORAGE_GIB` | GiB, or a size with its unit such as `2TiB` | Overrides `max_storage_bytes`; `none` or `0` clears it. |
| `NEXUS_GROWTH_MIN_FREE_GIB` | GiB, or a size with its unit | Overrides `min_free_disk_bytes`. |

A malformed value is an error, never ignored.

## Annotated example

```json
{
  "max_parameters": 600000000000,
  "max_storage_bytes": 429496729600,
  "min_free_disk_bytes": 10737418240
}
```

600B parameters at most, 400 GiB on disk at most, keep 10 GiB free.

## HTTP

- `GET /v1/nexus/growth/limits` returns `{ ok, limits, summary, persisted, models_drive_free_bytes, enforced_on }`.
- `POST /v1/nexus/growth/limits` (management token) takes any of `max_parameters`, `max_storage_bytes` (`null`
  clears), `min_free_disk_bytes`, `reset`. Unknown keys are refused; 422 on an out-of-range value.
