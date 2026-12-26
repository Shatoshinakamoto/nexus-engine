# Configuration: `growth-limits.json`

The growth limits policy (feature page: [`features/growth-limits.md`](../features/growth-limits.md)).

## Location and load order

| Source | Location / name | Precedence |
|---|---|---|
| Built-in defaults | no caps, keep 10 GiB free | lowest |
| Policy file | `NEXUS_GROWTH_LIMITS` if set; else Windows `%APPDATA%\nexus\growth-limits.json`; else `$XDG_CONFIG_HOME/nexus/growth-limits.json` or `~/.config/nexus/growth-limits.json` | |
| Environment | `NEXUS_GROWTH_MAX_PARAMS_B`, `NEXUS_GROWTH_MAX_STORAGE_GIB`, `NEXUS_GROWTH_MIN_FREE_GIB` | |
| Command-line flags | `nexus-runtime grow --max-params-b / --max-storage-gib / --min-free-gib` | highest |

A missing file means the defaults. A file that is not a regular file, is over 64 KiB, has an unknown key or an
out-of-range value is an error: `grow` stops, and the runtime server blocks growth and training until a valid policy
is saved (fail closed). The server reads the file at start; the desktop and `POST /v1/nexus/growth/limits` change it
at once and save it. Edits by hand apply at the next server start.

Format: JSON. JSON has no comments, so the keys are documented here.

## Keys

| Key | Type | Default | Allowed | Required | Description | Security impact and recommended value |
|---|---|---|---|---|---|---|
| `max_parameters` | integer or `null` | `null` | 1 to 10^18 | no | Most parameters a grown model may have. `null` = no cap. | Bounds growth (CWE-770). Set it to the largest model you mean to build, for example `600000000000`. |
| `max_storage_bytes` | integer or `null` | `null` | 1 to 2^60 | no | Most disk bytes for a grown model, including the whole `.nxm` it is added to; also the most a train / fine-tune job's checkpoint budget may be. `null` = no cap. | Stops one model filling a drive (CWE-400, NIST SC-5). Set it below the drive's size, for example `429496729600` (400 GiB). |
| `min_free_disk_bytes` | integer | `10737418240` (10 GiB) | 0 to 2^60 | no | Free space that must stay on the output drive before and during growth and before a training job starts. 0 = off. | Keeps the OS and other apps working (CWE-400). Keep at least 10 GiB; 0 removes the guard and is not recommended. |

No key holds a secret.

## Environment variables

| Variable | Unit | Meaning |
|---|---|---|
| `NEXUS_GROWTH_LIMITS` | path | Policy file location. |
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
