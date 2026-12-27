# `retrieval-settings.json` — runtime retrieval (sweep) settings

**Location.** `NEXUS_RETRIEVAL_SETTINGS_FILE` if set, else `%APPDATA%\nexus\retrieval-settings.json` (Windows) or
`$XDG_CONFIG_HOME/nexus/retrieval-settings.json` / `~/.config/nexus/retrieval-settings.json`. **Format:** JSON,
at most 64 KiB, unknown keys refused. **Read:** at runtime server start and by `nexus-runtime sweep`. **Reload:** save
through `POST /v1/nexus/retrieval/settings` (management token) or desktop Runtime → Retrieval, which updates the
running server and the file; edits by hand need a restart. A missing file means defaults; a broken file blocks sweeps
until it is fixed (fail closed).

**Precedence** for each option: request > this file's `profile` > the model's `retrieval` block (if
`allow_model_defaults`) > built-in default. The model block uses exactly the same keys as `profile`.

## Keys

| Key | Type | Default | Allowed | Required | Description | Security impact |
|---|---|---|---|---|---|---|
| `allow_model_defaults` | bool | `true` | | no | Use the `retrieval` block a model file carries. | Set `false` to ignore recommendations from downloaded models you do not trust; values are range-checked either way. |
| `profile.mode` | string | `until_answered` | `full`, `cycles`, `until_answered`, `incremental` | no | Sweep mode. | `full` reads everything (most compute). |
| `profile.order` | string | `ranked` | `ranked`, `sequential`, `stratified`, `random`, `hotspot`, `antithetic` (last three added 2026-12-07, SWP-18; seeded from the question and slices) | no | Slice visiting order. | none |
| `profile.schedule` | string | `fixed` | `fixed`, `doubling` | no | Slices per cycle schedule. | none |
| `profile.slices_per_cycle` | integer | 4 | 1..64 | no | Window size. | Bounds prompt size (CWE-400). |
| `profile.cycles` | integer | none | 1..256 | for `cycles` mode | Cycles to run. | Bounds work. |
| `profile.max_cycles` | integer | 32 | 1..256 | no | Upper bound for early-stopping modes. | Bounds work (CWE-400). |
| `profile.max_new_tokens` | integer | 160 | 16..1024 | no | Reply tokens per cycle. | Bounds work. |
| `profile.confirm` | bool | `false` | | no | Confirm pass before accepting an answer. | `true` lowers the chance of accepting a misread quote. |
| `profile.carry_notes` | bool | `true` | | no | Carry `NOTE:` lines between cycles (2 KiB total). | Notes are model text, shown to later cycles as data. |
| `profile.carry_state` | bool | `false` | | no | `SWP-R5`, 2026-12-26: each cycle sees the slices of the cycles before it instead of notes. The model's state is kept, so only the new slices are read; the window restarts when the prompt limit is reached. | Prompts grow up to `max_prompt_tokens`; nothing is written to disk. |
| `profile.max_prompt_tokens` | integer | model context | 256..1048576 | no | Prompt-token cap per cycle. | Bounds work. |

No key holds a secret.

## Example

```json
{
  "profile": {
    "mode": "until_answered",
    "order": "ranked",
    "schedule": "fixed",
    "slices_per_cycle": 3,
    "max_cycles": 16,
    "max_new_tokens": 160,
    "confirm": false,
    "carry_notes": true
  },
  "allow_model_defaults": true
}
```
