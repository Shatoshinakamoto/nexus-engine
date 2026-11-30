# `nexus-runtime retrieval-settings`

Show or change the runtime's machine-wide retrieval settings (default sweep options for every model). File format:
[`configuration/retrieval-settings.md`](../configuration/retrieval-settings.md); feature page:
[`features/sweep-modes.md`](../features/sweep-modes.md).

```
nexus-runtime retrieval-settings [--file PATH] [--set SETTINGS.json | --reset]
```

**Privileges.** An ordinary user; writes only the settings file in the user's config folder.

| Option | Type, default | What it does | Security note |
|---|---|---|---|
| `--file` | path; `NEXUS_RETRIEVAL_SETTINGS_FILE` or the per-user file | Settings file to read and write. | Regular file only (CWE-59); atomic write (CWE-367). |
| `--set` | path | Full settings JSON to save (`{"profile": {...}, "allow_model_defaults": true}`). | Unknown keys and out-of-range values refused (CWE-20). |
| `--reset` | flag | Save the defaults (empty profile, model defaults allowed). | Repairs a broken file. |

Output: JSON `{"file", "saved", "settings"}`. A running server reads the file at start; to change a running server,
use `POST /v1/nexus/retrieval/settings` (management token) or the desktop Runtime → Retrieval card.

```bash
nexus-runtime retrieval-settings
echo '{"profile":{"mode":"until_answered","order":"ranked","slices_per_cycle":3},"allow_model_defaults":true}' > s.json
nexus-runtime retrieval-settings --set s.json
nexus-runtime retrieval-settings --reset
```
