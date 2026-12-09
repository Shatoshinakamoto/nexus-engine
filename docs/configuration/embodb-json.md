# `embodb.json` — embodied databases runtime configuration

Feature: [`features/embodied-databases.md`](../features/embodied-databases.md). Code:
`crates/nexus-runtime/src/embodb_routes.rs`. Plan row EMB-13 in
[`EMBODIED-INTELLIGENCE-DB-PLAN.md`](../roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md).

## Location, format, precedence, reload

- Location: `<models_dir>/.nexus-embodb/embodb.json`. The folder is created `0700` and every database in it `0600`
  (Unix). The database files have fixed names: `atlas.db`, `tasks.db`, `skills.db`, `competence.db`, `trails.db`,
  `voices.db`. A request can never name a path.
- Format: JSON object. Unknown keys are **refused** (400), so a typo cannot silently turn something on.
- A missing file means both keys `false`: the routes answer, but every tool call returns `409 embodb_disabled` and no
  database file is created.
- Reload: read on every request. The runtime keeps one open server (with in-memory skill runs) and reopens it when the
  folder or `allow_write` changes. Writing the file through `POST /v1/nexus/embodb/config` takes effect on the next
  call; no restart.
- Precedence: there is no environment variable or CLI flag for these keys; the file is the only source. The CLI
  (`nexus-embodb mcp`) has its own flags and does not read this file.

## Keys

| Key | Type | Default | Allowed | Required | Description | Security impact (recommended) |
|---|---|---|---|---|---|---|
| `enabled` | bool | `false` | `true`/`false` | no | Master switch for `/v1/nexus/embodb/tool` and the status detail | Deny by default (NIST AC-3). Keep off unless an agent uses it |
| `allow_write` | bool | `false` | `true`/`false` | no | Lists and runs the write tools (`atlas_observe`, `atlas_record`, `task_add`, `skill_compile`, `competence_record`, `trail_touch`, ...). While false they are absent from `/tools` and refused with 404 | Least privilege (NIST AC-6, OWASP LLM06). Turn on only for an agent you trust to change the owner's records |

No key holds a secret. The routes need the runtime management token like every other `/v1/nexus/*` management route.

## Routes that read or write it

| Route | Method | Effect |
|---|---|---|
| `/v1/nexus/embodb/config` | GET | Returns the current file (or defaults) |
| `/v1/nexus/embodb/config` | POST | Validates and writes the whole file atomically; logs the change |
| `/v1/nexus/embodb/status` | GET | Which files exist; when enabled, atlas stats, task status, skill count, competence report |
| `/v1/nexus/embodb/tools` | GET | MCP-style tool list (empty while off, read-only tools unless `allow_write`) |
| `/v1/nexus/embodb/tool` | POST | `{"name": "...", "arguments": {...}}` runs one tool |

The code graph tools are not exposed by the runtime, so the runtime never edits project files.

## Desktop

Tools > Toolkits > Embodied memory writes this file through `embodbConfigSet` (sensitive: native confirmation and
audit). The card can only send the two switches, and "agents may write" is sent as false whenever the feature is off.

## Example

```json
{
  "enabled": true,
  "allow_write": false
}
```

This turns on read-only use: an agent can plan routes, read tasks and ask for competence advice, but cannot record
anything. Set `allow_write` to `true` only when the agent should build its own atlas, ledger and skills.

## Troubleshooting

- `409 embodb_disabled`: `enabled` is false or the file is missing.
- `404 unknown_tool` for a tool you can see in the crate docs: it is a write tool and `allow_write` is false.
- `400` on POST config: an unknown key or a non-boolean value.
- `401`: missing or wrong management token.
