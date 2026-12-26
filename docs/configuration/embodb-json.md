# `embodb.json` — embodied databases runtime configuration

Feature: [`features/embodied-databases.md`](../features/embodied-databases.md). Code:
`crates/nexus-runtime/src/embodb_routes.rs`. Plan row EMB-13 in
[`EMBODIED-INTELLIGENCE-DB-PLAN.md`](../roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md).

## Location, format, precedence, reload

- Location: `<models_dir>/.nexus-embodb/embodb.json`. The folder is created `0700` and every database in it `0600`
  (Unix). The database files have fixed names: `atlas.db`, `tasks.db`, `skills.db`, `competence.db`, `trails.db`,
  `voices.db`. A request can never name a path.
- Format: JSON object. Unknown keys are **refused** (400), so a typo cannot silently turn something on. Size cap
  16 KiB; every key is validated on load and on save.
- A missing file means both keys `false`: the routes answer, but every tool call returns `409 embodb_disabled` and no
  database file is created.
- Reload: read on every request. The runtime keeps one open server (with in-memory skill runs) and reopens it when the
  folder or `allow_write` changes. With `backend: "nxdb"` it keeps one `nxdb mcp` helper instead (restarted when
  `allow_write` changes, ended when the feature is switched off or back to `embodb`, and after a timeout or crash; a
  skill run in progress is then lost, as with a runtime restart). Writing the file through `POST /v1/nexus/embodb/config` takes effect on the next
  call; no restart.
- Precedence: there is no environment variable or CLI flag for these keys; the file is the only source. The CLI
  (`nexus-embodb mcp`) has its own flags and does not read this file.

## Keys

| Key | Type | Default | Allowed | Required | Description | Security impact (recommended) |
|---|---|---|---|---|---|---|
| `enabled` | bool | `false` | `true`/`false` | no | Master switch for `/v1/nexus/embodb/tool` and the status detail | Deny by default (NIST AC-3). Keep off unless an agent uses it |
| `share_apps` | array of app ids | `[]` | ≤ 32 ids, `[A-Za-z0-9._:-]{1,64}` | no | EMB-15: apps whose atlas and skills this node shares as one signed pack on the swarm `share.skills` topic (also needs swarm `share_skills`) | Empty shares nothing; which apps you use is private, so list only apps you mean to share. Labels are never shared over the swarm |
| `swarm_import` | bool | `false` | | no | EMB-15: import packs received over the swarm | Deny by default (NIST AC-3); imports only from `trusted_pack_keys` |
| `trusted_pack_keys` | array of hex keys | `[]` | ≤ 32 keys, 64 hex each (stored lower-case) | no | EMB-15: publisher keys (Ed25519) whose packs may be imported | Integrity of shared data (NIST SI-7, CWE-345). A key is a public key, not a secret; get it from the publisher directly |
| `backend` | string | `"embodb"` | `"embodb"`, `"nxdb"` | no | NXDB-58.13: which store answers the routes. `embodb` = the SQLite files above; `nxdb` = one NXDB body folder `<models_dir>/.nexus-embodb/body/` served by the `nxdb` helper (`NEXUS_NXDB_BIN` or the runtime's sibling `nxdb`), same tool names and answers. Swarm sharing publishes and imports nothing while `nxdb` is chosen | The helper runs jailed: with `allow_write` in the NXDB-52 store-writer jail (Landlock: it may change files only inside `body/`), else in the read-only jail; without Landlock the NXDB backend refuses (503 `jail_unavailable`, fail closed). On Windows a writer runs in the `nexus.nxdb.body-writer` AppContainer (body folder full, pack inbox read only, no network) instead. Recommended: `embodb` until the NXDB helper is installed |
| `allow_write` | bool | `false` | `true`/`false` | no | Lists and runs the write tools (`atlas_observe`, `atlas_record`, `task_add`, `skill_compile`, `competence_record`, `trail_touch`, ...). While false they are absent from `/tools` and refused with 404 | Least privilege (NIST AC-6, OWASP LLM06). Turn on only for an agent you trust to change the owner's records |

No key holds a secret. The routes need the runtime management token like every other `/v1/nexus/*` management route.

## Routes that read or write it

| Route | Method | Effect |
|---|---|---|
| `/v1/nexus/embodb/config` | GET | Returns the current file (or defaults) |
| `/v1/nexus/embodb/config` | POST | Merges the keys sent into the saved file (absent keys keep their value), validates, writes atomically; logs counts only |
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
  "allow_write": false,
  "share_apps": [],
  "swarm_import": false,
  "trusted_pack_keys": [],
  "backend": "embodb"
}
```

This turns on read-only use: an agent can plan routes, read tasks and ask for competence advice, but cannot record
anything. Set `allow_write` to `true` only when the agent should build its own atlas, ledger and skills.

To share an app with other NEXUS nodes (EMB-15), list it and set `share_skills` to `true` in
[`swarm.json`](swarm-json.md) with a text editor (neither the desktop nor the command line has a switch for it); a receiving node sets `swarm_import: true` and lists the sender's key (`nexus-embodb
pack-key`) in `trusted_pack_keys`:

```json
{ "enabled": true, "share_apps": ["notepad"], "swarm_import": false, "trusted_pack_keys": [] }
```

To serve the same routes from an NXDB body (nexus-database) instead:

```json
{ "enabled": true, "allow_write": true, "backend": "nxdb" }
```

The first call creates the body with `nxdb body init` (folder `0700`); the embodb files are left as they are (no
data is copied between the two).

## Troubleshooting

- `503 nxdb_unavailable` (backend `nxdb`): no `nxdb` binary at `NEXUS_NXDB_BIN` (absolute path) or next to the
  runtime. `503 jail_unavailable`: the kernel has no Landlock (Linux), or the AppContainer could not be created
  (Windows 7 or older, or a profile API failure), so the helper is not started. `502 nxdb_timeout` /
  `nxdb_failed` / `bad_answer`: the helper did not answer in 30 s, ended, or answered something malformed; it is
  restarted on the next call.

- `409 embodb_disabled`: `enabled` is false or the file is missing.
- `404 unknown_tool` for a tool you can see in the crate docs: it is a write tool and `allow_write` is false.
- `400` on POST config: an unknown key or a non-boolean value.
- `401`: missing or wrong management token.
- A shared app never arrives on the other node: check `share_skills` on both nodes, `share_apps` on the sender,
  `swarm_import` + the sender's key on the receiver; the runtime log says `ignored (untrusted_publisher)` or
  `import_off`.
