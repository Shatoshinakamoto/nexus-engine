# `catdb.json` (category database switch)

**Location:** `<models_dir>/.nexus-catdb/catdb.json` (the runtime's models folder; the folder is created 0700 on
Unix). **Format:** JSON object, at most 4,096 bytes, unknown keys refused. **Read:** on every catdb request and every
chat, so a change applies at once (no reload). **Written by:** `POST /v1/nexus/catdb/config` (desktop switch, a
confirmed and audited sensitive action) with a temp file + rename. A missing file means the defaults below.
Feature page: [`features/catdb-context.md`](../features/catdb-context.md).

| Key | Type | Default | Allowed | Required | Description |
|---|---|---|---|---|---|
| `enabled` | boolean | `false` | `true`, `false` | no | Master switch. Off: every `/v1/nexus/catdb/op` answers `409 catdb_disabled`, chats naming `nexus_catdb` are refused, no context is added. `GET /v1/nexus/catdb/list` still lists existing files read-only. |
| `auto_bound` | boolean | `false` | `true`, `false` | no | With `enabled`: chats with a model that a database is bound to get that database's context without `nexus_catdb`, on `/v1/chat/completions` and `/api/chat` (the desktop's Chat view). Not for a request with `"nexus_auto_context": false`, and never in the [P2P-AI profile](../features/p2p-ai-profile.md). |

**Security impact**

| Key | Secure recommended value | Why | Reference |
|---|---|---|---|
| `enabled` | `false` unless used | deny by default; least functionality | NIST CM-7, CISA Secure by Design |
| `auto_bound` | `false` for databases filled from untrusted pages | context goes into every chat of the bound model without a per-request choice; untrusted text can carry prompt injection | OWASP LLM01, NIST AC-6 |

No key holds a secret; nothing here comes from a secrets manager.

**Annotated example** (JSON has no comments, so the meaning of each key is in the tables above):

```json
{
  "enabled": true,
  "auto_bound": false
}
```

The databases themselves are `<name>.catdb` SQLite files next to this file (names `[a-z0-9_-]{1,48}`, at most 64),
each 0600, kind `catdb-v1`.
