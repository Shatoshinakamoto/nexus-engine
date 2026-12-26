# `nxdb.json` (NXDB store chat context)

**Location:** `<models_dir>/.nexus-nxdb/nxdb.json` (the runtime's models folder; the folder is created 0700 on Unix).
**Format:** JSON object, at most 64 KiB, unknown keys refused. **Read:** on every NXDB request and every chat, so a
change applies at once (no reload). **Written by:** `POST /v1/nexus/nxdb/config` (management route; NEXUS Desktop's
Model Workshop › NXDB stores card uses it after a native confirmation). The body is a patch: only the keys it names
change, and `stores`, when named, is the whole new list. Under one lock the runtime reads the saved file, applies the
patch, validates the result, writes it to a new 0600 temp file and renames it over the old one; the change is logged
with counts only. A missing file means the defaults below. An invalid file (hand-edited or damaged) is refused: NXDB
requests and chats answer `bad_config` (fail closed, as `catdb.json`) until it is fixed by hand or replaced through the
route by a patch that names `stores` (the switches then start off unless the patch sets them; any other patch is
refused with `bad_config`, so a damaged file is never silently half-replaced).
Feature page: [`features/nxdb-chat-context.md`](../features/nxdb-chat-context.md). Added 2026-12-13 (NXDB-39).

| Key | Type | Default | Allowed | Required | Description |
|---|---|---|---|---|---|
| `enabled` | boolean | `false` | `true`, `false` | no | Master switch. Off: chats naming `nexus_nxdb` and `POST /v1/nexus/nxdb/context` answer `nxdb_disabled`, no context is added. `GET /v1/nexus/nxdb/list` still lists the registered stores (nothing is run). |
| `auto_bound` | boolean | `false` | `true`, `false` | no | With `enabled`: a chat whose model matches a store's `model` gets that store's context without `nexus_nxdb`. Not for a request with `"nexus_auto_context": false`, and never in the [P2P-AI profile](../features/p2p-ai-profile.md). |
| `budget_tokens` | integer | `1024` | 64..8192 | no | Context budget per chat turn (estimated tokens, characters / 4), passed to `nxdb compose --budget`. |
| `min_overlap` | number | `0.5` | 0.0..1.0 | no | Relevance floor passed to `nxdb compose --min-overlap` (0 = off, nothing passed). A passage that does not hold the prompt as written is kept only if it holds at least this share of the prompt's content words (and at least one). Added 2026-12-21 after PC check NXDB-PC-20: an auto-bound store put unrelated passages into an off-topic chat. Measured (nexus-database `docs/research/nxdb-relevance-floor.md`): 0.5 keeps every on-topic hit, off-topic context 974 -> 159 estimated tokens; 0.67 loses on-topic hits. Older helpers without the flag ignore it. |
| `stores` | array | `[]` | at most 64 entries | no | Registered NXDB stores (below). |
| `stores[].name` | string | none | `[a-z0-9_-]{1,48}`, unique | yes | The name chats and the preview route use (`nexus_nxdb: "<name>"`). A name is never a path. |
| `stores[].path` | string | none | absolute path, at most 4,096 bytes, no `..` part, no control characters | yes | The store folder (made by `nxdb store build`). On use it is resolved (symlinks followed once) and must hold a regular `router.nxdbp` file that is not a symlink, else `store_missing`. |
| `stores[].model` | string | none | 1..128 bytes of `[A-Za-z0-9._:-]` | no | Model name for `auto_bound` (compared trimmed and without a `.nexus`, `.nxm` or `.dbrt` suffix). When two stores name the same model, the first in the list is used. |

**Security impact**

| Key | Secure recommended value | Why | Reference |
|---|---|---|---|
| `enabled` | `false` unless used | deny by default; least functionality | NIST CM-7, CISA Secure by Design |
| `auto_bound` | `false` for stores filled from untrusted pages | context goes into every chat of the bound model without a per-request choice; untrusted text can carry prompt injection (the block is labelled data and neutralised, which lowers but does not remove the risk) | OWASP LLM01, NIST AC-6 |
| `budget_tokens` | 512..2048 | a larger budget adds more retrieved text to every prompt (more prompt-processing time, more room for injected text) | CWE-400 |
| `min_overlap` | `0.5` | less unrelated (possibly untrusted) text in prompts and less prompt time; 0 restores the old behaviour | CWE-400, OWASP LLM01 |
| `stores[].path` | a folder only the owner can write | the `nxdb` helper reads it in a read-only jail, but a store someone else can write can feed the model their text | NIST AC-3, CWE-732 |

No key holds a secret; nothing here comes from a secrets manager. The `nxdb` helper binary is not configured here: it
comes from the `NEXUS_NXDB_BIN` environment variable (absolute path) or sits beside the runtime executable (`nxdb`,
`nxdb.exe`); `PATH` is never searched (CWE-426).

**Annotated example** (JSON has no comments, so the meaning of each key is in the tables above; the path is a
placeholder):

```json
{
  "enabled": true,
  "auto_bound": false,
  "budget_tokens": 1024,
  "min_overlap": 0.5,
  "stores": [
    { "name": "wiki", "path": "/home/USER/stores/wiki" },
    { "name": "notes", "path": "/home/USER/stores/notes", "model": "qwen2.5-coder-1.5b-instruct" }
  ]
}
```
