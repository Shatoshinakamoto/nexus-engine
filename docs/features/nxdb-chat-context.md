# NXDB store chat context (`nexus_nxdb`, NXDB-39)

Status: **opt-in first version, 2026-12-13** (thread "Design the new database LLM architecture", plan row NXDB-39 in
nexus-database `docs/roadmap/NXDB-ARCHITECTURE-PLAN.md`). Off by default.
Code: `crates/nexus-runtime/src/nxdb_routes.rs`, the chat hook in `server.rs` (`handle_v1_chat_completions`), the
read-only jail `isolation::pre_exec_plan_read_only`. Config: [`configuration/nxdb-json.md`](../configuration/nxdb-json.md).
The store format and the composer live in the separate nexus-database repository (`nxdb` binary).

## 1. Overview

NXDB is the project's own LLM database format (nexus-database repository): a corpus split into topic partitions,
each a Merkle-verified file, with a word-pair router, a sliced sketch for exact phrases and an edit journal for pages
learned later. Its composer (`nxdb compose`) picks a few partitions for a question, ranks their documents and fits
the best passages into a token budget, each with its source (`nxdb:<shard>#<doc>`) and its partition's Merkle root.

This feature lets a chat use an NXDB store as its context source, the same way `nexus_catdb` uses a
[category database](catdb-context.md):

- `POST /v1/chat/completions` takes `"nexus_nxdb": "<store name>"`. The context for the last user message is added
  as its own system message, and the answer is asked to cite passages by their `[n]` numbers.
- The response carries `nexus_nxdb`: the store, the composer's path, tokens, partitions read and unreadable, compose
  time and the numbered sources (so a client can show where each `[n]` came from and re-check its partition root).
- Ollama-style `POST /api/chat` (the path NEXUS Desktop's chat uses) takes the same `"nexus_nxdb"` field since
  2026-12-21 (NXDB-PC-20 finding 2): the report is `nexus_nxdb` on the answer, or on the final (`done: true`) frame
  when streaming. Before that date `/api/chat` ignored stores, so the desktop chat never got NXDB context.
- With `auto_bound` on, chats of the model a store is registered for get that store's context without the field, unless
  the request has `"nexus_auto_context": false`. Remote callers of a [P2P-AI profile](p2p-ai-profile.md) never get it.
  If that store cannot be used, the chat goes on without it and the report carries `skipped` (NXDB-PC-26).
- `POST /v1/nexus/nxdb/context` previews the block a chat would get (after the same content-gate step as a chat);
  `GET /v1/nexus/nxdb/list` shows the registered stores and whether the `nxdb` helper was found.
- `POST /v1/nexus/nxdb/config` changes only the keys it names (a patch): a switch never drops the registered stores,
  and `stores`, when sent, is the whole new list.
- NEXUS Desktop: **Model Workshop › NXDB stores** (NXDB-39b) turns it on or off, sets automatic use and the budget,
  registers and removes store folders (optionally bound to a model) and previews a question (section 4). The
  **Chat** view shows a store picker ("No store" / "Store: <name>") when the feature is on and a store is readable;
  the pick is sent as `nexus_nxdb` for that chat's messages. When automatic use is on and a store is bound to the
  chat's model, the empty choice reads "Store: <name> (automatic)" (NXDB-PC-26). Under each answer the window lists
  the store's sources as `[n] <page address or nxdb: id>` (text only), or says that nothing matched; the model's
  `<think>` part is folded under "Thinking".

Why a second context source next to catdb: on the same 240,942 DBpedia documents NXDB found the asked-about
document far more often than catdb (known items 99.1 vs 54.9 %, plain "Who is X?" questions 97.6 vs 41.2 %), refuses
a changed byte where catdb serves it, and composes a one-shot context in 18-26 ms against catdb's 38-42 ms
(nexus-database `docs/research/nxdb34-vs-catdb.md`, `nxdb38c-plain-questions.md`, `nxdb38j-lazy-edit-tables.md`).
Section 8 has the chat-level result.

## 2. How it works

```mermaid
flowchart LR
  C[POST /v1/chat/completions<br/>nexus_nxdb: name] --> L[load nxdb.json<br/>enabled? store registered?]
  L --> D[store_dir: canonical folder,<br/>regular router.nxdbp]
  D --> H[spawn nxdb compose STORE - --chat --budget N<br/>env cleared, read-only jail]
  P[last user message] -->|stdin, at most 64 KiB| H
  H -->|JSON nxdb-chat-context-v1, at most 8 MiB, 20 s| V[parse_answer: every field checked]
  V --> G[content gate, Stage::Prompt]
  G -->|refused| F[fit_to_gate: leave out the passages<br/>the gate refuses, gate again]
  F --> S
  G --> S[system message after the caller's system prompt]
  S --> M[model answers, cites n]
  V --> R[response field nexus_nxdb: sources, path, tokens, compose_ms]
```

1. The runtime does not link the nexus-database crate. It runs the `nxdb` binary once per chat turn, found only at
   the absolute path in `NEXUS_NXDB_BIN` or beside the runtime executable (`nxdb`, `nxdb.exe`).
2. Arguments are fixed: `compose <store folder> - --chat --budget <budget_tokens>`, plus `--min-overlap <min_overlap>`
   when the relevance floor is on (default 0.5, see [nxdb-json.md](../configuration/nxdb-json.md)). The prompt goes on stdin (cut
   to 64 KiB on a character boundary), never on the command line. The environment is cleared and stderr discarded.
3. The helper answers one JSON object, format `nxdb-chat-context-v1`:
   `{format, render, sources[{n, source, partition_root, cite?, at}], path, tokens, partitions_read,
   partitions_unreadable, compose_ms}`. `render` is nxdb's prompt-ready block: a header saying the text is
   reference data, then `[n] source` and the neutralised passage text. `at` is the byte range of source n's
   passage in `render`.
4. `parse_answer` checks every field: the format string, sources numbered 1..n in order (at most 256), each source
   `nxdb:` plus at most 512 characters without control characters, each root 64 hex characters, each `cite` at most
   4,096 characters without control characters, `render` empty exactly when there are no sources, `path` at most 32
   lowercase letters or `+`, a finite non-negative `compose_ms`, and `at` ranges that run back to back from the end
   of the header line to the end of `render`, end on character boundaries and each start with their own `[n]`
   marker. Anything else is `bad_answer` (over 8 MiB: `answer_too_large`).
5. The block (render plus "Cite the passages you use by their [n] numbers.") passes the same content gate as the
   prompt, then goes in as its own system message after the caller's system prompt. An empty result adds nothing.
   When the gate refuses the block with a content block, the runtime does not refuse the chat turn: it leaves out
   every passage the gate refuses on its own, then, while the rest is still refused as one block, the
   lowest-ranked passage, and passes what is left through the gate again (`fit_to_gate`, `gate_nxdb_context`).
   The response's `nexus_nxdb` then lists only the kept sources and says `left_out_by_gate: N`; with nothing left,
   the model gets no context. Why: the locked child-safety baseline reads a block as one document, so two harmless
   encyclopedia passages ("children's choir" in one, "explicit rating" in another) trip it together; in the
   NXDB-39 eval that refused 12 of 100 NXDB chat turns (and 3 of 100 catdb turns).
6. A failure the caller asked for is an error, never silently skipped: an explicit `nexus_nxdb` that is off, unknown,
   missing, or whose helper fails answers `400 nxdb: <code>`. An `auto_bound` store that fails adds nothing; the answer's
   `nexus_nxdb` says why (`skipped`), and so does a line in the runtime's messages (`nxdb context: ...`).

## 3. How it is secure

Threat model (STRIDE, short): untrusted inputs are prompts and the stored text (a store can hold pages learned from
the web, which may carry prompt injection); the store folders, `nxdb.json` and the helper binary are
owner-controlled; callers of the management routes hold the management token.

| Threat | Control | Reference |
|---|---|---|
| Unauthorised config change or store read | `/v1/nexus/nxdb/` is in both management prefix lists (token on GET too); off until `enabled: true` | CWE-306, NIST AC-3, CM-7 |
| A request reaching any folder | requests name a store (`[a-z0-9_-]{1,48}`), never a path; paths come only from the validated config (absolute, no `..`, no control characters, at most 4,096 bytes); the folder is canonicalised and must hold a regular `router.nxdbp` that is not a symlink | CWE-22, CWE-59, CWE-20 |
| Planting a helper | absolute `NEXUS_NXDB_BIN` or the runtime's own folder only; `PATH` and relative values are never used | CWE-426, CWE-427 |
| Prompt leaking to other local users or into logs | prompt on stdin only, environment cleared, helper stderr discarded, config log lines carry counts only | CWE-214, CWE-532, CWE-200 |
| Command injection | `std::process::Command` argv list, no shell; the only variable argument is the owner's store path | CWE-78 |
| A compromised or buggy helper changing files (Linux x86_64) | read-only jail before exec: no-new-privs, die-with-parent, rlimits (2 GiB address space, 600 s CPU, `RLIMIT_FSIZE 0`, 64 files), seccomp filter that denies the network, every delete / rename / link / mkdir / mknod / truncate / chmod / chown / xattr / utime call, other processes (`ptrace`, `process_vm_*`, `pidfd_getfd`), `io_uring_*`, `openat2`, `open` / `openat` with a flag that writes or creates, and every call newer than the list ([all groups](../files/helper-sandbox-calls.md)) | NIST SC-39, CWE-732, CWE-250 |
| A store write changing files outside the store (NXDB-52 `/v1/nexus/nxdb/op`) | write ops run `nxdb store op <store> --write` in the store-writer jail: a Landlock ruleset built in the runtime handles every file right of the kernel's ABI and allows changes only beneath the store folder (read / execute only under `/usr`, `/lib`, `/lib64`, `/bin`, `/etc` and the helper's folder), plus no-new-privs, rlimits (4 GiB, 1 GiB files, 128 files, 600 s CPU) and a seccomp filter that denies the network, symlinks, owner changes, mounts, other processes, io_uring and every call newer than the list; on Windows (NXDB-52b, 2026-12-20) the write runs in the AppContainer `nexus.nxdb.store-writer` (no capabilities, so no network) inside a job (one process, 4 GiB, CPU time = timeout, killed on timeout or close): the container may open only the store folder (granted full access, inherited) and a fresh per-run folder with a copy of the helper, the request and the answer, removed afterwards; where no jail can be built (no Landlock, macOS, Windows without AppContainer) the write is refused with `jail_unavailable`; one write at a time per runtime | NIST AC-6, SC-39, CWE-732, CWE-22, CWE-636 |
| Op requests reaching the helper's argv or a shell | the request goes on stdin; argv is fixed (`store op <store> [--write]`); only allow-listed ops run; the helper refuses unknown keys; its error codes are checked to `[a-z0-9_]{1,48}` before they are passed on | CWE-78, CWE-214, CWE-117, CWE-915 |
| A hung or flooding helper | 20 s timeout then kill; answer read to at most 8 MiB; at most 256 sources | CWE-400 |
| A malformed or hostile answer | strict field-by-field check (section 2, step 4); fixed error codes only | CWE-20, CWE-209 |
| Weakening the locked child-safety rule by trimming the context | only passages are left out; the kept block passed the gate as a whole and passes the normal gate call (audited) again before it is sent; the person's message is gated on its own as before; nothing the gate refused reaches the model; the audit line has counts only | NIST SI-10, AU-2, owner decision D10, CWE-532 |
| Bad passage ranges from the helper | `at` ranges checked (back to back, inside `render`, on character boundaries, each its own marker's passage) and refused, never clamped | CWE-20, CWE-125 |
| Prompt injection from stored text | nxdb neutralises chat-template markers (`<|`, `|>`, `<think>`, `[INST]`, `<s>` ...) and control characters in texts and labels; the block says it is reference data, sits in its own system message and passes the content gate | OWASP LLM01, CWE-74 |
| Tampered store files | nxdb serves text only through its chunk-verified reader; a changed partition is reported in `partitions_unreadable` and not served; the response gives each source's Merkle root for re-checking | NIST SI-7, CWE-345 |
| Config file tampering | `nxdb.json` is 0600 in a 0700 folder, written by create-new + rename, validated on every read (invalid file: `bad_config`, fail closed) | CWE-276, CWE-367 |
| Lost or partial config changes | `POST /v1/nexus/nxdb/config` reads, changes, validates and saves under one lock, and changes only the keys it names; a damaged file is replaced only by a patch that names the whole store list | CWE-362, CWE-636 |
| A window registering folders or switching context on by itself | `nxdbConfigSet` is a sensitive desktop action (native confirmation naming the change, audit log); the window sends documented keys only and the runtime refuses unknown keys | NIST AC-3, AU-2, CWE-915 |
| Hostile source labels reaching the window (NXDB-PC-26) | the shell (`chat::nxdb_report`) passes on only a valid store name, whole `n` 1..256 and labels of at most 300 characters without control characters (a page address only when it is `http(s)`), at most 32; the window checks the shape again and shows labels as plain text, never as links or HTML | CWE-20, CWE-79, CWE-117, CWE-400 |
| Upstream error text reaching the person (NXDB-PC-26) | when the runtime refuses a store pick, the proxy reads at most 8 KiB of the answer and passes on only `the NXDB store was refused: <code>` with an allow-listed code | CWE-209, CWE-117, CWE-400 |
| A window or page sending a path or hostile text as the store pick | the shell (`validate_chat_request`) passes `nxdbStore` on only if it matches `[a-z0-9_-]{1,48}` (else "The store name is not valid."); the proxy checks the same pattern again and refuses the field for Ollama upstreams; the runtime looks the name up in `nxdb.json` (never a path) | CWE-20, CWE-22, NIST SI-10 |
| Preview showing more than a chat gets | the preview route runs the same content-gate step as a chat (`server::gate_nxdb_context`) | OWASP LLM01, NIST SI-10 |

Following these controls does not by itself make the system compliant with any standard; that needs an assessment.

## 4. How to use it

Build or get a store with the nexus-database `nxdb` CLI (`nxdb store build CORPUS.jsonl STORE_DIR`), put `nxdb`
next to `nexus-runtime` (or set `NEXUS_NXDB_BIN=/abs/path/to/nxdb` for the runtime), then (management token
required):

```bash
# register a store and switch the feature on
curl -s -X POST "$RT/v1/nexus/nxdb/config" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"enabled": true, "auto_bound": false, "budget_tokens": 1024,
       "stores": [{"name": "wiki", "path": "/home/USER/stores/wiki"}]}'
# what is registered, and is the helper there?
curl -s "$RT/v1/nexus/nxdb/list" -H "Authorization: Bearer $TOKEN"
# preview the context block for a question
curl -s -X POST "$RT/v1/nexus/nxdb/context" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"store": "wiki", "question": "Who is Edwin Towler?"}'
# chat with it
curl -s -X POST "$RT/v1/chat/completions" -H 'Content-Type: application/json' \
  -d '{"model": "qwen", "messages": [{"role": "user", "content": "Who is Edwin Towler?"}], "nexus_nxdb": "wiki"}'
# -> choices[0].message.content cites [1] ..., and "nexus_nxdb": {"store": "wiki", "sources": [{"n": 1,
#    "source": "nxdb:Agent/Athlete/SoccerPlayer/s008#144789", "partition_root": "..."}], "compose_ms": 38.1, ...}
```

Streaming chats carry `nexus_nxdb` on the last chunk. `POST /api/chat` works the same way:

```bash
curl -s -X POST "$RT/api/chat" -H 'Content-Type: application/json' \
  -d '{"model": "qwen", "messages": [{"role": "user", "content": "Who is Edwin Towler?"}], "nexus_nxdb": "wiki",
       "stream": false}'
# -> "message": {...}, "nexus_nxdb": {"store": "wiki", "sources": [...]}
```

In NEXUS Desktop pick the store in the Chat view's store picker (it lists stores that are enabled and readable). To give one model's chats a store automatically, add
`"model": "<model name>"` to the store and set `"auto_bound": true`.

The config route is a patch: keys left out keep their saved values, so a switch alone is safe:

```bash
curl -s -X POST "$RT/v1/nexus/nxdb/config" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"enabled": false}'           # turns it off; the stores and the budget stay as saved
curl -s -X POST "$RT/v1/nexus/nxdb/config" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"stores": []}'               # unregisters every store (the folders are never touched)
```

**In NEXUS Desktop** (NXDB-39b): open **Model Workshop**, choose the step **NXDB stores**.

1. The card shows whether the `nxdb` helper was found. If not, put `nxdb` beside `nexus-runtime` or set
   `NEXUS_NXDB_BIN`.
2. **Add a store**: a name (`[a-z0-9_-]{1,48}`), the full path of the store folder (the one holding `router.nxdbp`)
   and, optionally, a model whose chats get this store with automatic use on. Each change opens a native
   confirmation that says what changes ("The store list becomes 2 stores ...") and is written to the audit log.
3. Turn **NXDB stores on** (confirmed), optionally **Use with bound models automatically**, and set the **context
   budget** (64-8,192 tokens).
4. **Preview a question**: pick a store and type a question; the card shows the sources, the token count, the compose
   time, how many passages the content check left out (if any) and the exact block a chat would be given.
5. A store row says **ready** or **not readable** with the reason (for example, the folder is gone or has no
   `router.nxdbp`). **Remove** only unregisters a store; its folder is never changed or deleted.
6. **Change a store** (NXDB-52, 2026-12-19; shown while NXDB stores are on): pick the store above and a **Topic**
   (1-6 levels of letters, digits and `_`, separated by `/`), then:
   - **Teach**: a text of at most 64 KiB, with an optional **Source** (link or file name) that chats cite. The same
     text again answers "Already known as document N".
   - **Teach a file**: a `.md` / `.markdown` / `.txt` file of at most 200 KiB (the bridge carries 256 KiB per call;
     use `nxdb store import` for larger files and for PDF / Office files). Only the file's base name and text are
     sent; the same file again writes nothing.
   - **Research cache**: **Look up link** shows what the store remembered for a link (nothing is fetched);
     **Remember page** keeps the pasted text as that link's one current copy (http/https links only, no user name or
     password in the link).
   - **Documents**: **Show documents** lists 20 documents per page (of the topic, when one is typed) with id, topic,
     source and the first 200 characters; the **x** on a row forgets that one document after a window confirmation.
   Every change goes to `nxdbOp` (`POST /v1/nexus/nxdb/op`), which runs `nxdb` in the store-writer jail; where the
   jail is missing (macOS, Linux without Landlock, Windows before 8) changes answer `jail_unavailable` and nothing is
   written. On Windows the jail is an AppContainer since 2026-12-20 (NXDB-52b); before that every Windows change was
   refused (PC run `2026-12-20_103929Z_nxdb-desktop_b753f24`).

The window actions are `nxdbConfig`, `nxdbList`, `nxdbContext` (reads and preview), `nxdbOp` (NXDB-52: store
operations, allow-listed ops and keys) and `nxdbConfigSet` (sensitive: native confirmation and audit), in `claude-ui/src/shared/endpoints.ts` and `claude-rust/core/src/endpoints.rs`
(checked against each other by the parity test). Code: `claude-ui/src/components/NxdbStores.tsx`, rules in
`claude-ui/src/lib/nxdb.ts`.

### Store operations (NXDB-52)

`POST /v1/nexus/nxdb/op` (management token; `enabled: true` required) runs one operation on a registered store
through the jailed helper and answers `{"store": NAME, "result": {...}}` or `{"error": CODE}`:

| op | Fields | Jail |
|---|---|---|
| `stats` | | read-only |
| `passages` | `topic?`, `limit?`, `offset?` | read-only |
| `research_lookup` | `url` (no hit is counted) | read-only |
| `teach` | `topic`, `text` (<= 64 KiB), `source?` | store writer |
| `forget` | `id` | store writer |
| `research_remember` | `url`, `title?`, `text` (<= 256 KiB), `topic`, `ttl_days?` | store writer |
| `import` | `topic`, `name`, `markdown` (<= 1 MiB as JSON body), `chunk_chars?` | store writer |

```
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"store":"notes","op":"teach","topic":"docs/deploy","text":"Run the binary with --port 8080."}' \
  http://127.0.0.1:11436/v1/nexus/nxdb/op
```

Codes: `nxdb_disabled` (409), `not_found` (404), `nxdb_unavailable` / `store_missing` / `jail_unavailable` (503),
`nxdb_timeout` (504, 120 s), `bad_answer` (502), `unknown_op` / `bad_request` / the helper's own codes such as
`read_only`, `bad_topic`, `missing_field`, `not_a_store` (400).

## 5. Dependencies

No new crate in nexus-engine: the module uses `axum`, `serde`, `serde_json` and `tokio`, all already pinned in
`Cargo.lock`. The helper is the nexus-database `nxdb` binary (its own pins: serde =1.0.230, serde_json =1.0.157,
sha2 =0.10.9, ring =0.17.14; OSV clean 2026-12-12, nexus-database `docs/SECURITY-LOG.md`). CVE status: unchanged
by this feature (no dependency added or updated), checked 2026-12-13.

## 6. Limitations and known risks

- No OS sandbox outside Linux x86_64 yet: on Windows and macOS the helper runs with the user's rights (accepted risk
  in `docs/SECURITY-LOG.md` 2026-12-13; `nxdb` is the project's own memory-safe code reading the owner's store).
  `TODO(security)`: start it in an AppContainer on Windows, as the document converter (`NTI-70`) already is.
- One helper process per chat turn: the store's router and sketch are opened each time (18-26 ms on the 240,942
  document bench store, about 40-50 ms with process start on the cloud box). A resident composer is a later row.
- Only the last user message is composed; earlier turns do not steer the search.
- The answer citing `[n]` depends on the model; small models often skip citations (section 8). The response's
  `sources` list is always there.
- When the content gate leaves passages out, the asked-about passage can be among them (it is checked like every
  other passage); `left_out_by_gate` says how many were left out.
- Store changes from the window (NXDB-52) work on Linux x86_64 (Landlock) and on Windows (AppContainer, a new one for each
  change); on macOS and other processors use the `nxdb` CLI.
  "Teach a file" takes Markdown or text up to 200 KiB; larger or binary documents go through `nxdb store import`.
- The desktop card takes the store folder as typed text (no folder picker yet); the runtime checks the folder on
  every use, so a wrong path shows as **not readable**, never as a different folder.
- Before 2026-12-13 (NXDB-39b) `POST /v1/nexus/nxdb/config` replaced the whole file; it is now a patch. A client that
  sent the whole config still works (every key is named), but one that relied on a missing key meaning "default"
  must now send that key.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `409 {"error":"nxdb_disabled"}` or chat `400 nxdb: nxdb_disabled` | turn it on: `POST /v1/nexus/nxdb/config` with `"enabled": true` |
| `404 not_found` / chat `400 nxdb: not_found` | the name is not in `stores`; check `GET /v1/nexus/nxdb/list` |
| `503 store_missing` | the folder is gone, or has no regular `router.nxdbp` (not a store, or the router is a symlink) |
| `503 nxdb_unavailable`, list shows `helper_found: false` | put `nxdb` beside `nexus-runtime`, or set `NEXUS_NXDB_BIN` to its absolute path |
| `502 nxdb_failed` | the helper exited non-zero: run `printf %s "question" \| nxdb compose STORE - --chat` by hand to see why (a damaged store, a store older than the binary, or the 2 GiB / 64-file jail limits) |
| `502 bad_answer` | the helper is not a matching `nxdb` (needs `compose --chat`, NXDB-39 or later) |
| `504 nxdb_timeout` | the compose took over 20 s (very cold disk or a huge store); try again or lower `budget_tokens` |
| `bad_config` on every NXDB request | `nxdb.json` was edited by hand and is invalid; save it again through the config route |
| context empty, no `nexus_nxdb` in the answer | nothing in the store matched the question |
| `400 the NXDB store was refused: not_found` from the proxy (desktop: the reply stops with that text) | the picked store is not registered (any more); pick another in the Chat view or register it in Model Workshop › NXDB stores |
| an off-topic question still gets sources | `min_overlap` is 0 or low; since nexus-database e3cf6c1 the floor also checks documents found by a run of question words (before, a one-word run such as "long" passed) |
| `nexus_nxdb.left_out_by_gate` > 0, fewer sources than expected | the content gate refused those passages (alone or together); the runtime log has `nxdb context: content gate refused the block; left out N of M passages` |

## 8. Test evidence

| Run | What | Result |
|---|---|---|
| [`2026-12-13_081419Z_runtime_5aa33f0`](../../HistoryTest/runs/2026-12-13_081419Z_runtime_5aa33f0/RUN.md) | NXDB-39 runtime unit tests (config, store folders, helper lookup, args/caps/timeout, answer and range checks, gate fit with the real content gate, read-only jail) | 20 passed |
| [`2026-12-13_083404Z_runtime_12c509d`](../../HistoryTest/runs/2026-12-13_083404Z_runtime_12c509d/RUN.md) | the same after NXDB-39b (config patch under the lock, preview gate step) | 21 passed |
| [`2026-12-13_083406Z_claude-ui_12c509d`](../../HistoryTest/runs/2026-12-13_083406Z_claude-ui_12c509d/RUN.md) | desktop window suite incl. `tests/nxdb.test.ts`, then typecheck | 585 passed, 3 skipped |
| [`2026-12-13_083436Z_claude-rust_12c509d`](../../HistoryTest/runs/2026-12-13_083436Z_claude-rust_12c509d/RUN.md) | claude-rust-core lib tests and the TypeScript parity test | 575 + 13 passed, 5 ignored |

| [`2026-12-19_133714Z_runtime_cffe29b`](../../HistoryTest/runs/2026-12-19_133714Z_runtime_cffe29b/RUN.md) | op route + store-writer jail unit tests, real `nxdb` teach / stats / passages / forget inside the jail, whole nexus-runtime lib | 1,474 passed, 10 ignored |

2026-12-21 (NXDB-PC-20 finding 2, `/api/chat` + desktop picker): `tests/nxdb_api_chat_http.rs` (real `nxdb` via
`NXDB_BIN`: off by default refused, explicit store adds context and the report, missing store refused, streamed final
frame carries the report, `auto_bound`, off-topic question gets no sources) 1 passed; nexus-proxy `routes::chat` 30
passed; claude-rust-core lib 642 passed; claude-ui 613 passed, 3 skipped (incl. `tests/nxdb-store-pick.test.ts`).

2026-12-21 (NXDB-PC-26 fixes): proxy `routes::chat::tests::runtime_store_refusal_*` 2 passed (refusal text, `/v1/models`
without Ollama), proxy `routes::{chat,tags,inject}` 36 passed; claude-rust-core lib + parity 643 + 13 passed
(`nxdb_sources_are_cleaned_for_the_window`); claude-ui 616 passed, 3 skipped.

The model eval (no context vs catdb vs NXDB through the runtime) is archived with the evidence commit that follows.
