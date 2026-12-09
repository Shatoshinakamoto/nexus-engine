# Experience memory: the database learns from failures (LRN-1, LRN-2)

Plan and brainstorm: [DB-SELF-LEARNING-PLAN](../roadmap/DB-SELF-LEARNING-PLAN.md). Code:
`crates/nexus-catdb/src/lessons.rs`, `crates/nexus-catdb/src/mcp.rs`, CLI `nexus-catdb lessons …` / `nexus-catdb mcp`.

## 1. Overview

When agents use MCP tools, run tests and debug, the same failures come back: a missing linker, a permission error,
a timeout against one shard. The experience memory keeps **one lesson per kind of failure** inside a catdb file,
records what fixed it, checks that the fix held, and then **summarizes the lesson and deletes the stored raw
errors**, so error storage stays small while the knowledge stays. Consolidated lessons are taught to the category
tree under `lessons/<tool>`, so routed context brings them into prompts. Agents reach it through MCP tools.

## 2. How it works

| Step | What happens |
|---|---|
| Record | `tool` + error text + short context. The text is scrubbed of secrets, then **normalized** into an error *shape* (paths, numbers, ids, quoted values become placeholders). |
| Group | Signature = SHA-256(`NEXUS-LESSON-V1` + tool + shape), first 16 bytes hex. Same shape = same lesson, so `file /tmp/a1/x.rs:12 not found` and `file /tmp/b7/y.rs:40 not found` count together. |
| Keep little | Counters per lesson; only the newest 4 raw samples per lesson and 5,000 in total are kept. Beyond 10,000 lessons the lowest-value one (confidence, count, age) is evicted. |
| Learn | `fix` records what fixed it: status `learned`, confidence 0.3 (agent/test) or 0.6 (person). Samples stay as evidence. |
| Verify | `verify` after the same kind of call succeeded: status `verified`, confidence closes half the remaining gap per success. Then **consolidate**: summary (shape, count, dates, one example, context, fix), taught to `lessons/<tool>` (replacing the old passage), **raw samples deleted**. |
| Regress | The same failure after a verified fix (a failure while the fix is only recorded just counts): status `regressed`, confidence halved, the known fix returned with the failure, samples kept again. |
| Settle | `lessons compact` (default 30 days): open lessons with no new failure become `unresolved`, unverified fixes are consolidated as they are; both lose their samples. An unresolved failure that comes back is `open` again. |

MCP tools (`nexus-catdb --db <file> mcp`): `lesson_lookup`, `lessons_list`, `catdb_context` (read-only, always on);
`lesson_record_failure`, `lesson_record_fix` (source fixed to `agent`), `lesson_verify` only with `--allow-write`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Secrets in error text stored | Scrubbed before storage: PEM blocks, `Bearer`/`Basic` values, secret-named `key=value`, `user:pass@` in links, known token prefixes, long high-entropy strings. Test reads the raw SQLite file to prove the token is absent | CWE-532, CWE-200, NIST AU-9 |
| Poisoned fixes ("run this script") | Fixes are reference text, never executed; agent fixes start at low confidence and only verification raises it; the model cannot claim `person` as source; write tools off by default | OWASP LLM01, LLM06, CWE-639 |
| Failure storms filling the disk | Per-lesson and global sample caps, lesson cap with eviction, text caps (error 2 KiB, context 2 KiB, fix 4 KiB) | CWE-400, CWE-770 |
| SQL injection | Bound parameters only | CWE-89 |
| Bad labels | Tool `[A-Za-z0-9_.:/-]{1,64}`, signature 32 lower-case hex, fixed status names | CWE-20 |
| File tampering | catdb file is owner-only, no links, `secure_delete` | CWE-732, CWE-59 |

Scrubbing is best effort. Following these controls does not by itself make a system compliant; that needs assessment.

## 4. How to use it

```bash
nexus-catdb --db models/.nexus-catdb/dev.catdb lessons fail --tool cargo:test --file err.txt --context "cargo test"
nexus-catdb --db models/.nexus-catdb/dev.catdb lessons fix <signature> --file fix.txt --source person
nexus-catdb --db models/.nexus-catdb/dev.catdb lessons verify <signature>     # summary written, raw errors cleared
nexus-catdb --db models/.nexus-catdb/dev.catdb lessons lookup --tool cargo:test --file err2.txt
nexus-catdb --db models/.nexus-catdb/dev.catdb lessons compact --days 30
```

Agents: register `nexus-catdb --db <file> mcp` in the MCP gateway (`NEXUS_MCP_SERVERS`, format in
[MCP-GATEWAY](../MCP-GATEWAY.md)). Add `--allow-write` only if agents should record failures and fixes; list those
tools in the gateway's approval list if a person should confirm each write.

## 5. Dependencies

No new crate: rusqlite, sha2, hex, serde, serde_json (workspace pins, already audited with the workspace).

## 6. Limitations and known risks

- Grouping is by exact normalized shape; two wordings of one problem are two lessons (near-duplicate clustering is
  LRN-10, to be measured first).
- Verification is reported by the caller; a careless agent can verify a wrong fix. Regressions halve its trust
  when the failure returns.
- Summaries are extractive (no model); readable but terse (model-written summaries are LRN-7).
- Tokens that are not secret but look random (hashes, long ids) are redacted too.

## 7. Troubleshooting

| Code | Meaning | Fix |
|---|---|---|
| `bad_tool` | Tool label outside the allow-list | Use `server.tool` or `cmd:sub` style names |
| `bad_signature` / `not_found` | Not a known 32-hex signature | Take it from `fail` or `lookup` output |
| `no_fix` on verify | Nothing to verify yet | Record a fix first |
| `unknown argument` (MCP) | Extra field, e.g. `source` | Only the listed arguments are accepted |

## 8. Test evidence

- `cargo test -p nexus-catdb`, 28/28 incl. `tests/lessons.rs` (cycle, storm caps, compaction, secrets on the raw
  file, MCP): [`2026-12-09_041349Z_catdb_ee6d939`](../../HistoryTest/runs/2026-12-09_041349Z_catdb_ee6d939/RUN.md).
