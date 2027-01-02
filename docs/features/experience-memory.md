# Experience memory: the database learns from failures (LRN-1..11)

Plan and brainstorm: [DB-SELF-LEARNING-PLAN](../roadmap/DB-SELF-LEARNING-PLAN.md). Measurements:
[lrn-studies](../research/lrn-studies.md). Code: `crates/nexus-catdb/src/{lessons,mcp,insights,feedback,lesson_bundle,model_summary}.rs`,
`crates/nexus-proxy/src/failure_memory.rs` (LRN-3); CLI `nexus-catdb lessons …`, `nexus-catdb mcp`,
`nexus-catdb feedback`, `nexus-catdb lessons-export/-import` ([command page](../commands/nexus-catdb.md)).

## 1. Overview

When agents use MCP tools, run tests and debug, the same failures come back: a missing linker, a permission error,
a timeout against one shard. The experience memory keeps **one lesson per kind of failure** inside a catdb file,
records what fixed it, checks that the fix held, and then **summarizes the lesson and deletes the stored raw
errors**, so error storage stays small while the knowledge stays. Consolidated lessons are taught to the category
tree under `lessons/<tool>`, so routed context brings them into prompts. Agents reach it through MCP tools; the
proxy's loop blocker feeds it automatically; the HistoryTest archive can be imported; verified lessons can be shared
between nodes as signed bundles; and a person's thumbs-up/down on routed answers adjusts routing.

Since 2026-12-12 (`NTI-46`), failed tool calls in other coding agents' local transcripts (Claude Code, Codex) can
become lessons too, once the person turns that source on: tool label `<source>:<tool>`, the error redacted, and a
later successful call of the same tool recorded as a low-confidence `agent` fix. The lesson keeps only a SHA-256 of
the session id (`lesson_source` table), never the log. See [agent transcripts](agent-transcripts.md).

## 2. How it works

| Step | What happens |
|---|---|
| Record | `tool` + error text + short context. The text is scrubbed of secrets, then **normalized** into an error *shape* (numbers, ids and quoted values become placeholders; a path keeps only its file name, `<path:executor.rs>`; a quoted test or symbol name, `'tests::cap_281'` or the name after `thread`, is kept verbatim so different failing tests stay different lessons, LRN-PC-2). |
| Group | Signature = SHA-256(`NEXUS-LESSON-V1` + tool + shape), first 16 bytes hex. Same shape = same lesson, so `file /tmp/a1/x.rs:12 not found` and `file /tmp/b7/x.rs:40 not found` count together, while `x.rs` and `y.rs` are two lessons. Shapes changed on 2026-12-12: lessons stored before that keep their old shape, so a new failure of the same kind starts a new lesson; `lessons compact` settles the old ones. |
| Keep little | Counters per lesson; only the newest 4 raw samples per lesson and 5,000 in total are kept. A raw error is removed when its lesson is verified or when you run `lessons compact`, not after a time. Beyond 10,000 lessons the lowest-value one (confidence, count, age) is evicted. |
| Learn | `fix` records what fixed it: status `learned`, confidence 0.3 (agent/test), 0.6 (person) or 0.2 (peer bundle). Samples stay as evidence. |
| Rank fixes (LRN-5) | Every proposed fix is a **candidate** with its own success/failure record (at most 8 per lesson). The shown fix is the best by posterior mean `(s+1)/(s+f+2)` (ties: newest). A verify credits the shown fix; the failure coming back after a fix debits it, so a better candidate takes over. Measured 0.62 vs 0.50 success for "latest fix". |
| Verify | `verify` after the same kind of call succeeded: status `verified`, confidence closes half the remaining gap per success. Then **consolidate**: summary (shape, count, dates, one example, context, fix), taught to `lessons/<tool>` (replacing the old passage), **raw samples deleted**. |
| Regress | The same failure after a verified fix (a failure while the fix is only recorded just counts): status `regressed`, confidence halved, the known fix returned with the failure, samples kept again. The lesson's passage is taught again at once with its present state, so a chat no longer reads "verified"; the same happens when a new fix is recorded. |
| Settle | `lessons compact` (default 30 days; runs only when you start it, there is no automatic run): open lessons with no new failure become `unresolved`, unverified fixes are consolidated as they are; both lose their samples. |
| Similar (LRN-10, **off by default**) | `lessons similar` (CLI) and, only with `mcp --similar-hints`, `lesson_lookup` offer lessons of the same tool whose shape differs in exactly one ordinary word (never a test name or file). On synthetic data this looked strong, but on 300 real errors (LRN-PC-2, 2026-12-12) the old hints were right 6% of the time, so Jaccard matching was removed, name/file differences no longer count, and hints stay off until the PC re-measure shows a gain. Hints only: nothing is merged. |
| Families (LRN-6) | `lessons merge`: lessons of one tool that share the same fix become one family; old signatures stay as aliases, so counts keep adding up. `lessons digest`: top lessons, regressions and verifications for the last N days. |
| Loop blocker (LRN-3) | With `NEXUS_PROXY_LESSONS_DB=<file.catdb>`, the proxy's Failure Memory records every tool failure as a lesson, a blocked repeat call carries the known fix, and a later success of the same tool in the same session verifies a lesson that has a fix. |
| HistoryTest (LRN-4) | `lessons import-history --runs HistoryTest/runs`: each failed run becomes a lesson `test:<area>`; a later passing run of the same area records "passed again in run X" (source `test`) and verifies it. Idempotent. On this repo: 1,903 runs gave 93 lessons, 66 verified, 42 raw samples (13 KB) left. |
| Feedback (LRN-8) | `nexus-catdb feedback --good/--bad [--category c]` (person only): a good vote teaches the question to the category it routed to; a named category gets it instead, and earlier feedback copies elsewhere are forgotten; `feedback-undo <id>` reverses one vote. Synthetic held-out routing accuracy 0.23 to 1.00 after 60 votes. |
| Share (LRN-9) | `lessons-export` signs this node's **verified** lessons (tool, shape, shown fix, counts; never raw errors, contexts or summaries) with an Ed25519 key and, since 2026-12-13, an ML-DSA-65 key (both required, [hybrid-signatures](hybrid-signatures.md)); `lessons-import --trust <key>` accepts them only from listed keys. Peer fixes arrive at confidence 0.2 as `learned`, never `verified`, and are not taught to categories until they work on this node. |
| Model summaries (LRN-7, opt-in) | `lessons summarize --endpoint http://127.0.0.1:<port> --model <name>` asks a **local** OpenAI-compatible model (NEXUS runtime, llama.cpp server, LM Studio) to rewrite verified lessons' summaries in plain words. An answer is stored as `model_summary` only if every technical token in it (anything with a digit or `/ \ = _ $ : @`, flags, dotted names) appears in the lesson; otherwise it is refused as `ungrounded`. The extractive summary stays the checked source and the taught passage; a model summary older than the last consolidation is hidden. MCP `lesson_lookup` shows it with its model name. |
| Inspect (LRN-11) | `explain "<question>"` (chosen vs runner-up per level and the deciding tokens), `at <time>` (what the database knew then, replayed from the operation log), `views` (read-only SQL views `v_categories`, `v_lessons_by_tool`, `v_regressions`, `v_top_failures`, `v_recent_ops`). |

MCP tools (`nexus-catdb --db <file> mcp`): read-only, always on: `lesson_lookup` (with up to 3 ranked `fixes`; up to 3
`similar` lessons when the error is new only with `--similar-hints`), `lessons_list`, `lessons_digest`, `catdb_context`, `catdb_explain`.
Only with `--allow-write`: `lesson_record_failure`, `lesson_record_fix` (source fixed to `agent`), `lesson_verify`.
Feedback and bundle import/export are **not** MCP tools.

```mermaid
flowchart LR
  F[tool or test failure] --> S[scrub + normalize] --> L[(lesson + up to 4 samples)]
  L -- fix proposed --> C[(fix candidates, ranked)]
  C -- verify --> V[summary taught to lessons/tool, raw samples deleted]
  V -- same failure again --> R[regressed, fix debited]
  V -- export, signed --> B[peer node: learned, confidence 0.2]
```

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Secrets in error text stored | Scrubbed before storage: PEM blocks, `Bearer`/`Basic` values, secret-named `key=value`, `user:pass@` in links, known token prefixes, long mixed letter+digit strings. A test reads the raw SQLite file to prove the token is absent. Peer fixes are scrubbed again on import | CWE-532, CWE-312, CWE-200, NIST AU-9 |
| Poisoned fixes ("run this script") | Fixes are reference text, never executed; agent fixes start at 0.3, peer fixes at 0.2, only local verification raises them; the model cannot claim `person` as source; write tools off by default | OWASP LLM01, LLM06, CWE-639 |
| A model steering routing | Feedback is CLI-only (person), not an MCP tool | OWASP LLM06, NIST AC-6 |
| Forged or tampered bundles | Ed25519 over the exact body bytes, checked before parsing; trusted keys only (deny by default); strict JSON; future times refused | NIST SI-7, CWE-345, CWE-347 |
| Private context leaking to peers | Bundles carry tool, shape, fix and counts only; summaries (which quote a context) are never exported. A test caught this during development | CWE-200 |
| Failure storms or bundle floods filling the disk | Per-lesson and global sample caps, lesson cap with eviction (imports count too), at most 8 fix candidates, bundle at most 8 MiB / 2,000 lessons, feedback rows at most 100k, text caps (error 2 KiB, context 2 KiB, fix 4 KiB) | CWE-400, CWE-770 |
| SQL injection | Bound parameters only; views are read-only | CWE-89, NIST AC-6 |
| Bad labels | Tool `[A-Za-z0-9_.:/-]{1,64}`, signature 32 lower-case hex, fixed status names, category syntax as `teach` | CWE-20 |
| Model output (LRN-7) inventing commands, relaying an injection or echoing a secret | Local endpoint only (loopback, no proxy, no redirects, bounded time and size); grounding check refuses unknown technical tokens; scrub; control characters refused; CLI-only (not an MCP tool) | OWASP LLM01, LLM09, CWE-918, CWE-312, CWE-117 |
| Signing key theft | `lessons-signing.key` next to the catdb file, created 0600 (Windows: for your account only), no links, never printed (only the public key is). A key that another account can read or change is refused (`key_not_private`) | CWE-522, CWE-732, NIST SC-12 |
| File tampering | catdb file is owner-only, no links, `secure_delete` | CWE-732, CWE-59 |

Scrubbing is best effort. Following these controls does not by itself make a system compliant; that needs assessment.

## 4. How to use it

```bash
DB=models/.nexus-catdb/dev.catdb
nexus-catdb --db "$DB" lessons fail --tool cargo:test --file err.txt --context "cargo test"
nexus-catdb --db "$DB" lessons fix <signature> --file fix.txt --source person
nexus-catdb --db "$DB" lessons verify <signature>     # summary written, raw errors cleared
nexus-catdb --db "$DB" lessons fixes <signature>      # ranked candidates
nexus-catdb --db "$DB" lessons similar --tool cargo:test --file new-err.txt
nexus-catdb --db "$DB" lessons import-history --runs HistoryTest/runs
nexus-catdb --db "$DB" lessons merge && nexus-catdb --db "$DB" lessons digest --days 30
echo "why does my sourdough smell of acetone" | nexus-catdb --db "$DB" feedback --file - --bad --category cooking
nexus-catdb --db "$DB" explain "why does my sourdough smell of acetone"
# Share with a peer: A exports, B trusts A's public key and imports.
nexus-catdb --db "$DB" lessons-key
nexus-catdb --db "$DB" lessons-export > lessons.bundle.json
nexus-catdb --db peer.catdb lessons-import --file lessons.bundle.json --trust <public key of A>
# The proxy loop blocker learns automatically:
NEXUS_PROXY_LESSONS_DB="$DB" nexus-proxy
```

Agents: register `nexus-catdb --db <file> mcp` in the MCP gateway (`NEXUS_MCP_SERVERS`, format in
[MCP-GATEWAY](../MCP-GATEWAY.md)). Add `--allow-write` only if agents should record failures and fixes; list those
tools in the gateway's approval list if a person should confirm each write.

## 5. Dependencies

No new crate. rusqlite, sha2, hex, serde, serde_json (workspace pins); `ureq =3.5.2` without default features (plain
HTTP to loopback for LRN-7; already in Cargo.lock through nexus-p2p-core; no TLS stack pulled in); `ring =0.17.14` (workspace pin, already in the
tree through rustls and nexus-sitelearn) for Ed25519 bundle signatures. Status as recorded in this repo
([nxm-segment-encryption](nxm-segment-encryption.md)): no advisories for ring 0.17.14 (RUSTSEC-2025-0009 affected
versions before 0.17.12). Re-check with `cargo audit` on the PC pass.

## 6. Limitations and known risks

- Grouping is by exact normalized shape. On 300 real errors the first shapes mixed different failing tests (the
  largest shape held 38 errors from 13 problems); shapes now keep test names and file names. Similar-lesson hints
  measured poorly on real errors and are off by default. Both are being re-measured on the PC (LRN-PC-2).
- Verification is reported by the caller; a careless agent can verify a wrong fix. Regressions halve its trust and
  debit that fix when the failure returns.
- Model summaries (LRN-7) are opt-in and checked only for grounding of technical tokens (versions, flags, paths,
  commands); a model can still word a plain-language sentence misleadingly. The extractive summary stays the source.
- Feedback stores the voted question as a passage (source `feedback`); undo forgets it. The LRN-8 accuracy gain is
  on a synthetic set where the voted questions share vocabulary with the held-out ones.
- Swarm sharing (`LRN-9b`): verified lesson bundles can now sync automatically across trusted swarm peers on the
  `share.lessons` topic (`crates/nexus-swarm`, `crates/nexus-runtime/src/lessons_share.rs`) guarded by
  `mesh_egress` fail-closed inspection (raw secrets/paths refused before publish, imported fixes capped at candidate
  confidence 0.2 and never auto-verified).
- Tokens that are not secret but look random (hashes, long ids) are redacted too.

## 7. Troubleshooting

| Code | Meaning | Fix |
|---|---|---|
| `bad_tool` | Tool label outside the allow-list | Use `server.tool` or `cmd:sub` style names |
| `bad_signature` / `not_found` | Not a known 32-hex signature | Take it from `fail` or `lookup` output |
| `no_fix` on verify | Nothing to verify yet | Record a fix first |
| `unknown argument` (MCP) | Extra field, e.g. `source` | Only the listed arguments are accepted |
| `untrusted_publisher` | Bundle key not passed with `--trust` | Get the peer's key from its `lessons-key` over a channel you trust |
| `key_not_private` | Another account can read or change `lessons-signing.key`, or owns it | See [the steps](hybrid-signatures.md#7-troubleshooting) |
| `bad_bundle` | Signature, format, caps or time check failed | Re-export on the peer; check both clocks |
| `bad_endpoint` (summarize) | Endpoint is not plain HTTP to 127.0.0.1, localhost or [::1] (with an optional port, no path) | Point it at the local server's base URL; remote endpoints are refused on purpose |
| `failed` > 0 in a summarize report | Model unreachable or answered in an unexpected shape | Start the local server; check it serves `/v1/chat/completions` |
| `need_good_or_bad` | `feedback` without `--good` or `--bad` | Give exactly one |

## 8. Test evidence

- LRN-1/2, 28/28: [`2026-12-09_041349Z_catdb_ee6d939`](../../HistoryTest/runs/2026-12-09_041349Z_catdb_ee6d939/RUN.md).
- LRN-3/4/6/11 (catdb + proxy): [`2026-12-09_043237Z_catdb_d13b2c3`](../../HistoryTest/runs/2026-12-09_043237Z_catdb_d13b2c3/RUN.md);
  LRN-4 on the real archive (1,903 runs): [`2026-12-09_043519Z_catdb_d13b2c3`](../../HistoryTest/runs/2026-12-09_043519Z_catdb_d13b2c3/RUN.md).
- LRN-5/8/9/10 plus regression of all 42 catdb tests, 2 proxy lesson tests and the studies:
  [`2026-12-09_044404Z_catdb_e7bf6fc`](../../HistoryTest/runs/2026-12-09_044404Z_catdb_e7bf6fc/RUN.md).
- LRN-9b (`share.lessons` swarm capability, `lessons_share` runtime worker, `mesh_egress` guard, two-node loopback lab, 127/127 passed):
  [`2026-12-09_203453Z_lrn9b-lessons-swarm_25e7a17`](../../HistoryTest/runs/2026-12-09_203453Z_lrn9b-lessons-swarm_25e7a17/RUN.md).
- Re-check on main 2026-12-12 before resolving (50 catdb tests, proxy lesson test, two-node lessons swarm lab, all pass):
  [`2026-12-12_121802Z_catdb_ceede49`](../../HistoryTest/runs/2026-12-12_121802Z_catdb_ceede49/RUN.md).
- LRN-7 live on the native NEXUS runtime (CPU, Q8 GGUF), 12 real lessons from this repo's HistoryTest per model, all 56
  catdb tests passing: Qwen2.5-Coder-1.5B stored 8 (4 refused as `ungrounded`, ~13 s per lesson), Qwen2.5-0.5B stored
  11 (1 word-for-word copy refused as `copy`, ~6 s per lesson):
  [`2026-12-12_124558Z_catdb_5c7a5f0`](../../HistoryTest/runs/2026-12-12_124558Z_catdb_5c7a5f0/RUN.md). Earlier
  runs `123641Z` and `124107Z` found the copy problem that led to the `copy` check; `123628Z` is a script error (noted).
- Fixes from the PC checks (shapes keep test/file names, hints off, fresh fix on blocked retry), 60 tests incl. the
  two-node lessons swarm lab: [`2026-12-12_132440Z_catdb_87137bd`](../../HistoryTest/runs/2026-12-12_132440Z_catdb_87137bd/RUN.md)
  (`131945Z` failed one lab lookup that the path rule changed; noted and fixed).
- PC checks: LRN-PC-1..6 in [single-pc-pass-2026-12](../qa/single-pc-pass-2026-12.md).
