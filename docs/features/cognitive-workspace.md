# Cognitive workspace: branchable database and KV anchors (fourth mode CAP-401..404, CAP-527..529)

## 1. Overview

`crates/nexus-runtime/src/cognitive_workspace.rs` gives the fourth mode "Cognitive Git" a real database side and a
KV-cache anchor. Every fork saves the working SQLite database image and the context tokens; checkout and revert
restore both exactly; diff compares rows; merge is three-way against the branches' common ancestor. Opt-in: the
runtime routes use it only after `POST /v1/nexus/state/workspace/enable`.

## 2. How it works

```mermaid
flowchart LR
  F[fork] --> S[sqlite3_serialize working DB<br/>SHA-256 = snapshot id]
  F --> K[context tokens<br/>nxkv_ + SHA-256 = anchor id]
  S --> C[commit content id covers state, bindings, lessons, snapshot id, anchor id]
  K --> C
  R[checkout / revert] --> D[re-hash snapshot, sqlite3_deserialize, restore tokens]
  M[merge A,B] --> L[common ancestor] --> W[row-level 3-way merge by rowid<br/>one-sided changes applied, both-sided = conflict, A kept]
```

- Snapshots are content addressed and deduplicated; the commit id includes the snapshot and anchor ids.
- The KV anchor is the token prefix; re-sending it hits the runtime's prefix cache (LC-40), so a checkout resumes
  on cached KV pages instead of re-running prefill.
- Routes (all management routes, prefix `/v1/nexus/state/`): `workspace/enable`, `db/execute`, `db/query`,
  `context`; and while it is on, `fork`, `checkout`, `revert`, `diff` (adds `database_tables`, `schema_differs`,
  `shared_kv_prefix_tokens`) and `merge` (adds `conflicting_rows`, `base_commit_id`) go through the workspace.

## 3. How it is secure

- **Integrity (NIST SI-7, CWE-345):** snapshot images are re-hashed before every restore; commit ids cover them.
- **SQL (CWE-89, CWE-73):** single statements with bound parameters; `ATTACH`, `DETACH`, `PRAGMA`, `VACUUM INTO`
  and `load_extension` are refused; queries must be read-only. Only the management token holder can call the routes
  (NIST AC-3); the database lives in memory.
- **Bounded (CWE-400):** 16 MiB per image, 256 MiB for all images, 1,048,576 context tokens, 64 KiB per statement,
  10,000 rows per query.
- **Fail closed:** a revert or merge that fails leaves the working database and context as they were.

## 4. How to use it

```bash
T="Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN"; U=http://127.0.0.1:11436/v1/nexus/state
curl -sH "$T" -X POST $U/workspace/enable
curl -sH "$T" -H 'content-type: application/json' -d '{"sql":"CREATE TABLE facts (id INTEGER PRIMARY KEY, v TEXT)"}' $U/db/execute
curl -sH "$T" -H 'content-type: application/json' -d '{"tokens":[1,2,3]}' $U/context
curl -sH "$T" -H 'content-type: application/json' -d '{"branch_name":"try-a","ssm_delta":[],"new_bindings":{}}' $U/fork
```

## 5. Dependencies

`rusqlite` 0.43.0 (already pinned for `nexus-store`, bundled SQLite 3.54.1; RUSTSEC-2026-0459 fixed), with its
`serialize` feature added for nexus-runtime. No new crate.

After a restart the runtime reads sealed entries back from `state.db` (since 2026-12-26). An entry that was changed in the
file does not open and is refused (CWE-345).

## 6. Limitations and known risks

- Snapshots live in memory; after a restart the commit graph is reloaded but older snapshots are gone (checkout of
  such a commit is refused with "snapshot not available").
- Rows are matched by `rowid`; tables declared `WITHOUT ROWID` are not supported by merge.
- The KV anchor reuses KV only when the prefix cache is on and still holds the prefix.

## 7. Troubleshooting

- "cognitive workspace is off": call `POST /v1/nexus/state/workspace/enable` first.
- "cannot merge: the branches have different database schemas": run the same `CREATE`/`ALTER` on both branches.

## 8. Test evidence

- `crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`: `cap527_528_529_cognitive_workspace_db_and_kv_anchor`
  (library, includes the fork latency median) and `cap527_528_529_state_routes_with_workspace_http` (HTTP); run
  linked from [`fourth-mode-verification.md`](./fourth-mode-verification.md).
