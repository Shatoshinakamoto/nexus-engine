# E2E static-scan exceptions (tracked files, SQL markers, language scope)

## What this is

The Tier 2 E2E suite has static scans over the repository: `tests/e2e/tier2_f01_f10.py` (T2-F01-01, tracked
files) and `tests/e2e/tier2_f11_f20.py` (T2-F20-01 unparameterised SQL, T2-F20-02 weak crypto / eval). This page
records each exception those scans accept, why it is there, who asked for it and when. Nothing in the product
reads this page or these lists. CI enforces them in the `E2E tier 2` job.

## 1. Tracked-file exceptions (T2-F01-01)

T2-F01-01 fails when git tracks a file ending in `.db`, `.db-wal`, `.db-shm`, `.env`, `.pem` or `.key`.
`public_cert_exceptions` names exact paths that may end in `.pem`. Each listed file must contain
`BEGIN CERTIFICATE` and must not contain `PRIVATE KEY`, so a key cannot be committed under an allow-listed name.

| Path | Why | Requested by / date |
|---|---|---|
| `crates/nexus-p2p-core/tests/data/test-ca.pem` | Public throwaway test CA (certificate only), mirrored from nexus-p2p-network (hash in `UPSTREAM.json`, synced by `scripts/sync-p2p-core.py`). Read by `crates/nexus-p2p-core/tests/gateway_admin.rs`. Renaming it would break the upstream sync. | Thread "Sync repos and fix CI with local runs", 2026-12-20 (first E2E tier 2 run on GitHub) |

**To add an entry:** only for a public certificate that a test needs. Add the exact path to the set, with a
comment, and add a row here. A security reviewer approves. Never add a directory or a glob.

## 2. Reviewed SQL builders (T2-F20-01)

T2-F20-01 fails on a `format!` (Rust) or template literal (TypeScript) that builds SELECT/INSERT/UPDATE/DELETE
with an interpolated part. A match is accepted only when one of the three lines above it holds a comment with
both `SECURITY:` and `CWE-89` that says why the interpolated part is not data. Allowed reasons:

- a constant table or column name, or a `&'static str` clause written in the same file (callers cannot pass
  runtime strings);
- an identifier escaped by the module's quoting function (`quote_ident`, `ident`);
- an integer (row limits, placeholder numbers);
- the caller's own read-only query, where running that query is the feature (`nexus-federation`), inside a
  read-only transaction or sandbox;
- a test fixture or a deliberately hostile query that the test asserts is refused.

Values (user text, ids, paths, times) must stay bound parameters. A marker never excuses an interpolated value.
The 27 markers added on 2026-12-20 cover `nexus-federation`, `nexus-embodb`, `nexus-store` (test),
`nexus-runtime` (`cognitive_workspace.rs`), `nexus-proxy` (`mcp_nx/resource_sync.rs`), `nexus-sitelearn`
(`ledger.rs`) and `nexus-catdb` (`lessons.rs`). Private helpers that took a clause as `&str` now take
`&'static str`, so the compiler rejects a runtime string.

## 3. Language scope of T2-F20-02

The weak-crypto/eval patterns are Python/JavaScript APIs (`hashlib.md5`, `hashlib.sha1`, `createHash('md5'|'sha1')`,
`pickle.loads`, the `eval(` builtin). They apply to `.py` and `.ts` files. A method call such as PyTorch
`module.eval()` and a `def eval` definition are not the builtin and are not flagged. In `.rs` files those words
were only Rust methods named `eval` or string literals in our own scanners and fixtures (false positives, 2026-12-20).
Rust files are checked instead for the weak-hash crate APIs `md5::compute`, `Md5::new`, `Sha1::new` and `sha1::Sha1`
outside string literals.

## Risks of misconfiguring

- A tracked-file exception for a directory or glob would let secrets through. Use exact paths only.
- A `SECURITY: ... CWE-89` marker on a line that interpolates a value hides a real injection. Reviewers must
  read the interpolated parts, not the comment.
- Narrowing the language scope must not drop a real API: if Rust code adds another weak hash crate, extend
  `rust_weak`.
