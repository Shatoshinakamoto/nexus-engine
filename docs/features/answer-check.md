# Answer check: one route for the answer-checking features of fourth mode (Domains IX, X, XI)

Added 2026-12-26 by the thread "Connect fourth-mode answer-checking features".

## Overview
Before this, the answer-checking calculations of fourth-mode Domains IX, X and XI ran only inside tests. `POST /v1/nexus/answer/check`
lets a person, a script or the desktop app run them on a finished answer. The caller names the checks to run; nothing runs by default
and the route never rewrites an answer, so it changes no answer by default.

## How it works
Code: [`crates/nexus-runtime/src/answer_check.rs`](../../crates/nexus-runtime/src/answer_check.rs), route in `server.rs`.
Test through the running server: [`tests/answer_check_route.rs`](../../crates/nexus-runtime/tests/answer_check_route.rs)
(`cargo test -p nexus-runtime --test answer_check_route`).

Request: `{"answer": "...", "checks": {"<name>": {inputs}}}`. Response: `{"ok": bool, "results": {"<name>": {"ok": bool, ...}}}`.
`ok` is true only when every named check is ok.

| Check | Rows | Inputs besides `answer` | Fails when |
|---|---|---|---|
| `diagrams` | CAP-355 | none | a Mermaid, Graphviz or Vega-Lite fence is invalid (a repairable one is repaired in `checked_text`) |
| `citations` | CAP-348 | `artifacts` {id: text} | a `"quote" [art_x]` is not a byte-exact substring of art_x |
| `copy_spans` | CAP-327 | `artifacts` | a `<COPY_SPAN>` pointer does not resolve |
| `quote_limit` | CAP-379 | `references` {name: text}, `max_words` (25) | a verbatim run over max_words without `[source: name]` |
| `numeric_consistency` | CAP-386 | `earlier_turns` [text], `rel_tol` (0.01) | the answer states a number that differs from an earlier one |
| `contradictions` | CAP-364 | `claims` [{subject, attribute, value, citation}] | same subject and attribute with different values |
| `requirements` | CAP-373 | `requirements`, `done` {req: art_id}, `blocked`, `deferred` | the answer says "all done" while one is open |
| `chain_confidence` | CAP-375 | `p_hops`, `tau` (0.5) | the product of hop probabilities falls below tau |
| `circular` | CAP-389 | `edges` [[a, b]] | a justification cycle exists |
| `calibration` | CAP-380 | `rows` [[p, outcome]], `max_ece` (0.1) | the expected calibration error is above max_ece |
| `uncertainty` | CAP-361 | `members` [[p...]], `max_epistemic` (0.5) | the members disagree more than allowed |
| `request_load` | CAP-416 | `request`, `tau_bits` (1.5) | the request holds too many separate asks |
| `dependencies` | CAP-387 | `lock` [names], `proposed` [names] | a proposed package is not in the lock file (no registry lookup) |
| `duplicates` | CAP-366 | `chunks`, `min_jaccard` (0.8) | near-duplicate chunks exist |
| `stale_citations` | CAP-367 | `supersessions` [[newer, older]] | the answer cites a superseded `art_` id |
| `assumptions` | CAP-394 | `items` [{id, text, step, verified_by?}] | an assumption has no `art_` evidence |
| `policy` | CAP-400 | `rules` [{action, effect}], `action`, `proposal` | the sealed host policy denies (it overrides the model's allow) |
| `dangling_edges` | CAP-398 | `nodes`, `edges` | an edge points at a missing node |
| `root_cause` | CAP-371 | `steps` [{id, depends_on, verified}], `failed` | no unverified ancestor is found |
| `patch` | CAP-329 | `old` (the answer is the unified diff) | the diff does not apply cleanly |
| `constant_time` | CAP-347 | `code` (default: the answer) | a secret is compared in non-constant time |
| `shapes` | CAP-351 | `program` (default: the answer) | a matrix shape rule is broken |
| `secrets` | CAP-354 | none | a key, token, password or private key is in the answer (the shared `nexus-redact` scanner; redacted copy returned) |
| `declassification` | CAP-390 | `sources`, `target`, `clearance`, `grants` | a summary carries a source above the target's clearance without a grant |
| `stability` | CAP-393 | `code` (default: the answer) | the constant-time verdict flips under harmless rewrites |
| `out_of_distribution` | CAP-397 | `references`, `x`, `k`, `quantile`, `confidence` | the input is far from the reference set; confidence is capped |
| `retry_loop` | CAP-392 | `failures` [fingerprints], `max_attempts` | the retry circuit breaker trips |
| `log_seal` | CAP-388 | `seal` (none: returns one) | a sealed entry of the log (answer, newest first) was changed or removed |
| `rule_ablation` | CAP-369 | `canaries` [{task, active, masked}], `tolerance` | not "gains with no loss" |
| `paths` | CAP-350 | `known` [paths] | the answer names a path that is not in `known` |
| `hidden_characters` | Domain X | none | the answer holds invisible or bidirectional control characters |
| `deep_op` | IX-X deep rows | `op`, `input` (a deep-grid record) | the independent verifier rejects the op's output |

`deep_op` runs one record of the IX-X deep-expansion engines (ops: mux, deriv, sat, regex, copy, contrast, split, ledger, cycles,
bisect, sanitize, slop, ports, rat_units, hoare, copy_ast, type_trap, gate, unlearn) on the real primitive and then on its verifier.
The eight copies of a deep topic differ only in the seed and settings inside the record. Under the owner rule of 2026-12-26 a route
that only runs a grid cell does **not** make a row or a copy count as connected: a copy counts when a person can choose its setting
on the real path and a test checks the result against something independent. `deep_op` is a developer tool for that, not a connection.

### Domain IX and X rows not connected here, and why
Decode-time rows act inside the model's forward pass or sampler, not on a finished answer: 321/322 (typed heads and mid-pass
traps; the typed-output ports route `/v1/nexus/ports/evaluate` exists), 330 (compiler loop while generating), 335/336 (ponder and
early exit), 338 (output budget governor), 340 to 343 (contrastive, Mirostat, DRY, fill-in-the-middle), 352 (grammar mask), 359 (latent
search), 360 (prefix commit while streaming). Transformations, not checks: 328 (copy with rename), 337 (stream multiplexer), 349
(tradeoff table), 362 (abstain action). Need a file or model the route has not got: 370 (workspace manifest twin), 384 (bisect needs a
model scorer), 391 (provenance zoom needs the source files). Already reached through other routes: 323, 331 to 334, 344, 345, 348 (proof
oracle), 356 (debugger), 358, 363, 365, 368, 378, 380, 381, 383, 395, 396. Still open for a later batch: 324/325 (exact math and unit
algebra, only reachable through `deep_op`), 346 (packet layout), 353 (counterfactual), 357 (trap pipeline), 374, 377, 382, 385, 399, 372.

Rows without a sensible use here: Domain XI rows about schedulers, KV prefixes, latent packets, RAM ceilings and idle suspension
(401 to 415, 418 to 439 except 416) are not answer checks; they need a runtime caller, not this route.

## How it is secure
- CWE-306: a POST not on the open-writes list, so with a management token it needs the token; the local gate refuses foreign Host and Origin.
- CWE-20: unknown check names are refused before anything runs.
- CWE-400: answer up to 256 KiB, up to 16 checks, up to 64 map entries and 10,000 list entries; the checks cap their own work.
- No file, network or model access; pure functions of the request. Errors are sanitised `InvalidInput`.
Standards: NIST SI-10, OWASP ASVS V5.1, OWASP API4.

## How to use it
Start the runtime (it listens on loopback), then send the management token and the checks you want:
`curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H "Content-Type: application/json" -d '{"answer": "...", "checks": {"secrets": {}, "circular": {"edges": [["a", "b"]]}}}' http://127.0.0.1:<port>/v1/nexus/answer/check`.
Each check name and its inputs are in the table above; the test file shows a passing and a failing call for every one.

## Dependencies
None new (serde_json, axum already in the crate). No third-party CVE check needed for this change.

## Limitations and known risks
Route reach is not model quality: the checks judge the text and inputs the caller sends. The desktop has no page for it yet.

## Troubleshooting
401: send `Authorization: Bearer <management token>`. 400 `unknown check`: use a name from the table.
