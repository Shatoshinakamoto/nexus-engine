# Multi-agent coordination on the task graph (fourth mode CAP-418, CAP-419, CAP-420)

## 1. Overview

`crates/nexus-store/src/coordination.rs` lets several agents (`#B` slices, CLI agents, tools) work on one SQLite
task graph without corrupting it:

- **CAP-418, optimistic concurrency:** each task node has a `node_version`. `cas_task_node(node, expected)` writes
  only when the stored version still equals `expected`; otherwise it returns `Conflict { current_version }` and the
  agent re-reads and retries. No update is lost.
- **CAP-419, deadlock-free lease broker:** hierarchical read/write leases on resources such as
  `worktree/src/lib.rs::parse`. A request gets all of its leases or none, and leases expire.
- **CAP-420, scientific-method gate:** a debugging task must go `HYPOTHESIS_FORMULATED -> MINIMAL_REPRO_TEST_RUN ->
  HYPOTHESIS_CONFIRMED` before `permit_mutation` (and `acquire_mutation_leases`) allows a source change.

## 2. How it works

```mermaid
stateDiagram-v2
  [*] --> HYPOTHESIS_FORMULATED: formulate_hypothesis
  HYPOTHESIS_FORMULATED --> MINIMAL_REPRO_TEST_RUN: record_repro_run
  MINIMAL_REPRO_TEST_RUN --> HYPOTHESIS_CONFIRMED: conclude(true)
  MINIMAL_REPRO_TEST_RUN --> HYPOTHESIS_REFUTED: conclude(false)
  HYPOTHESIS_REFUTED --> HYPOTHESIS_FORMULATED: new hypothesis (attempts + 1)
  HYPOTHESIS_CONFIRMED --> [*]: permit_mutation / acquire_mutation_leases
```

- Tables (created on first use): `task_node_versions`, `nx_leases`, `nx_debug_tasks`.
- CAS: one `BEGIN IMMEDIATE` transaction reads the version, compares, writes the node and the new version.
- Leases: one `BEGIN IMMEDIATE` transaction deletes expired leases, checks every requested resource against other
  holders' live leases (overlap = equal, or one is a `/` or `::` prefix of the other; two reads never conflict),
  then inserts all of them. Same-holder leases never conflict (re-entrant).
- Deadlock freedom: no agent ever holds some leases while waiting for others (the Coffman hold-and-wait condition is
  absent), so a cycle of waiting agents cannot form; a `Busy` answer means "retry later", never "wait while holding".
- Debug gate: every transition is a conditional `UPDATE ... WHERE state = <expected>`, so the order is enforced by the
  database even across processes.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Lost updates / races between agents | CAS and lease checks inside one IMMEDIATE transaction | CWE-362, CWE-367 |
| Deadlock between agents | all-or-nothing acquisition, TTL expiry | CWE-833 |
| SQL injection | parameterised statements only | CWE-89 |
| Path traversal in resource names | allow-list `[A-Za-z0-9._-]` segments, no empty, `.` or `..` segment, no `\`, optional `::symbol` | CWE-22, CWE-20 |
| Resource exhaustion | 64 resources per request, 10,000 live leases, TTL 1 ms..1 h, text 8 KiB | CWE-400, NIST SC-5 |
| Unreviewed edits | write leases for a fix require a confirmed hypothesis | NIST SA-11 (developer testing) |
| Sensitive test output in the DB | only the SHA-256 of the reproduction output is stored | CWE-532 |

Leases are advisory: they protect agents that use the broker, not a process that edits files directly.

## 4. How to use it

```rust
use nexus_store::coordination::*;
let store = nexus_store::NexusStore::open("state.db")?;
// CAS loop
loop {
    let (mut node, v) = store.get_task_node_versioned("plan")?.unwrap();
    node.summary = updated(&node.summary);
    if let CasOutcome::Committed(_) = store.cas_task_node(&node, v)? { break; }
}
// Leases
match store.acquire_leases("agent-1", &[("wt/src/lib.rs::parse", LeaseMode::Write)], 60_000, now_ms)? {
    LeaseOutcome::Granted(_) => { /* edit */ store.release_leases("agent-1")?; }
    LeaseOutcome::Busy { held_by, .. } => { /* retry later */ }
}
// Debug gate
store.formulate_hypothesis("bug-17", "drops last byte at page boundary", now_ms)?;
store.record_repro_run("bug-17", "cargo test page_boundary", 101, &output, now_ms)?;
store.conclude_hypothesis("bug-17", true, "fails at exactly 4096 bytes", now_ms)?;
store.acquire_mutation_leases("bug-17", "fixer", &["wt/src/header.rs"], 60_000, now_ms)?;
```

## 5. Dependencies

No new crates: `rusqlite` (bundled SQLite; `RETURNING` needs SQLite 3.35+), `sha2`, `hex`, all already used by
`nexus-store`.

## 6. Limitations and known risks

- No HTTP route yet; agents call the store API in-process (the proxy owns store routes).
- Leases are advisory and use the caller's clock (`now_ms`); agents on one store should share a clock source.
- `Busy` retries can starve a large request under heavy contention of small ones; add backoff in the caller.
- The gate trusts the caller's `confirmed` verdict; it proves the order of steps and binds the evidence digests.

## 7. Troubleshooting

| Error | Cause | Fix |
|---|---|---|
| `Conflict { current_version }` | another agent wrote first | re-read, re-apply, retry |
| `Busy { resource, held_by }` | overlapping lease held | retry after backoff, or wait for the TTL |
| `a hypothesis is already open` | experiment not run yet | `record_repro_run`, then `conclude_hypothesis` |
| `source mutation refused` | hypothesis not confirmed | finish the three steps |

## 8. Test evidence

`crates/nexus-store/tests/fourth_mode_coordination_caps.rs` (8 agents x 40 CAS increments with a negative control,
150 opposite-order lease rounds on two connections, the full debug gate); evidence run listed in
[`fourth-mode-verification.md`](./fourth-mode-verification.md).
