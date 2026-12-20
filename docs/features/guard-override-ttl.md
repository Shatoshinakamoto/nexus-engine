# TTL-expiring safeguard overrides and the override inspector

Roadmap rows **D05 "TTL Expiring Guard Overrides"** and **D10 (override inspector)**.
Audit item #21 (both were `MISSING` in the 2026-12-19 roadmap audit).

Module: `crates/nexus-runtime/src/guard_override_ttl.rs`.

## 1. Overview

A Fourth-Mode safeguard (`fourth_mode_safeguards::SafeguardPolicyRegistry`) can be switched
**off** by an operator when it is `configurable` (the locked core — currently the child-safety
block — can never be switched off). Before this change a switch-off was permanent: the guard
stayed relaxed until someone remembered to switch it back on. A forgotten relaxation is a
standing hole in the running policy — exactly the weakness **CWE-613 (Insufficient Expiration)**
describes.

This module adds **time-bounded overrides**. An operator relaxes a switchable guard for a stated
window only; when the window ends the guard is **re-imposed (ON)** automatically. The default on
expiry is always "guard on" — the change is **fail-closed**. A companion inspector lists every
live override and how long it has left, so an operator can see at a glance which guards are
currently relaxed and when each snaps back.

## 2. How it works

```mermaid
flowchart TD
    A[operator: grant_override id, ttl] -->|bounds checked| B{configurable &amp; known?}
    B -- no --> R[reject: guard stays ON]
    B -- yes --> C[registry.toggle_safeguard id, OFF]
    C --> D[ledger records expires_at = now + min ttl, policy, ceiling]
    D --> E[guard relaxed, override live]
    E --> F[reconcile now, on a timer]
    F -->|now &lt; expires_at| E
    F -->|now &gt;= expires_at| G[registry.toggle_safeguard id, ON + drop override]
    G --> H[guard re-imposed — fail-closed]
    E -.-> I[active_overrides now: inspector view D10]
```

- **Time is always supplied by the caller** as `now_unix` (seconds since the Unix epoch). The
  module never reads the clock itself, so every decision is deterministic and unit-testable and
  there is no hidden time-of-check/time-of-use gap — the caller owns the single clock read.
- **The ledger never decides on/off state.** It only records that a guard was relaxed until a
  deadline and drives the real registry (through its audited `toggle_safeguard` path) to toggle
  the guard OFF on grant and back ON at expiry. The authoritative state is always the registry's,
  so the registry's locked core, scope validation and hash-chained audit receipts all still apply.
- **`reconcile(registry, now)`** re-imposes every guard whose override has expired and removes
  those overrides. It should be called on a timer and before any safeguard evaluation. It returns
  a `ReconcileReport { reimposed, failed_reimpose }`; a non-empty `failed_reimpose` is a
  fail-closed alarm (a guard whose id vanished from the registry could not be toggled back on).
- **`revoke_override`** lets an operator re-impose a guard early (tightening is always allowed).
- **`active_overrides(now)` / `due_for_reimpose(now)`** are the D10 inspector views.

## 3. How it is secure

Threat model: the asset is the running safeguard policy; the attacker surface is an operator (or
an edited state file) that could relax a guard for too long, forever, or without it reverting.

| Control | Mechanism | Standard |
|---|---|---|
| Overrides expire; default is guard-ON | `reconcile` re-imposes at/after `expires_at`; fail-closed | CWE-613; NIST SI-10 |
| No unbounded lifetime | lifetime clamped to `min(ttl, policy_max, MAX_TTL_SECS_CEILING=7d)`; zero TTL rejected | CWE-613, CWE-20 |
| Locked core cannot be relaxed | grant routes through `toggle_safeguard`, which rejects non-`configurable` ids | NIST AC-3; CWE-284 |
| Bounded ledger | `MAX_ACTIVE_OVERRIDES=64`; a full ledger refuses a new id (never evicts a live one) | CWE-400 |
| Bounded, NUL-free operator note | `MAX_OVERRIDE_NOTE_LEN=256`, NUL rejected | CWE-400, CWE-20 |
| Untrusted state is clamped on load | `clamp_on_load` drops invariant-breaking entries and truncates to the cap | CWE-20, CWE-400, CWE-345 |
| Clock-skew safe | `remaining_secs` saturates; a backwards clock cannot extend a window or overflow | CWE-190 |
| Every transition audited | toggles go through the registry's hash-chained receipt log | NIST AU-2/AU-10 |

Standards: NIST SSDF PW.5/PW.7, SP 800-53 AC-3 / AU-2 / SI-10, OWASP ASVS L2 V8.3, CWE-613 /
CWE-284 / CWE-400 / CWE-20 / CWE-190. Formal compliance still requires assessment; these are the
controls applied, not a certification.

## 4. How to use it

```rust
use nexus_runtime::fourth_mode_safeguards::SafeguardPolicyRegistry;
use nexus_runtime::guard_override_ttl::GuardOverrideLedger;

let mut registry = SafeguardPolicyRegistry::new();
let mut ledger = GuardOverrideLedger::new();
let now = /* seconds since the Unix epoch from your one clock read */ 1_765_000_000u64;

// Relax a switchable guard for a 1-hour maintenance window; policy ceiling 1 day.
ledger.grant_override(&mut registry, "net_egress_block", now, 3_600, 86_400,
    Some("maintenance window WIN-123".into()))?;

// On a timer (and before each evaluation): re-impose anything that has expired.
let report = ledger.reconcile(&mut registry, now_later);
if !report.failed_reimpose.is_empty() { /* alarm: a guard could not be re-imposed */ }

// Inspector (D10): what is relaxed and for how much longer.
for v in ledger.active_overrides(now_later) {
    println!("{} expires in {}s", v.safeguard_id, v.remaining_secs);
}
# Ok::<(), nexus_runtime::error::RuntimeError>(())
```

Persisting the ledger: serialise it with the surrounding Fourth-Mode state, and on load call
`clamp_on_load()` immediately (it returns the count of dropped entries for an audit note), then
`reconcile(now)` so any already-expired guard is re-imposed before the policy is trusted.

## 5. Dependencies

- `serde` (workspace dependency) — serialises the ledger for persistence. No new third-party crate.
- The sibling `fourth_mode_safeguards::SafeguardPolicyRegistry` — the authoritative guard state.

CVE check: no new dependency was introduced, so no new third-party CVE surface. A live
`cargo audit` was not run as part of this change (it is not yet a CI gate — see audit item #22);
run `cargo audit` against the workspace lockfile to verify the existing dependency set.

## 6. Limitations & known risks

- The module does not run its own timer; a host must call `reconcile` periodically (and before
  evaluations). Until the first `reconcile` after expiry, an expired override reads as expired
  (`remaining_secs == 0`, excluded from `active_overrides`, listed by `due_for_reimpose`) but the
  guard is not physically re-imposed. Mitigation: call `reconcile` at the top of every evaluation.
- `now_unix` trust: a host that feeds a wrong clock could extend or shorten windows. The module is
  skew-safe (no panic, no extension past the deadline for a backwards clock) but cannot detect a
  monotonically wrong clock. Mitigation: derive `now_unix` from a single trusted source.
- Not yet wired into an HTTP route or CLI in this change; it is a library primitive. Follow-up
  (D10 surface): expose `active_overrides` on the Fourth-Mode control-plane route and Desktop UI.

## 7. Troubleshooting

- `override ttl_secs must be >= 1` — a zero/absent TTL was passed; state a real window.
- `Safeguard '…' is a locked runtime core invariant…` (from the registry) — the id is the locked
  core; it cannot be overridden by design.
- `override ledger is full (64 active)` — revoke a live override before granting a new id; the cap
  is intentional (CWE-400).
- A guard did not snap back ON — confirm `reconcile(now)` is being called on a timer with a correct
  `now_unix`, and check `ReconcileReport::failed_reimpose` for a vanished id.

## 8. Test evidence

`cargo test -p nexus-runtime --lib guard_override_ttl` — 12/12 pass (grant toggles OFF; expiry
re-imposes ON fail-closed; TTL clamped to policy and module ceiling; zero TTL rejected; locked
core rejected; unknown id rejected; re-grant replaces and re-dates; early revoke; inspector
remaining-time and due-list; backwards-clock safety; full-ledger refusal; `clamp_on_load` drops
malformed and truncates). `cargo fmt -- --check` clean; `cargo clippy -p nexus-runtime
--all-targets -- -D warnings` exit 0. nexus-engine has no `HistoryTest/` requirement.
