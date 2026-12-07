# Mesh egress check (one secret check for every outbound peer text path)

## Overview
Before 2026-12-07 every path that sends text to other peers had its own copy of the secret markers, and some fields
were never checked. `crates/nexus-runtime/src/mesh_egress.rs` is now the single wire-side check (p2p porting plan,
Phase C item 2).

## How it works
`EgressPath::ALL` lists every outbound text path. Each path has one action:

| Path | Where | Action on a likely secret |
|---|---|---|
| `mesh_delta` | `NxDatasetLedger::compute_crdt_delta_for_peer` (rows a mesh peer pulls) | scrub (redact, send the rest) |
| `ledger_export` | `dataset_ledger_export::row_has_likely_secret` | refuse the row |
| `public_diagnostics` | `diagnostics_public` publish tick (DIAG-6) | share nothing (`self_check_failed`) |

Not text, so not covered: swarm stage traffic (residual activations), slice pieces (weights), `.nxu`/`.nxn` blobs
(signed tensors whose manifests carry hashes, tensor names and keys only).

`find_secret_marker` uses one marker list (`sk-`, `ghp_`, `github_pat_`, `hf_`, `AIza`, Slack `xox?-`, `Bearer `,
`Basic `, `API_KEY=`, `SECRET=`, PEM `-----BEGIN `) and the same word-boundary rule as `scrub_secrets_for_mesh`, so
"task-list" is not taken for a key.

## How it is secure
- CWE-798, CWE-200, CWE-532: keys and PEM blocks never cross the wire; refuse paths fail closed (NIST SC-7, SI-15).
- The mesh delta scrubs every text field (solution, DPO negative, tags) at send time, not only at write time, so rows
  merged from elsewhere are covered. The stored row is not changed.
- Refusals carry the path and marker kind only, never the matched text (CWE-209).
- Linear scans, lossy UTF-8 read of bytes, no parsing (CWE-400).

## How to use it
A new outbound text path adds an `EgressPath` variant (the unit test walks `ALL`) and calls
`guard_text(path, text)` or `guard_bytes(path, bytes)` right before the send.

## Dependencies
None new (std and this crate).

## Limitations & known risks
- Marker-based: a secret with no known prefix (a bare password) is not detected. Entropy scanning is the
  `SecretRedactor` path's job for tool outputs.
- Ledger exports used a plain substring scan before; with the boundary rule, rows containing words like
  "task-list" are no longer refused (they were false refusals).

## Troubleshooting
- Public diagnostics status shows `self_check_failed`: the report held a marker; nothing was shared. Report it as a bug.

## Test evidence
`HistoryTest/runs/2026-12-07_222806Z_mesh-egress_47c3648`.
