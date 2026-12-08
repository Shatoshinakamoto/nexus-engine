# Fourth mode Domain XI deep grid (CAP-11861..CAP-12860)

## 1. Overview
Domain XI's deep rows are "engine #n x quality column" cells: five topics x eight copies x 25 columns of the shared
deep-grid harness (`fourth_mode_deep_grid.rs`). Each topic has a real primitive behind the generic framed-record engine
(`fourth_mode_deep_record::RecordEngine`), in `crates/nexus-runtime/src/fourth_mode_xi_deep.rs`. Everything is opt-in:
nothing in the default runtime path calls it. 960 of the 1,000 ids are ticked; the 40 GPU co-execution cells (column 16)
stay open (PC pass).

## 2. How it works
A record `{"op", "in"}` is framed (`0x1E NXWR`) into the byte stream the harness drives; the engine runs the topic op and
emits one JSON line per record. Every output is re-checked by `verify_op`, which re-runs the op (equality) and then
checks an independent reference.

| Topic (ids from) | Primitive | Independent check |
|---|---|---|
| XI-0 Cognitive Git (11861) | `CognitiveGitRepo` fork / diff / `merge_reporting_conflicts` / revert | merged state = w*A + (1-w)*B; L2 distance; conflict list; A wins bindings; revert makes a NEW child, target never edited |
| XI-1 Latent Thought Packet bus (12061) | `LatentThoughtPacket` NXLP wire codec, relays | bytes equal an independent encoder (SHA-256); truncation, NaN, bad magic, zero width refused; no drift over N hops |
| XI-2 Speculative self-drafter (12261) | `verify_speculative_self_draft`, whole decode loop | accepted prefix + correction token; decoded output == target (lossless) for any error rate |
| XI-3 Dreaming + idle suspension (12461) | `dreaming::counterfactuals/ternary_step/pack_trits`, `idle_suspend::IdlePeriod` | f64 gradient signs, 1.6-bit pack size, line-searched step never raises loss; idle state machine against a reference |
| XI-4 ContextPacker + budgeter (12661) | `nexus_packer::ContextPacker::pack_prompt`, `task_complexity/budget_for` | six sections in order; prefix hash recomputed from sections 1-3 and unmoved by the budget; budget formula; word count |

Id formula: `1861 + (11-1)*1000 + topic*200 + (copy-1)*25 + column`. Tests are generated, one per cell, in
`crates/nexus-runtime/tests/fourth_mode_xi_deep.rs` (first `///` line lists the 24 ids).

## 3. How it is secure
Record inputs are untrusted JSON: lists, text and vectors are capped before use (CWE-400), floats must be finite and
bounded (CWE-20), only the topic's allow-listed ops run (CWE-94), saved state is length/magic checked (CWE-502). The
dreaming ops never call `dream_cycle` (no sandbox child, no QoS lane, nothing written). The harness columns exercise
tamper, cross-tenant, secret-leak, quarantine and tombstone refusals (NIST SI-7, SC-28, AU-10).

## 4. How to use it
`cargo test -p nexus-runtime --test fourth_mode_xi_deep`. Evidence: `python3 scripts/history_test.py run --area
fourth-mode-caps -- cargo test -p nexus-runtime --test fourth_mode_xi_deep`, then `scripts/fourth_mode_cap_evidence.py --run <run>`.

## 5. Dependencies
New workspace dependency `nexus-packer` on `nexus-runtime` (no third-party crates added). CVE status: no new external
code; a live scan is part of the periodic security pass (`cargo audit`).

## 6. Limitations
The "100x text speed" and "1B/600B" ratios, real mmap weight release at idle, and GPU co-execution are not claimed
(they need real models or the owner's GPU: PC checks FM-PC-XI-*). Cell fixtures are unit-scale.

## 7. Troubleshooting
A cell fails with `verify: ...` -> the named invariant broke; run `xi_deep_all_fixtures_verify` for the topic/copy/record.
Floats in output lines are canonicalised to 12 digits, so verifiers compare with tolerance >= 1e-10.

## 8. Test evidence
[`2026-12-08_091417Z_fourth-mode-caps_38e209d`](../../HistoryTest/runs/2026-12-08_091417Z_fourth-mode-caps_38e209d/RUN.md):
42 tests pass (40 cells + refusals + fixtures), 960 ids.
