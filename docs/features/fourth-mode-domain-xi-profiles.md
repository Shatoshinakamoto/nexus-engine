# Fourth mode Domain XI profile rows (CAP-1554..1617)

Added 2026-12-07. Tests: the `grid_xi_*` tests in `crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`.
Code under test: `CognitiveGitRepo` (`fourth_mode.rs`), `LatentPacket` (`latent_bus.rs`),
`verify_speculative_self_draft` (`fourth_mode_domains.rs`), and the shared quality helpers in
`fourth_mode_grid.rs`.

## 1. Overview
The encyclopedia lists each Domain XI topic crossed with an operational quality ("profile" rows). This page
says which rows are verified and what a tick means. It uses the same six-quality harness as the Domain I-II and
III-V pages ([fourth-mode-swarm-sweeps.md](fourth-mode-swarm-sweeps.md),
[fourth-mode-backbones-growth-assimilation.md](fourth-mode-backbones-growth-assimilation.md)).

## 2. How it works
Row id = quality base + topic index. Quality bases: wire 1554, gate 1562, provenance 1570, SLA 1578,
savepoint 1586, telemetry 1594, tenant 1602, canary 1610, power 1618, divergence 1626. Topic index: 0
`cognitive_fork`, 1 `cognitive_revert`, 2 merge/diff, 3 latent thought packet bus, 4 proprioception vector,
5 speculative self-drafting, 6 dreaming, 7 idle suspension.

A topic's six rows are ticked only when all six pass on that topic's real state:
1. **wire**: the state round-trips through an `NXF1` frame; wrong kind, truncation and a flipped bit are refused;
2. **gate**: a topic invariant passes (HEAD and parents exist and states are finite; packets decode and
   validate; draft tokens are in range), and a corrupted state is never executed;
3. **provenance**: an Ed25519 binding verifies, and fails for a changed state or a wrong key;
4. **SLA**: byte, step and deadline limits are enforced;
5. **savepoint**: rollback returns the exact earlier state, and recovery ignores a torn temp file;
6. **canary**: a regressed state is rejected and the good one kept.

Ticked: topics 0, 1, 2, 3 and 5 (30 rows), plus the divergence column for topics 0-3 (CAP-1626..1629, 2026-12-08, shared
[`divergence-scoring.md`](divergence-scoring.md) module) and the power column for topics 0-3 and 5 (CAP-1618..1621,
1623, shared [`power-budget.md`](power-budget.md) module) and the tenant column for topics 0-3 and 5 (CAP-1602..1605, 1607,
shared [`tenant-isolation.md`](tenant-isolation.md) module) and the telemetry column for topics 0-3 and 5 (CAP-1594..1597,
1599, shared [`telemetry-stream.md`](telemetry-stream.md) module). Topic 4 (proprioception vector, all ten rows CAP-1558..1630 step 8, shared
[`proprioception-vector.md`](proprioception-vector.md)) ticked 2026-12-08. Topic 6 (sleep-cycle dreaming, nine rows CAP-1560..1624 step 8; no divergence row exists for it, shared
[`sleep-cycle-dreaming.md`](sleep-cycle-dreaming.md)) ticked 2026-12-08. Topic 7 (idle suspension) ticked 2026-12-08 on its controller state `IdlePeriod`
(`idle_suspend.rs`: the exact `due()` rule and bookkeeping `maybe_suspend` uses; nine rows CAP-1561..1625 step 8).
Every Domain XI profile row (CAP-1554..1630) is now ticked.

## 3. How it is secure
The rows reuse vetted controls: SHA-256 frame checks (CWE-345), fail-closed invariant gates (NIST SI-10),
Ed25519 provenance via `ring` (NIST SC-13, CWE-347), bounded state and steps (CWE-400), atomic savepoint files
(temp + fsync + rename, CWE-367), canary-guarded replacement (NIST SI-7).

## 4. How to use it
`cargo test -p nexus-runtime --test fourth_mode_cap_contracts grid_xi`.

## 5. Dependencies
None new.

## 6. Limitations & known risks
A tick is contract level only: it says nothing about 600B scale or wall-clock targets in the topic titles
(for example "< 1 ms fork").

## 7. Troubleshooting
A failing `grid_xi_*` test names the quality in its assertion message.

## 8. Test evidence
[`HistoryTest/runs/2026-12-07_232830Z_fourth-mode-caps_33b1fcf`](../../HistoryTest/runs/2026-12-07_232830Z_fourth-mode-caps_33b1fcf/RUN.md) (343 tests, all 740 ids in one run; the 30 ids on this page pass there). All runs: [fourth-mode-verification.md](fourth-mode-verification.md).
