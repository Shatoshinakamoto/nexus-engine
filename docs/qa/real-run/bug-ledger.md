# Real-run bug ledger

*Created 2026-11-28 by workstream W8. One entry per defect found by a real run. Status values: fixed, open,
accepted risk (with the reason and the owner's date). Severity: blocker, high, medium, low. A friction caused by a
safeguard uses the area `safeguard-friction`.*

Columns: id, area, found by, run folder, severity, status, fixing PR, regression test.

| Id | Area | Found by | Run folder | Severity | Status | Fixing PR | Regression test |
|---|---|---|---|---|---|---|---|
| RRB-001 | build | first `cargo test --workspace` on main | `HistoryTest/runs/2026-11-28_120830Z_workspace_fa52c63` | blocker | fixed | #246 | workspace suite |
| RRB-002 | isolation | seccomp filter review and run | same | high | fixed | #246 | `isolation.rs`, `sandboxed_converter.rs` tests |
| RRB-003 | isolation | review | same | medium | fixed | #246 | no x32 check, filter allocated after fork |
| RRB-004 | supervisor | `UNX-RUN-02` run | `2026-11-28_121624Z_workspace_8a63875` | high | fixed | #246 | supervisor respawn tests |
| RRB-005 | hub lookup | route test (missing `#[tokio::test]`, transport ignored) | `2026-11-28_121340Z_hub-lookup_fa52c63` | medium | fixed | #246 | hub lookup route test |
| RRB-006 | docs tooling | fresh `coverage-audit` run | `2026-11-28_121844Z_docs-tests_8a63875` | low | fixed | #246 | `tests/test_coverage_audit.py` |
| RRB-007 | docs | W8 review | none (static) | medium | fixed | this branch | `master-roadmap-check`, `coverage-audit --check` |

RRB-007: `ROADMAP_STATUS.md` and page 09 quoted route counts and "verified" claims that contradicted the executed
runs (see the reconciliation list in the changelog entry of this change).

Entries from W1 to W7 are added below as they report.
