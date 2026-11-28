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

Entries from W1 to W7 are added below as they report. Source: [`w3-merge.md`](w3-merge.md), runs of commit `ad975ec`.

| Id | Area | Found by | Severity | Status | Fixing PR | Note |
|---|---|---|---|---|---|---|
| RRB-008 | merge/quantize/training | W3 F1 | high | open | none | No real backend; `produce_*` scaffolds fabricate scores (CWE-345) |
| RRB-009 | safeguard-friction | W3 F2 (RR-W3-062/064) | medium | fixed | #251 | Training consent check ignored the D10 switch |
| RRB-010 | cli | W3 F3 (RR-W3-206) | medium | fixed | #251 | `composite-verify` exited 0 on a tampered container |
| RRB-011 | cli | W3 F4 (RR-W3-207) | low | fixed | #251 | `composite-verify` ignored `--store`; older copy passed |
| RRB-012 | research | W3 F5 | low | fixed | #251 | `scikit-learn` missing from requirements |
| RRB-013 | runtime | W3 F6 | medium | open | none | Runtime cannot load a v2.1 composite component for inference |
| RRB-014 | convert | W3 F7 | low | open | none | `compile` guesses architecture without `config.json` |
| RRB-015 | qa | W3 F9 | gap | open | none | No public LoRA pinned; no perplexity or task eval of merged models |

Source: W5 results page `docs/qa/real-run/w5-production.md` (PR #253; runs of commit `6e3f172`). W5 ids in brackets.

| Id | Area | Found by | Severity | Status | Fixing PR | Note |
|---|---|---|---|---|---|---|
| RRB-016 | safeguard | W5-F1 | high | fixed | #253 | `/v1/nexus/safeguards/profile` and `/evaluate` needed no management token. Desktop apps send no token, so W6 should confirm they can still toggle |
| RRB-017 | consent | W5-F2 | high | fixed | #253 | Voice fine-tune accepted any `consent-` string |
| RRB-018 | consent | W5-F3 | high | open | none | Revoking consent quarantines nothing; no code registers outputs (needs a producing backend) |
| RRB-019 | consent | W5-F4, F5 | low, medium | fixed | #253 | Impossible consent date accepted; job gate matched exact kind strings |
| RRB-020 | safeguard | W5-F6 | high | open | none | Child-safety and intimate-content rules block nothing: no route passes content to them |
| RRB-021 | safeguard | W5-F7 | high | fixed | #253 | Scope matcher compared text (`127.attacker.example` matched `127.0.0.1/8`) |
| RRB-022 | fourth-mode | W5-F8 | medium | open | none | `nxguard_` receipts unkeyed, detect accident not forgery; owner decision |
| RRB-023 | fourth-mode | W5-F9 | high | fixed | #253 | A tampered state file switched the non-disableable core off |
| RRB-024 | tool review | W5-F10 | medium | fixed | #253 | Review with telemetry on or unpinned installer was accepted |
| RRB-025 | tool review | W5-F11 | medium | open | none | Production jobs accepted for a tool with no recorded review |
| RRB-026 | production | W5-F12 | info | open | none | No speech, image, video, audio or text production backend exists |
| RRB-027 | metadata | W5-F13 | medium | open | none | Sanitiser matches exact keys; author, URL and a Windows user path survive |
| RRB-028 | docs honesty | W5-F14 | high | open | none | Shared capability receipts and the constant 100% checklist are not evidence; 15,000 of 16,860 entries are template-generated |
| RRB-029 | qa gate | W5-F15 | medium | open | none | `UNX-QA-10` gate trusts `passed_threshold` from the request |

Source: W6 results page `docs/qa/real-run/w6-desktop.md` (PR #254; runs of 2026-11-28 `132540Z`, base `4b6ffa4`). W6 ids in brackets.

| Id | Area | Found by | Severity | Status | Fixing PR | Note |
|---|---|---|---|---|---|---|
| RRB-030 | safeguard-friction | W6 F1 | medium | fixed | #254 | First-run wizard: model download with default Offline Mode on was a dead end; now explains where to switch it off. Offline Mode not bypassed |
| RRB-031 | safeguard-friction | W6 F2 | high | fixed | #254 | Chat over about 250 exchanges or 2 MiB failed on every send; UI now fits history inside the shell caps (caps unchanged) |
| RRB-032 | safeguard-friction | W6 F3 | medium | fixed | #254 | Expired approval dialog stayed on screen on Linux |
| RRB-033 | accessibility | W6 F4 | low | fixed | #254 | Help arrow keys onto Guides jumped focus into the article |
| RRB-034 | docs vs code | W6 open observation | medium | open | none | `SECURITY-LOG.md` (2026-11-26, DR-28) says shells refuse `models.pull`/`catalog.search` in Offline Mode; in `claude-rust` only the demo bridge does, the real pull is gated by the approval dialog and privacy switch. Owner decision: change the shell or the wording |
| RRB-035 | desktop | W6 open observation | low | open | none | Ollama is looked up on `127.0.0.1` only; an instance bound to `[::1]` is not found |
