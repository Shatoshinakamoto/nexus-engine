# Notes for 2026-12-13_071717Z_browser-agent_75f6a44

## 2026-12-13 07:17 UTC

Correction (same day): the recorded verdict 'pass' and exit code 0 are WRONG. The command piped cargo test into tail without pipefail, so the failing exit code was lost. The log shows the integration tests FAILED: 16 passed, 2 failed, 4 ignored. Failures: (1) budgets_stop_a_looping_or_broken_model expected stop step_budget but got failures, because NTI-132 now refuses a repeated no-op scroll (an intended behaviour change; the test was updated to alternate scroll down/up for the step budget and to assert the new failure stop for a pure loop); (2) nti132_cycles_missing_pages_and_password_state typed into a password field with the DenyAll approver, so the typing was refused before the field filled (test bug; it now uses the approving test approver). Treat this run as verdict fail; the re-run after the fixes is the evidence.
