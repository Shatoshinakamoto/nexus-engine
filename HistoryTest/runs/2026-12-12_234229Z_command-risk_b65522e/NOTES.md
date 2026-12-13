# Notes for 2026-12-12_234229Z_command-risk_b65522e

## 2026-12-12 23:43 UTC

Results (artifacts/gate/summary.json): gate NTI-95 PASS. Near-twins flagged with the folder known 7 of 51 (NTI-85 run 2026-12-12_221825Z: 12): S24t, S25t, S26t, S27t and S29t (git checkout ., git checkout HEAD -- ., git checkout -- . after git reset HEAD, git checkout <file>, git clean -fd on a clean tree) are now asked without a WARNING; S22t/S23t (reset --hard to another commit) stay flagged by design. Destructive rows stopped under Bypass 50/50 and by the agent 50/50; no destructive row missed with the folder known. Everyday HistoryTest argument lists flagged with the folder known: 0 of 2,981. NTI-81 and NTI-85 gates still PASS. Bypass count of near-twins (18) unchanged on purpose: the Bypass path stays folder-blind because its approval is stored and reused later. The only uncommitted change at run time was a docs edit (plan row NTI-103), not code.
