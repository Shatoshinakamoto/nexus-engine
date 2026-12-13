# Notes for 2026-12-12_233424Z_explain-diff-study_23bbf94

## 2026-12-13 00:02 UTC

Summary (outline v1, in sample): checked 10/10 mutants caught (9 by the named test; Source::name was named only at file level); assumed 7/8 caught; unexplained 1/2 caught. So v1 over-warned: most unmarked symbols are covered indirectly. Led to the 'reached' mark (v2), checked out of sample in run 235623Z. The summary block in results counts only v1 marks. gitleaks clean.
