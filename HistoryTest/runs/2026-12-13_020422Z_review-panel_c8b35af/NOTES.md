# Notes for 2026-12-13_020422Z_review-panel_c8b35af

## 2026-12-13 04:05 UTC

How to read this run (2026-12-13 04:10Z). The recorder's 'pass' means the script finished (exit 0) with all 960 answers and nothing missing; the STUDY GATE IS NOT MET on either size (see results in artifacts/run2/score.md: panel -2.5 and -10 points found vs one read; panel + second model -52.5 and +2.5). Correction to environment.md: other light jobs ran in the same container during this run (claude-rust bridge tests with cargo -j 2, claude-ui unit tests and a headless Chromium smoke, 03:24-03:28Z). Decoding is greedy (temperature 0, seed 0) and no call failed, so the answers do not depend on load; only the seconds per call do. Write-up: docs/research/nti80-review-panel-study.md.
