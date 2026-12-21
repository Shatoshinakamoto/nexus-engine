# Notes for 2026-12-20_211900Z_nxdb48-selftrain-round_a9da6c2

## 2026-12-20 21:28 UTC

Verdict fail (harness bug, not a product result): the test hashed the base with file_sha256 on a safetensors FOLDER (IsADirectory) after training. Guards and provenance worked (kept 8, dropped_unverified 1); base fact score 0/8. Fixed in the test (hash model.safetensors inside a folder) and re-run as a new run.
