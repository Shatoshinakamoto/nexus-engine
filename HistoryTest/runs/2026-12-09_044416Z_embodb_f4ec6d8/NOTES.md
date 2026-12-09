# Notes for 2026-12-09_044416Z_embodb_f4ec6d8

## 2026-12-09 04:45 UTC

Real failure: ledger add_dep accepted a parent depending on its own child (children inherit parent deps -> deadlock). Fixed in the next commit with a subtree-aware cycle check; re-run follows.
