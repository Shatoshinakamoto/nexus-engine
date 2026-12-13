# Notes for 2026-12-12_234245Z_command-risk_b65522e

## 2026-12-12 23:43 UTC

Results: claude-rust-core all targets pass: lib 501 passed, 0 failed, 3 ignored; nti95_clean_tree 5 passed; other test targets 13+2+2+2+1 passed, ignored-only targets as before. Fuzz: 10,000 damaged index files, 3,257 accepted (damage only in stat fields or ids), 6,743 refused, no panic. The only uncommitted change at run time was a docs edit (plan row NTI-103), not code.
