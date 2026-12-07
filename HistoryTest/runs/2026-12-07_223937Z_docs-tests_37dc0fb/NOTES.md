# Notes for 2026-12-07_223937Z_docs-tests_37dc0fb

## 2026-12-07 22:42 UTC

Failed on fake PEM test strings in mesh_egress.rs, nexus-p2p-core tests/join_file.rs and tests/join_issue.rs (the p2pg keys were already gone). Those literals are now split with concat!; see the next docs-tests run.
