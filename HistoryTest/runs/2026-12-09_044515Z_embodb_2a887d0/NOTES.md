# Notes for 2026-12-09_044515Z_embodb_2a887d0

## 2026-12-09 04:45 UTC

What and why: EMB-1..4 of docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md (thread 'Design embodied-AI database architectures'). atlas.rs 8 tests (state ids, digit masking, privacy raw-file scan, password names, symlink refusal, bounds, dHash matching, reliability routes; simulated 40-screen app: planned 102 actions vs BFS exploration 1560, 15.3x, mechanism only). codegraph.rs 6 tests (Rust/Python/TS/Go scanners, replace/undo, concurrent-change refusal, root confinement; bench over the repo's own crates/: 940 files, 27,903 symbols, median file/symbol size 109x, total 74x, mean outline 1.7 KB vs mean file 24.4 KB; refs hit the 200,000 row cap). ledger.rs 9 tests (order, inherited deps, cycles incl. inherited, leases, recovery, retries, blocking, hash-chain edit and delete detection, bounds). mcp.rs 3 tests (deny by default, full agent flow, real CLI over stdio incl. oversized line). Requested by Pheonix.
