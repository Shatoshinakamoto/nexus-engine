# This run is marked INVALID: 2026-12-07_224147Z_p2p-node_732daff

## 2026-12-07 22:46 UTC

Reason: Test design race, not a product failure: with --include-ignored the live Go-node test and the off-by-default test ran in one process; the live test switched the process-wide control flag on before the other test's 404 check. Live test moved to its own file (tests/p2p_node_live.rs) and re-run in the next run folder.

The files of the run are kept as they were recorded.
