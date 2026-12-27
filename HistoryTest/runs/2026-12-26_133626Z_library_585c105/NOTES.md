# Notes for 2026-12-26_133626Z_library_585c105

## 2026-12-26 13:46 UTC

Failure: claude-rust-core parity test lists_and_limits. The five library entries in claude-ui/src/shared/endpoints.ts were placed after openKnowledgeSqlCheck while RUNTIME_ACTIONS lists them after catdbOp, so the endpoint name order differed. Fixed in the next commit (entries moved after catdbOp, fixtures regenerated); see the following library run.
