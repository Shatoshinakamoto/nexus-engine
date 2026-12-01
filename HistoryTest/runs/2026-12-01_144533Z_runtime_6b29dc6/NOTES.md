# Notes for 2026-12-01_144533Z_runtime_6b29dc6

## 2026-12-01 14:59 UTC

The one failure is mpi_inject_http::inject_route_refuses_pictures_it_cannot_use (session_not_found): the test's 64-token stream on the synthetic model can finish before its inject requests arrive when the whole suite loads the CPU. It is not touched by this branch; the same test passed 6 of 6 times when run alone on the next merge head (418efe9 + cube folding). Reported to the mid-prompt injection thread, which owns the test. The suite is re-run on the new merge head.
