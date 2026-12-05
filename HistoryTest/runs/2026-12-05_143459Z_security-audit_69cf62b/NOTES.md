# Notes for 2026-12-05_143459Z_security-audit_69cf62b

## 2026-12-05 14:36 UTC

The one failure (serving_supervisor::unsafe_programs_and_disabled_supervisor_are_refused) is pre-existing: it fails the same way on unmodified main 69cf62b in this container, which runs as uid 0 (root), so a permission-based refusal in the test cannot happen. It is unrelated to AUD-NEX-01; the new rebinding assertions are in test_live_axum_http_sse_ndjson_endpoints_and_security_controls, which passed. Tracked as AUD-NEX-04.
