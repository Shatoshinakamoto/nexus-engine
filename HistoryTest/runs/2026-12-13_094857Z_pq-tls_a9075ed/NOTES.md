# Notes for 2026-12-13_094857Z_pq-tls_a9075ed

## 2026-12-13 09:48 UTC

Swarm peers were tested by the suite only; the negotiated group was not read off a real swarm connection. The first build attempt crashed rustc with STATUS_ACCESS_VIOLATION and the retry passed. Packaging needed a real python3 on PATH and a checkout without CRLF conversion.
