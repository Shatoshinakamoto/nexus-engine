# Notes for 2026-12-01_192308Z_runtime-ogec_5d8f232

## 2026-12-01 19:24 UTC

19 of 19 checks. OGEC6-030: after the client closed a long stream, the next request's first chunk came after 1.3 s, against 2.7 s before the stream-closed watcher (run 2026-12-01_104409Z_runtime-ogec_aa4ae27): the engine now stops before its next decoder step instead of at the next chunk.
