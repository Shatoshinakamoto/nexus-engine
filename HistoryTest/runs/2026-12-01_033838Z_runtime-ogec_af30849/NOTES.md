# Notes for 2026-12-01_033838Z_runtime-ogec_af30849

## 2026-12-01 03:40 UTC

Counts: 15 checks, 15 passed (logs/output.log). An earlier, unrecorded run of this script on commit af30849's parent working tree had 14 of 15 passing: OGEC3-014 then expected 401 without the management token, but generation routes are not management routes (UNX-API-06) and the whole-clip route answers the same way, so the expectation was wrong, not the route. The check was changed to compare the stream route with the whole-clip route. First chunk at 10.0 s includes loading MusicGen on the first request (about 6 s); joined stream vs whole-clip route 31.95 dB SNR; after a 20 s clip was abandoned at its first chunk the next request got its first chunk 9.0 s later (instead of waiting about 3 minutes) and the abandoned clip stored nothing.
