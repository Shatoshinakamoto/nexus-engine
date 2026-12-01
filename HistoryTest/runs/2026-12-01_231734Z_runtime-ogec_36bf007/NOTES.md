# Notes for 2026-12-01_231734Z_runtime-ogec_36bf007

## 2026-12-01 23:24 UTC

Verdict fail (15 of 17). OGEC7-002: /v1/nexus/generators answered 200 without the token: it was listed in MANAGEMENT_PREFIXES (POST families) instead of MANAGEMENT_READ_EXACT; fixed. OGEC7-speech-second-faster: /v1/audio/speech has no seed, so the two runs spoke different lengths (9.45 s vs 10.19 s); the rerun uses the seeded stream route. The 2625 MB 'idle' reading before the image step was taken the moment the status flipped, before the drop finished; rerun waits 2 s. Measurements otherwise valid: idle 613 MB; speech load+run 9.5 s, loaded 1654 MB -> released 624 MB after 29 s; music first 82.5 s vs second 15.9 s, 2992 -> 626 MB after 21 s; SD-Turbo 64 px first 20.5 s vs 4.1 s, 5695 -> 652 MB; /health worst 3-21 ms; pressure-only release after 30.1 s.
