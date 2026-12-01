# Notes for 2026-12-01_232648Z_runtime-ogec_36bf007

## 2026-12-01 23:33 UTC

OGEC-7 live run, 17 of 17 pass (fixes from 231734Z applied). Idle server with speech, music and SD-Turbo installed: 613 MB, nothing loaded. First vs second request (s): speech 17.5 / 13.9, music 20.5 / 14.4, SD-Turbo 64 px 15.4 / 3.8. Loaded RSS 1768 / 3076 / 5761 MB; released after 27-29 s idle (NEXUS_GEN_IDLE_SECS=20, 10 s tick) back to 662-682 MB. /health worst 3-6 ms during every release. Pressure-only rule released after 32 s (never before 30 s idle). Invalid idle value falls back to 600. Status route 401 without token.
