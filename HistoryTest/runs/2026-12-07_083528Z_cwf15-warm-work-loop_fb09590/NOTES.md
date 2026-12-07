# Notes for 2026-12-07_083528Z_cwf15-warm-work-loop_fb09590

## 2026-12-07 08:40 UTC

Reading: trial 1 cold ran right after the server restart, so its first call includes loading the model (seconds_per_call is inflated). The fair pair is trial 2: cold 14.6 s/call vs warm 9.7 s/call (-34%), 1079 prompt tokens resumed over 3 worker calls; same rounds and calls. The earlier unrecorded measurement in this session (server already warm) gave 27.8 vs 16.4 s/call.
