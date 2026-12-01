# Notes for 2026-12-01_103228Z_claude-ui-mpi-click_417301d

## 2026-12-01 10:33 UTC

Text the model made before it read the added message can appear at the start of the second reply turn: the runtime's output safety gate holds back up to about 256 bytes (media_stream_gate.rs), so the turn split in the window is at the click, not at the exact token.

## 2026-12-01 10:33 UTC

Counts: 12 of 12 checks passed (see logs and results/checks.json): Home on the real app core, Chat opens, Add to answer while streaming, Adds live badge, reply text before the click, added message as its own turn, reply finishes, app core reports the injection applied, one stream (native, no restart), text after the injection, model answered BANANA after the added message, no console or page errors.
