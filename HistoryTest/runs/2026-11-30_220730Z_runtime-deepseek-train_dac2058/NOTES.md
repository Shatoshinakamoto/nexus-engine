# Notes for 2026-11-30_220730Z_runtime-deepseek-train_dac2058

## 2026-11-30 22:42 UTC

Analysis: 5 of 6 checks passed. Training (10 swept steps, 1761 s, peak heap 3096 MiB under the 4000 MiB budget, max relative weight change 2.4 %) lowered the held-out loss 2.79 -> 0.087; three held-out questions were answered with the exact fact, France still Paris, tampered update refused, the base model does not know the fact. The failed check: 'What creature represents NEXUS?' -> 'The blue otter represents NEXUS.' (right creature, but the strict check wants the name Pebble). Counted as partial, not pass. Next: the same run with 13 steps (the weight change stays well under the 5 % cap).

## 2026-11-30 22:42 UTC

Clarification: the recorded verdict stays fail (the test exited 1); 'partial' above only means 5 of the 6 checks passed.
