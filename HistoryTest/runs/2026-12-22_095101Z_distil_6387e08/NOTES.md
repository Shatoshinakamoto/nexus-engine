# Notes for 2026-12-22_095101Z_distil_6387e08

## 2026-12-22 10:13 UTC

Outcome in plain words: all 8 checks of the gate held (off touches nothing; suggest names the better scored model; local trains and signs; no second lesson from the same scores; the plan follows from the scores; a report without a gain cannot be signed as kept; a second ledger accepts both records and refuses a changed one). The step chose Qwen2.5-1.5B-Instruct as teacher of Qwen2.5-0.5B-Instruct for maths (29 wins, 8 losses on 100 shared GSM8K questions), trained 60 lessons in 20.0 minutes and DROPPED the adapter with the reason answers_got_worse: the held-out loss fell from 0.8418 to 0.7159 (15 %), but the student answered 11 of 20 held-out questions right after training and 12 before. No adapter file was written. Peak memory of the step was about 10 GB. The 'uncommitted changes' in the header are one documentation page (docs/commands/distil-auto.md) edited while the run was going; code, script and built programs were those of the named commit. The signed benchmark results, the two ledger records and the step's output are in run 2026-12-22 'Evidence files of the real distillation run' (see NOTES of that run for the id).

## 2026-12-22 10:13 UTC

The evidence files named in the first note are in run 2026-12-22_101330Z_distil_6387e08.
