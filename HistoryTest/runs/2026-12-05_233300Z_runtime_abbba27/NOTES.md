# Notes for 2026-12-05_233300Z_runtime_abbba27

## 2026-12-05 23:52 UTC

The one failure (network_training::tests::a_poisoning_minority_cannot_drag_the_round) is unrelated to LFM2: it was flaky since the NT-10 Sybil cap. With ten new signers the round admits only min_updates (3) of them, picked by update id among equal arrival times, so a random 3 of 10 (fresh keys each run) sometimes held 2 crafted updates. Run alone it failed 2 of 3 times before any change. Fixed in the test (all ten signers marked established for the round); the fixed test passed 20 of 20 times in run 2026-12-05_235200Z_runtime-nettrain-flaky_abbba27.
