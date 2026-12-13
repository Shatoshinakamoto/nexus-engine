# Notes for 2026-12-09_204329Z_emb-part2-studies_dd4a5f1

## 2026-12-13 15:02 UTC

2026-12-13 correction (EMB-30b): the study generator's Rng::usize used the LCG's low bits (next % bound), whose lowest bit alternates, so even-bounded choices drew one parity class. EMB-30's 400/400 flaky at 150 ms (only slow edges drawn), EMB-31's 27.7 % random-walk coverage (the walk alternated its exits), EMB-27's 5.0x and EMB-21's 928 items depend on that flaw. Corrected numbers: run 2026-12-13_150119Z_emb-part2-studies_3cd8d16 (EMB-30 24/400 vs 181/400; EMB-31 100 % vs 93.4 %; EMB-27 4.9x; EMB-21 865). This run's output stays as recorded.
