# Notes for 2026-12-12_133916Z_docconv_c439687

## 2026-12-12 13:39 UTC

Correction (2026-12-12): the --env flag only records a line in environment.md; it did not set the variable, so this run used the default NTI45_FUZZ_ITERS=25 (275 mutated files, 0 bad; see logs). The 400-per-fixture fuzz is the next run, started with the variable really set. Test results here (7/7) are valid.
