# Notes for 2026-12-01_101327Z_dp_04453c8

## 2026-12-01 10:19 UTC

Failure analysis: the DP test assumed the first kept generation came from the first run and checked its signed epsilon against the one-run value. DP noise is random, so here run 0 was refused (delta_too_large) and run 1 was kept, carrying the two-run epsilon 4.914, and verify correctly refused it under the one-run limit (DpRequired). Product code was right; the test was wrong. Fixed in the next commit (the test now verifies against the epsilon of the run actually kept); 31 repeated runs of the fixed test passed. See the next dp run.
