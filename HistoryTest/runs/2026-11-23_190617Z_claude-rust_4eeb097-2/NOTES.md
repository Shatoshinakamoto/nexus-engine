# Notes for 2026-11-23_190617Z_claude-rust_4eeb097-2

## 2026-11-23 19:48 UTC

Counts for this run, from logs/R1-cargo-test.log: 100 tests passed and 1 failed (app crate 8 of 8, core crate 92 of 93); the parity tests did not run because cargo stopped at the first failing test binary. They were not filled in when the run was recorded: the add command does not read counts from imported logs, and --passed/--failed were not given. The counts columns of the index stay empty for this run; this note is the correction.
