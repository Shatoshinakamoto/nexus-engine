# Notes for 2026-12-08_041303Z_fourth-mode-caps_08782ba

## 2026-12-08 04:22 UTC

2026-12-08: fail is environmental. The run stopped at crates/nexus-runtime/tests/fourth_mode_ix_x_real.rs (added by the IX-X thread just before), whose 3 real-model tests fail without NEXUS_REAL_MODELS and a --release build; every earlier step passed (219 tests). Re-run with the pinned real models fetched by scripts/real/fetch_models.py and the real file built with --release. No evidence is taken from this run.
