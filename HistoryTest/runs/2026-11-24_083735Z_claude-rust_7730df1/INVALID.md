# This run is marked INVALID: 2026-11-24_083735Z_claude-rust_7730df1

## 2026-11-24 08:38 UTC

Reason: Mismatched build: the packaging step before it never ran (the recorder refused its --results folder, which did not exist yet), so no new deb was installed and apt got an empty path. The smoke test therefore checked the deb already installed from run 2026-11-24_082938Z_claude-rust_3489f58 (same updater-enabled code, earlier commit), not a build of 7730df1. Rerun recorded separately.

The files of the run are kept as they were recorded.
