# 2026-12-08_100600Z_fourth-mode_8883a36 — Single PC pass batch 1: fourth mode CPU tests on Windows

- **Date (UTC) / duration:** 2026-12-08T10:06:00Z / not recorded
- **Requested by / task or thread:** single PC pass 2026-12
- **Commit / branch / PR:** 8883a36293d00556e877597638d8ade49f95d8cf / not recorded
- **Area / components under test:** fourth-mode (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Fourth mode CPU contract tests from docs/qa/single-pc-pass-2026-12.md on Windows 11 / MSVC

## How it was run

Detached worktree and CARGO_TARGET_DIR on A:, debug plus release timing passes; runner scripts run-cpu-r4.ps1

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

# Single PC pass, batch 1 (fourth mode CPU tests), main 8883a362, Windows 11 / MSVC / Ryzen 9 5900X

Debug builds unless marked release. Worktree and target on A:. No GPU in this batch.

## Pass
- FM-PC-1: nexus-ollama fourth_mode_cap_contracts 14/14; nexus-airlock 27/27; nexus-proxy fourth_mode_cap_contracts 7/7 (debug and release).
- FM-PC-XI-3: nexus-store fourth_mode_coordination_caps 3/3 (SQLite WAL on NTFS).
- FM-PC-4: nexus-store --features sqlite-nx fourth_mode_cap_contracts 14/14 (debug and release).
- FM-PC-VII-1: nexus-store sqlite-nx fourth_mode_vii_profiles 70/70; rollback medians 0.29-0.50 ms, max under 0.9 ms.
- FM-PC-5: CAP-247 on-save delta re-index median 0.757 ms (release; cloud debug about 4.8 ms).
- FM-PC-7: fourth_mode_swarm_sweep_caps 96/96.
- FM-PC-30 (part): nexus-fm-sys 4/4.
- FM-PC-11: nexus-mesh fourth_mode_cap_contracts 26/26. FM-PC-12 (loopback part): fourth_mode_mesh_net_caps 5/5. FM-PC-13 (lib part): hwkey --features tpm 1/1.
- FM-PC-IX-1 (part): ix_x_contracts 59/59, ephemeral 1/1, hoare 4/4, slices 4/4, profiles 10/10. FM-PC-IX-6 CPU part: ix_x_deep 82/82.
- FM-PC-IX-4: CAP-396 release: setup 17.1 s (321,308 constraints), prove 1.8 s, verify 0.003 s.
- FM-PC-III-1 / IV-1: fourth_mode_iii_v_caps 141/141.
- FM-PC-XII-1: xii_xiii_profiles 11/11; xii_xiii_contracts 55/55 only with RUST_MIN_STACK=16 MiB (see failures).
- FM-PC-VIII-7 CPU part: fourth_mode_mcp_nx_deep_grid 121/121 in release (debug crashes, see failures).
- DBC-PC-1: nexus-catdb 13/13; convert_dbrt_catdb_http + dbrt_load 14/14.
- FM-PC-3: CAP-541 release medians 0.010-0.046 ms (lines 0.046, head 0.045, tail 0.045, bbox 0.030, bytes 0.010).
- FM-PC-XI-1: CAP-545 passes on Windows (16 MiB cap refused); CAP-543 median exchange 0.204 ms over 200 round trips (release).

## Fail (Windows-specific unless noted)
- fourth_mode_cap_contracts (nexus-runtime) 112 pass / 8 fail, debug and release alike:
  - cap410_sleep_cycle_dreaming, grid_xi_sleep_cycle_dreaming, grid_xi_power_sleep_cycle_dreaming,
    grid_xi_telemetry_sleep_cycle_dreaming: "verifier sandbox unavailable ... refusing to spawn unhardened" (expected
    until FM-PC-XI-13 builds the Windows verifier; tests should be cfg-gated or assert the refusal on Windows).
  - cap427_energy_per_verified_task: os error 267 (invalid directory name; likely a ':' path, as in the fixed sysfs test).
  - cap412_background_sentinel_slice and cap547_reactive_sentinel_subscription_api: no FileSaved event seen
    (file-watch path on Windows); cap547 fired [] .
  - cap421_idle_suspension_releases_weight_pages: released 0 bytes (left 0); FM-PC-XI-6 premise not met on Windows.
- fourth_mode_domain_i_ii_finish 12 pass / 3 fail: cap026 (os error 1224, file has a user-mapped section open: rename/
  truncate while mapped), cap033 (second-process FileMapping attach: private=u64::MAX, shared=0), cap036 (os error 5
  access denied). These are FM-PC-30 expectations.
- fourth_mode_ix_x_close 7 / 1: cap388_doc_sync_gate_with_sealed_logs: "SECURITY-LOG: sealed entry 530 (## 2026-12-08 -
  Drop unused rusqlite session feature) was edited or reordered". Not Windows-specific: the 8883a362 fix commit broke
  the sealed security log; expect the same in the cloud.
- fourth_mode_xii_xiii_contracts: cap508_redos_analyzer overflows the default 2 MiB test-thread stack on Windows
  (STATUS_STACK_OVERFLOW, whole binary aborts); passes with RUST_MIN_STACK=16 MiB.
- fourth_mode_xii_xiii_more 17 / 1: cap503 scratch crate link fails, LNK1104 (cannot open output file) in the A: temp folder.
- fourth_mode_mcp_nx_caps 32 / 1 (debug and release): cap308 cleanup remove_dir_all fails with os error 32 because the
  SQLite ledger is still open (drop the ledger before deleting the folder).
- fourth_mode_mcp_nx_more_caps: debug build aborts with STATUS_ACCESS_VIOLATION in WASM tests (cap1328/1329, cap1336/1337,
  cap297; wasmi 2.0.5 with auto-dispatch). Release: 12 / 2, the two failures are cap292 and cap320, which need
  `npm ci --ignore-scripts` in claude-ui (not run: no installs on the PC). deep_grid debug also aborts with the same
  access violation (deep_viii_wasi_airlock, deep_viii_engines_do_real_mcp_nx_work); release passes 121/121.

## Not run in this batch
FM-PC-2 1 GiB decrypt timing, FM-PC-XI-2 (needs a cloud capsule), XI-5..9, XI-12, VII-2, IX-2, IX-3, V-1..4, XII-2
(camera), XIII-2, FM-PC-8, FM-PC-9, FM-PC-31/32, FM-PC-21: separate steps, large models or the desktop app.

passed 975, failed 16, skipped 2.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `8883a36293d0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/summary-r4.tsv`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_100600Z_fourth-mode_8883a36`
