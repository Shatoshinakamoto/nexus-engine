# 2026-12-09_065500Z_runtime_565e6d2 — Single PC pass: Windows-fix reruns + SL-PC-1, EMB-PC-0, PC-MRG-2 on main 565e6d28

- **Date (UTC) / duration:** 2026-12-09T06:55:00Z / not recorded
- **Requested by / task or thread:** single PC pass 2026-12
- **Commit / branch / PR:** 565e6d28d17d1ac7fed31c390bbeece8618b2319 / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Confirm the cloud's Windows test fixes and run the new CPU-only items

## How it was run

run-fixes.ps1, worktree wt3 and target3 on A:

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Rerun of the cloud's Windows fixes on main 565e6d28 (fresh worktree), debug builds. Fixed and now passing: nexus-runtime fourth_mode_cap_contracts 119/119 (sleep-cycle/power/energy tests now cfg(unix)); domain_i_ii_finish 15/15 (cap026/033/036); ix_x_close 8/8 (cap388 sealed log); xii_xiii_contracts 55/55 at the default stack (cap508); xii_xiii_more 18/18 (cap503); mcp_nx_caps 33/33 (cap308; first attempt hit a one-off rustc internal compiler error compiling zerocopy 0.8.66 while another build ran, clean on retry); nexus-p2p-core 88/88 from a clean checkout (test-ca.pem tracked); nexus-runtime --lib 1145/1145 (energy, p2p_control); fit_route_http 1/1; memory_arbiter_engine_loads 4/4 (2 print SKIPPED: model file 167168 B > engine RAM estimate 17664 B on this host); diag_public_lab 2/2 and network_training_lab 1/1 (LAN loopback fallback works on Windows); fourth_mode_mesh_profiles 12/12.
New items: SL-PC-1 nexus-sitelearn 41/41 and sitelearn_http 1/1; EMB-PC-0 nexus-embodb 51/51; PC-MRG-2 release build of nexus-mirage OK (285 s); describe timing and verify-cact need the Mirage model folder on A:.
Still failing: (1) mcp_nx_more_caps and mcp_nx_deep_grid debug still abort with STATUS_ACCESS_VIOLATION at cap1328_1329_wasi_binary_frames / deep_viii_engines_do_real_mcp_nx_work: cargo tree shows wasmi built with BOTH auto-dispatch (from [dependencies]) and portable-dispatch (from the cfg(windows) section), because Cargo unifies features, so the Windows-only override does not take effect. (2) runtime_integration test_live_axum_http_sse_ndjson_endpoints_and_security_controls (line 1296): health models_available 68 instead of 2: the runtime counts the owner's real local model stores on the PC instead of only the test's folder.

passed 1696, failed 3, skipped 10.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `565e6d28d17d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/summary-f.tsv`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_065500Z_runtime_565e6d2`
