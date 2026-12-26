# 2026-12-26_133000Z_runtime-bml_6cb339c — Every job of the Actions workflow that a Linux cloud computer can run, before the pull request of BML-10, 13, 14 and 15

- **Date (UTC) / duration:** 2026-12-26T13:30:00Z / 27000.0 s
- **Requested by / task or thread:** thread: Learn big-model speed tricks from TPU video
- **Commit / branch / PR:** 6cb339ce83424fd053d8c8daa96ed40e0da79612 / claude/project-thread-37a4f5
- **Area / components under test:** runtime-bml (integration test)
- **Machine:** cloud container

## What was tested and why

Whether the branch with the big-model changes passes the checks of the Actions workflow before its pull request is opened, so that no time on GitHub is wasted.

## How it was run

Run by hand, step by step as the workflow does, on the branch and then again after two merges of main (folders 1 to 3), with the pinned MariaDB, the system Postgres and Chromium, and the three pinned real models. The sibling nexus-database repository was at its newest main. Skipped test names are those the workflow skips; the five real-model tests ran in the release build.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Newest result of every part (totals.py.txt computes the first two lines from the logs):
- nexus-runtime unit tests: 1,819 passed, 0 failed, 10 ignored (merged code).
- nexus-runtime test files: all 232 ran; 1,950 passed, 0 failed, 112 ignored. 14 of them ran again on the merged code: the ones this branch or the last merge of main touches.
- The 32 other workspace packages: 2,514 passed, 0 failed, 27 ignored (9 of them again after the last merge).
- Five tests with real models (release build): 5 passed (counted in the runtime files).
- Desktop core crate and the two old desktop crates: 885 passed, 23 ignored.
- End-to-end tiers 1 to 4: 233 of 234 checks passed. The other one checks that documentation links resolve; it failed only because the pages linked this record before it existed.
- Python tests of the e2e job: 350 ran, 4 skipped, 0 failed.
- Web, interface and script steps (js.sh.txt), gateway with proxy, workflow schema, format, clippy, release build: all passed on the merged code.
- Windows type check (x86_64-pc-windows-gnu) and Rust 1.95 check of the three changed crates: passed. Fuzz targets: type check passed.
- The new pool test fails when the fix is taken out (folder fault).

passed 7747, failed 1, skipped 176; duration 27000.0 s.

## Failures and analysis

1) The end-to-end check of documentation links failed because this record did not exist yet. 2) Eight tests stopped for lack of free disk (less than 16 GB); they passed when repeated with more free space. 3) A 2 ms timing test of nexus-proxy failed once under load and passed alone. 4) The minimum-compiler check was stopped for lack of memory when three checks ran together; it passed alone. None is a fault of the product.

## Verdict: partial

All code checks pass. One documentation check can only pass with this record in place; it is repeated in the next record. Not run here: fuzz smoke (needs the nightly compiler), the Windows job (TypeScript on a Windows runner) and GPU work.

## How to reproduce

docs/configuration/ci-workflow.md and the scripts in logs/tests; in a checkout with ../nexus-database: cargo fmt -- --check; cargo clippy --workspace --all-targets -- -D warnings; cargo test per package; python3 tests/e2e/run_e2e.py --tier 1 to 4

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/tests/1-first-tree/all.txt`: log of the run
- `logs/tests/1-first-tree/e2e-compileall.log`: log of the run
- `logs/tests/1-first-tree/e2e-gguf.log`: log of the run
- `logs/tests/1-first-tree/e2e-markers.log`: log of the run
- `logs/tests/1-first-tree/e2e-validate.log`: log of the run
- `logs/tests/1-first-tree/e2e-weights.log`: log of the run
- `logs/tests/1-first-tree/fetch-models.log`: log of the run
- `logs/tests/1-first-tree/fourth.txt`: log of the run
- `logs/tests/1-first-tree/js-build.log`: log of the run
- `logs/tests/1-first-tree/js-cli.log`: log of the run
- `logs/tests/1-first-tree/js-coverage.log`: log of the run
- `logs/tests/1-first-tree/js-electron.log`: log of the run
- `logs/tests/1-first-tree/js-fourth-mode.log`: log of the run
- `logs/tests/1-first-tree/js-http.log`: log of the run
- `logs/tests/1-first-tree/js-test.log`: log of the run
- `logs/tests/1-first-tree/npm-root.log`: log of the run
- `logs/tests/1-first-tree/npm-rust.log`: log of the run
- `logs/tests/1-first-tree/npm-ui.log`: log of the run
- `logs/tests/1-first-tree/pkgs.out`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-airlock.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-bench.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-catdb.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-codeingest.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-codescan.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-detect.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-distil.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-embodb.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-federation.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-fm-sys.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-gpu-backends.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-ir.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-mesh.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-nxdb.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-ollama.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-p2p-core.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-p2p-profile.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-p2pg.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-packer.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-pq-sign.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-proxy.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-redact.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-router9.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-share.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-sheet.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-sitelearn.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-store.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-swarm.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-ternary-kernels.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-tls.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-weightpack.log`: log of the run
- `logs/tests/1-first-tree/pkgs/nexus-zk-audit.log`: log of the run
- `logs/tests/1-first-tree/runtime-b.out`: log of the run
- `logs/tests/1-first-tree/runtime-b/group-00.log`: log of the run
- `logs/tests/1-first-tree/runtime-b/group-01.log`: log of the run
- `logs/tests/1-first-tree/runtime-b/group-02.log`: log of the run
- `logs/tests/1-first-tree/runtime-b/group-03.log`: log of the run
- `logs/tests/1-first-tree/runtime-b/group-04.log`: log of the run
- `logs/tests/1-first-tree/runtime-b/group-05.log`: log of the run
- `logs/tests/1-first-tree/runtime-c.out`: log of the run
- `logs/tests/1-first-tree/runtime-c/group-00.log`: log of the run
- `logs/tests/1-first-tree/runtime-c/group-01.log`: log of the run
- `logs/tests/1-first-tree/runtime-d.out`: log of the run
- `logs/tests/1-first-tree/runtime-d/group-00.log`: log of the run
- `logs/tests/1-first-tree/runtime-e/group-00.log`: log of the run
- `logs/tests/1-first-tree/runtime-unit.log`: log of the run
- `logs/tests/1-first-tree/runtime.out`: log of the run
- `logs/tests/1-first-tree/runtime/group-00.log`: log of the run
- `logs/tests/1-first-tree/runtime/group-01.log`: log of the run
- `logs/tests/1-first-tree/runtime/group-02.log`: log of the run
- `logs/tests/1-first-tree/runtime/group-03.log`: log of the run
- `logs/tests/1-first-tree/runtime/group-04.log`: log of the run
- `logs/tests/1-first-tree/runtime/group-05.log`: log of the run
- `logs/tests/1-first-tree/rust-scripts.log`: log of the run
- `logs/tests/1-first-tree/second-half.txt`: log of the run
- `logs/tests/1-first-tree/third.txt`: log of the run
- `logs/tests/1-first-tree/ui-i18n.log`: log of the run
- `logs/tests/1-first-tree/ui-test.log`: log of the run
- `logs/tests/1-first-tree/ui-types.log`: log of the run
- `logs/tests/1-first-tree/venv.log`: log of the run
- `logs/tests/2-after-first-merge/after.sh`: log of the run
- `logs/tests/2-after-first-merge/bridge.log`: log of the run
- `logs/tests/2-after-first-merge/clippy.log`: log of the run
- `logs/tests/2-after-first-merge/docs-tests.log`: log of the run
- `logs/tests/2-after-first-merge/e2e-1.log`: log of the run
- `logs/tests/2-after-first-merge/e2e-2.log`: log of the run
- `logs/tests/2-after-first-merge/e2e-3.log`: log of the run
- `logs/tests/2-after-first-merge/e2e-4.log`: log of the run
- `logs/tests/2-after-first-merge/e2e-compileall.log`: log of the run
- `logs/tests/2-after-first-merge/e2e-f18.log`: log of the run
- `logs/tests/2-after-first-merge/e2e-gguf.log`: log of the run
- `logs/tests/2-after-first-merge/e2e-markers.log`: log of the run
- `logs/tests/2-after-first-merge/e2e-validate.log`: log of the run
- `logs/tests/2-after-first-merge/e2e-weights.log`: log of the run
- `logs/tests/2-after-first-merge/fmt.log`: log of the run
- `logs/tests/2-after-first-merge/inv.log`: log of the run
- `logs/tests/2-after-first-merge/js-build.log`: log of the run
- `logs/tests/2-after-first-merge/js-cli.log`: log of the run
- `logs/tests/2-after-first-merge/js-coverage.log`: log of the run
- `logs/tests/2-after-first-merge/js-electron.log`: log of the run
- `logs/tests/2-after-first-merge/js-fourth-mode.log`: log of the run
- `logs/tests/2-after-first-merge/js-http.log`: log of the run
- `logs/tests/2-after-first-merge/js-test.log`: log of the run
- `logs/tests/2-after-first-merge/js.out`: log of the run
- `logs/tests/2-after-first-merge/js.sh`: log of the run
- `logs/tests/2-after-first-merge/metadata.log`: log of the run
- `logs/tests/2-after-first-merge/pkgs.py`: log of the run
- `logs/tests/2-after-first-merge/py-unittest.log`: log of the run
- `logs/tests/2-after-first-merge/real.log`: log of the run
- `logs/tests/2-after-first-merge/release.log`: log of the run
- `logs/tests/2-after-first-merge/roadmap-check.log`: log of the run
- `logs/tests/2-after-first-merge/rust-scripts.log`: log of the run
- `logs/tests/2-after-first-merge/rust.out`: log of the run
- `logs/tests/2-after-first-merge/rust.sh`: log of the run
- `logs/tests/2-after-first-merge/schema.log`: log of the run
- `logs/tests/2-after-first-merge/ui-i18n.log`: log of the run
- `logs/tests/2-after-first-merge/ui-test.log`: log of the run
- `logs/tests/2-after-first-merge/ui-types.log`: log of the run
- `logs/tests/3-after-second-merge/clippy.log`: log of the run
- `logs/tests/3-after-second-merge/files.log`: log of the run
- `logs/tests/3-after-second-merge/files/group-00.log`: log of the run
- `logs/tests/3-after-second-merge/files2/group-00.log`: log of the run
- `logs/tests/3-after-second-merge/fmt.log`: log of the run
- `logs/tests/3-after-second-merge/metadata.log`: log of the run
- `logs/tests/3-after-second-merge/out`: log of the run
- `logs/tests/3-after-second-merge/pkgs.log`: log of the run
- `logs/tests/3-after-second-merge/pkgs/nexus-catdb.log`: log of the run
- `logs/tests/3-after-second-merge/pkgs/nexus-embodb.log`: log of the run
- `logs/tests/3-after-second-merge/pkgs/nexus-mesh.log`: log of the run
- `logs/tests/3-after-second-merge/pkgs/nexus-ollama.log`: log of the run
- `logs/tests/3-after-second-merge/pkgs/nexus-pq-sign.log`: log of the run
- `logs/tests/3-after-second-merge/pkgs/nexus-proxy.log`: log of the run
- `logs/tests/3-after-second-merge/pkgs/nexus-sitelearn.log`: log of the run
- `logs/tests/3-after-second-merge/pkgs/nexus-swarm.log`: log of the run
- `logs/tests/3-after-second-merge/pkgs/nexus-ternary-kernels.log`: log of the run
- `logs/tests/3-after-second-merge/release.log`: log of the run
- `logs/tests/3-after-second-merge/unit.log`: log of the run
- `logs/tests/3-after-second-merge/wasi.log`: log of the run
- `logs/tests/4-last-checks/bridge.log`: log of the run
- `logs/tests/4-last-checks/dep1.log`: log of the run
- `logs/tests/4-last-checks/dep2.log`: log of the run
- `logs/tests/4-last-checks/desktop-core.log`: log of the run
- `logs/tests/4-last-checks/e2e-1.log`: log of the run
- `logs/tests/4-last-checks/e2e-2.log`: log of the run
- `logs/tests/4-last-checks/e2e-3.log`: log of the run
- `logs/tests/4-last-checks/e2e-4.log`: log of the run
- `logs/tests/4-last-checks/e2e-compileall.log`: log of the run
- `logs/tests/4-last-checks/e2e-gguf.log`: log of the run
- `logs/tests/4-last-checks/e2e-markers.log`: log of the run
- `logs/tests/4-last-checks/e2e-validate.log`: log of the run
- `logs/tests/4-last-checks/e2e-weights.log`: log of the run
- `logs/tests/4-last-checks/fuzz-check.log`: log of the run
- `logs/tests/4-last-checks/js-build.log`: log of the run
- `logs/tests/4-last-checks/js-cli.log`: log of the run
- `logs/tests/4-last-checks/js-coverage.log`: log of the run
- `logs/tests/4-last-checks/js-electron.log`: log of the run
- `logs/tests/4-last-checks/js-fourth-mode.log`: log of the run
- `logs/tests/4-last-checks/js-http.log`: log of the run
- `logs/tests/4-last-checks/js-test.log`: log of the run
- `logs/tests/4-last-checks/msrv.log`: log of the run
- `logs/tests/4-last-checks/msrv2.log`: log of the run
- `logs/tests/4-last-checks/py.log`: log of the run
- `logs/tests/4-last-checks/rust-scripts.log`: log of the run
- `logs/tests/4-last-checks/ui-i18n.log`: log of the run
- `logs/tests/4-last-checks/ui-test.log`: log of the run
- `logs/tests/4-last-checks/ui-types.log`: log of the run
- `logs/tests/4-last-checks/win.log`: log of the run
- `logs/tests/after.sh.txt`: log of the run
- `logs/tests/fault/fault-back.log`: log of the run
- `logs/tests/fault/fault-back2.log`: log of the run
- `logs/tests/grouptests.py.txt`: log of the run
- `logs/tests/js.sh.txt`: log of the run
- `logs/tests/pkgs.py.txt`: log of the run
- `logs/tests/rust.sh.txt`: log of the run
- `logs/tests/totals.py.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 4 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_133000Z_runtime-bml_6cb339c`
