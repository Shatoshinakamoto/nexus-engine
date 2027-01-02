# 2027-01-02_141819Z_runtime-bml_0ee2569 — Big-model work (BML-7, 10, 13, 14, 15) on the joint engine merge base 20e336fb5e75

- **Date (UTC) / duration:** 2027-01-02T14:18:19Z / not recorded
- **Requested by / task or thread:** thread: Learn big-model speed tricks from TPU video
- **Commit / branch / PR:** 0ee25696199 / PR 614
- **Area / components under test:** runtime-bml (integration test)
- **Machine:** cloud container

## What was tested and why

Whether the big-model changes pass on top of the joint engine merge before their commit is handed to it.

## How it was run

Changed crates nexus-ternary-kernels, nexus-ollama and nexus-runtime; release build; all end-to-end tiers; Python tests of the e2e job; page and record checks. Kernel, Ollama and integration test files ran on 7618aa223 (base f120f2e746a0); runtime unit tests, the nxdb81 test, the release build, end-to-end, Python and checks ran again or first on 0ee256961 (base 20e336fb5e75).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

kernels and Ollama 397 passed; runtime unit tests 2134 passed; runtime integration files 1997 passed, 5 failed; end-to-end 234 of 234 passed after re-running the 12 Track 2 checks with their Python packages; Python tests 356 passed, 1 failed; fmt and clippy clean (clippy on 7618aa223).

passed 5118, failed 6, skipped 133.

## Failures and analysis

5 fourth_mode_ix_x_real tests need downloaded models (NEXUS_REAL_MODELS) that this machine does not have. One Python test says the generated roadmap totals are stale; the joint merge regenerates them once at its end. master-roadmap-check lists 23 unlinked pages, the same as on main. Earlier failures from a low free-disk floor and one out-of-memory compile passed when repeated. Not run: claude-ui and claude-rust tests, Windows and minimum-compiler checks, real-model runs, PC.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `0ee25696199` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/b.aa.log`: log of the run
- `logs/b.ab.log`: log of the run
- `logs/b.ac.log`: log of the run
- `logs/b.ad.log`: log of the run
- `logs/b.ae.log`: log of the run
- `logs/b.af.log`: log of the run
- `logs/b.ag.log`: log of the run
- `logs/chk_check_local_http.log`: log of the run
- `logs/chk_coverage-audit.log`: log of the run
- `logs/chk_docs-tests.log`: log of the run
- `logs/chk_history_test.log`: log of the run
- `logs/chk_mend_conflicts.log`: log of the run
- `logs/chk_rust_toolchain.log`: log of the run
- `logs/chk_unused-modules.log`: log of the run
- `logs/chk_verify-fourth-mode-checklist.log`: log of the run
- `logs/e2e.log`: log of the run
- `logs/e2e_re_3.log`: log of the run
- `logs/e2e_re_4.log`: log of the run
- `logs/e2e_re_F-18.log`: log of the run
- `logs/k.log`: log of the run
- `logs/lib.log`: log of the run
- `logs/new.log`: log of the run
- `logs/progress`: log of the run
- `logs/py.log`: log of the run
- `logs/re_desktop_routes.log`: log of the run
- `logs/re_desktop_tasks_server.log`: log of the run
- `logs/re_fuse_native.log`: log of the run
- `logs/re_lora_native.log`: log of the run
- `logs/re_native_backends.log`: log of the run
- `logs/re_passive_server.log`: log of the run
- `logs/re_runtime_integration.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_141819Z_runtime-bml_0ee2569`
