# Windows re-run of PR 4 at 6daaa21 on the owner's PC: report as sent

Sent as text by the Claude Code session on the owner's PC on 2026-11-24 at about 05:50 UTC. Copied unchanged except
that the owner's checkout status line is shortened. The filtered cargo test output (183 lines; every test ok except
the one below) stays on the PC in %TEMP%\nexus-wt-logs-6daaa21\4b-rs-test.filtered.log.

Environment: Windows 11 Pro 10.0.26300, Node v24.21.0, npm 11.19.0, cargo 1.99.1, rustc 1.99.1, Python 3.14.10,
git 2.56.0.windows.4. Worktree %TEMP%\nexus-wt-6daaa21, removed afterwards (npm workspace junctions removed with
rmdir first); the owner's checkout was only fetched and is still on main, unchanged. Nothing was committed, pushed or
installed system-wide, and neither app was started.

| # | Command | Exit | Time | Tests (pass/fail/skip) |
|---|---|---|---|---|
| 1a | claude-ui npm ci | 0 | 2.6s | 0 vulnerabilities |
| 1b | claude-ui npm run build | 0 | 2.0s | built |
| 1c | claude-ui npm test | 0 | 2.4s | 122/0/0 (both CSP tests ran and passed) |
| 2 | root npm ci --ignore-scripts | 0 | 3.6s | 0 vulnerabilities |
| 3a | claude-electron npm ci | 0 | 2.4s | 0 vulnerabilities |
| 3b | claude-electron npm run typecheck | 0 | 0.8s | clean |
| 3c | claude-electron npm test | 0 | 2.4s | 129/0/4 of 133 |
| 3d | node scripts/build.mjs | 0 | 1.9s | gateway.js SHA-256 9d127de12fa2d0d354e99de6b48fa338bcded623bef523ee2e99e879c474730d (1554444 bytes) |
| 4a | cargo fmt --all --check | 0 | 0.9s | clean |
| 4b | cargo test --workspace --no-fail-fast | 101 | 79.5s | 140/1/0 |
| 4c | cargo clippy --workspace --all-targets -- -D warnings | 0 | 63.7s | no warnings |
| 4d | cargo build -p claude-rust --release | 0 | 245.1s | claude-rust.exe 15910912 bytes, SHA-256 a56ee2fea3cc3427f3fd0be5a0bf143ba9077e326e10505907c8e4112c3fe6b2 |
| 5a | git ls-files --eol claude-rust/parity/fixtures.json | 0 | 0.1s | i/lf w/lf attr/text eol=lf |
| 5b | tsx ... generate-fixtures.ts --check | 0 | 0.7s | parity: fixtures.json is up to date |
| 5c | python scripts\history_test.py verify | 0 | 11.1s | 210 runs checked, 0 problem groups (gitleaks not installed) |

claude-electron: "on Windows the engine state file must lie inside the person's own folder, with no junction or link
on the way (CWE-59, CWE-367)" ran and passed (29.1ms). Skipped (4): the bundle file is owner-only and named after its
time; log files are owner-only, rotate by size and keep the lines written during rotation (file modes need POSIX);
pruning deletes only old regular log files, never links or other files; folder links are never entered and file
links count only when they stay inside the root (symbolic links need POSIX). Summary: tests 133, pass 129, fail 0,
skipped 4.

cargo test per binary: src\main.rs 8 passed; src\lib.rs (core) 120 passed, 1 failed; tests\parity.rs 12 passed;
doc-tests 0. setup_host::tests::on_windows_the_file_must_lie_inside_the_user_folder_without_junctions and
on_windows_only_a_full_drive_letter_path_is_checked ran and passed.

Failure: bridge::tests::setup_find_import_and_ollama_use_the_apps_own_paths
```
thread 'bridge::tests::setup_find_import_and_ollama_use_the_apps_own_paths' panicked at core\src\bridge.rs:2269:9:
assertion `left == right` failed
  left: Null
 right: Object {"path": String("%USERPROFILE%\\AppData\\Local\\Temp\\nexus-core-bridge-setup-paths-cd9635320241\\nexus-engine"), "exists": Bool(false)}
```
Cause: the test now builds a C:\ path, but the shared test fixture sets SetupEnv { windows: false }, so the POSIX rule
refuses it and the answer has no checkout field.

Clippy output: "Finished `dev` profile [unoptimized + debuginfo] target(s) in 1m 03s". Release build: "Finished
`release` profile [optimized] target(s) in 4m 04s".
