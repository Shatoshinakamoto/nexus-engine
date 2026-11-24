# 2026-11-24_083843Z_claude-rust_11841ec — deb with the in-app updater and bundled services, signed with a throwaway update key

- **Date (UTC) / duration:** 2026-11-24T08:38:43Z / 198.6 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: in-app update feed (plan 10.4)
- **Commit / branch / PR:** 11841ec514adbb0c0b8976be40f64d825593d216 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (build test)
- **Machine:** cloud container

## What was tested and why

package.mjs from a clean tree with --services and --update-pubkey/--update-endpoint: installers, .sig files, manifest updater block; then sha256sum -c and an independent minisign check (genuine verifies; flipped byte and altered version do not).

## How it was run

Throwaway key from tauri signer generate (scratch, never committed). node claude-rust/scripts/package.mjs --out <dir> --bundles deb --services target/release --update-pubkey <pub> --update-endpoint https://updates.example.invalid/...; sha256sum -c SHA256SUMS; python3 -I minisign_check.py.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 198.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

TAURI_SIGNING_PRIVATE_KEY=<key file> TAURI_SIGNING_PRIVATE_KEY_PASSWORD=<pw> node claude-rust/scripts/package.mjs --out /tmp/out --bundles deb --services target/release --update-pubkey <key>.pub --update-endpoint 'https://updates.example.invalid/nexus-desktop/{{target}}/{{arch}}/{{current_version}}'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/out-r/SHA256SUMS`: result file
- `results/out-r/nexus-desktop_0.1.0_amd64.deb.sig`: result file
- `results/out-r/package-manifest.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_083843Z_claude-rust_11841ec`
