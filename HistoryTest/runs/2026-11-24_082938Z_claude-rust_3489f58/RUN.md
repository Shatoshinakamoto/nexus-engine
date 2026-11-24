# 2026-11-24_082938Z_claude-rust_3489f58 — deb and AppImage with the in-app updater, signed with a throwaway update key

- **Date (UTC) / duration:** 2026-11-24T08:29:38Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: in-app update feed (plan 10.4)
- **Commit / branch / PR:** 3489f58 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (build test)
- **Machine:** cloud container

## What was tested and why

package.mjs --update-pubkey/--update-endpoint at the first update-feed commit: the embedded updater config, signed update packages (.sig) next to the installers, manifest updater block, SHA256SUMS. Then an independent minisign check of both signatures with Python cryptography (genuine verifies; one flipped byte and an altered version in the trusted comment do not), and four refusal checks of package.mjs.

## How it was run

tauri signer generate made a throwaway key pair (never committed, test only). TAURI_SIGNING_PRIVATE_KEY(_PASSWORD) set in the environment; node claude-rust/scripts/package.mjs --out <dir> --bundles deb,appimage --update-pubkey <throwaway.pub> --update-endpoint https://updates.example.invalid/...; sha256sum -c; minisign_check.py (scratch tool, logged); package.mjs with a stray key, with --allow-dirty, with an http feed, with the private key passed as public key.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

exit 0; 2 bundles and 2 updater signatures; trusted comments carry version:0.1.0; SHA256SUMS 6/6 OK; the release binary contains the public key and feed address; minisign check 2/2 as expected; the 4 refusals each stopped with exit 1 and the documented message.

passed 9, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

Every expected output exists and every check behaved as specified.

## How to reproduce

node claude-rust/node_modules/@tauri-apps/cli/tauri.js signer generate --ci -p <pw> -w /tmp/k/test.key; TAURI_SIGNING_PRIVATE_KEY=[REDACTED:secret] TAURI_SIGNING_PRIVATE_KEY_PASSWORD=<pw> node claude-rust/scripts/package.mjs --out /tmp/out --bundles deb,appimage --update-pubkey /tmp/k/test.key.pub --update-endpoint 'https://updates.example.invalid/nexus-desktop/{{target}}/{{arch}}/{{current_version}}'

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/minisign_check.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/minisign-check.log`: log of the run
- `logs/negative.log`: log of the run
- `logs/package.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/res/SHA256SUMS`: result file
- `results/res/nexus-desktop_0.1.0_amd64.AppImage.sig`: result file
- `results/res/nexus-desktop_0.1.0_amd64.deb.sig`: result file
- `results/res/package-manifest.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_082938Z_claude-rust_3489f58`
