# 2026-12-06_203325Z_swarm_71bf439 — PC desktop click-through of the Peer swarm screen (SWM-10/SWM-13)

- **Date (UTC) / duration:** 2026-12-06T20:33:25Z / 0.1 s
- **Requested by / task or thread:** SWM-13 desktop click-through
- **Commit / branch / PR:** 71bf439ab7bbf8d07c2b20af0d202095686a07db / claude/project-thread-u4polm
- **Area / components under test:** swarm (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

SWM-13 dual verification, Windows desktop half: the SWM-10 Peer swarm screen (opt-in consent, turn on through the native Windows confirmation, Known peers + Relay row, swarmPeers bridge answer without addresses, kill switch) in the real WebView2 window of claude-rust.exe on the native runtime; plus the start and every-view checks. No GPU work.

## How it was run

On the owner's Windows 11 PC, all build output and test files on A:. Built claude-ui (npm ci + vite build), nexus-runtime + nexus-proxy (cargo --release --bins) and claude-rust (cargo --release, custom-protocol) from this commit with CARGO_TARGET_DIR on A:. Ran from claude-rust: node tests\e2e\tauri-native-clickthrough.mjs --model qwen2.5-0.5b-instruct-q8_0.gguf (no Qwen3-0.6B GGUF was on A:; this small Q8_0 text GGUF was) --app <A: target>\release\claude-rust.exe --services <A: target>\release --work <A:> --out <A:> --only 'Peer swarm:'. The window run was made just before archiving; the recorded command prints its TAP log. No Windows Defender Firewall prompt appeared.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3 passed, 0 failed. Start: proxy and runtime running, gateway and Ollama stopped. Peer swarm: Swarm on after the confirmation, Networking running, 0 peers (none on the LAN), Known peers + Relay rows shown, swarmPeers answered a list with no address fields; after the kill switch Networking not running, badge Swarm killed (22-swarm-killed.png), settings saved enabled=false. All 21 main views open without page errors.

passed 3, failed 0, skipped 0 (packages); exit code 0; duration 0.1 s.

## Failures and analysis

None. Note: results.json records after='Swarm off' while the screenshot taken right after shows the badge 'Swarm killed'; the kill-switch wait accepts either word and returned on the first refresh that matched, before the badge settled on 'killed'. A recording detail of the test, not a product fault; the check's pass condition (swarm stopped, saved off) holds.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust; node tests\e2e\tauri-native-clickthrough.mjs --model A:\path\model.gguf --app <target>\release\claude-rust.exe --services <target>\release --work A:\nexus-tests\swarm13\ct-work --out A:\nexus-tests\swarm13\ct-out --only 'Peer swarm:'

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/20-swarm-off.png`: other evidence
- `artifacts/21-swarm-on.png`: other evidence
- `artifacts/22-swarm-killed.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/driver.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_203325Z_swarm_71bf439`
