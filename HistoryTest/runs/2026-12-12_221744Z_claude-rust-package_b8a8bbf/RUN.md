# 2026-12-12_221744Z_claude-rust-package_b8a8bbf — NTI-43 real deb: fast-anything ships next to nexus; nexus fast --version from PATH after install

- **Date (UTC) / duration:** 2026-12-12T22:17:44Z / not recorded
- **Requested by / task or thread:** Integrate fast-anything into NEXUS
- **Commit / branch / PR:** b8a8bbf4 / not recorded
- **Area / components under test:** claude-rust-package (build test)
- **Machine:** cloud container

## What was tested and why

NTI-43 gate: the Linux installer built by package.mjs --cli --fast-anything carries the pinned fast-anything (verified tree, exact version 1.8.2, upstream b72f9e1, both licences), installs /usr/bin/fast-anything, and nexus fast --version answers from PATH with a clean environment; dpkg -r removes it.

## How it was run

apt-get install libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev librsvg2-dev; npm ci in claude-rust and claude-ui; cargo build --release -p claude-rust-core --bin nexus --bin nexus-develop; CARGO_TARGET_DIR=target/fast-anything cargo build --release --locked --manifest-path third_party/fast-anything/Cargo.toml; node claude-rust/scripts/package.mjs --out /tmp/nti43/out --bundles deb --cli claude-rust/target/release --fast-anything target/fast-anything/release; dpkg -i; env -i PATH=/usr/bin:/bin nexus fast --version; dpkg -r

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

deb 37c85a8e... contains usr/bin/fast-anything + bin/fast-anything (+ LICENSE-MIT/APACHE); manifest fastAnything version 1.8.2 sha256 95859588... upstream b72f9e1; after dpkg -i: nexus fast --version -> fast-anything 1.8.2 (rc 0); after dpkg -r both gone.

passed 4, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `b8a8bbf4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/install.log`: log of the run
- `logs/package-filtered.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/SHA256SUMS`: result file
- `results/deb-list.txt`: result file
- `results/package-manifest.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_221744Z_claude-rust-package_b8a8bbf`
