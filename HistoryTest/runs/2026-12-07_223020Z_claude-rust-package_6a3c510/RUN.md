# 2026-12-07_223020Z_claude-rust-package_6a3c510 — CLI-9 real deb: nexus and nexus-desktop installer puts nexus + nexus-develop on PATH

- **Date (UTC) / duration:** 2026-12-07T22:30:20Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI
- **Commit / branch / PR:** 6a3c5109ac853df65122d7f250f54aa8eccdc4e2 / not recorded
- **Area / components under test:** claude-rust-package (build test)
- **Machine:** cloud container

## What was tested and why

CLI-9: the Linux installer built by package.mjs --cli installs the terminal programs as /usr/bin/nexus and /usr/bin/nexus-develop and removes them on uninstall.

## How it was run

npm ci in claude-rust (0 vulnerabilities); node scripts/package.mjs --out /tmp/cli9/out --bundles deb --cli target/release; dpkg -i; nexus --version; nexus-develop --version; dpkg -r; ls /usr/bin/nexus*

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

deb 65.6 MiB built in 6 min (sha256 438cabd9...). Contains usr/bin/nexus, usr/bin/nexus-develop, usr/bin/nexus-desktop. Manifest cli entries carry version 0.1.0 + SHA-256. After dpkg -i both answer --version from PATH; after dpkg -r both files are gone.

passed 4, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `6a3c5109ac85` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/install.log`: log of the run
- `logs/package-filtered.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/SHA256SUMS`: result file
- `results/deb-bin-list.txt`: result file
- `results/package-manifest.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_223020Z_claude-rust-package_6a3c510`
