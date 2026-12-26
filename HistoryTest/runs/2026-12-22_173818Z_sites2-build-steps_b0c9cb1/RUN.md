# 2026-12-22_173818Z_sites2-build-steps_b0c9cb1 — The four build steps of the sites2 desktop page, followed in an empty folder

- **Date (UTC) / duration:** 2026-12-22T17:38:18Z / 1086.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** b0c9cb1335db8ae7cfc25f9e8348b268a2e92e31 / claude/project-thread-5yyjlx
- **Area / components under test:** sites2-build-steps (manual test)
- **Machine:** cloud container

## What was tested and why

The commands that sites2/desktop/ shows under "Build it in four steps", typed into an empty folder, so that the page only shows commands that work and only states times and sizes that were measured. The source was nexus-engine main at b0c9cb13 with nexus-database main at 33dbee6 beside it. Seven things were checked: the two clones; the engine build; the install of the interface's packages; the app's build and first window; the setup finding both programs; both programs running on this computer's own address only; and a clean quit.

## How it was run

Cloud container with 4 processor cores and 16 GB of memory, Ubuntu 24.04.5 (glibc 2.39), Rust 1.100.1, Node.js 22. Step 1 was typed as shown, without a GitHub account; that copy was at main 2ef88a1a and was used for its time and size only. The build used shallow clones made at 17:30 UTC. Step 2 ran under the container's own account with one setting for this container's proxy (CARGO_HTTP_MULTIPLEXING=false), and its libraries were fetched first, so the 12 min 49 s are the build alone; two small test runs of sites2 used some of the processor meanwhile. Steps 3 and 4 were typed as shown by an ordinary account without administrator rights, in a virtual screen of 1440 by 900 with a GNOME keyring, with the libraries and packages already downloaded. The setup was then clicked through by hand: Find NEXUS, the folder name, both programs, Finish, and Start runtime in the Runtime view. The app was ended with SIGTERM.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All seven checks passed. Clones: 60 s, 1.2 GB and 0.36 GB. Engine: 12 min 49 s, largest process 6.94 GB, build folder 2.3 GB. Interface packages: 31, 1.3 s from the cache. App: 2 min 20 s, build folder 4.1 GB. The setup opened first and no engine program was running until it was finished. After Finish the proxy answered on 127.0.0.1:11435; after Start runtime the runtime reported Healthy on 127.0.0.1:11436; neither listened on another address. After the quit no program of the app was left. The runtime built here starts on Ubuntu 24.04, where the published alpha 4 file does not (it needs glibc 2.43).

passed 7, failed 0, skipped not counted; duration 1086.0 s.

## Failures and analysis

None in the final run. Two findings on the way. (1) The page left out one instruction: the setup does not find a self-built engine by itself (artifacts, picture 2); the folder must be named in its step Find NEXUS (picture 3). The page says so now. (2) The first try of step 2 stalled while it downloaded libraries through this container's proxy; it was stopped and started again with one connection per file. Not a fault of the project. No Ollama was installed, so no chat was made.

## Verdict: pass

Every command of the page ended with exit code 0 and the app opened with both engine programs running.

## How to reproduce

Type the commands of command.txt into an empty folder on a computer that has what the page lists under "Before you start". artifacts/ holds the helper scripts used here (timing, clean environment, pictures of the virtual screen).

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/1-setup-opens.jpg`: other evidence
- `artifacts/2-find-nexus-finds-nothing-by-itself.jpg`: other evidence
- `artifacts/3-find-nexus-after-naming-the-folder.jpg`: other evidence
- `artifacts/4-asks-before-running-the-program.jpg`: other evidence
- `artifacts/5-asks-before-saving.jpg`: other evidence
- `artifacts/6-proxy-runs-after-setup.jpg`: other evidence
- `artifacts/7-runtime-runs-after-start.jpg`: other evidence
- `artifacts/engine2.sh`: other evidence
- `artifacts/look.sh`: other evidence
- `artifacts/step34.sh`: other evidence
- `artifacts/timed.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/step1-get-the-source.log`: log of the run
- `logs/step2-build-the-engine.log`: log of the run
- `logs/step3-and-4-ordinary-account.log`: log of the run
- `logs/step3-first-time-as-make-desktop-install.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/measurements.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_173818Z_sites2-build-steps_b0c9cb1`
