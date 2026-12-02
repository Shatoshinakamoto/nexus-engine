# 2026-12-02_005807Z_desktop-network-training_74de6ba — NT-09 visual check of the two cards with sample data

- **Date (UTC) / duration:** 2026-12-02T00:58:07Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 74de6baa / claude/project-thread-ys5ujq
- **Area / components under test:** desktop-network-training (manual test)
- **Machine:** cloud container

## What was tested and why

Rendered the Network training card (Swarm & Graph) and the Adapter generations card (Model Workshop › Passive training) in Chromium with sample runtime answers, to check layout, wording, blockers, refusal summary, dates and lineage

## How it was run

Applied demo-data.patch to claude-ui/src/bridge/mock.ts in a scratch build only (not committed), vite build to a scratch folder, vite preview on 127.0.0.1, Playwright screenshots of both cards at deviceScaleFactor 2 (shot.cjs)

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Both cards render with no console or page errors. Fixed before commit: dates showed time only (now date and time), long ids in Last load (now shortened).

passed 2, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

UI tests cannot show whether the cards read well

## How to reproduce

git apply demo-data.patch; npx vite build --outDir DIR; node shot.cjs DIR

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/adapter-generations-card.png`: other evidence
- `artifacts/demo-data.patch`: other evidence
- `artifacts/network-training-card.png`: other evidence
- `artifacts/shot.cjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_005807Z_desktop-network-training_74de6ba`
