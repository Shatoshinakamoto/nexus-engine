# 2026-12-22_092752Z_runtime-ogec_3fd0f0e — OGEC-9c look-ahead plate: trail, pan, still and proxy checks at 512 px

- **Date (UTC) / duration:** 2026-12-22T09:27:52Z / not recorded
- **Requested by / task or thread:** OGEC thread, PRC-29 fix
- **Commit / branch / PR:** 3fd0f0e59ce170222303a48010be2e775b4b4fae / not recorded
- **Area / components under test:** runtime-ogec (bench test)
- **Machine:** cloud container

## What was tested and why

Does painting uncovered background from one whole frame per 8-frame window remove the blurred box and smear the PC run of PRC-29 found (13.1 dB)? Compared with the plate off on a large-ball clip like the PC's, the earlier 16-frame reference clip, a pan and a still clip; plus the model-free proxy check, the 5 unit tests of ogec_video and clippy.

## How it was run

SD-Turbo (licence opt-in, CPU only), numpy clips, 512 px, steps 2, strength 0.5, box strength 0.2, min box 256. Commands in logs/commands.sh.txt. The plate-off ball run (ball_0) and the background painting come from the first build of the change with --plate 0, which runs the unchanged old path (logs/first-version.log); all other runs use the committed code. Trail images: results/fball.png, results/fcat.png (left plate off, right on; lower half = difference in the swept area).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Swept-area PSNR vs painted background: large ball 15.25 -> 25.14 dB (far pixels 26.3% -> 2.4%); reference clip 17.31 -> 24.23 dB (13.8% -> 2.2%). Steadiness: ball 25.87 -> 25.89 dB, reference 23.23 -> 23.33 dB, pan 33.38 -> 37.45 dB. Time: ball 258 -> 335 s, reference 488 -> 619 s, pan 279 -> 189 s, still 88 s (plate never painted). Proxy mean PSNR: ball 57.0 -> 56.1 dB, pan 48.8 -> 49.5 dB (first build; see px_ folders), still unchanged 35.5 dB. Unit tests 5 passed. Clippy: no warning in the changed files; with -D warnings the crate fails on an unknown-lint allow in two files of another area (not touched here).

passed 9, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Trail gone on both clips at near per-frame level; no clip got worse in quality; cost stated.

## How to reproduce

Build examples/ogec_video_loop in release, fetch sd-turbo with the licence opt-in, then run logs/commands.sh.txt with your own photos.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/cargo-test.log`: log of the run
- `logs/logs/clippy.log`: log of the run
- `logs/logs/commands.sh.txt`: log of the run
- `logs/logs/final.log`: log of the run
- `logs/logs/first-version.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/ball_0/action_loop.jsonl`: result file
- `results/results/ball_0/summary.json`: result file
- `results/results/fball.png`: result file
- `results/results/fball_8/action_loop.jsonl`: result file
- `results/results/fball_8/action_predict.jsonl`: result file
- `results/results/fball_8/action_proxy.jsonl`: result file
- `results/results/fball_8/summary.json`: result file
- `results/results/fcat.png`: result file
- `results/results/fcat_0/action_loop.jsonl`: result file
- `results/results/fcat_0/summary.json`: result file
- `results/results/fcat_8/action_loop.jsonl`: result file
- `results/results/fcat_8/summary.json`: result file
- `results/results/fpan_0/pan_loop.jsonl`: result file
- `results/results/fpan_0/summary.json`: result file
- `results/results/fpan_8/pan_loop.jsonl`: result file
- `results/results/fpan_8/summary.json`: result file
- `results/results/fstatic_8/static_loop.jsonl`: result file
- `results/results/fstatic_8/summary.json`: result file
- `results/results/px_0/action_proxy.jsonl`: result file
- `results/results/px_0/pan_proxy.jsonl`: result file
- `results/results/px_0/static_proxy.jsonl`: result file
- `results/results/px_0/summary.json`: result file
- `results/results/px_8/action_proxy.jsonl`: result file
- `results/results/px_8/pan_proxy.jsonl`: result file
- `results/results/px_8/static_proxy.jsonl`: result file
- `results/results/px_8/summary.json`: result file
- `results/results/px_cat_0/action_proxy.jsonl`: result file
- `results/results/px_cat_0/pan_proxy.jsonl`: result file
- `results/results/px_cat_0/summary.json`: result file
- `results/results/px_cat_8/action_proxy.jsonl`: result file
- `results/results/px_cat_8/pan_proxy.jsonl`: result file
- `results/results/px_cat_8/summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_092752Z_runtime-ogec_3fd0f0e`
