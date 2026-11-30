# 2026-11-30_033000Z_ollama_df7b3cf — 671B fuse DeepSeek-V3-0324 + R1-0528, resume, sliced reload, llama.cpp answer

- **Date (UTC) / duration:** 2026-11-30T03:30:00Z / not recorded
- **Requested by / task or thread:** Big-model 600B .nxm thread
- **Commit / branch / PR:** df7b3cfc809aec573cabd68327f4fe3856cd2b3d / claude/project-thread-j2yktk
- **Area / components under test:** ollama (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Linear t=0.5 fuse of two 671B DeepSeek models (both MIT) whose GGUFs differ in MLA kv_b layout, to Q4_0; sliced reload and generation from the fused model.

## How it was run

slice-fuse --method linear --t 0.5 --out-type q4_0 --workers 12 (then --resume); slice-run --budget auto --sweeps 1; llama-server --no-repack --load-mode mmap -ngl 0 --device none

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `A:\nexus-600b\runs\fuse-671b (owner PC)` on 2026-11-30T03:54:06Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

9 shards 377.8 GB, 2.5 GB peak private, 61 tensors via MLA adapter, last shard cosine to parents 0.9995; reload 671.03B params full coverage 8m22s; fused model answered 391 (0.1 tok/s)

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

attempt 1 refused as architecture-mismatch (F6, fixed with MLA adapter); attempt 2 stopped on a full disk after 8/9 shards and lost their fidelity numbers (F10, fixed with --resume and fuse-progress.jsonl); llama.cpp CPU repack wanted a 377 GB buffer (run with --no-repack)

## Verdict: pass

completed fuse loads, reloads and answers correctly

## How to reproduce

docs/qa/real-run/w8-600b.md items 13-13b

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/fuse-671b/run-fuse-671b-tail.sh`: log of the run
- `logs/fuse-671b/run-fuse-671b.sh`: log of the run
- `logs/fuse-671b/runs__fuse-671b__00-fuse-attempt1-mismatch.log`: log of the run
- `logs/fuse-671b/runs__fuse-671b__01-fuse-attempt2-diskfull.log`: log of the run
- `logs/fuse-671b/runs__fuse-671b__01-fuse-resume.log`: log of the run
- `logs/fuse-671b/runs__fuse-671b__01-outputs.txt`: log of the run
- `logs/fuse-671b/runs__fuse-671b__02-slice-attempt2.log`: log of the run
- `logs/fuse-671b/runs__fuse-671b__02-slice.log`: log of the run
- `logs/fuse-671b/runs__fuse-671b__03-chat.json`: log of the run
- `logs/fuse-671b/runs__fuse-671b__03-server-attempt3-repack.log`: log of the run
- `logs/fuse-671b/runs__fuse-671b__03-server.log`: log of the run
- `logs/fuse-671b/runs__fuse-671b__03-timing.txt`: log of the run
- `logs/fuse-671b/runs__fuse-671b__out__fuse-progress.jsonl`: log of the run
- `logs/fuse-671b/runs__fuse-671b__report-resume.json`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 3 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_033000Z_ollama_df7b3cf`
