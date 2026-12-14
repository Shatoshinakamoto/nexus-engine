# 2026-12-13_201735Z_basalt-wave5_5d59a55 — BSL-16 K8V5 KV pages: fidelity vs f32/f16/int8c and LCB smoke 20 (Qwen2.5-0.5B, Qwen2.5-Coder-1.5B)

- **Date (UTC) / duration:** 2026-12-13T20:17:35Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5d59a552 / not recorded
- **Area / components under test:** basalt-wave5 (bench test)
- **Machine:** cloud container

## What was tested and why

Opt-in lossy KV format k8v5 (Hadamard-rotated heads, keys Q8_0, values Q5_1, keys centred like int8c) and its rotated-space decode read. Gate: LCB pass@1 delta vs f32 and KL/top-1 vs f32 (BSL-20 style), plus tok/s.

## How it was run

examples/bsl16_kv_fidelity <model> <text> 1024 128 (teacher forcing, compares next-token distributions with the f32 run) on scripts/lcb/nexus_lcb.py (code) and docs/roadmap/BASALT-OPTIMIZATIONS-PLAN.md (prose). LCB: native nexus-runtime serve with NEXUS_KV_DTYPE=f32|int8c|k8v5, v6 smoke set 20 easy, temp 0, 768 tokens, then nexus_lcb.py eval/score/compare/speed. lcb_first = row-by-row read build, lcb_final = rotated-space read (this commit). Lib tests 1419 pass + runtime_integration compressed test.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Final fidelity (k8v5 vs int8c, KL mean / top-1): Qwen2.5-0.5B code 0.0015/97.7% vs 0.0031/94.5%; prose 0.0012/100% vs 0.0032/98.4%; Coder-1.5B code 0.00039/99.2% vs 0.00013/100%. Memory 23.7% of f32 (int8c 26.8-27.6%). LCB smoke 20 Coder-1.5B: f32, int8c, k8v5 all 30.0% on the same problems; k8v5 17/20 identical completions, speed 0.97x (CI 0.92-1.02); int8c 20/20, 1.01x. First build (row-by-row read) 0.75x (CI 0.72-0.79), 19/20. Uncentred keys were worse than int8c (KL 0.011), see uncentred_note.txt.

passed 1420, failed 0, skipped not counted.

## Failures and analysis

none; speed CI includes 1.0 but the point is below; k8v5 is lossy (3/20 completions differ, score unchanged)

## Verdict: pass

No reason recorded.

## How to reproduce

cargo build --release -p nexus-runtime --example bsl16_kv_fidelity --bin nexus-runtime; target/release/examples/bsl16_kv_fidelity MODEL scripts/lcb/nexus_lcb.py 1024 128; NEXUS_KV_DTYPE=k8v5 nexus-runtime serve ... + scripts/lcb/nexus_lcb.py gen/eval/compare/speed

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/archive/fidelity_final/c15_code.txt`: result file
- `results/archive/fidelity_final/q05_code.txt`: result file
- `results/archive/fidelity_final/q05_prose.txt`: result file
- `results/archive/fidelity_first/c15_code.txt`: result file
- `results/archive/fidelity_first/q05_code.txt`: result file
- `results/archive/fidelity_first/q05_prose.txt`: result file
- `results/archive/lcb_final/kv16b_f32.jsonl`: result file
- `results/archive/lcb_final/kv16b_f32.results.jsonl`: result file
- `results/archive/lcb_final/kv16b_int8c.jsonl`: result file
- `results/archive/lcb_final/kv16b_int8c.results.jsonl`: result file
- `results/archive/lcb_final/kv16b_k8v5.jsonl`: result file
- `results/archive/lcb_final/kv16b_k8v5.results.jsonl`: result file
- `results/archive/lcb_final/summary.txt`: result file
- `results/archive/lcb_first/kv16_f32.jsonl`: result file
- `results/archive/lcb_first/kv16_f32.results.jsonl`: result file
- `results/archive/lcb_first/kv16_int8c.jsonl`: result file
- `results/archive/lcb_first/kv16_int8c.results.jsonl`: result file
- `results/archive/lcb_first/kv16_k8v5.jsonl`: result file
- `results/archive/lcb_first/kv16_k8v5.results.jsonl`: result file
- `results/archive/lcb_first/summary.txt`: result file
- `results/archive/tests.log`: result file
- `results/archive/uncentred_note.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_201735Z_basalt-wave5_5d59a55`
