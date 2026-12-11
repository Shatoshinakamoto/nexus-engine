# 2026-12-10_232218Z_runtime_83ce968 — SWP-R10 evidence gate: bare-contradiction fix + two-hop bench (no outcome change)

- **Date (UTC) / duration:** 2026-12-10T23:22:18Z / not recorded
- **Requested by / task or thread:** SWP-R10 roadmap item
- **Commit / branch / PR:** 83ce9689157af02818b3b9c75d11a7e50a571209 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (bench test)
- **Machine:** other

## What was tested and why

SWP-R10 two-hop answer-relevance check: the sweep executor now rejects a reply whose cited slice does not support the answer before early-stopping. This run measured the fixed gate on the 2-question two-hop bench (Qwen2.5-Coder-1.5B, .nexus q8_0) with the gate on and off, with and without --confirm, and re-verified the NLI numbers after switching the contradiction to the BARE hypothesis ('This answers the question: X'), which scored 0.7259 for the correct gold kite answer under the old question-prefixed form and would have rejected a right answer.

## How it was run

Bench: tests/real/runtime/sweep_bench.py --set twohop, configs until_ranked_k3 (gate off) and gate1_k3 (gate on, min 0.35 / max 0.30). Cycle files from target/scratch/twohop_gate3, twohop_gate3_noconfirm and twohop_gate3_noconfirm2. NLI matrix from target/scratch/probe_matrix_final.json, probe_bare_contra.json and the pair probes run with target/release/examples/nli_gate_probe.exe on nli-minilm2-l6-h768.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Kite: exhausted both configs, outcomes [confirm_failed, not_found, not_found, not_found], 4 cycles each, correct=false. Cat: answered 1 cycle, s11, 'Pepper', correct=true, both configs. Cycle 0 gate1_k3 kite evidence: short='famous for is the village of Kestrel Bay.' bare=0.0314 pair=0.1796 bare_c=0.0486 accepted=false (rejected by floor). Cat: short='Pepper' bare=0.1265 pair=0.1265 bare_c=0.0238 accepted=true (substring path). No-gate cycles carry evidence=null. Honest result: the gate changed NO outcome on this 2-question bench -- the verbose confirm pass catches the kite restatement with or without the gate, and the cat answers both ways. The gate adds recorded rejection evidence and defense-in-depth for short answers and when the confirm pass is off.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

No product failure. The bench does not demonstrate the gate changing an outcome because the model's default cycle-0 answer is a verbose restatement (>8 words) that triggers the confirm pass regardless of the gate; with --confirm off the verbose branch still runs the confirm pass (sweep_exec.rs:1408 'if opts.confirm || verbose'), so a dedicated probe with a short wrong answer would be needed to show the gate winning. Pre-existing bench limitation: results.json does not emit the evidence snapshot into summary.md (only the per-cycle files).

## Verdict: pass

verdict: pass for the code fix and the measurements; the bench outcome comparison is negative by design (defense-in-depth)

## How to reproduce

cd /d/Github/nexus-engine && cargo build --release --bin nexus-runtime && python3 tests/real/runtime/sweep_bench.py --set twohop --binary target/release/nexus-runtime --models qwen2.5-coder-1.5b --configs until_ranked_k3,gate1_k3 --out target/scratch/twohop_gate4

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/probe_bare_contra_out.jsonl`: log of the run
- `logs/probe_matrix_final_out.jsonl`: log of the run
- `logs/summary.md`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-10_232218Z_runtime_83ce968`
