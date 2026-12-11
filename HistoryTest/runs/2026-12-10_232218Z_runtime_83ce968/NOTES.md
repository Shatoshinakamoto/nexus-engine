# Notes for 2026-12-10_232218Z_runtime_83ce968

## 2026-12-10 23:22 UTC

The gate's separating signals (bare hypothesis, MiniLM id2label index 0 = contradiction): bridge/'Mara Lind' 0.2106/0.3373 rejects (floor and cap); gold kite s09 2-sent 0.6517/0.1768 and 4-sent 0.5022/0.0655 accept; gold cat s11 1-sent 0.3879/0.0152 accepts; cat 4-sent 0.1265/0.0238 accepts via the substring path; clerk s03 0.0038/0.2123 and filler s04 0.0077/0.2760 reject on the floor alone. Pair path max for the kite two-hop is 0.3062 (clause) / 0.2902 (full sentence), still below the 0.35 floor, so the gate never relies on the pair for this two-hop. Also fixed in this run: cap358 cross-device hard-link fallback (copy on raw_os_error 17) and cap376 real-Python resolution (NEXUS_PYTHON or Python314 path).

## 2026-12-10 23:24 UTC

Commands actually run in this session: (1) cargo build --release --bin nexus-runtime (clean, only pre-existing deprecation warnings); (2) tests/real/runtime/sweep_bench.py --set twohop --binary target/release/nexus-runtime --models qwen2.5-coder-1.5b --configs until_ranked_k3,gate1_k3 --out target/scratch/twohop_gate3 (results.json, summary.md, metrics.json, cycles-000..003, extras); (3) the same with --confirm off into target/scratch/twohop_gate3_noconfirm and _noconfirm2; (4) target/release/examples/nli_gate_probe.exe <model_dir> <cases.json> on target/scratch/probe_matrix_final.json, probe_bare_contra.json, probe_pair_final.json, probe_cat_final.json, probe_kite_variants.json, probe_cat_variants.json (all outputs recorded in target/scratch/*_out.jsonl). The bench does not emit the evidence snapshot into results.json/summary.md; the cycle files under target/scratch/twohop_gate3/cycles-*.json carry it. gitleaks is not installed on this machine; the built-in hard_hits scan over the run folder returned 0 hits and 'python3 scripts/history_test.py verify' returned 1944 runs checked, 0 problem groups.

## 2026-12-10 23:38 UTC

2026-12-10 follow-up: tests/real/runtime/sweep_bench.py now emits the gate's evidence snapshot into results.json rows (when a cycle carries evidence) and adds a 'rejected evidence' column to summary.md, showing '-' for configs that ran without the gate. Smoke-verified end to end: target/scratch/smoke_gate_col (one twohop kite question, gate1_k3) prints results.json with evidence {accepted:false, bare_entailment:0.0314, paired_entailment:0.1796, question_contradiction:0.0486, short_answer:'famous for is the village of Kestrel Bay.', short_words:8} and summary.md '| gate1_k3 | 0/1 | 0 | 4.0 | 1558 | 31 | 1/1 |'. The run folder 2026-12-10_232218Z_runtime_83ce968 keeps the pre-change results.json as recorded evidence of the bench itself; the column was verified with the smoke folder.

## 2026-12-10 23:41 UTC

2026-12-10 verification after the comment/param renames: cargo test --release -p nexus-runtime --lib sweep_plus -> 16 passed, 0 failed (including evidence_check_thresholds_reject_the_bridge_and_accept_the_answer); cargo test --release -p nexus-runtime --test fourth_mode_ix_x_real swp_r10 with NEXUS_REAL_MODELS set -> 1 passed (1.52 s). The real-model suite (all 5 tests) is re-run with the env var in the same pass; the full lib suite result follows.

## 2026-12-10 23:44 UTC

2026-12-10 docs verification: scripts/docs-tests.py -> rc 0, all six doc checks PASS (master roadmap index, core files/specs mirror, features seven sections, commands/config/files, static scan no hardcoded secrets, relative links and index completeness) after the CHANGELOG/SECURITY-LOG/feature/roadmap edits.

## 2026-12-10 23:46 UTC

2026-12-10 full nexus-runtime suite after the comment/param renames and the bench column: 118 passed, 1 failed (cap547_reactive_sentinel_subscription_api: expected 400, got 403 at tests/fourth_mode_cap_contracts.rs:5247). That failure is pre-existing and unrelated (verified earlier by stash: it fails identically with the SWP-R10 changes stashed). The full real-model integration suite fourth_mode_ix_x_real passes 5/5 (cap340, cap358, cap376, cap382, swp_r10) in 323 s with NEXUS_REAL_MODELS set. Docs tests pass 6/6.
