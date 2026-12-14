# LRN-PC-6: lesson summaries, before and after

39 lessons rewritten by a local Gemma 4 E2B test model on the CPU.

## 1. 018a9f4a

**Before**

> Lesson 018a9f4a for tool test:runtime-mpi-real-deepseek (verified). Error shape: integration tests in runtime-mpi-real-deepseek failed on cloud. Seen 1 time(s) from 2026-12-01 to 2026-12-01. Example: integration tests in runtime-mpi-real-deepseek failed on cloud. While: run 2026-12-01_105358Z_runtime-mpi-real-deepseek_4488bba: Mid-prompt injection on real DeepSeek-V2-Lite-Chat (MPI-2) | The command ended with exit code 101. | Not analysed in this record; see the logs…. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-01_110515Z_runtime-mpi-real-deepseek_062489a (commit 062489a2fba1): Mid-prompt injection on real DeepSeek-V2-Lite-Chat (MPI-2), with the DeepSeek-V2 chat format

**After**

> Integration tests in runtime-mpi-real-deepseek failed on cloud. The failure was Mid-prompt injection on real DeepSeek-V2-Lite-Chat (MPI-2) with the DeepSeek-V2 chat format, exiting with code 101. The issue passed again in run 2026-12-01_110515Z_runtime-mpi-real-deepseek_062489a (commit 062489a2fba1).

## 2. 0c281d35

**Before**

> Lesson 0c281d35 for tool test:runtime-mpx-tool (verified). Error shape: unit tests in runtime-mpx-tool failed on cloud. Seen 1 time(s) from 2026-12-05 to 2026-12-05. Example: unit tests in runtime-mpx-tool failed on cloud. While: run 2026-12-05_200506Z_runtime-mpx-tool_578b325: MPX-8 fixtures plus runtime library and mid-prompt regression | The command ended with exit code 101. | Not analysed in this record; see the logs.. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-05_200808Z_runtime-mpx-tool_578b325 (commit 578b3259aa01): MPX-8 integration tests (inject route, follow-ups, think, families) with no-fail-fast

**After**

> Unit tests in runtime-mpx-tool failed on cloud with exit code 101. The fix was MPX-8 integration tests (inject route, follow-ups, think, families) with no-fail-fast.

## 3. 0e05ef66

**Before**

> Lesson 0e05ef66 for tool test:runtime-training (verified). Error shape: unit tests in runtime-training failed on cloud. Seen 1 time(s) from 2026-11-30 to 2026-11-30. Example: unit tests in runtime-training failed on cloud. While: run 2026-11-30_101741Z_runtime-training_aadf915: NRT-10 full suite: nexus-runtime and nexus-ollama after slice-swept training | The command ended with exit code -15. | Not analysed in this record; see…. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-11-30_102622Z_runtime-training_aadf915 (commit aadf915c0859): NRT-10 full suite: nexus-runtime and nexus-ollama after slice-swept training and BF16 export

**After**

> Unit tests in runtime-training failed on cloud with exit code -15. The fix passed again in run 2026-11-30_102622Z_runtime-training_aadf915 (commit aadf915c0859).

## 4. 0e7e9f87

**Before**

> Lesson 0e7e9f87 for tool test:runtime-ar18-probe (verified). Error shape: bench tests in runtime-ar#-probe failed on cloud. Seen 1 time(s) from 2026-12-06 to 2026-12-06. Example: bench tests in runtime-ar18-probe failed on cloud. While: run 2026-12-06_111717Z_runtime-ar18-probe_78be8e0: AR-18 probe baseline: decode gaps during 4 long prefills | The command ended with exit code 1. | Not analysed in this record; see the logs.. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-06_111822Z_runtime-ar18-probe_bfe25cd (commit bfe25cd3bdd7): AR-18 probe baseline: stream slowdown during 4 long prefills

**After**

> Bench tests in runtime-ar18-probe failed on cloud. The failure was "AR-18 probe baseline: decode gaps during 4 long prefills". It passed again in run 2026-12-06_111822Z_runtime-ar18-probe_bfe25cd with the baseline "AR-18 probe baseline: stream slowdown during 4 long prefills".

## 5. 0f8095ba

**Before**

> Lesson 0f8095ba for tool test:claude-ui-mpx-click (verified). Error shape: e#e tests in claude-ui-mpx-click failed on cloud. Seen 1 time(s) from 2026-12-02 to 2026-12-02. Example: e2e tests in claude-ui-mpx-click failed on cloud. While: run 2026-12-02_071134Z_claude-ui-mpx-click_4304ee0: Desktop click-through of follow-ups and context updates (MPX-5), cloud | The command ended with exit code 1. | Not analysed in this record; see the …. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-02_071625Z_claude-ui-mpx-click_7e32dab (commit 7e32dabd4eda): Desktop click-through of follow-ups and context updates (MPX-5), cloud, fresh data folder

**After**

> Error shape: e#e tests in claude-ui-mpx-click failed on cloud. The command ended with exit code 1. The fix passed again in run 2026-12-02_071625Z_claude-ui-mpx-click_7e32dab.

## 6. 187b0e7d

**Before**

> Lesson 187b0e7d for tool test:runtime-ogec (verified). Error shape: other tests in runtime-ogec failed on cloud. Seen 3 time(s) from 2026-12-01 to 2026-12-05; came back 1 time(s) after a fix. Example: other tests in runtime-ogec failed on cloud. While: run 2026-12-05_154231Z_runtime-ogec_b4050fc: OGEC-9: full nexus-runtime suite, no fail-fast | The command ended with exit code 101. | Not analysed in this record; see the logs.. Fix (test, confidence 0.66, verified 2 time(s)): passed again in run 2026-12-05_200129Z_runtime-ogec_e8d0c2b (commit e8d0c2be287c): OGEC-13: real SD-Turbo efferent profile written, verified and refused when tampered

**After**

> Other tests in runtime-ogec failed on cloud. The failure was seen 3 times and returned 1 time after a fix. The fix was OGEC-13: real SD-Turbo efferent profile written, verified and refused when tampered.

## 7. 1989a869

**Before**

> Lesson 1989a869 for tool test:fourth-mode-swarm-sweeps (verified). Error shape: unit tests in fourth-mode-swarm-sweeps failed on cloud. Seen 1 time(s) from 2026-12-07 to 2026-12-07. Example: unit tests in fourth-mode-swarm-sweeps failed on cloud. While: run 2026-12-07_221127Z_fourth-mode-swarm-sweeps_4fd803b: Fourth mode Domains I-II + sweep routes + grid rows: 65 contract tests (evidence run) | The command ended with exit code 101. | Not analysed in…. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-07_221143Z_fourth-mode-swarm-sweeps_3b7fbf2 (commit 3b7fbf24a1c3): Fourth mode Domains I-II + sweep routes + grid rows: 65 contract tests (evidence run)

**After**

> Unit tests in fourth-mode-swarm-sweeps failed on cloud with exit code 101. The issue passed again in run 2026-12-07_221143Z_fourth-mode-swarm-sweeps_3b7fbf2 (commit 3b7fbf24a1c3).

## 8. 292072f5

**Before**

> Lesson 292072f5 for tool test:runtime-nns-duplex-real (verified). Error shape: integration tests in runtime-nns-duplex-real failed on cloud. Seen 1 time(s) from 2026-12-02 to 2026-12-02. Example: integration tests in runtime-nns-duplex-real failed on cloud. While: run 2026-12-02_044559Z_runtime-nns-duplex-real_7e2eed8: NNS-8 duplex voice, first attempt (Whisper inside the ears receptor) | | Test design fault: it stopped collecting after the first utterance, so…. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-02_044650Z_runtime-nns-duplex-real_7e2eed8 (commit 7e2eed8a): NNS-8 duplex voice: barge-in, full transcript, idle 0 CPU (no lead silence)

**After**

> Integration tests in runtime-nns-duplex-real failed on cloud. The test design fault was stopping collection after the first utterance. The fix passed again in run 2026-12-02_044650Z_runtime-nns-duplex-real_7e2eed8 (commit 7e2eed8a).

## 9. 3baadb56

**Before**

> Lesson 3baadb56 for tool test:swarm (verified). Error shape: manual tests in swarm failed on cloud. Seen 1 time(s) from 2026-12-01 to 2026-12-01. Example: manual tests in swarm failed on cloud. While: run 2026-12-01_063755Z_swarm_b6f3af3: SWM-1 real public STUN probe from the cloud container | The command ended with exit code 1. | No server answered: the cloud container's network allows only HTTPS …. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-01_100744Z_swarm_b4a28eb (commit b4a28eb24857): SWM-2 nexus-stuns static build runs unprivileged (UID 10001, no capabilities)

**After**

> Manual tests in swarm failed on cloud with exit code 1. The fix was SWM-2 nexus-stuns static build runs unprivileged (UID 10001, no capabilities).

## 10. 3e379f13

**Before**

> Lesson 3e379f13 for tool test:claude-ui (verified). Error shape: unit tests in claude-ui failed on cloud. Seen 1 time(s) from 2026-12-07 to 2026-12-07. Example: unit tests in claude-ui failed on cloud. While: run 2026-12-07_044237Z_claude-ui_2ec35a1: claude-ui unit tests with the Coordinator panel | The command ended with exit code 1. | Not analysed in this record; see the logs.. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-07_044350Z_claude-ui_2ec35a1 (commit 2ec35a13f34e): re-run of the one failed UI test after adding coord calls to it

**After**

> Unit tests in claude-ui failed on cloud. The fix was re-running the failed UI test after adding coord calls to it.

## 11. 416e35b0

**Before**

> Lesson 416e35b0 for tool test:runtime-qwen35-35b (verified). Error shape: integration tests in runtime-qwen#-#b failed on pc. Seen 1 time(s) from 2026-12-02 to 2026-12-02. Example: integration tests in runtime-qwen35-35b failed on pc. While: run 2026-12-02_024142Z_runtime-qwen35-35b_7d98355: Qwen3.5 35B-A3B MoE runs natively on the owner's PC (CPU) | | qwen35_answers_natively: the chat answer opened with a <think> block and the test's 24…. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-02_030144Z_runtime-qwen35-35b_6aac4f2 (commit 6aac4f2c6466): Qwen3.5 35B-A3B MoE native on the owner's PC, thinking-aware chat check

**After**

> Integration tests in runtime-qwen#-#b failed on pc. The fix was run 2026-12-02_030144Z_runtime-qwen35-35b_6aac4f2 (commit 6aac4f2c6466). This run passed with Qwen3.5 35B-A3B MoE native on the owner's PC.

## 12. 43d74f63

**Before**

> Lesson 43d74f63 for tool test:runtime-cpu-kernels (verified). Error shape: bench tests in runtime-cpu-kernels failed on cloud. Seen 1 time(s) from 2026-12-06 to 2026-12-06. Example: bench tests in runtime-cpu-kernels failed on cloud. While: run 2026-12-06_214357Z_runtime-cpu-kernels_ff5e674: exact decode: per-block vs 8-rows vs 8-blocks horizontal sums, cloud A/B | The command ended with exit code 1. | Not analysed in this record; see th…. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-06_214614Z_runtime-cpu-kernels_1b28e76 (commit 1b28e768386d): exact decode: per-block vs 8-rows vs 8-blocks horizontal sums, cloud A/B

**After**

> Bench tests in runtime-cpu-kernels failed on cloud. The fix passed again in run 2026-12-06_214614Z_runtime-cpu-kernels_1b28e76. The exact decode was per-block vs 8-rows vs 8-blocks horizontal sums, cloud A/B.

## 13. 46357712

**Before**

> Lesson 46357712 for tool test:nxz-fuzz (verified). Error shape: scan tests in nxz-fuzz failed on cloud. Seen 1 time(s) from 2026-11-30 to 2026-11-30. Example: scan tests in nxz-fuzz failed on cloud. While: run 2026-11-30_094913Z_nxz-fuzz_f65845d: NT-13 fuzz_nxz 120 s | The command ended with exit code 1. | Not analysed in this record; see the logs.. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-11-30_100649Z_nxz-fuzz_a870469 (commit a870469): NT-13 fuzz_nxz 120 s (after empty-input fix)

**After**

> The error shape was "scan tests in nxz-fuzz failed on cloud." The fix was an "empty-input fix." The fix passed again in run 2026-11-30_100649Z_nxz-fuzz_a870469.

## 14. 49cee094

**Before**

> Lesson 49cee094 for tool test:runtime-diffusion (verified). Error shape: integration tests in runtime-diffusion failed on cloud. Seen 1 time(s) from 2026-12-01 to 2026-12-01. Example: integration tests in runtime-diffusion failed on cloud. While: run 2026-12-01_145349Z_runtime-diffusion_632b2e8: Diffusion pre-step skip hook on real SD 2.1-base, plus image library tests | The command ended with exit code 101. | Not analysed in this record; see …. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-01_145739Z_runtime-diffusion_632b2e8 (commit 632b2e8f3d32): Diffusion pre-step skip hook on real SD 2.1-base, plus image library tests (rerun after compile fix)

**After**

> Integration tests in runtime-diffusion failed on cloud. The command ended with exit code 101. The issue passed again in run 2026-12-01_145739Z_runtime-diffusion_632b2e8.

## 15. 64e07533

**Before**

> Lesson 64e07533 for tool test:claude-rust-coord-e2e (verified). Error shape: e#e tests in claude-rust-coord-e#e failed on cloud. Seen 1 time(s) from 2026-12-07 to 2026-12-07. Example: e2e tests in claude-rust-coord-e2e failed on cloud. While: run 2026-12-07_064245Z_claude-rust-coord-e2e_4d9966d: CWF-12 reply budget: coord unit tests + 3-process MCP e2e | The command ended with exit code 1. | Not analysed in this record; see the logs.. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-07_064339Z_claude-rust-coord-e2e_4d9966d (commit 4d9966df7bf5): CWF-12 reply budget: coord unit tests + 3-process MCP e2e

**After**

> Error shape: e#e tests in claude-rust-coord-e#e failed on cloud. Fix: passed again in run 2026-12-07_064339Z_claude-rust-coord-e2e_4d9966d (commit 4d9966df7bf5).

## 16. 68e15080

**Before**

> Lesson 68e15080 for tool test:fourth-mode-caps (verified). Error shape: unit tests in fourth-mode-caps failed on cloud. Seen 15 time(s) from 2026-12-07 to 2026-12-08; came back 8 time(s) after a fix. Example: unit tests in fourth-mode-caps failed on cloud. While: run 2026-12-08_063036Z_fourth-mode-caps_8d617c4: FM-V evidence: all 39 TEST_FILES incl. IX-X deep grids CAP-9861..11860 | The command ended with exit code 1. | Not analysed in this record; see the log…. Fix (test, confidence 0.67, verified 9 time(s)): passed again in run 2026-12-08_070859Z_fourth-mode-caps_0e6e76c (commit 0e6e76cd8cdf): FM-V evidence: all 39 TEST_FILES incl. IX-X deep grids CAP-9861..11860 (rerun after CAP-545 test fix)

**After**

> Unit tests in fourth-mode-caps failed on cloud. The fix passed again in run 2026-12-08_070859Z_fourth-mode-caps_0e6e76c.

## 17. 6ec43f9e

**Before**

> Lesson 6ec43f9e for tool test:runtime-admission (verified). Error shape: integration tests in runtime-admission failed on cloud. Seen 2 time(s) from 2026-12-07 to 2026-12-07. Example: integration tests in runtime-admission failed on cloud. While: run 2026-12-07_080906Z_runtime-admission_c7ae05c: R9 shortest-first admission default: batch/decode_loop unit tests + runtime_integration (re-run, disk freed) | The command ended with exit code 101. |…. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-07_081245Z_runtime-admission_777042b (commit 777042bad7ba): R9 shortest-first admission (preempted first) + runtime_integration

**After**

> Integration tests in runtime-admission failed on cloud, exit code 101. The fix was R9 shortest-first admission (preempted first) + runtime_integration. The fix passed again in run 2026-12-07_081245Z_runtime-admission_777042b (commit 777042bad7ba).

## 18. 7101e738

**Before**

> Lesson 7101e738 for tool test:runtime-voice-cascade-unit (verified). Error shape: unit tests in runtime-voice-cascade-unit failed on cloud. Seen 1 time(s) from 2026-12-07 to 2026-12-07. Example: unit tests in runtime-voice-cascade-unit failed on cloud. While: run 2026-12-07_221005Z_runtime-voice-cascade-unit_a8cfb94: UNX-RUN-07 cascade executor + API surface unit tests | The command ended with exit code 101. | Not analysed in this record; see the logs.. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-07_221046Z_runtime-voice-cascade-unit_a8cfb94 (commit a8cfb94003ac): UNX-RUN-07 cascade executor + API surface unit tests (rerun)

**After**

> Unit tests in runtime-voice-cascade-unit failed on cloud with exit code 101. The fix was passing again in run 2026-12-07_221046Z_runtime-voice-cascade-unit_a8cfb94.

## 19. 76301af1

**Before**

> Lesson 76301af1 for tool test:network-training-sybil (verified). Error shape: integration tests in network-training-sybil failed on cloud. Seen 1 time(s) from 2026-12-02 to 2026-12-02. Example: integration tests in network-training-sybil failed on cloud. While: run 2026-12-02_011257Z_network-training-sybil_0937efd: NT-10 Sybil lab negative control | The command ended with exit code 1. | Not analysed in this record; see the logs.. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-02_011343Z_network-training-sybil_0937efd (commit 0937efd): NT-10 Sybil lab negative control (re-run)

**After**

> Integration tests in network-training-sybil failed on cloud. The fix was passing again in run 2026-12-02_011343Z_network-training-sybil_0937efd (commit 0937efd). The original command ended with exit code 1.

## 20. 78142bb5

**Before**

> Lesson 78142bb5 for tool test:desktop-e2e (verified). Error shape: e#e tests in desktop-e#e failed on cloud. Seen 1 time(s) from 2026-12-01 to 2026-12-01. Example: e2e tests in desktop-e2e failed on cloud. While: run 2026-12-01_102438Z_desktop-e2e_f03d9a0: Real-window desktop click-through with the new screens (run 2 of the day, before the last test fixes) | | 6 Grow: refused because the cloud disk had 10.23 …. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-01_102451Z_desktop-e2e_aa089f2 (commit aa089f2207b2): Real-window desktop click-through with the new screens (final cloud run)

**After**

> e#e tests in desktop-e#e failed on cloud. Grow refused because the cloud disk had 10.23. The fix passed again in run 2026-12-01_102451Z_desktop-e2e_aa089f2 (commit aa089f2207b2).

## 21. 7b510f52

**Before**

> Lesson 7b510f52 for tool test:dp (verified). Error shape: unit tests in dp failed on cloud. Seen 1 time(s) from 2026-12-01 to 2026-12-01. Example: unit tests in dp failed on cloud. While: run 2026-12-01_101327Z_dp_04453c8: NT-06 DP-SGD, accountant, passive privacy budget, dp_required verify | The command ended with exit code 101. | Not analysed in this record; see the logs.. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-01_101919Z_dp_ab7940a (commit ab7940a5): NT-06 DP tests, rerun after the test fix

**After**

> Unit tests in dp failed on cloud. The fix passed again in run 2026-12-01_101919Z_dp_ab7940a (commit ab7940a5).

## 22. 92e92f0b

**Before**

> Lesson 92e92f0b for tool test:runtime-nns (verified). Error shape: unit tests in runtime-nns failed on cloud. Seen 1 time(s) from 2026-12-02 to 2026-12-02. Example: unit tests in runtime-nns failed on cloud. While: run 2026-12-02_060900Z_runtime-nns_38f17b7: NNS-9 RAM-held expert fix: regression test fails without the fix | | Not analysed in this record; see the logs.. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-02_061000Z_runtime-nns_38f17b7 (commit 38f17b78): NNS-9 RAM-held expert fix: nns_moe and nexus-ollama tests pass

**After**

> Unit tests in runtime-nns failed on cloud. The fix was NNS-9 RAM-held expert fix: nns_moe and nexus-ollama tests pass. The fix passed again in run 2026-12-02_061000Z_runtime-nns_38f17b7 (commit 38f17b78).

## 23. 9ccff767

**Before**

> Lesson 9ccff767 for tool test:runtime-latency (verified). Error shape: unit tests in runtime-latency failed on cloud. Seen 4 time(s) from 2026-12-06 to 2026-12-06. Example: unit tests in runtime-latency failed on cloud. While: run 2026-12-06_100407Z_runtime-latency_0f03178: Latency rounds merged + scheduler pacing (LAT-23): runtime, kernels, proxy, router9 tests | The command ended with exit code 101. | Not analysed in this…. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-06_203642Z_runtime-latency_32cba3b (commit 32cba3b1c7d4): LAT-11 prefill attention all items: runtime lib + batched suites

**After**

> Unit tests in runtime-latency failed on cloud. The command ended with exit code 101. The fix passed again in run 2026-12-06_203642Z_runtime-latency_32cba3b (commit 32cba3b1c7d4).

## 24. a01bd5c2

**Before**

> Lesson a01bd5c2 for tool test:runtime (verified). Error shape: other tests in runtime failed on cloud. Seen 1 time(s) from 2026-12-11 to 2026-12-11. Example: other tests in runtime failed on cloud. While: run 2026-12-11_101235Z_runtime_5005d38: runtime | The command ended with exit code 1. | Not analysed in this record; see the logs.. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-11_101439Z_runtime_5005d38 (commit 5005d38a5a81): runtime

**After**

> Error shape: other tests in runtime failed on cloud. The command ended with exit code 1. The fix passed again in run 2026-12-11_101439Z_runtime_5005d38 (commit 5005d38a5a81).

## 25. ab3ed2e3

**Before**

> Lesson ab3ed2e3 for tool test:develop-native-clickthrough (verified). Error shape: e#e tests in develop-native-clickthrough failed on cloud. Seen 6 time(s) from 2026-12-07 to 2026-12-08; came back 1 time(s) after a fix. Example: e2e tests in develop-native-clickthrough failed on cloud. While: run 2026-12-08_074806Z_develop-native-clickthrough_e8d6004: G-20 Import from the P2P-AI IDE on the Develop project page, run 1 | | harness xpath matched the app Settings button (fixed: scoped to the …. Fix (test, confidence 0.66, verified 2 time(s)): passed again in run 2026-12-08_074806Z_develop-native-clickthrough_e8d6004-2 (commit e8d6004b5bb7): G-20 Import from the P2P-AI IDE on the Develop project page, run 2

**After**

> e#e tests in develop-native-clickthrough failed on cloud 6 times. A fix was applied where harness xpath matched the app Settings button. The fix passed again in run 2026-12-08_074806Z_develop-native-clickthrough_e8d6004-2.

## 26. c0718ad9

**Before**

> Lesson c0718ad9 for tool test:router9-bench (verified). Error shape: bench tests in router#-bench failed on cloud. Seen 1 time(s) from 2026-12-06 to 2026-12-06. Example: bench tests in router9-bench failed on cloud. While: run 2026-12-06_073920Z_router9-bench_b170001: Setup benchmark run 1 (pre-fix build): found keep_alive and swarm-lead bugs | Run found real bugs; all fixed before commit and rerun in the router9-bench …. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-06_080039Z_router9-bench_b170001 (commit b170001f9017): Setup benchmark run 2 on 5 local models (could/couldn't per task)

**After**

> Bench tests in router9-bench failed on cloud. Fix passed in run 2026-12-06_080039Z_router9-bench_b170001.

## 27. c74f89da

**Before**

> Lesson c74f89da for tool test:claude-ui-mpx-click (verified). Error shape: e#e tests in claude-ui-mpx-click failed on pc. Seen 1 time(s) from 2026-12-03 to 2026-12-03. Example: e2e tests in claude-ui-mpx-click failed on pc. While: run 2026-12-03_222636Z_claude-ui-mpx-click_9020dba: Desktop click-through of follow-ups, context updates, queued undo, sentence-end boundary, and Keep going (MPX-5/MPX-6) | The command ended with exit…. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-03_223410Z_claude-ui-mpx-click_9020dba (commit 9020dbad84a5): Desktop click-through of follow-ups, context updates, queued undo, sentence-end boundary, and Keep going (MPX-5/MPX-6)

**After**

> Error shape: e#e tests in claude-ui-mpx-click failed on pc. Fix: passed again in run 2026-12-03_223410Z_claude-ui-mpx-click_9020dba (commit 9020dbad84a5).

## 28. d010c76d

**Before**

> Lesson d010c76d for tool test:drive-safeguards (verified). Error shape: unit tests in drive-safeguards failed on cloud. Seen 2 time(s) from 2026-12-06 to 2026-12-07; came back 1 time(s) after a fix. Example: unit tests in drive-safeguards failed on cloud. While: run 2026-12-07_082845Z_drive-safeguards_956790c: DRV-10 integrity watch: ledger, desktop slice-run gate, CLI, drive-health card | The command ended with exit code 101. | Not analysed in this record; s…. Fix (test, confidence 0.66, verified 2 time(s)): passed again in run 2026-12-07_083114Z_drive-safeguards_956790c (commit 956790c2f4f9): DRV-10 integrity watch (re-run after the registry count fix)

**After**

> Unit tests in drive-safeguards failed on cloud. The failure occurred during run 2026-12-07_082845Z_drive-safeguards_956790c with exit code 101. The issue was fixed in run 2026-12-07_083114Z_drive-safeguards_956790c (commit 956790c2f4f9).

## 29. d5f29e57

**Before**

> Lesson d5f29e57 for tool test:coord-wake-real (verified). Error shape: integration tests in coord-wake-real failed on cloud. Seen 1 time(s) from 2026-12-07 to 2026-12-07. Example: integration tests in coord-wake-real failed on cloud. While: run 2026-12-07_065736Z_coord-wake-real_f5e5140: CWF-8 real: coordinator turn message injected into a running answer (Qwen2.5 0.5B q8_0 + q4_k_m) | The command ended with exit code 101. | Not analysed …. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-07_065848Z_coord-wake-real_f5e5140 (commit f5e514051a07): CWF-8 real: coordinator turn message injected into a running answer (Qwen2.5 0.5B), re-run

**After**

> Integration tests in coord-wake-real failed on cloud. The error was CWF-8 real: coordinator turn message injected into a running answer (Qwen2.5 0.5B q8_0 + q4_k_m) | The command ended with exit code 101. The issue passed again in run 2026-12-07_065848Z_coord-wake-real_f5e5140 (commit f5e514051a07).

## 30. d7057ca6

**Before**

> Lesson d7057ca6 for tool test:runtime-sweep-http (verified). Error shape: bench tests in runtime-sweep-http failed on cloud. Seen 1 time(s) from 2026-12-07 to 2026-12-07. Example: bench tests in runtime-sweep-http failed on cloud. While: run 2026-12-07_055305Z_runtime-sweep-http_80f9480: Sweep HTTP bench on Gemma 4 E2B, stopped after 2 questions: the chat prompt made it reason out loud | | Root cause: the runtime opened Gemma 4 repli…. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-07_070218Z_runtime-sweep-http_e158430 (commit e158430b2537): Sweep HTTP bench on Gemma 4 E2B (real docs, desktop route): ranked till-answered and doubling

**After**

> Bench tests in runtime-sweep-http failed on cloud. The root cause was the runtime opening Gemma 4 repli…. It passed again in run 2026-12-07_070218Z_runtime-sweep-http_e158430.

## 31. d7c48bc3

**Before**

> Lesson d7c48bc3 for tool test:runtime-deepseek (verified). Error shape: e#e tests in runtime-deepseek failed on cloud. Seen 2 time(s) from 2026-11-30 to 2026-11-30. Example: e2e tests in runtime-deepseek failed on cloud. While: run 2026-11-30_110728Z_runtime-deepseek_b37ed22: NRT-3 real run 2: DeepSeek-Coder-V2-Lite answers natively with the DeepSeek pre-tokenizer | The command ended with exit code 1. | Not analysed in this …. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-11-30_111150Z_runtime-deepseek_50a3439 (commit 50a34390e2af): NRT-3 real run 3: DeepSeek-Coder-V2-Lite answers natively (final)

**After**

> e#e tests in runtime-deepseek failed on cloud. Run 2026-11-30_110728Z_runtime-deepseek_b37ed22 exited with code 1. Run 2026-11-30_111150Z_runtime-deepseek_50a3439 passed.

## 32. dc238850

**Before**

> Lesson dc238850 for tool test:embodb (verified). Error shape: other tests in embodb failed on cloud. Seen 1 time(s) from 2026-12-09 to 2026-12-09. Example: other tests in embodb failed on cloud. While: run 2026-12-09_044416Z_embodb_f4ec6d8: nexus-embodb EMB-1..4: atlas, ledger, code graph, MCP (incl. simulated-app and own-crates benchmarks) | The command ended with exit code 101. | Not analysed in t…. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-09_044515Z_embodb_2a887d0 (commit 2a887d07fc8b): nexus-embodb EMB-1..4 re-run after ledger cycle fix (atlas, ledger, code graph, MCP, benchmarks)

**After**

> Error shape: other tests in embodb failed on cloud. Run 2026-12-09_044416Z_embodb_f4ec6d8 ended with exit code 101. Fix: passed again in run 2026-12-09_044515Z_embodb_2a887d0 (commit 2a887d07fc8b).

## 33. e9de2faa

**Before**

> Lesson e9de2faa for tool test:runtime (verified). Error shape: unit tests in runtime failed on pc. Seen 1 time(s) from 2026-12-02 to 2026-12-02. Example: unit tests in runtime failed on pc. While: run 2026-12-02_204939Z_runtime_4eb55d3: nexus-runtime voice_clone_worker SWP-B6 Windows fix verification (2026-12-02) | The command ended with exit code 101. | Not analysed in this record; see the log…. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-02_205324Z_runtime_4eb55d3 (commit 4eb55d342352): nexus-runtime voice_clone_worker SWP-B6 Windows fix verification (2026-12-02)

**After**

> Unit tests in runtime failed on pc. The command ended with exit code 101. The fix passed again in run 2026-12-02_205324Z_runtime_4eb55d3 (commit 4eb55d342352).

## 34. ee8a0a7f

**Before**

> Lesson ee8a0a7f for tool test:desktop-native (verified). Error shape: e#e tests in desktop-native failed on cloud. Seen 9 time(s) from 2026-11-30 to 2026-11-30; came back 1 time(s) after a fix. Example: e2e tests in desktop-native failed on cloud. While: run 2026-11-30_194618Z_desktop-native_79a46e8: Desktop native click-through run 12 (7/8, element cap still hit) | A real failure of an incomplete fix, kept as evidence. | Check 7: the first fix switch…. Fix (test, confidence 0.66, verified 2 time(s)): passed again in run 2026-11-30_194900Z_desktop-native_5e96ea5 (commit 5e96ea5): Desktop native click-through: 8 of 8 pass incl. Updates (.nxu)

**After**

> e#e tests in desktop-native failed on cloud 9 times. A fix passed in run 2026-11-30_194900Z_desktop-native_5e96ea5. This fix was commit 5e96ea5.

## 35. ef67fe3a

**Before**

> Lesson ef67fe3a for tool test:runtime-embeddings (verified). Error shape: unit tests in runtime-embeddings failed on cloud. Seen 1 time(s) from 2026-11-30 to 2026-11-30. Example: unit tests in runtime-embeddings failed on cloud. While: run 2026-11-30_075930Z_runtime-embeddings_50ea14f: NRT-2 full suite: nexus-runtime and nexus-ollama after native embeddings | The command ended with exit code -15. | Not analysed in this record; see t…. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-11-30_080204Z_runtime-embeddings_5e6fd2e (commit 5e6fd2ec204c): NRT-2 full suite on main + #338: nexus-runtime and nexus-ollama

**After**

> Unit tests in runtime-embeddings failed on cloud. The command ended with exit code -15. The fix passed again in run 2026-11-30_080204Z_runtime-embeddings_5e6fd2e.

## 36. f31dc79b

**Before**

> Lesson f31dc79b for tool test:nexus-cli-agent (verified). Error shape: e#e tests in nexus-cli-agent failed on cloud. Seen 1 time(s) from 2026-12-07 to 2026-12-07. Example: e2e tests in nexus-cli-agent failed on cloud. While: run 2026-12-07_122000Z_nexus-cli-agent_2de97f9: CLI-2 development runs with Qwen2.5-Coder 1.5B (before the final code) | | No run fixed the bug. Runs 2-4: model echoed the flattened transcript and no…. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-07_122936Z_nexus-cli-agent_2de97f9 (commit 2de97f9a98fa): CLI-2 nexus agent real run, Qwen2.5-Coder 7B, three modes

**After**

> Error shape: e#e tests in nexus-cli-agent failed on cloud. No run fixed the bug. Fix: passed again in run 2026-12-07_122936Z_nexus-cli-agent_2de97f9 (commit 2de97f9a98fa).

## 37. f924486c

**Before**

> Lesson f924486c for tool test:desktop-mpi-window (verified). Error shape: e#e tests in desktop-mpi-window failed on pc. Seen 3 time(s) from 2026-12-01 to 2026-12-01. Example: e2e tests in desktop-mpi-window failed on pc. While: run 2026-12-01_150102Z_desktop-mpi-window_cf02f87: MPI-12 Add to answer in the real NEXUS Desktop window on Windows, run 3 (after the proxy stream-timeout fix) | | The click landed before the first t…. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-01_152447Z_desktop-mpi-window_ae05175 (commit ae05175980e2): MPI-12 Add to answer in the real NEXUS Desktop window on Windows: pass (run 4b)

**After**

> e#e tests in desktop-mpi-window failed on pc. The fix was run in run 2026-12-01_152447Z_desktop-mpi-window_ae05175. The result was pass (run 4b).

## 38. fb324c57

**Before**

> Lesson fb324c57 for tool test:runtime (verified). Error shape: integration tests in runtime failed on cloud. Seen 2 time(s) from 2026-12-01 to 2026-12-06; came back 1 time(s) after a fix. Example: integration tests in runtime failed on cloud. While: run 2026-12-06_055636Z_runtime_5e1e03d: nexus-runtime tests after AR-01 singleflight and AR-02 late prefix lookup | The command ended with exit code 101. | Not analysed in this record; see the logs.. Fix (test, confidence 0.66, verified 2 time(s)): passed again in run 2026-12-06_061114Z_runtime_5e1e03d (commit 5e1e03d125b5): Re-run of mpi_inject_http after a load-related failure in the full suite

**After**

> Integration tests in runtime failed on cloud. A fix was re-run of mpi_inject_http after a load-related failure in the full suite. Another fix was after merging main: runtime desktop task tests, swarm routes, nexus-ollama big_model.

## 39. fe5d1305

**Before**

> Lesson fe5d1305 for tool test:docs-tests (verified). Error shape: scan tests in docs-tests failed on cloud. Seen 1 time(s) from 2026-12-07 to 2026-12-07. Example: scan tests in docs-tests failed on cloud. While: run 2026-12-07_223937Z_docs-tests_37dc0fb: Docs tests incl. T2-F20-03 secret scan | The command ended with exit code 1. | Not analysed in this record; see the logs.. Fix (test, confidence 0.65, verified 1 time(s)): passed again in run 2026-12-07_224219Z_docs-tests_37dc0fb (commit 37dc0fbe860e): Docs tests incl. T2-F20-03 secret scan (after fixes)

**After**

> Scan tests in docs-tests failed on cloud. The fix passed again in run 2026-12-07_224219Z_docs-tests_37dc0fb (commit 37dc0fbe860e).

