# LiveCodeBench method: the main way NEXUS tests models and measures improvements (`LCB-*`)

**Owner standing rule, 2026-12-12:** LiveCodeBench-style testing is NEXUS's main method for test runs and for
measuring score improvements, for every model test and every model format. This page says what that means in
practice, what it can and cannot measure, and how to run it. Harness: [`scripts/lcb/`](../../scripts/lcb/)
([command page](../commands/nexus-lcb.md)). The rule also lives in
[`docs/project-memory/STANDING-RULES.md`](../project-memory/STANDING-RULES.md) section 4.

## 1. What LiveCodeBench is

[LiveCodeBench](https://github.com/LiveCodeBench/LiveCodeBench) (MIT) collects programming problems from LeetCode,
AtCoder and Codeforces contests **with their release dates**, grades generated Python by running hidden tests, and
reports pass@1. The date is the point: a model is scored on problems released after its training cutoff, so the
score is not memorisation. Releases (dataset `livecodebench/code_generation_lite`):

| Release | Problems | Window | File |
|---|---|---|---|
| v1 | 400 | 2023-05 to 2024-03 | `test.jsonl` |
| v2 | +111 (511) | to 2024-05 | `test2.jsonl` |
| v3 | +101 (612) | to 2024-07 | `test3.jsonl` |
| v4 | +101 (713) | to 2024-09 | `test4.jsonl` |
| v5 | +167 (880) | to 2025-01 | `test5.jsonl` |
| v6 | +175 (1,055) | to 2025-04 | `test6.jsonl` (112 AtCoder, 63 LeetCode; 43 easy, 52 medium, 80 hard) |

Scenarios upstream: code generation (main), self-repair, test-output prediction, code execution.

**Honest limit, December 2026:** the newest official release ends in April 2025. Every model released in 2026 may
have seen those problems in training, so a v6 score is no longer contamination-free for new models. Scores stay
comparable *between NEXUS runs of the same model* (formats, runtimes, optimisations), which is what the rule is
mainly for. For comparisons between different models, the harness reports the window used and LCB-7 adds a fresh
problem set.

## 2. The rule in practice

| Situation | What to run | Pass condition |
|---|---|---|
| **Format parity** (GGUF direct vs `.nexus` vs `.nxm` vs `.dbrt` vs NXDB) | Same problems, same sampler, same seed on each path; `compare` | `per_problem_identical: true`, or bit-identical logits from the parity test plus a pass@1 delta interval that contains 0 |
| **Runtime or kernel change** (quantisation, speculation, routing, KV, catdb context, sweep modes) | Baseline commit vs new commit, same model and problems; `compare` | Report the delta and its 95% interval. Owner rules 2026-12-06 and 2026-12-13 apply: judge every change on Speed, Accuracy and Usage (tokens, RAM, disk, compute). A score gain whose interval is above 0 is kept even when it is slower, as a switchable option ([accuracy retest](../research/accuracy-retest-dropped-items.md)); a speed change must keep the score equal within the interval |
| **New model or family support** | `smoke` set first (20 easy, n=1), then `standard` | Archived score; compared with the model's published number where one exists, with the settings difference written down |
| **Model vs model** (e.g. TwIL-8B vs Claude Opus 5.5) | Identical problems, the model's recommended sampler, same grader | Report both with intervals and the contamination note |
| **Non-code models** (vision, audio, diffusion, embeddings) | LiveCodeBench itself does not apply. Use the same *method*: dated, automatically graded tasks, pass@k or an exact metric, archived per run (LCB-8 defines the per-modality sets) | Same archiving and delta rules |

Problem sets (built with `nexus_lcb.py select`, seeds fixed so everyone runs the same problems):

| Set | Definition | Use |
|---|---|---|
| `smoke` | v6, 20 easy, seed 1 | Every change, cloud CPU |
| `standard` | v6, 100 stratified (easy/medium/hard in release proportion), seed 0 | Every merge that touches runtime, formats or models |
| `full-v6` | v6, all 175 | Release checks, PC GPU |
| `full` | v1..v6, 1,055 | Model comparisons with published numbers, PC GPU |

## 3. What every run must record

Model file SHA-256 and format, quantisation, runtime commit, endpoint, release file SHA-256, date window, problem
set and seed, n, temperature, top-p, max tokens, thinking on/off and the chat-template prefix used, grader timeout,
hardware, wall time, tokens generated. `gen` writes usage and timing per sample; the rest goes in the HistoryTest
run (`scripts/history_test.py run --kind eval`), which every report links.

## 4. Grading and safety

* Comparison rules follow the official grader (stripped lines, Decimal element-wise; functional `==` after
  tuple->list; first failure stops; 6 s per test).
* Generated code is hostile until proven otherwise: each problem is graded in a new user + network namespace
  (`unshare -rn`, no network), with CPU, memory, file-size, file-count and process limits, an empty environment and a
  throwaway folder. Each test runs the solution in its own process that never sees the expected output, so a solution
  cannot fake a pass by printing one. This is stronger than upstream (which grades in-process) and is checked against
  the official grader by LCB-3.
* Upstream private tests are pickled. The harness decodes them with an opcode allow-list and an unpickler that
  refuses every global (CWE-502).
* On Windows the namespace sandbox does not exist: PC runs grade inside WSL or a throwaway VM (LCB-PC-1).

## 5. Time budget per run (from `nxdb bound`, best case)

| Model | Machine | ~Seconds per 1k tokens | Smoke (20 x ~1k) | Reasoning models (~20-30k tokens per problem) |
|---|---|---|---|---|
| 1.5B coder Q4 | cloud 4 vCPU | ~60-80 s measured (while compiling) | ~25 min | n/a |
| TwIL-8B Q4 | 5900X CPU | ~110 s | ~40 min | ~1 hour per problem: not practical |
| TwIL-8B Q4/Q8 | 24 GB GPU | ~6 s | ~2 min | ~3 min per problem: `full-v6` ~9 h |

So reasoning models are scored on the PC GPU; the cloud runs `smoke` with non-reasoning models and checks the harness.

## 6. Rows

| Id | Task | Status |
|---|---|---|
| LCB-0 | Method page, standing rule | done 2026-12-12 |
| LCB-1 | Harness: fetch/select/gen/eval/score/compare, sandboxed grader, unit tests | done 2026-12-12 (16 tests) |
| LCB-2 | First real run on the native runtime (Qwen2.5-Coder-1.5B, `smoke`) | see HistoryTest run linked in the changelog |
| LCB-3 | Agreement with the official `lcb_runner` grader on the same samples (PC or cloud with its deps) | open |
| LCB-4 | Format-parity runs for every format the runtime loads, starting with TwIL-8B GGUF vs `.dbrt` (TWL rows) | open (PC GPU) |
| LCB-5 | Desktop: run `smoke` / `standard` from the Develop or Quality tab, show the delta card | open |
| LCB-6 | Other scenarios (self-repair, test-output prediction, code execution) | open |
| LCB-7 | Fresh problem set after April 2025 with the same format (public contest problems, licence checked, or owner-written) | open |
| LCB-8 | LCB-style sets for vision, audio, diffusion and embeddings | open |
| LCB-9 | Claude Opus 5.5 column via the API (key from an environment variable, cost shown before the run) | open |
| LCB-PC-1 | PC runs inside WSL or a VM sandbox, GPU rules apply (never stall the display GPU) | open |
