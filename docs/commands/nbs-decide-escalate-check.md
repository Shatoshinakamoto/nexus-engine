# `nbs_decide_escalate_check.sh`: a second model for the unsure answers (NBS-48, NXDB-74)

`scripts/real/nbs_decide_escalate_check.sh` checks `nexus-runtime decide --escalate-below` (see
[decide.md](decide.md)) with the built binaries. It makes three tiny GGUF models (one synthetic model from
`nexus-ollama synth`, and two copies with other output weights and more bytes), lets each answer 12 items alone, and
then works out every line of an escalating run from those plain answers: who was sure, what the second model said, the
confidence through the temperature, the reason and the proof. It expects:

1. **named second model:** sure items keep the first answer, unsure ones carry the second answer and the first one
   beside it; all three outcomes occur; when everything is sure the second model is not opened (a missing file does no
   harm); when nothing is sure every item is asked exactly twice; one question from the command line and names of your
   choice work too;
2. **a second model that can't be opened** (missing, or damaged): every line is printed, the unsure ones marked
   `next_model_failed`, exit code 1. A missing first model prints nothing;
3. **temperatures:** the confidence equals the one worked out here from the log-probabilities; a missing entry for a
   model or a kind, a temperature of 0, another file format and an unknown field stop the command;
4. **chosen by score:** the smallest larger model that is good enough is taken, with the content ids of the model and
   of the signed result as proof (both worked out here); a higher minimum takes the next larger one; nobody is taken
   above the best score, with too few questions, on other hardware, or when the lower end of the interval is asked for
   and not reached; the settings also work from the environment. Not taken: a model with a 99 % result signed by
   another key, a model of the same size as the first, a smaller one, one without a stored temperature
   (`not_calibrated`) and one that the operator's licence rule refuses (`licence`). A newer bad result takes a model
   out. A damaged file with a good result is chosen, fails to open, and ends with exit code 1;
5. **before a model is loaded:** options that do nothing alone or contradict each other (exit code 2), a missing
   choice, a wrong key or folder, an unknown benchmark, limits out of range, thresholds outside 0..1, the first model
   given as the second, `--compare-generate`, names with spaces or terminal escapes, and a bad last item. Nothing is
   printed on standard output and no model is loaded;
6. in every run: the question text and terminal escapes never appear on standard output or standard error.

With `NBS_REAL_DIR` it runs the same comparison on real models: the smallest file answers alone, the file with the best
`gsm8k` score answers alone, and the smallest escalates to the one its score chooses. Every line is checked in the same
way, and the script prints the right answers and the seconds of the three runs. One point above the best score no second
model may be taken.

| Variable | Required | Meaning |
|---|---|---|
| `NEXUS_RUNTIME_BIN` | no | built `nexus-runtime`; built with cargo when unset. Use a release build with `NBS_REAL_DIR` |
| `NEXUS_BENCH_BIN` | no | built `nexus-bench` (signs the results); built with cargo when unset |
| `NEXUS_SHARE_BIN` | no | built `nexus-share` (gives the content ids); built with cargo when unset |
| `NEXUS_OLLAMA_BIN` | no | built `nexus-ollama` (makes the synthetic model); built with cargo when unset |
| `CARGO_TARGET_DIR` | no | where cargo puts the builds when a binary variable is unset (default `target`) |
| `NBS_REAL_DIR` | no | folder with `models/` (two or more GGUF files), `rec/` (their signed `gsm8k` results, one key), `items.jsonl` (decision items with answers) and `temps.json` (from `nxdb escalate fit`; models under their file names without `.gguf`). An empty `rec/` stops the script with a sentence that says so |
| `NBS_REAL_THRESHOLD` | no | threshold for the real models, default `0.8` |

The script takes no flags. Privileges: an ordinary user. No network, no GPU. Everything is written to a temporary folder
that is removed on exit; the keys are throwaway; `HOME` is that folder and the caller's `NEXUS_*` settings are not
passed on. It runs for about a minute without real models. Exit code 0 and a last line
`PASS: nbs_decide_escalate_check`: pass; anything else: the Python assertion names the failed check.

```bash
bash scripts/real/nbs_decide_escalate_check.sh
NEXUS_RUNTIME_BIN=target/release/nexus-runtime NBS_REAL_DIR=/data/two-models NBS_REAL_THRESHOLD=0.7 \
  bash scripts/real/nbs_decide_escalate_check.sh
```

Security: the check proves on the real binary that an answer that was not confirmed is never `accept` and that a failed
second model is not a success (CWE-636), that only this computer's verified results choose a model and that the proof
names hashes (CWE-345), that no item is asked more than twice (CWE-835), that wrong settings cost no model load
(CWE-400), that the licence rule holds for a model nobody named (CWE-863), and that neither question text nor terminal
escapes reach the output (CWE-532, CWE-117, CWE-150).

Try a long run with real models on four items first; each question takes seconds on a small computer.

Test evidence: [`2026-12-22_162340Z_bench_1a699c7`](../../HistoryTest/runs/2026-12-22_162340Z_bench_1a699c7/RUN.md) (pass, with two real models; the numbers are in
[decision-primitives.md](../features/decision-primitives.md), section 8). Two earlier runs of the script stopped because
of the script itself, not the program: [`2026-12-22_161156Z_bench_9d09f01`](../../HistoryTest/runs/2026-12-22_161156Z_bench_9d09f01/RUN.md)
(the results folder was empty) and [`2026-12-22_161330Z_bench_9d09f01`](../../HistoryTest/runs/2026-12-22_161330Z_bench_9d09f01/RUN.md)
(it compared a stored temperature to the last digit; fractions are now compared to 12 digits).
