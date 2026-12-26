# `scripts/lcb/nexus_lcb.py` - LiveCodeBench harness (NEXUS main test method)

**Purpose.** Runs the LiveCodeBench method against any OpenAI-compatible endpoint (the native `nexus-runtime serve`
first) and scores the result with confidence intervals. Why and when: [LiveCodeBench method](../qa/livecodebench-method.md).
**Privileges:** normal user. Grading uses `unshare -rn` (an unprivileged user + network namespace); no root needed.
If the kernel refuses unprivileged user namespaces, `eval` prints a warning and runs **without network isolation**
(the other limits still apply). Only grade on a machine where that is acceptable.
**Dependencies:** Python 3.11+ standard library only.

**Synopsis.**

```
python3 -I scripts/lcb/nexus_lcb.py fetch   --file test6.jsonl --out-dir DIR
python3 -I scripts/lcb/nexus_lcb.py select  --release FILE [FILE...] --out problems.jsonl [--start-date D] [--end-date D]
                                            [--platform atcoder|leetcode|codeforces ...] [--difficulty easy|medium|hard ...]
                                            [--count N] [--seed S]
python3 -I scripts/lcb/nexus_lcb.py gen     --problems problems.jsonl --out samples.jsonl --endpoint URL --model NAME
                                            [--api-key-env VAR] [--n N] [--temperature T] [--top-p P] [--max-tokens M]
                                            [--seed S] [--request-timeout SEC] [--max-think-tokens N] [--alternatives]
python3 -I scripts/lcb/nexus_lcb.py run     (all options of gen) --results results.jsonl [--wip N] [--timeout SEC]
python3 -I scripts/lcb/nexus_lcb.py eval    --problems problems.jsonl --samples samples.jsonl --out results.jsonl [--timeout SEC]
python3 -I scripts/lcb/nexus_lcb.py score   --results results.jsonl [--k 1 5 ...] [--out summary.json]
python3 -I scripts/lcb/nexus_lcb.py compare --a results_a.jsonl --b results_b.jsonl [--bootstrap N] [--seed S]
python3 -I scripts/lcb/nexus_lcb.py speed   --a samples_a.jsonl --b samples_b.jsonl [--bootstrap N] [--seed S]
```

## Options

| Subcommand | Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|---|
| fetch | `--file` | name | required | `test.jsonl`, `test2.jsonl` .. `test6.jsonl` | Release file to download from `livecodebench/code_generation_lite` |
| fetch | `--out-dir` | path | required | | Folder for the file and its `.meta.json` (size, SHA-256, time) |
| select | `--release` | paths | required | release files | Files to read |
| select | `--start-date`, `--end-date` | `YYYY-MM-DD` | none | | Contest date window (contamination control) |
| select | `--platform` | names | all | `atcoder`, `leetcode`, `codeforces` | Filter |
| select | `--difficulty` | names | all | `easy`, `medium`, `hard` | Filter |
| select | `--count` | int | 0 (all) | >= 0 | Stratified sample size |
| select | `--seed` | int | 0 | | Sampling seed (fixes the problem set) |
| gen | `--endpoint` | URL | required | http(s) | Base URL; `/v1/chat/completions` is appended |
| gen | `--model` | string | required | | Model id the endpoint knows |
| gen | `--api-key-env` | env var name | none | | Name of the environment variable holding an API key; the key is never printed or written |
| gen | `--n` | int | 1 | >= 1 | Samples per problem |
| gen | `--temperature` | float | 0.2 | | LiveCodeBench default; use the model's recommended value for model comparisons |
| gen | `--top-p` | float | 0.95 | | |
| gen | `--max-tokens` | int | 2000 | >= 1 | Output budget; reasoning models need ~32k |
| gen | `--seed` | int | 0 | | Sample `s` uses seed + s |
| gen | `--request-timeout` | seconds | 7200 | | Per request |
| gen | `--max-think-tokens` | int | 0 (no cap) | 0 to 16384 | Thinking cap for reasoning models (`BML-11`, 2026-12-22): sends `nexus_max_think_tokens`, so the native runtime closes the `<think>` block after that many tokens and the model has to answer. The sample row then has `think` (`tokens`, `cues`, `capped`). Only for the native runtime and models with a thinking block; the runtime answers 400 otherwise, which is recorded as a failed sample. At 0 the field is not sent |
| gen | `--alternatives` | flag | off | `--n` up to 8, no thinking cap | All `--n` samples of a problem from one request to `/v1/nexus/alternatives` of the native runtime (`RTM-13`): the prompt is read once and the answers are written together. The samples equal those of single requests with the same seeds |
| run | `--results` | path | required | | Graded results, as `eval` writes them (`--out` still holds the samples) |
| run | `--wip` | int | 2 | 1 to 64 | Samples that may wait for grading; at the limit the writer waits |
| run | `--timeout` | seconds | 6 | | As for `eval` |
| eval | `--timeout` | seconds | 6 | | Per test case (LiveCodeBench default) |
| score | `--k` | ints | 1 | <= n | pass@k values (unbiased estimator), Wilson 95% interval |
| compare | `--bootstrap` | int | 2000 | | Paired bootstrap resamples for the pass@1 delta interval |
| speed | `--a`, `--b` | paths | required | `gen` output files | Baseline (A) and candidate (B) samples of the same problems (BSL-0, 2026-12-13) |
| speed | `--bootstrap`, `--seed` | int | 2000, 0 | | Resamples and seed for the 95 % interval of the throughput ratio |

**Security implications.** `gen --endpoint` with `http://` sends prompts in clear text: use loopback for local
runtimes and `https://` for remote APIs. `eval` executes untrusted code; on hosts without user namespaces it prints a
WARNING and runs without network isolation (rlimits still apply): do not run `eval` there on untrusted samples.

**Environment variables.** Only the one named by `--api-key-env`. **Exit codes:** 0 ok, 1 error, 2 usage.
**Output:** JSONL per sample / result, JSON summaries on stdout; progress on stderr. Files have LF line ends on every
system, so the same problems give the same file bytes (and SHA-256) on Windows and on Linux.

## Examples

```sh
# smoke set on the native runtime
python3 -I scripts/lcb/nexus_lcb.py fetch --file test6.jsonl --out-dir ~/lcb-data
python3 -I scripts/lcb/nexus_lcb.py select --release ~/lcb-data/test6.jsonl --difficulty easy --count 20 --seed 1 --out smoke.jsonl
nexus-runtime serve --models-dir ~/models --host 127.0.0.1 --port 11500 &
python3 -I scripts/lcb/nexus_lcb.py gen --problems smoke.jsonl --out s.jsonl --endpoint http://127.0.0.1:11500 --model my-model
python3 -I scripts/lcb/nexus_lcb.py eval --problems smoke.jsonl --samples s.jsonl --out r.jsonl
python3 -I scripts/lcb/nexus_lcb.py score --results r.jsonl

# speed-up check for an exact (lossless) change: same greedy completions, tokens/s ratio with a 95 % interval
python3 -I scripts/lcb/nexus_lcb.py gen --problems smoke.jsonl --out base.jsonl --endpoint http://127.0.0.1:11500 --model my-model --temperature 0
#   ... restart the runtime with the switch on (for example NEXUS_SPECULATIVE=suffix), then:
python3 -I scripts/lcb/nexus_lcb.py gen --problems smoke.jsonl --out cand.jsonl --endpoint http://127.0.0.1:11500 --model my-model --temperature 0
python3 -I scripts/lcb/nexus_lcb.py speed --a base.jsonl --b cand.jsonl

# format parity: same model as GGUF and as .dbrt
python3 -I scripts/lcb/nexus_lcb.py compare --a r_gguf.jsonl --b r_dbrt.jsonl

# comparison column from a remote API (key only from the environment)
python3 -I scripts/lcb/nexus_lcb.py gen --problems standard.jsonl --out opus.jsonl --endpoint https://api.example \
  --model MODEL --api-key-env MY_API_KEY --temperature 1.0 --max-tokens 32000
```

**`run`: write and test at the same time** (`RTM-15`, 2026-12-26). Two stations with a short line between them: the model
writes the next sample while the last one is graded in the same sandbox as `eval`. The two files are what `gen` and then
`eval` give. A stopped run continues where it was: graded samples are kept, and samples without a grade are graded first.
It prints the samples per hour, the time each station worked and the time the writer had to wait. If grading breaks, the
run ends with an error instead of writing on.

```sh
python3 -I scripts/lcb/nexus_lcb.py run --problems smoke.jsonl --out s.jsonl --results r.jsonl \
  --endpoint http://127.0.0.1:11500 --model my-model --n 3 --alternatives
```

What it saves is the test time, not the writing time. On 10 easy problems with Qwen2.5-Coder-1.5B the samples and grades
were the same as with `gen` and `eval`, and testing was 2.8 s of 150 s ([run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md)).

`speed` output (JSON): `pairs`, `identical_completions`, `all_identical`, `differing` (first 20 ids), `a_tok_per_s`,
`b_tok_per_s`, `throughput_ratio` (B/A over all completion tokens and wall seconds, prefill included),
`throughput_ratio_ci95`, `median_request_ratio`, token and second totals. Samples with an error or no timing are
skipped. Identity compares the completion text byte for byte, so it only proves "same tokens" for greedy runs.

Tests: `python3 -I -m unittest discover -s scripts/lcb` (33 tests: safe decoding, extraction, grading pass/wrong/
timeout/runtime error, forged-result refusal, network refusal, pass@k and Wilson maths, the stations of `run`,
`--alternatives`, plus the accuracy modes below).

`select` writes `n_public` per problem (2026-12-13): the first `n_public` entries of `tests` are the examples printed in
the problem statement. Older problem files lack it and are refused by `accuracy_modes.py`.

## Accuracy modes: `scripts/lcb/accuracy_modes.py` (ACC rows)

Owner rule 2026-12-13: an accuracy gain counts even when it is slower; every mode reports Speed, Accuracy and Usage.
Results and verdicts: [accuracy retest](../research/accuracy-retest-dropped-items.md). Each subcommand writes a
samples file (one sample per problem) for `nexus_lcb.py eval`, plus a stats JSON (model seconds, calls, tokens).

```
python3 -I scripts/lcb/accuracy_modes.py bestof   --problems P --samples S [S2 ...] --n N --out OUT --stats STATS
python3 -I scripts/lcb/accuracy_modes.py repair   --problems P --samples S --out OUT --stats STATS [--rounds R]
                                                  --endpoint URL --model NAME [--api-key-env VAR] [--temperature T]
                                                  [--top-p P] [--max-tokens N] [--seed S] [--request-timeout SEC]
                                                  [--extra-instruction TEXT]
python3 -I scripts/lcb/accuracy_modes.py escalate --problems P --small S_SMALL --big S_BIG --out OUT --stats STATS
```

| Subcommand | Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|---|
| all | `--problems` | path | required | file from `select` with `n_public` | Problems; refused without `n_public` (fail closed) |
| all | `--out`, `--stats` | paths | required | | Samples file for `eval`; stats JSON |
| bestof | `--samples` | paths | required | `gen` outputs | Candidates per problem, tried in file order then sample order |
| bestof | `--n` | int | required | 1..16 | Candidates considered; the first that passes the public tests is kept, else sample 0 |
| repair | `--samples` | path | required | `gen` output | Sample 0 of each problem is the starting answer |
| repair | `--rounds` | int | 2 | 1..5 | Repair turns while the public tests fail |
| repair | `--endpoint`, `--model`, `--api-key-env`, `--temperature` (0), `--top-p` (0.95), `--max-tokens` (1000), `--seed` (0), `--request-timeout` (7200), `--extra-instruction` | | | | Same meaning as in `gen` |
| escalate | `--small`, `--big` | paths | required | `gen` outputs | Keep the small answer when it passes the public tests, else take the big one |

**Security implications.** Modes only ever grade on PUBLIC tests (the examples printed in the statement); private
tests are used only by the final `eval`, so a mode cannot select on the answer key (CWE-345). Model code runs only
inside the same sandboxed grader as `eval` (CWE-94, NIST SC-7). `repair` shows the model its own program's output for
a public input (capped at 600 characters per field by the grader's detail mode, CWE-400) inside a fenced block
labelled as program output. `--endpoint` with `http://` should stay on loopback.

**Exit codes:** 0 ok, 1 error, 2 usage. **Output:** JSONL samples with `acc_*` fields; stats JSON.

```sh
# ACC-1 adaptive best-of-4: greedy first, 3 extra samples only where greedy fails its public tests
python3 -I scripts/lcb/nexus_lcb.py gen --problems P --out g.jsonl --endpoint E --model M --temperature 0
python3 -I scripts/lcb/nexus_lcb.py gen --problems fails.jsonl --out s.jsonl --endpoint E --model M --n 3 --temperature 0.8 --seed 100
python3 -I scripts/lcb/accuracy_modes.py bestof --problems P --samples g.jsonl s.jsonl --n 4 --out b.jsonl --stats b.json
# ACC-2 two repair rounds
python3 -I scripts/lcb/accuracy_modes.py repair --problems P --samples g.jsonl --rounds 2 --endpoint E --model M --out r.jsonl --stats r.json
# ACC-3 escalate small -> big
python3 -I scripts/lcb/accuracy_modes.py escalate --problems P --small g_small.jsonl --big g_big.jsonl --out e.jsonl --stats e.json
python3 -I scripts/lcb/nexus_lcb.py eval --problems P --samples e.jsonl --out e-eval.jsonl
```
