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
                                            [--seed S] [--request-timeout SEC]
python3 -I scripts/lcb/nexus_lcb.py eval    --problems problems.jsonl --samples samples.jsonl --out results.jsonl [--timeout SEC]
python3 -I scripts/lcb/nexus_lcb.py score   --results results.jsonl [--k 1 5 ...] [--out summary.json]
python3 -I scripts/lcb/nexus_lcb.py compare --a results_a.jsonl --b results_b.jsonl [--bootstrap N] [--seed S]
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
| eval | `--timeout` | seconds | 6 | | Per test case (LiveCodeBench default) |
| score | `--k` | ints | 1 | <= n | pass@k values (unbiased estimator), Wilson 95% interval |
| compare | `--bootstrap` | int | 2000 | | Paired bootstrap resamples for the pass@1 delta interval |

**Security implications.** `gen --endpoint` with `http://` sends prompts in clear text: use loopback for local
runtimes and `https://` for remote APIs. `eval` executes untrusted code; on hosts without user namespaces it prints a
WARNING and runs without network isolation (rlimits still apply): do not run `eval` there on untrusted samples.

**Environment variables.** Only the one named by `--api-key-env`. **Exit codes:** 0 ok, 1 error, 2 usage.
**Output:** JSONL per sample / result, JSON summaries on stdout; progress on stderr.

## Examples

```sh
# smoke set on the native runtime
python3 -I scripts/lcb/nexus_lcb.py fetch --file test6.jsonl --out-dir ~/lcb-data
python3 -I scripts/lcb/nexus_lcb.py select --release ~/lcb-data/test6.jsonl --difficulty easy --count 20 --seed 1 --out smoke.jsonl
nexus-runtime serve --models-dir ~/models --host 127.0.0.1 --port 11500 &
python3 -I scripts/lcb/nexus_lcb.py gen --problems smoke.jsonl --out s.jsonl --endpoint http://127.0.0.1:11500 --model my-model
python3 -I scripts/lcb/nexus_lcb.py eval --problems smoke.jsonl --samples s.jsonl --out r.jsonl
python3 -I scripts/lcb/nexus_lcb.py score --results r.jsonl

# format parity: same model as GGUF and as .dbrt
python3 -I scripts/lcb/nexus_lcb.py compare --a r_gguf.jsonl --b r_dbrt.jsonl

# comparison column from a remote API (key only from the environment)
python3 -I scripts/lcb/nexus_lcb.py gen --problems standard.jsonl --out opus.jsonl --endpoint https://api.example \
  --model MODEL --api-key-env MY_API_KEY --temperature 1.0 --max-tokens 32000
```

Tests: `python3 -I scripts/lcb/test_nexus_lcb.py` (16 tests: safe decoding, extraction, grading pass/wrong/timeout/
runtime error, forged-result refusal, network refusal, pass@k and Wilson maths).
