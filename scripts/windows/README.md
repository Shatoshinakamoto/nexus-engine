# NEXUS Engine Windows 11 validation bundles

Two runners are provided. Use the **all-language runner** for the complete test
flow and the shareable diagnostic archive; use the focused Rust runner only when
you need a shorter Rust/Gateway pass.

## Recommended: all languages and complete evidence bundle

### Prerequisites

- Windows 11 with Python 3.10+, Node.js 22.5+ / npm, Git, and the Rust stable
toolchain (`cargo`, `rustfmt`, and `clippy`).
- Network access for npm/Python dependencies and Cargo crates that are not
already cached.
- Enough RAM/VRAM and free disk for the release build, E2E tests, Ollama inference, and a `.nexus` conversion of each selected model. Large 12B–30B models can require many tens of GB of disk and substantial memory and time; `q8_0` conversions can be larger than the source. Converted files are retained in the run folder. **The default plan now includes three large models; check resources before starting or use `--default-model-only`.**
- Ollama running locally with the exact tags to be tested already present (`ollama list` should show them). The runner never downloads/pulls a model; missing tags are blocked. If your Ollama model store is non-default, supply `--models-dir <path>`.

From the repository root in Command Prompt or PowerShell, run:

```bat
scripts\windows\run-all-validation.cmd
```

This invokes `scripts/validate-all.py`; `python scripts/run-all.py` is a
cross-platform alias for the **same** runner, with the same arguments, gates and
reports. It continues independent checks after failures and labels unavailable
prerequisites as `BLOCKED` rather than treating them as passes. It runs:

- environment and repository metadata capture;
- `npm ci`, workspace TypeScript builds, available typechecks and tests, and Electron desktop logic tests;
- Rust formatting, Clippy, release workspace build, workspace tests including
  doctests, all-target tests, and the focused Tier 5 policy test;
- Python byte-compilation, coverage audit, E2E structural validation, GGUF
converter tests, and weight-compiler CLI tests (creates `.venv` and installs the
pinned requirements if needed);
- the Tier 5 Gateway/Rust report runner;
- the real Rust proxy ↔ authenticated MCP Gateway integration when both builds
succeed;
- live Ollama `/api/tags` and prompt checks directly and through the NEXUS
middleware (including streaming NDJSON);
- local Ollama model/store discovery and tensor/architecture inspection, then
compilation of each selected cached model into a `.nexus` container with digest
verification and Q8_0 conversion by default;
- prompt checks against each converted model through both the `nexus-runtime`
CLI and its Ollama-compatible HTTP server (including NDJSON streaming), using a
six exact-answer smoke prompts covering a marker, arithmetic, Python, retrieval and logic, with conversion metrics recorded;
- all four E2E tiers when their required builds succeed.

These are the repository's configured gates, not proof that every possible
function, OS, hardware configuration or model architecture has been exercised.
For example, this does not launch the graphical Electron/Tauri application or
run Docker release checks. Tests that require an unavailable build or model are
reported separately, not counted as successful.

The full run can take a while. To omit dependency installation when dependencies
are already installed, use:

```bat
scripts\windows\run-all-validation.cmd --skip-install
```

To skip only the full four-tier E2E run, keeping builds, unit tests, Tier 5, and
the live service attempts:

```bat
scripts\windows\run-all-validation.cmd --skip-e2e
```

By default the live plan tests these exact cached tags, serially: `llama3.2:1b`,
`gemma4:12b`, `codestral:22b`, and `qwen3-coder:30b`. The plan is printed before
it starts. An absent tag is `BLOCKED`, not silently skipped or downloaded. Check
`ollama list` for exact names; availability and native architecture support for
these tags have **not** been established. Direct Ollama and middleware checks
run before conversion, so unsupported native conversion does not erase them.

To run only Llama by default, optionally adding other exact cached tags:

```bat
scripts\windows\run-all-validation.cmd --default-model-only --additional-model codestral:22b
```

Repeat `--additional-model` for more tags. Explicitly naming a suggested model
once is accepted without running it twice. The default per-generation HTTP
timeout is 900 seconds (native CLI gets four times that), and conversion timeout
is 7200 seconds; override with `--live-model-timeout` and
`--live-model-compile-timeout`. Timeouts are not resource guarantees. If the
release build fails, direct Ollama baselines are still attempted; Nexus-dependent
paths are blocked rather than using potentially stale binaries. If a proxy fails
to start, the current lane ends before conversion for that model. Each model is
attempted independently. Successful inspection or a few smoke tests do not
prove native architecture implementation or parity.

For a focused run of only one already-cached model, use the prebuilt Rust
binaries and a fresh output folder, for example:

```bat
python scripts\live-model-validation.py --model codestral:22b --output-dir e2e-reports\codestral-check --timeout 900 --compile-timeout 7200
```

A wrong direct Ollama answer remains a failure, but the runner continues to
collect middleware and converted-model results where prerequisites permit. Each
model's result is independent; a failure or missing model does not stop the
other models from being attempted. Prompts request exact answers: only
surrounding whitespace is ignored. JSON artifacts retain the looser
`expected_marker_found` for diagnosis, but it does not determine success.

### Interpreting live-model results

`live-model/comparison-summary.json` lists every planned model, gate status and
per-prompt comparison; each model folder also contains `answer-comparison.json`,
`chat-request-plan.json`, individual responses and, when available,
`ollama-api-show.json` with Ollama's template and parameters. A missing answer
is `not_run`, not a pass. Equal responses may both be wrong. Wall times include
different loading/warmup conditions and should not be used as a speed ranking.
The `/api/show` output and prompts may contain sensitive information: review
before sharing the ZIP.

These are independent smoke tests, **not inference-parity tests**. Raw CLI input
is not chat input; the middleware can add context; and the native runtime does
not generally render the model's embedded chat template. In the previously
inspected `llama3.2:1b` model, Ollama's template includes a static knowledge-date
system turn that the native simplified Llama 3 formatter does not reproduce.
A correct answer on one path and a wrong answer on another does not by itself
identify whether the cause is prompting, sampling, tokenization, or inference.
Likewise, tensor conversion cosine similarity is not proof of output parity.

To establish parity, capture the model digest, template and system prompt, and
compare the **rendered prompt token IDs** first, including BOS, control tokens,
whitespace, and termination. Compare runs with the same quantized weights,
context length, stop conditions, generation limit, and effective sampling
options (not just the requested temperature and seed). Then compare greedy
next-token logits or top candidates over multiple positions before comparing
full outputs. Investigate any tokenization discrepancy before changing model
math; investigate logits, attention, RoPE, KV cache and quantized kernels if
identical token IDs still diverge. Keep answer correctness as a separate gate:
matching an incorrect baseline is parity, not correctness. No finite smoke test
can guarantee zero model errors.

Run from the root of a Git clone, not an extracted source ZIP. The full E2E
suite includes Git-dependent checks, and the evidence bundle needs the branch
and exact commit to identify the source tested. Before running, verify the
checkout with `git status --short --branch` and `git rev-parse HEAD`. An
extracted ZIP has no Git worktree: metadata checks are `BLOCKED`, and the
Git-dependent E2E checks cannot verify repository state.

If your Ollama store is non-default, provide its directory:

```bat
scripts\windows\run-all-validation.cmd --models-dir "%USERPROFILE%\.ollama\models" --conversion-policy q8_0
```

Accepted conversion policies are `q8_0` (default quality-oriented path), `q4_0`,
`f16`, `ternary-hybrid`, and `ternary-all`. Use `--skip-live-model` to omit this lane;
if Ollama is stopped or the tag is missing, its status is `BLOCKED` and no model
is pulled. `--ollama-url` changes the local API endpoint.

### Evidence to send back

The runner creates a timestamped folder and ZIP under:

```text
e2e-reports\validation\<run-id>\
e2e-reports\validation\<run-id>.zip
```

Attach the ZIP to the Arena conversation. It contains `summary.json`, complete
command stdout/stderr logs, E2E failure tracebacks, live-model exception
tracebacks, and generated Tier 5 / E2E / bridge / live-model reports. Rust
panics request full backtraces and release builds retain debug symbols (which
increases build size and time); Python fault handling is enabled, and Node
uncaught errors and warnings request traces. Stack traces are available only
when the failing program provides them; ordinary error return values and external
Ollama server failures may not produce a stack. HTTP response safety limits
remain in effect.

The full E2E run retains its per-test scratch locally, including proxy and CLI
logs; the ZIP includes only `.log` files from that scratch tree. Large converted
`.nexus` files, databases and other scratch fixtures remain in the raw run
folder and are intentionally excluded from the ZIP. This can consume substantial
additional disk space. The runner does not deliberately dump environment
variables, but logs, command arguments, stack traces, model responses, file paths
and test output **can contain private data or credentials**. Review the ZIP and
redact sensitive content before sharing; never send `.env` files, API credentials,
or unrelated files. Keep the raw run folder private too.

A zero exit code means all attempted required gates passed. Nonzero means at
least one gate failed or was blocked; the summary distinguishes `failed`,
`blocked`, `skipped`, and `passed`. Please send the bundle even for a failed or
blocked run so the logs can guide the next fix.

## Focused Rust + live Gateway runner

If you only want the narrower Rust and bridge validation bundle:

```bat
scripts\windows\run-rust-validation.cmd
```

It runs Rust format/lint/build/tests, JS workspace build/tests, the live bridge
smoke test, and (unless `-SkipTier5` is supplied) the combined Tier 5 runner.
Its archive is placed under `e2e-reports\windows-rust\`. See the generated
`summary.json` and per-command logs for exact gate results.
