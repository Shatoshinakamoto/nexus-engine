# NEXUS Engine Windows 11 validation bundles

Two runners are provided. Use the **all-language runner** for the complete test
flow and the shareable diagnostic archive; use the focused Rust runner only when
you need a shorter Rust/Gateway pass.

## Recommended: all languages and complete evidence bundle

### Prerequisites

- Windows 11 with Python 3.10+, Node.js 22.13+ (in the 23 line 23.4+) / npm, Git, and the Rust stable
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

### Resource-aware live checks

The live runner now **requests** a 4096-token Ollama context by default, rather
than leaving a model's potentially enormous default context in effect. This is a
starting point, not a guarantee against OOM. Ollama may allocate weights, KV
cache and GPU/CPU memory according to its own version and configuration. A
20 GiB and an 8 GiB GPU are separate devices; neither their capacities nor
system RAM are automatically additive. `summary.json` records logical CPU
count, output-disk free space, Windows physical memory, Windows display
adapter inventory (including NVIDIA/AMD where reported), and, when available,
`nvidia-smi` inventory. Windows adapter RAM reports may be inaccurate, and
display adapters are not necessarily usable compute devices. This is a snapshot,
not proof of effective allocation. The runner does not select devices or claim
GPU offload occurred.

For a 12-core machine, an initial direct-Ollama plus middleware-only comparison
that avoids creating large `.nexus` files is:

```bat
scripts\windows\run-all-validation.cmd --skip-live-native --live-ollama-context 4096 --live-ollama-threads 12 --live-model-max-tokens 256 --live-ollama-think off
```

`--live-ollama-think off` is an explicit request for models/server versions
that support it; use the default `auto` to preserve thinking behavior instead.
For example, if a direct Ollama result has empty content but nonempty thinking
and `done_reason` is `length`, try the explicit off setting or a larger token
budget and compare the captured responses. This is a diagnostic change, not
proof that the runtime supports the model or that thinking was disabled.
The 256-token output limit applies to all paths; a higher limit increases runtime
and still may not complete a reasoning model's response. The comparison report
retains strict pass/fail and separately flags expected-marker presence; a marker
in an explanation (including a contradictory answer) does not establish correctness. When native checks are
intentionally omitted, they are recorded as skipped and the model lane is not
reported as a complete pass. The `num_ctx`, `num_thread`, and `think` settings
apply to direct Ollama and middleware requests only, not native inference; they
are recorded in the evidence. Prompt templates and effective settings can still
differ. For native tests, `--live-native-ram-budget-mb` controls a tier-planning
input, **not a hard limit on process RAM or GPU memory**. The native hardware
probe currently falls back to 2 GiB available RAM on Windows rather than
measuring your installed RAM, so its default tier plan does not reflect the
reported 95 GB machine.

By default native inference executes CPU kernels regardless of the advisory tier
plan; a planned GPU layer is not evidence of GPU execution. There is also an
explicit experimental single-Q8-tensor GPU offload for `run` and `bench` (see
below), which is hybrid rather than full GPU inference. The live-model suite
does not enable it. The separate ternary kernel supports a WGPU path, but this
does not mean the native model runtime uses both GPUs. Check available disk before full conversion: the prior four
Q8 conversions retained roughly 90.6 GiB, with extra temporary space required.
The exact Llama 3.2 template observed in the logs now includes its static
knowledge-date system preamble, preserves message whitespace, and handles
text-only assistant prefill and tool responses. Existing `.nexus` files with
that exact template can use this handler without reconversion. This does not
establish Llama output or token parity.

Direct Ollama and middleware calls send the same *client request*, but the
middleware packs additional system and reference-context messages before
forwarding. The comparison report now exposes the counts each path reported;
equal token counts do not prove identical token IDs or equivalent prompts.
The previous Gemma 4 run showed per-layer sliding-window attention geometry
that the native runtime does not yet implement. The compiler splits standard
GGUF packed MoE expert tensors and the runtime recognizes Qwen-style Q/K head
norms and split-half RoPE. In a later Windows bundle, the six Qwen native chat
answers matched the corresponding direct Ollama answers and all passed the
strict-answer checks; this is encouraging but does not prove token or general
inference parity. The bundle came from a heavily modified worktree based on an
older commit, so it cannot verify the exact committed revision. A conversion
can succeed while native inference or parity fails.
Gemma 4 now fails at native load with an explicit unsupported-geometry message,
not the former projection shape error; direct and middleware tests still run.
Older Qwen3 conversions without Q/K norm roles must be recompiled. A newer
conversion from an Ollama store also preserves its explicitly declared stop
strings; the runtime applies them together with any caller-supplied stops.
Pre-existing `.nexus` files do not acquire those stops automatically. After
building this branch, you can test an already-converted Qwen file without
reconverting its 32+ GB of weights by passing the source model's stop strings
explicitly (replace the path):

```bat
target\release\nexus-runtime.exe run "path\to\qwen.nexus" --chat --prompt "Return exactly this text and nothing else: NEXUS_LIVE_OK_7319" --max-tokens 64 --stop "<|im_start|>" --stop "<|im_end|>" --stop "<|endoftext|>" --json
```

This is a focused stop-behavior check, not model parity or correctness proof.
The Ollama API may also report `{{ .Prompt }}` while using a separate
`qwen3-coder` renderer. Newly compiled Ollama models preserve that explicitly
declared renderer and GGUF pre-tokenizer metadata; the runtime implements the
text-only Qwen3 Coder chat format and Qwen2 pre-tokenization. Previously
converted files lack those fields and continue using the old fallback: rebuild
the `.nexus` file from the Ollama store to exercise the new path. Tool
calling/definitions are not implemented by this formatter. Passing stops alone
does not fix an old file's formatting. Check that output stops before a declared
delimiter and compare direct Ollama with matched prompts/settings. This change
has not yet demonstrated real-model answer or token parity.

The log bundle also showed a Codestral Ollama `[INST]` template and a declared
SentencePiece space prefix. Newly converted files preserve that prefix setting;
the runtime supports the exact captured text-chat template and score-prioritized
SentencePiece merges when the source scores are present. This is not general
Mistral template or fill-in-the-middle support. Merge pieces over 256 UTF-8
bytes and some special-token/byte-fallback variants are not fully implemented.
Older conversions need recompilation to use this path, and actual Codestral
prompt-token and answer parity remain unverified.
For HTTP requests use the API `stop` parameter. Stop strings can also suppress
legitimate content, so use source-declared values or explicit caller intent.
Older readers may ignore the new optional v1 metadata field; use the current
runtime when relying on it.

### Staged machine run

From the Git worktree containing the current changes, first build and run the
Rust regressions before allocating time or disk to model conversion:

```bat
git status --short --branch
cargo test --locked -p nexus-ollama --test compiler_integration
cargo test --locked -p nexus-runtime --test runtime_integration
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Stop if a command fails; preserve its full output. The following full run keeps
all four default cached-model paths, including direct Ollama, middleware and
native conversion/inference, and opts in to the bounded GPU kernel diagnostic:

```bat
scripts\windows\run-all-validation.cmd --skip-install --gpu-test --conversion-policy q8_0 --live-ollama-context 4096 --live-ollama-threads 12 --live-model-max-tokens 256 --live-ollama-think off --live-native-ram-budget-mb 65536
```

Run only after confirming the exact tags are already cached with `ollama list`,
Ollama is serving, and the output drive has ample free space. The previous
four retained outputs alone used about 91 GiB; allow substantial additional
space for staging, builds and the OS, and do not assume the new Qwen output size
until measured. The 65536 MiB value is an advisory native planner input, not a
memory reservation or limit. Monitor actual system commit/RAM, free disk, GPU
memory and temperatures throughout; stop with Ctrl+C if memory pressure,
exhaustion, overheating or system instability appears. Lower context or test
models individually if needed; a 4096 request still caused no proven allocation
limit. Do not delete existing Ollama models or previous evidence to make room
without a separate decision. If `--skip-install` lacks prerequisites, rerun
without it. The ZIP path is printed at completion even for failed gates; review
its contents before sharing, and keep the raw directory for retained models.

### Opt-in GPU kernel diagnostic

To enumerate WGPU compute adapters and run small ternary and Q8_0 matrix-vector
calculations independently on each hardware-class adapter, add `--gpu-test` to
the full validation command. It runs only after a fresh successful release
build, with a 120-second timeout, and writes `gpu-kernel-diagnostic.json`
and a gate log:

```bat
scripts\windows\run-all-validation.cmd --gpu-test --skip-live-native --live-ollama-threads 12 --live-ollama-think off
```

Or run `target\release\nexus-runtime.exe gpu-test` after building. This diagnostic
requests each adapter explicitly, checks the GPU result against a CPU reference
and **does not fall back to CPU**. A missing usable adapter is blocked; a failed
parity check or timeout fails the gate. NVIDIA and AMD adapters may be listed
when their drivers and graphics backend support WGPU. The current dependency
configuration enables Vulkan/GLES on Windows, not DX12. Enumeration entries can
refer to the same physical GPU via different APIs; device IDs and Windows
inventory do not prove peer access or combined VRAM. A pass exercises only tiny
single-scale ternary and Q8 fixtures, not model inference or throughput. Driver
availability and real hardware results remain to be verified.

### Experimental Q8 model-tensor GPU check

After building the current release runtime, `gpu-test` lists transient adapter
indices. With an existing converted Q8 `.nexus` file, you may explicitly select
one or more hardware-class adapter entries to test rows of a real tensor. For
example, **replace** the path and indices with the values in your report:

```bat
target\release\nexus-runtime.exe gpu-q8-model-test "path\to\model.nexus" --tensor layers.0.attn.q_proj.weight --rows 64 --adapter 0 --iterations 10
```

Workers dispatch separate row shards concurrently and compare every result to
the CPU Q8 kernel; there is no fallback. `--iterations` (1–100, default 1)
reuses the prepared device, pipeline and weights within each shard, reporting
setup, first-call and subsequent host wall times separately. Warm calls still
upload the input and synchronously read back the output. Driver work can be
deferred, so these are not GPU timestamp measurements. `cpu_reference_ms` is the
first CPU pass and `warm_cpu_ms` contains subsequent CPU passes over all
requested rows. These run before the GPU passes, not interleaved with them, and
must not be compared directly with individual multi-GPU shards. To compare a
single adapter, use the same tensor and rows, multiple iterations, and repeat
under similar conditions; do not infer model tokens/sec from this.

To check prepared-buffer reuse with several different inputs on real hardware:

```bat
cargo test --locked -p nexus-ternary-kernels prepared_q8_reuses_resources_for_distinct_inputs -- --ignored --nocapture
```
The command reads at most 1024 rows and 128 MiB of weights. Copies, GPU buffers
and driver allocations require additional memory; this is not a hard resource
cap. Adapter indices can
change between invocations; inspect the resulting names and vendor IDs to verify
your intended devices. Entries with identical vendor, device and name are
rejected as ambiguous (this also rejects identical cards that cannot be
distinguished). Different entries still might represent one physical GPU, and
concurrent dispatch does not establish simultaneous physical execution. The
test is **one tensor and one fixed vector**, not generation or proof of full
model correctness or GPU acceleration. Neither automatic layer placement nor
multi-GPU model inference is implemented; model compatibility failures still
need separate investigation.

### Experimental single-tensor GPU forward execution

After a release build and `gpu-test`, select a Q8_0 tensor from an existing
model and an adapter index from that invocation. The selected tensor must be
used by the model's forward graph. For example (replace the placeholders):

```bat
target\release\nexus-runtime.exe bench "path\to\model.nexus" --prompt "Hello" --tokens 16 --gpu-q8-tensor layers.0.attn.q_proj.weight --gpu-adapter 0 --gpu-buffer-mb 128 --json
```

`run` accepts the same three flags. Only that one tensor's Q8 matvecs use GPU;
all other operations remain CPU. The tensor is uploaded lazily on first use and
kept until the engine is dropped or its Rust API `clear_gpu_q8_cache()` is
called. It is not automatically scrubbed on release. The budget covers estimated
logical weight, input, output, readback and uniform buffers, not driver memory,
CPU staging or total VRAM. A tensor exceeding WGPU limits is rejected; GPU
errors do not silently fall back to CPU. Reported adapter identity and actual
`gpu_q8_matvecs` / `cpu_matvecs` distinguish real execution from an advisory
plan. A zero GPU count means the chosen tensor was not reached. Adapter indices
may change; verify the reported name and backend. This synchronous hybrid path
may be slower than CPU. Compare identical model, prompt, token IDs and sampling,
including setup and output quality; it has not yet been validated on real GPU
hardware.

A successful small row-slice diagnostic does not prove that the full selected
matrix fits a WGPU storage binding. The current Q8 executor requests default
WGPU limits, including a 128 MiB storage-binding limit in the locked version;
large output heads may therefore fail only when first reached, even with a higher
logical buffer budget. See the [GPU and timing addendum](../../docs/reports/20261120-gpu-timing-source-addendum.md) for model-specific calculations and timing boundaries.

To run synthetic multi-token CPU/GPU forward parity on real hardware:

```bat
cargo test --locked -p nexus-runtime experimental_q8_gpu_forward_matches_cpu_over_multiple_tokens -- --ignored --nocapture
```

### Repeated native throughput measurement

After a successful release build and conversion of a model that actually runs,
you can opt in to repeated CPU measurements with a specific target:

```bat
python scripts\benchmark-native.py --runtime target\release\nexus-runtime.exe --model path\to\model.nexus --output e2e-reports\native-benchmark.json --prompt "Explain the water cycle in detail." --tokens 64 --warmups 1 --repetitions 3 --target-tps 20
```

This is resource-intensive. Each sample starts a new runtime process; warmups
may warm filesystem caches but do not retain a loaded engine. End-to-end tok/s
includes prompt prefill and excludes model loading; each trial also records
subprocess wall time. Reports use the median and range of complete fixed-length
runs; early stops, timeouts and failures cannot establish target achievement.
Ctrl+C saves a partial report. `--hash-models` opts into reading the entire
model to calculate its SHA-256. Reports include the prompt, generated token IDs
and local file paths.

To compare already-converted variants, repeat `--model` and opt in to
`--recommend-variant`. The first file is the reference. A candidate is eligible
only if repeated runs finish at the requested length and its declared source
SHA-256, family, architecture, prompt token IDs and generated token IDs match
the reference for this prompt. The script selects the fastest median among
eligible files, or reports insufficient evidence; it does not change any file
or apply the choice. Declared source metadata and one matching output are **not**
proof of provenance, general model equivalence or quality. Run broader quality
and parity tests before using a quantized variant.

This is not a general runtime optimizer or quality test: it tests the current
CPU configuration only, and a target result applies only to the specified
prompt and workload. It does not determine optimal GPU splits, memory budgets,
CPU thread counts, quality or long-context settings; GPU and multi-GPU model
inference are not implemented in the native runtime.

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
`ollama-api-show.json` with Ollama's template and parameters. Failed native CLI
checks report an error summary and a relative `command_log` link to the full
stdout/stderr evidence; non-exact answers still fail the strict gate. A missing
answer is `not_run`, not a pass. Equal responses may both be wrong. Wall times include
different loading/warmup conditions and should not be used as a speed ranking.
The `/api/show` output and prompts may contain sensitive information: review
before sharing the ZIP.

These are independent smoke tests, **not inference-parity tests**. Raw CLI input
is not chat input; the middleware can add context; and the native runtime does
not generally render arbitrary embedded chat templates. The exact logged Llama
3.2 template is handled as described above, not all Llama templates. The suite
explicitly requests greedy temperature 0, seed 42, top-k 40, top-p 0.9 and
repeat penalty 1.0 on the tested paths, overriding model defaults such as the
logged Qwen penalty of 1.05. These are requested settings, not proof of effective
settings: middleware, context, stops and other sampling options can still differ.
The native sampler uses the full prompt/output history for non-neutral repetition
penalties rather than Ollama's configurable repeat window. A correct answer on
one path and a wrong answer on another does not by itself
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

For a targeted native CLI capture, add `--json --include-prompt-token-ids`
to `nexus-runtime run`, and add `--chat` to inspect the single-user chat path.
The all-validation and standalone live-model runners **capture raw and chat
native CLI prompt IDs by default** in their result JSON and command logs. To
omit them, pass `--no-live-prompt-token-ids` to `validate-all.py` (or its Windows
wrapper), or `--no-capture-prompt-token-ids` to `live-model-validation.py`.
A direct `nexus-runtime run --json` remains opt-in; `bench` already reports raw
prompt IDs. The native CLI writes IDs to stderr before prefill as well as to
successful JSON output, so its command log can retain them if inference later
fails or panics. Capture requires model loading and tokenization to succeed;
blocked or skipped lanes will not contain IDs. The HTTP server is unchanged.

This does not capture Ollama or middleware token IDs; obtain a reference
independently with the exact rendered messages and tokenizer, and compare IDs
rather than counts. Token IDs can reveal prompt contents, including system
text; review and protect the raw folder and ZIP before sharing.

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
tracebacks, bounded partial streaming responses on failure, and generated Tier 5 /
E2E / bridge / live-model reports. Live native command logs preserve stdout and
stderr separately in full; their original interleaving is not retained. Rust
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
