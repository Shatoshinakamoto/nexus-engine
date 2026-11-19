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
- Enough free disk for a release build, all four E2E tiers, and a temporary `.nexus` conversion of the local model (allow several GB).
- Ollama running locally with `llama3.2:1b` already present (`ollama list` should show it). The runner never downloads/pulls a model. If your Ollama model store is non-default, supply `--models-dir <path>`.

From the repository root in Command Prompt or PowerShell, run:

```bat
scripts\windows\run-all-validation.cmd
```

This invokes the cross-platform Python runner at `scripts/validate-all.py`. It
continues independent checks after failures and labels missing prerequisites as
`BLOCKED` rather than treating them as passes. It runs:

- environment and repository metadata capture;
- `npm ci`, all workspace TypeScript builds/tests, and Electron desktop tests;
- Rust formatting, Clippy, release workspace build/tests, and the focused Tier 5
policy test;
- Python byte-compilation, coverage audit, E2E structural validation, GGUF
converter tests, and weight-compiler CLI tests (creates `.venv` and installs the
pinned requirements if needed);
- the Tier 5 Gateway/Rust report runner;
- the real Rust proxy ↔ authenticated MCP Gateway integration when both builds
succeed;
- live Ollama `/api/tags` and prompt checks directly and through the NEXUS
middleware (including streaming NDJSON);
- local Ollama model/store discovery and tensor/architecture inspection, then
compilation of the already-cached `llama3.2:1b` model into a `.nexus` container
with digest verification and Q8_0 conversion by default;
- prompt checks against the converted model through both the `nexus-runtime`
CLI and its Ollama-compatible HTTP server (including NDJSON streaming), using a
fixed marker and simple arithmetic, with conversion metrics recorded;
- all four E2E tiers when their required builds succeed.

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

The live-model lane is deliberately pinned to **only** `llama3.2:1b`: it checks
for that exact tag, prompts only that model, and compiles only that model. Other
tags returned by Ollama are ignored; no model is pulled. A wrong answer from the
direct Ollama baseline remains a failure, but the runner continues to collect
middleware and converted-model results where prerequisites permit. This separates
model-answer failures from middleware or conversion failures; it does not make
the overall run pass.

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

Attach the ZIP to the Arena conversation. It contains `summary.json`, one log
per command, and generated Tier 5 / E2E / bridge / live-model reports. The large
converted `.nexus` model and generated SQLite databases remain in the raw run
folder and are intentionally not included in the ZIP; the report records the
model size and SHA-256. The archive does not include source files or dump
environment variables. Please review the archive before
sharing in case local tools or test output printed private information. Never
send `.env` files, API credentials, or unrelated files.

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
