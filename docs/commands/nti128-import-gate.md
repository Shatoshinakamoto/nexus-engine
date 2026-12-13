# `nti128_import_gate.py` — import-and-load gate for NTI-128

**Purpose.** End-to-end check for plan row NTI-128 (import local model files): a real GGUF is imported into a
throwaway NEXUS library by copy, hard link and move; nexus-runtime must list all three as
`imported--<publisher>--<model>` and generate text from the copy; links, pickle files and a second import of the
same name must be refused.

**Synopsis.**

```
python3 scripts/research/nti128_import_gate.py --gguf /abs/path/model.gguf --out /abs/results [--runtime BIN] [--port N]
```

**Privileges.** Normal user. It writes only to a new temporary folder and `--out`. The runtime binds 127.0.0.1.

## Options

| Option | Type | Default | Description |
|---|---|---|---|
| `--gguf` | path (required) | — | A real GGUF file. The gate never moves or links this file: it copies it first. |
| `--out` | path (required) | — | Results folder: `summary.json`, `tags.json`, `generate.json`, `runtime.log`, `import-test.log` (the temporary home is replaced by `<home>`). |
| `--runtime` | path | `target/release/nexus-runtime` | The runtime binary to start. |
| `--port` | int | `21590` | Loopback port for the runtime. |

## How it works

1. Runs `cargo test -p claude-rust-core --test nti128_real_import -- --ignored` with `NTI128_SRC` (the GGUF) and
   `NTI128_LIB` (`<tmp home>/.cache/nexus/models`).
2. Starts `nexus-runtime serve` with `HOME=<tmp home>` and an empty `--models-dir`, so only the library can supply
   the models, and a minimal environment (no proxy keys, no real home: CWE-200).
3. Checks `/api/tags` and `/api/generate` (24 tokens, temperature 0) on the copied model.

**Security notes.** Argument lists only, no shell (CWE-78); loopback only (NIST SC-7); the runtime is always stopped.

## Environment, exit codes, output

- Reads no environment of its own; passes `NTI128_SRC`/`NTI128_LIB` to the Rust test.
- Exit `0` pass, `1` fail. Prints the summary JSON.

## Examples

```
# Basic (tiny public model, MIT, 19 MB)
curl -L -o /tmp/s15.gguf https://huggingface.co/ggml-org/models/resolve/main/tinyllamas/stories15M-q4_0.gguf
python3 scripts/research/nti128_import_gate.py --gguf /tmp/s15.gguf --out /tmp/nti128-out
# Another runtime build and port
python3 scripts/research/nti128_import_gate.py --gguf /tmp/s15.gguf --out /tmp/o --runtime target/debug/nexus-runtime --port 21600
```
