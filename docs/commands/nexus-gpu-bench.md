# `nexus-gpu-bench`: list GPUs per backend and compare backends

*Added 2026-12-02 (`MDC-19`). Source: `crates/nexus-gpu-backends/src/bin/nexus-gpu-bench.rs`. Feature page:
[selectable GPU backends](../features/gpu-backends.md).*

## Purpose

Shows which GPUs each compiled-in backend can see, and, only when asked with `--yes-use-gpu`, runs the same synthetic
Q8_0 matvecs and decode-attention problems on each backend, checks every result against the CPU reference and times
it. It reads no model files.

## Synopsis

```
nexus-gpu-bench list
nexus-gpu-bench run --yes-use-gpu [--backend LIST] [--device N | --device-name TEXT]
                    [--preset small|standard] [--iterations N] [--allow-software]
```

Privileges: a normal user. No administrator rights are needed or used.

## Subcommands and flags

| Flag | Argument | Default | Allowed | What it does |
|---|---|---|---|---|
| `list` | — | — | — | Prints JSON with every backend, whether it is compiled in, and its devices. Creates no GPU device. |
| `run` | — | — | — | Runs the comparison. Refuses without `--yes-use-gpu`. |
| `--yes-use-gpu` | — | off | — | Consent: the run creates GPU devices and runs kernels (GS-1). |
| `--backend` | comma list | every compiled-in backend | `wgpu`, `cubecl-wgpu`, `cubecl-cuda`, `cubecl-hip` | Backends to run, in order. Unknown names are refused. |
| `--device` | integer | `0` | an index from `list` for that backend | Device to use on every backend (indexes differ per backend). |
| `--device-name` | text, 1..64 printable chars | — | — | Case-insensitive part of the device name; picks the matching index on each backend. Overrides `--device`. |
| `--preset` | word | `standard` | `small`, `standard` | `small`: 256x512 and 1024x1024 matvecs, 64x64 attention. `standard`: 4096x4096, 11008x4096, 4096x11008, 32000x4096 matvecs, attention n=512 and 4096 with d=128. |
| `--iterations` | integer | `20` | 1..200 | Timed calls per case (after warm-up). |
| `--allow-software` | — | off | — | Lets `cubecl-wgpu` use a software adapter. Test machines only; results say nothing about GPUs. |

Security notes: `--yes-use-gpu` is the dangerous flag; the run may make a display that shares the GPU stutter. Every
launch is capped at 256 Mi multiply-adds and every wait at 1.5 s (60 s for the first, which compiles kernels).

## Environment variables

`NEXUS_GPU_BACKEND` is read by the library (`BackendKind::from_env`), not by this command, which takes `--backend`.
`CUBECL_*` variables of CubeCL are not needed; the task batching is fixed at one launch per submission.

## Output and exit codes

- stdout: JSON. `run` gives `tolerance`, `preset`, `failures` and `rows`: CPU timings, then per backend each case with
  `pass`, `max_rel_error` (relative to the largest reference value), `open_ms` and `time` (median, min, max in µs).
- stderr: a warning and a one-line summary per case.
- Exit codes: `0` all ran cases passed (skipped backends do not fail), `1` a parity failure or GPU error, `2` bad
  arguments, `3` missing `--yes-use-gpu`.

## Examples

```bash
nexus-gpu-bench list
nexus-gpu-bench run --yes-use-gpu --preset small
nexus-gpu-bench run --yes-use-gpu --backend wgpu,cubecl-wgpu --device-name "7900" --iterations 50 > 7900.json
```
