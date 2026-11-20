# Native `.nexus` Inference Runtime (F-23)

## Overview

`crates/nexus-runtime` contains a local autoregressive runtime for `.nexus` model files, with CLI `run`, `serve` and `bench` commands, hardware-aware layer tiering, and OpenAI/Ollama-compatible HTTP/SSE endpoints on a separate loopback port. The implementation includes code paths for dense transformer, sparse MoE, Mamba/SSM and hybrid model graphs; the integration suite uses deterministic synthetic fixtures to exercise the supported paths.

This is implementation status, not a blanket quality or speed guarantee. The runtime still needs builds and tests with Cargo, real checkpoints across architecture/quantization families, output-quality comparisons, resource/long-context validation and matched performance reports. Hardware tier planning and a benchmark command do not yet provide the planned adaptive multi-round configuration tuner (N9/M9). The tier plan is advisory: `GpuCompute` assignments do not mean the native model forward path executes on a GPU, and the RAM planning budget is not a hard process-memory cap. Native inference defaults to CPU; an experimental explicit single-tensor Q8 GPU option provides hybrid forward execution, not full GPU or multi-GPU inference. It must be validated on real hardware and reports actual matvec counts and selected adapter. The standalone ternary WGPU path is not native multi-GPU model inference. `scripts/benchmark-native.py` provides opt-in repeated CPU measurements and a target-rate check for a fixed prompt and configuration. It can choose the fastest among user-supplied model files whose declared source and prompt/output token IDs match for that one test; it does not optimize runtime settings or validate general output quality. The opt-in `nexus-runtime gpu-test` compares small global-scale ternary and Q8_0 WGPU fixtures against a CPU reference. `gpu-q8-model-test` can dispatch Q8 rows from an actual `.nexus` tensor across explicitly selected adapters and compare each shard to CPU; neither diagnostic command performs model inference or guarantees distinct physical GPUs.

**Verification:** run `cargo test -p nexus-runtime`, then the full workspace and real-model test lane. Record model hash, workload, hardware, quality, TTFT, inter-token latency, throughput and peak memory before making comparisons. F-23 remains M6 in progress until those gates have evidence.


## How it works

The runtime loads a `.nexus` manifest and tensors, tokenizes input, executes the
model and samples generated tokens. The HTTP chat endpoints first format message
turns; the CLI `run` command currently sends its prompt directly.

## How it is secure

Model and request inputs are bounded and the server defaults to loopback,
addressing CWE-20 and CWE-400 and supporting OWASP ASVS boundary principles.
Loopback binding is not a substitute for authentication on a shared machine.

## How to use it

Run `nexus-runtime run --help` or `nexus-runtime serve --help` for CLI options.
Use `scripts/windows/run-all-validation.cmd` for the Windows evidence bundle.

## Dependencies

Building requires Rust and the workspace dependencies; serving requires a
supported compiled `.nexus` model and sufficient memory.

## Limitations

Real-model correctness remains unproven: a recent `llama3.2:1b` conversion
passed tensor preservation checks but failed CLI and HTTP generation checks.
Chat formatting and tokenization require further parity investigation.

## Troubleshooting

Inspect the model and conversion reports, compare direct Ollama and runtime
responses, and retain prompt, model digest and sampling settings. A model listed
by `/api/tags` only confirms discovery, not inference correctness.
