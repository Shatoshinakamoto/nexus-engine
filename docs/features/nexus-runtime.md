# Native `.nexus` Inference Runtime (F-23)

`crates/nexus-runtime` contains a local autoregressive runtime for `.nexus` model files, with CLI `run`, `serve` and `bench` commands, hardware-aware layer tiering, and OpenAI/Ollama-compatible HTTP/SSE endpoints on a separate loopback port. The implementation includes code paths for dense transformer, sparse MoE, Mamba/SSM and hybrid model graphs; the integration suite uses deterministic synthetic fixtures to exercise the supported paths.

This is implementation status, not a blanket quality or speed guarantee. The runtime still needs builds and tests with Cargo, real checkpoints across architecture/quantization families, output-quality comparisons, resource/long-context validation and matched performance reports. Hardware tier planning and a benchmark command do not yet provide the planned adaptive multi-round configuration tuner (N9/M9).

**Verification:** run `cargo test -p nexus-runtime`, then the full workspace and real-model test lane. Record model hash, workload, hardware, quality, TTFT, inter-token latency, throughput and peak memory before making comparisons. F-23 remains M6 in progress until those gates have evidence.
