# GPU eligibility and timing evidence addendum

This extends the [consolidated remediation plan](20261120-comprehensive-remediation-plan.md), [per-model audit](20261120-validation-audit.md) and [agent roadmap](../track2/agent-capability-roadmap.md). It combines current branch source analysis with model **source-inspection metadata** captured in `20261120-154538.zip`; the Windows bundle came from a different dirty checkout. Calculations are predictions from shape and source code, not new hardware measurements. There is no demonstrated GPU forward for any of the four models, no dual-GPU model inference, and no claim of speedup.

## E1 — Default WGPU storage binding limits block some full tensors even when small diagnostics pass

The experimental [Q8 executor](../../crates/nexus-runtime/src/gpu_inference.rs) accepts one named 2-D Q8_0 tensor and checks an operator-supplied **logical buffer budget**. Its [prepared kernel](../../crates/nexus-ternary-kernels/src/gpu_q8.rs) requests `wgpu::Limits::default()`, binds the entire weight tensor in one storage buffer, and checks the resulting device's buffer, binding and dispatch limits. The repository lockfile specifies `wgpu-types 0.20.0`; the [corresponding upstream source](https://github.com/gfx-rs/wgpu/blob/v0.20.0/wgpu-types/src/lib.rs#L1193-L1212) sets the default storage-buffer binding limit to **128 MiB** (and default maximum buffer size to 256 MiB). Thus, in this version/profile, selecting a matrix whose Q8 byte length exceeds the 128 MiB binding limit will be rejected during preparation even if the adapter could support a larger requested limit or the user allocates a larger logical budget. An unsupported adapter/default limit can also fail earlier at device creation. The tensor is prepared **lazily on first use**, so initial configuration success alone is not proof it can execute.

By contrast, [`gpu-q8-model-test`](../../crates/nexus-runtime/src/gpu_model_check.rs) reads only the first requested rows (maximum 1,024), distributes those rows across selected workers and validates their output against CPU. Passing a small slice does not prove the full tensor can be bound or that the model executes on GPU. Neither diagnostic nor offload uses CPU fallback on error. Adapter numbers are transient; device identity/physical distinction, VRAM and actual dispatch remain to be established on the target machine.

### Derived full-Q8 tensor sizes for the captured models

These are calculations for **hypothetical Q8_0 encodings of source-inspection shapes**, not a read of the unavailable converted model files' actual tensor manifests. For a two-dimensional tensor with columns divisible by 32, Q8_0 weight bytes are `rows × (columns / 32) × 34`. Verify the converted canonical name, shape and dtype before any real test. Sizes omit input/output/readback/uniform/driver allocations. `blk.0.*` below are original GGUF names, not guaranteed command-line names in the converted file.

| Model | Captured source tensor/shape | Calculated Q8 weight payload | Under default 128 MiB binding cap? | Interpretation |
|---|---|---:|---|---|
| Llama 3.2 1B | tied `token_embd.weight` `[128256, 2048]` | 279,085,056 B (266.16 MiB) | No | The runtime uses the tied embedding as the LM-head projection; if this converted tensor is Q8 of that shape, selecting it for full offload hits the binding limit. |
| Codestral 22B | `output.weight` `[32768, 6144]` | 213,909,504 B (204 MiB) | No | Conditional on the converted tensor retaining the shape and Q8 encoding. |
| Qwen3-Coder 30B | `output.weight` `[151936, 2048]` | 330,612,736 B (315.30 MiB) | No | Same condition; exceeds both default binding and default buffer limits. |
| Llama | `blk.0.attn_q.weight` `[2048, 2048]` | 4,456,448 B (4.25 MiB) | Yes, size only | Candidate for a bounded test after converted-name/dtype/reachability and adapter validation; not proof it runs. |
| Codestral | `blk.0.attn_q.weight` `[6144, 6144]` | 40,108,032 B (38.25 MiB) | Yes, size only | Same qualification; actual memory, limits, correctness and speed unknown. |
| Qwen | `blk.0.attn_q.weight` `[4096, 2048]` | 8,912,896 B (8.5 MiB) | Yes, size only | Same qualification. A non-expert attention projection is more predictable to reach than a single routed expert. |
| Gemma 4 12B | `blk.0.attn_q.weight` `[4096, 3840]` | 16,711,680 B (15.94 MiB) | Yes, size only | This **does not make native Gemma runnable**; its model semantics remain explicitly unsupported. |

These checks are necessary, not sufficient. Expected converted size follows the current compiler's Q8 policy only if the relevant target tensor is actually Q8_0 and its source shape is preserved. It is not evidence about a GPU, or about the exact dirty binary that made the bundle.

**Resolve and verify:** surface adapter-supported *and requested device* limits in preflight, include tensor and per-buffer bytes in an actionable rejection before launching generation, and support bounded row tiling/multiple bindings or appropriately negotiated higher limits where the adapter supports them. Check limits, memory headroom, cleanup, integer overflow and parallelism; never treat tiling as a substitute for quality validation. Add below/equal/above binding boundary tests with stubbed device limits, exact tensor-length checks, and a hardware integration test where a small shard passes while full tensor fails safely. Measure complete model forward, I/O, dispatch and readback with counters after any fix.

### Captured ternary E2E backend claims

The captured `scratch/.../T3-18/commands.log` records a `nexus-ternary matmul --backend wgpu` 16×16 fixture with exit 0, a numerical vector and empty stderr; `T4-06` likewise records an 8×8 fixture with exit 0 and empty stderr. [T3-18](../../tests/e2e/tier3_combinations.py) compares the CPU, SIMD and requested-WGPU output vectors, while [T4-06](../../tests/e2e/tier4_scenarios.py) checks successful exits. Neither records actual adapter identity or asserts physical device execution; the current [ternary dispatch](../../crates/nexus-ternary-kernels/src/lib.rs) can fall back to SIMD on a WGPU error and `auto` selects SIMD. Do not claim these particular empty-stderr runs fell back, either: the dirty tested source and actual adapter are unknown. These fixture checks are not full-model ternary inference or a speed benchmark.

## E2 — Current “TTFT” and throughput are not user-visible latency or decode rate

In [`generate` / `generate_chat`](../../crates/nexus-runtime/src/engine.rs), prompt formatting and tokenization occur before the `Instant::now()` in `generate_token_ids`; model loading and server queueing occur before that as well. `ttft_ms` is captured immediately after the first sample, before testing whether it is a stop token and before decoding, buffering or invoking the output callback. A stop-only response can therefore have a nonzero value even though no user-visible text was emitted. [`OutputBuffer`](../../crates/nexus-runtime/src/stream.rs) can defer callbacks for incomplete UTF-8 or a possible stop sequence. `total_ms` is the internal interval after tokenization through output finalization; `tokens_per_sec = returned token count / total_ms` includes prefill but is not decode-only throughput. Native Ollama-shaped HTTP `total_duration` is derived from that same internal total, not an independently measured client round trip.

The existing audit correctly identifies rate as generated count divided by prefill-inclusive total excluding model load; these details add that tokenization and user-visible streaming delay are also excluded. Earlier reported native `ttft_ms` values remain **captured internal measurements**, not browser/client TTFT. Some scripts separately record subprocess or HTTP wall time, but those measurements have different boundaries and cannot be substituted for each other without alignment.

**Resolve and verify:** keep current field semantics explicitly versioned or rename them; separately instrument request admission/queue, load, format/tokenization, prefill, first sampled token, first nonempty safe output/first byte received by client, decode intervals, finalization and end-to-end. Include empty output, stop-before-output, multi-byte UTF-8, partial stop prefix, cancellation, cold/warm load and real HTTP client tests. Measure timing at each boundary with a monotonic clock; clearly distinguish wall clock, CPU time and GPU timestamps. Do not divide output tokens by total and call it steady decode rate.

## E3 — Generated token IDs can describe more than the visible stop-truncated text

[`OutputBuffer::push` and `flush`](../../crates/nexus-runtime/src/stream.rs) truncate visible text at a stop substring but flush the buffered token IDs. Its unit fixture pushes token 1 with `hello E` and token 2 with `ND ignored`, matches stop `END`, yields text `hello ` and records **both token IDs**. A token can contain both visible prefix and stopped text, so emitted text is not necessarily decodable from reported IDs without reapplying stop filtering. A dedicated stop-token ID is handled differently in [`generate_token_ids`](../../crates/nexus-runtime/src/engine.rs): it is checked before pushing it into the output buffer. This helps explain why count/ID/text comparisons need explicit stop semantics; it is not proof this condition caused any particular captured answer mismatch.

**Resolve and verify:** define separately sampled IDs, forward/evaluated tokens, output-associated IDs, visible bytes and stop reason; preserve API compatibility and protect sensitive tokens. Test within-one-token and cross-token stop matches, EOS, UTF-8 buffering, empty output, cancellation and accurate client-visible text. Compare source and native IDs only when tokenizer, template and stop semantics match.

## Reconciliation of captured KV telemetry with source

For the successful native-chat marker cases, the captured KV-cache counters divide exactly by the per-token logical payload derived in the [memory table](20261120-comprehensive-remediation-plan.md#long-context-kv-memory-analytical-sizing-not-benchmark-results):

| Model | Captured `kv_cache_bytes` | Bytes per forwarded token (analytical) | Derived forwarded positions | Captured prompt / returned generated tokens |
|---|---:|---:|---:|---:|
| Llama | 3,342,336 | 65,536 | 51 | 42 / 9 |
| Codestral | 17,891,328 | 458,752 | 39 | 26 / 13 |
| Qwen | 7,471,104 | 196,608 | 38 | 27 / 11 |

This is a useful accounting consistency check for **these three records**, not a universal formula equating forwarded positions and returned tokens: the final output token need not be forwarded, stop-token and stop-string paths differ, and cancellation can intervene. KV telemetry is logical vector length, not process RSS, allocator capacity or a real maximum-context measurement. Gemma did not produce native results.

## Benchmarks and next actions

1. Preserve the four captured failures and their dirty-revision limitation; use the [complete checklist](20261120-comprehensive-remediation-plan.md#resolution-sequence-and-acceptance-evidence). Rebuild a clean pinned release and verify model/binary hashes before new runs. Never overwrite source model files.
2. On each separately identified physical adapter, run `gpu-test` first; label skipped virtual/software devices and failed backends. On a confirmed eligible converted Q8 attention projection, run the row-slice checker on each device and compare all outputs to CPU. Its measured CPU reference covers all rows while per-adapter timings cover subsets; do not divide one by the other to claim multi-GPU speedup.
3. If the full tensor and configured budget fit the requested device limits, run matched `nexus-runtime run --chat` CPU and explicitly configured one-tensor hybrid with the same model bytes, prompts, options and output checks. Require **positive GPU matvec count**, device identity and CPU/GPU output/numerical comparison. The existing repeated [`benchmark-native.py`](../../scripts/benchmark-native.py) is CPU-only and uses raw prompts; it cannot provide the GPU comparison or chat-equivalence by itself.
4. Run two-adapter row diagnostics only after both devices work individually and identities can be distinguished; report setup, per-shard workload, concurrent elapsed time and error, not model inference. True dual-GPU generation, placement, synchronization and full-model benchmarks are planned work.
5. Evaluate safetensors source, safetensors ternary and native ternary independently with real-model quality and integrity tests; the captured bundle contains Q8 conversions only. For integrated tools and the experimental knowledge/database alternative, run the [roadmap's controlled comparisons](../track2/agent-capability-roadmap.md#design-experiments-and-approximate-cost-model), including no-tool/no-retrieval baselines, permission tests, provenance, resource use and negative outcomes.

The work in this addendum was source reading, arithmetic and inspection of existing ZIP metadata; no actual GPU, Rust build or real-model run was available here. The matrix cannot establish every defect or predict whether a supported-size tensor will work or be faster on either Radeon device.
