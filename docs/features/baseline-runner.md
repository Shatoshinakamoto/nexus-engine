# Feature Specification: Comparative Benchmark Runner (`benchmarks/baseline-runner`)

- **Document Path**: `docs/features/baseline-runner.md`
- **Feature ID**: `F-02` (Comparative Baseline & NEXUS Benchmark Runner), `F-26` (planned viewable report/runtime measurement extension)
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Feature Specification)

---

## 1. Overview

The **NEXUS Comparative Benchmark Runner** (`benchmarks/baseline-runner`) is a synthetic demonstration of a 20-tool workload. It performs some real local SQLite/routing operations, but uses approximate character-based token counts and preconfigured latency, throughput, RAM and Track 2 values. **Mock mode does not establish physical endpoint timing, actual model throughput, memory usage, or product speedup. Live mode is not implemented and fails before writing a report.** Mock reports carry `measurement_kind: "simulation"` and an explanatory `measurement_note`. See the [deep source audit](../reports/20261120-deep-source-followup.md) before using its output.

---

## 2. Benchmark Target Invariants

The synthetic scenario computes or asserts illustrative thresholds; its estimated token counts and hardcoded timings are not empirical production results:

1. **Schema reduction**: compares estimated tokens in full synthetic schemas with compact routed cards.
2. **Payload reduction**: compares estimated tokens in a synthetic payload with an illustrative concept map.
3. **Readonly caching**: exercises a local synthetic cache scenario, not measured production latency.
4. **Failure memory**: simulates redundant retries and checks the scenario's counters.

---

## 3. How It Works

### Multi-Step Task Suite

1. **Synthetic file scenario**: routes cards, constructs generated content and stores an artifact in local SQLite.
2. **Synthetic cache scenario**: models repeated readonly tool calls using local test data.
3. **Synthetic failure scenario**: models a duplicate failing call with local state.
4. **Track 2 figures**: fixed illustrative numbers, not execution of a real model, GPU or ternary inference.

---

## 4. How It Is Secure

| Standard / Control | Application | Implementation |
|---|---|---|
| Output path | Resolves the operator-supplied output path using `path.resolve`; this is not a sandbox boundary. | `src/index.ts` |
| **CWE-20** (Improper Input Validation) | Strict CLI option validation with Commander (`--mode <mock\|live>`). | `src/index.ts` |
| **CWE-89** (SQL Injection) | Parameterized SQLite queries when verifying store state. | `src/runner.ts` |
| Synthetic tool definitions | Test fixtures, not live tool execution or evidence of input validation across all live tools. | `src/tools.ts` |
| **OWASP ASVS L2 V5.1** | Fail-closed verification assertions ensuring invariants are strictly met. | `src/runner.ts` |

---

## 5. How to Use It

```bash
# Run mock benchmark with formatted terminal tables
node benchmarks/baseline-runner/dist/index.js --mode mock

# Run benchmark and save structured JSON report
node benchmarks/baseline-runner/dist/index.js --mode mock --output /tmp/nexus_benchmark_report.json
```

`mock` is the only mode that runs. The option also takes the word `live`, but that ends with an error and writes no report,
because nothing measures a real endpoint here. To measure one, use
[`scripts/benchmark-http.py`](../commands/benchmark-http.md) or [`scripts/benchmark-native.py`](../commands/benchmark-native.md).

---

## 6. Dependencies

- `commander`: Safe command-line parsing and validation.
- `@nexus-engine/mcp-gateway`: MCP tool catalog and SQLite store interfaces.
- `node:sqlite`: Synchronous SQLite database access.

---

## 7. Limitations & Known Risks

1. **Synthetic values**: Mock mode includes fixed performance figures; `--mode live` is rejected and does not benchmark a physical endpoint.
2. **Token estimates**: Character-based estimates are not model-tokenizer counts; thresholds apply to the synthetic scenario only.

---

## 8. Planned extension — adaptive device benchmark & configuration tuner (N9 / M9)

The current `baseline-runner` simulates a middleware/tooling comparison. It does **not**
currently benchmark live model generation, live proxy latency or device settings. The planned
N9 extension builds on F-02 after a real, supported inference path exists:

- Let the user specify a target **output tokens/second** (for example 100),
  context length, maximum memory, latency preference and allowed quality delta.
- Profile the selected model and device, distinguish detected/measured/unknown
  hardware values, and estimate model weights, KV cache, transfer and bandwidth
  constraints before spending time loading the model.
- Search only configurations that the selected model/runtime actually supports:
  quantization/precision, KV-cache type, context/batch, CPU threads, GPU
  offload/split, and eventually MoE top-k/expert placement or speculative
  decoding when those paths are implemented.
- Use cancellable warm-up, coarse search and repeated finalist trials; rank on
  measured throughput *and* quality, memory headroom, latency and stability.
  The report records model/runtime hashes, hardware/software, settings, trial
  counts, variance and quality metrics. Mock timings are never presented as
  physical performance.
- If the requested target is infeasible, explain the measured bottleneck and
  nearest feasible result. In particular, a request such as 600B at 100 tok/s
  must be tested against the actual model architecture and device; it must not be
  promised because a configuration estimate looks optimistic.

Planned desktop flow: **Tune for my device** → set target and constraints → review
resource/feasibility preflight → consent to benchmark rounds → compare measured
candidates → explicitly apply a configuration. Reports remain local by default;
long-running tests are opt-in, cancellable and resource-aware. The staged
acceptance criteria and caveats are in [`NXLLM-ROADMAP.md`](../roadmap/NXLLM-ROADMAP.md)
§6, N9.

The adaptive tuner remains a roadmap goal: there is no adaptive search scheduler
or automated runtime-setting application today. The separate Studio HTTP
measurement view can run repeated local endpoint calls; it does not provide the
planned tuning workflow or validate quality. See [HTTP benchmark](../commands/benchmark-http.md).

## 9. Troubleshooting

- **Error: `Benchmark verification FAILED`**:
  - Check `verifications` in the generated JSON report to identify which invariant (schema reduction, airlock reduction, cache hit, or loop prevention) was violated.
- **Error: `ENOENT: no such file or directory`**:
  - Ensure the parent directory for `--output <file>` exists before running the command.

## 10. Test evidence

- The suite `benchmarks/baseline-runner/tests/baseline-runner.test.ts` (6 cases) tests the simulation: the 20 tool schemas, the token estimates, the four thresholds of section 2, the refusal of `--mode live` without touching an existing file, and the writing of the report. It measures no model and no endpoint.
- Measurements come from other programs, which this runner does not call: `scripts/benchmark-http.py` times a running endpoint; `scripts/benchmark-native.py` provides the opt-in repeated CPU measurement and target-rate check for a fixed prompt and configuration, and the `nexus-runtime gpu-test` / `gpu-q8-model-test` diagnostics compare small ternary and Q8_0 WGPU fixtures against a CPU reference.
- Real-model comparisons on target GPU hardware and the multi-round hardware trials remain open under `M9`; the analytic device preflight (`evaluate_device_tune`) is implemented and evaluated against host roofline bounds, with the live multi-host sweeps the only open gate.
