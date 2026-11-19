# Feature Specification: Comparative Benchmark Runner (`benchmarks/baseline-runner`)

- **Document Path**: `docs/features/baseline-runner.md`
- **Feature ID**: `F-02` (Comparative Baseline & NEXUS Benchmark Runner), `F-26` (planned viewable report/runtime measurement extension)
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Feature Specification)

---

## 1. Overview

The **NEXUS Comparative Benchmark Runner** (`benchmarks/baseline-runner`, executable as `nexus-benchmark` or `node benchmarks/baseline-runner/dist/index.js`) is an empirical evaluation harness that quantitatively proves the token reduction, cache acceleration, and loop prevention benefits of the NEXUS Engine dual-track architecture.

It pits **Vanilla Ollama + MCP** (where 20 complete, verbose JSON schemas are injected into every turn and raw payloads are dumped directly into the context window) against **NEXUS-CT Middleware** (hybrid top-k ToolCard engram routing, Data Airlock payload interception, exact/semantic readonly caching, and Failure Memory loop blocking) and **Track 2 Ternary Runtime** (Lookahead Router and 1.58-bit ternary quantization).

---

## 2. Benchmark Target Invariants

The runner empirically measures and asserts four critical non-negotiable thresholds:

1. **Tool Schema Token Reduction $\ge 90\%$**:
   - Vanilla: 20 full schemas in prompt $\approx 2,670$ tokens per turn.
   - NEXUS-CT: Top-k (2) ToolCard engrams $\approx 65$ tokens per turn.
   - Empirically Verified Reduction: **97.57%** ($\ge 90\%$).
2. **Data Airlock Payload Token Reduction $> 85\%$**:
   - Vanilla: 14KB uncompressed tool payload $\approx 22,600$ tokens dumped raw into context.
   - NEXUS-CT: Payload archived losslessly in SQLite; replaced with $\approx 36$-token Concept Map.
   - Empirically Verified Reduction: **99.84%** ($> 85\%$).
3. **Readonly Cache Verification**:
   - Repeated calls to `readonly` tools with identical argument hashes are served from cache ($100\%$ hit rate, $<2\text{ms}$ latency).
4. **Failure Memory Loop Prevention**:
   - Failing tool calls are indexed; identical retries are aborted before dispatching ($0$ redundant calls in NEXUS vs $2+$ in Vanilla).

---

## 3. How It Works

### Multi-Step Task Suite

1. **Task 1: Large File Inspection & Slice Extraction**:
   - Tests file search routing, large code file ingestion ($> 250$ tokens), Data Airlock concept mapping, and targeted line slicing (`artifact.query`).
2. **Task 2: Readonly Caching & Idempotency**:
   - Executes `git_status`, tests cache population, and verifies instant cache hit on subsequent identical invocation.
3. **Task 3: Failure Memory & Loop Prevention**:
   - Dispatches a malformed database query (`db_query`), records failure signature, and verifies that the duplicate retry is intercepted and blocked at the Verifier boundary.
4. **Track 2 Helper Evaluation**:
   - Evaluates CPU Lookahead Router sparsity ($2\%–15\%$ active parameters) and 2-bit packed ternary memory compression ($4.0\times$ footprint reduction).

---

## 4. How It Is Secure

| Standard / Control | Application | Implementation |
|---|---|---|
| **CWE-22** (Path Traversal) | Resolves report output paths safely using `path.resolve`. | `src/index.ts` |
| **CWE-20** (Improper Input Validation) | Strict CLI option validation with Commander (`--mode <mock\|live>`). | `src/index.ts` |
| **CWE-89** (SQL Injection) | Parameterized SQLite queries when verifying store state. | `src/runner.ts` |
| **NIST SP 800-53 SI-10** | Input validation on all synthetic and live tool execution inputs. | `src/tools.ts` |
| **OWASP ASVS L2 V5.1** | Fail-closed verification assertions ensuring invariants are strictly met. | `src/runner.ts` |

---

## 5. How to Use It

```bash
# Run mock benchmark with formatted terminal tables
node benchmarks/baseline-runner/dist/index.js --mode mock

# Run benchmark and save structured JSON report
node benchmarks/baseline-runner/dist/index.js --mode mock --output /tmp/nexus_benchmark_report.json

# Run live benchmark against local proxy (if running on 127.0.0.1:11435)
node benchmarks/baseline-runner/dist/index.js --mode live
```

---

## 6. Dependencies

- `commander`: Safe command-line parsing and validation.
- `@nexus-engine/mcp-gateway`: MCP tool catalog and SQLite store interfaces.
- `node:sqlite`: Synchronous SQLite database access.

---

## 7. Limitations & Known Risks

1. **Mock Mode Assumptions**: In mock mode, synthetic tool payloads and token counts are pre-configured to mirror real-world distributions. Use `--mode live` for physical endpoint timing.
2. **Local Port Availability**: Live mode requires `nexus-proxy` listening on `127.0.0.1:11435`.

---

## 8. Planned extension — adaptive device benchmark & configuration tuner (N9 / M9)

The current `baseline-runner` compares middleware/tooling behavior. It does **not**
currently benchmark local model generation or tune device settings. The planned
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

This is a roadmap goal only: no hardware profiler, adaptive search scheduler,
per-model generation benchmark UI or automated runtime-setting application is
implemented today.

## 9. Troubleshooting

- **Error: `Benchmark verification FAILED`**:
  - Check `verifications` in the generated JSON report to identify which invariant (schema reduction, airlock reduction, cache hit, or loop prevention) was violated.
- **Error: `ENOENT: no such file or directory`**:
  - Ensure the parent directory for `--output <file>` exists before running the command.
