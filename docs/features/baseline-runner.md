# Feature Specification: Comparative Benchmark Runner (`benchmarks/baseline-runner`)

- **Document Path**: `docs/features/baseline-runner.md`
- **Feature ID**: `F-02` (Comparative Baseline & NEXUS Benchmark Runner)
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

## 4. How to Use It

```bash
# Run mock benchmark with formatted terminal tables
node benchmarks/baseline-runner/dist/index.js --mode mock

# Run benchmark and save structured JSON report
node benchmarks/baseline-runner/dist/index.js --mode mock --output /tmp/nexus_benchmark_report.json

# Run live benchmark against local proxy (if running on 127.0.0.1:11435)
node benchmarks/baseline-runner/dist/index.js --mode live
```

---

## 5. Report Structure

The generated JSON report contains:
- `timestamp`: Execution timestamp.
- `mode`: `'mock' | 'live'`.
- `total_tools`: 20.
- `tasks_executed`: Number of multi-step task scenarios.
- `metrics`: Exact token counts, percentages, and latencies.
- `verifications`: Boolean assertion flags for all 4 criteria.
- `step_details`: Turn-by-turn trace across Vanilla, NEXUS-CT, and Track 2.
