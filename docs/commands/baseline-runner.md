# Command Reference: `nexus-benchmark` (`baseline-runner`)

- **Command Path**: `benchmarks/baseline-runner/dist/index.js`
- **Binary Name**: `nexus-benchmark`
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Command Documentation)

---

## Synopsis

```bash
node benchmarks/baseline-runner/dist/index.js [options]
# or
nexus-benchmark [options]
```

## Description

Executes an empirical comparative benchmark measuring multi-step tasks across 20 realistic MCP tools, evaluating Vanilla Baseline vs. NEXUS-CT Middleware vs. Track 2 Ternary Runtime.

## Options

- `-m, --mode <mode>`: Execution mode: `mock` (deterministic local execution) or `live` (connects to live proxy/Ollama). Default is `mock`.
- `-o, --output <file>`: Writes detailed JSON benchmark report to destination file.
- `-h, --help`: Displays usage guide.

## Exit Status

- `0`: All verification thresholds passed successfully ($\ge 90\%$ schema reduction, $> 85\%$ airlock payload reduction, cache hit verified, loop prevention verified).
- `1`: One or more verification criteria failed.
