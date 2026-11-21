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

Runs a synthetic 20-tool demonstration. It estimates token counts and includes fixed timing, throughput, RAM and Track 2 figures; it does not measure live model or proxy performance. See the [source audit](../reports/20261120-deep-source-followup.md).

## Options

- `-m, --mode <mode>`: `mock` (default) produces a synthetic report marked `measurement_kind: "simulation"`; `live` is not implemented and exits with an error before writing output.
- `-o, --output <file>`: Writes detailed JSON benchmark report to destination file.
- `-h, --help`: Displays usage guide.

## Exit Status

- `0`: Synthetic scenario thresholds passed (not a live performance verification) ($\ge 90\%$ schema reduction, $> 85\%$ airlock payload reduction, cache hit verified, loop prevention verified).
- `1`: Unsupported live mode, execution error, or one or more synthetic scenario checks failed.
