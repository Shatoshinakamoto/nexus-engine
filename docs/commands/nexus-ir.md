# Command Reference: `nexus-ir`

- **Command Path**: `target/debug/nexus-ir` or `target/release/nexus-ir`
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Command Documentation)

---

## Synopsis

```bash
nexus-ir inspect <path> [--output <out.json>]
nexus-ir route <manifest.json> --domain <coding|math|tool_routing|summarization>
```

## Subcommands

### `inspect`
Performs zero-copy `memmap2` header inspection on `.gguf` and `.safetensors` model files, generating a `.nexus-ir` JSON manifest with layer offsets and attention topology.

### `route`
Simulates Lookahead Router $L_0-L_3$ sparsity routing for a domain concept cluster.
