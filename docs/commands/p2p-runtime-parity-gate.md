# Command Reference: `scripts/p2p-runtime-parity-gate.py` & `nexus-ollama` Container Subcommands

- **Document Path**: `docs/commands/p2p-runtime-parity-gate.md`
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Command Documentation)

---

## 1. Purpose

`scripts/p2p-runtime-parity-gate.py` is a fast, deterministic, zero-network CI verification gate that checks source-level contracts across `NX-P8` (`nexus-runtime` OpenAI tool calling), P2P-AI Phase A (`nexus-p2p-profile::flow_core`), `NX-P9` (`p2pFlowTraces` / `p2pFlowValidate`), and `UNX-INV-05` (derived capabilities replacing static segment-count guesses on `/v1/nexus/format/verify` and `/api/show`).

This page also documents the two `.nxm` v2 / v2.1 container subcommands added to the `nexus-ollama` CLI (`compile-nxm` and `composite-verify`).

---

## 2. Usage & Flags

### `scripts/p2p-runtime-parity-gate.py`

```bash
python3 -I scripts/p2p-runtime-parity-gate.py
```

- **Arguments**: None (resolves the repository root relative to `scripts/`).
- **Exit Codes**:
  - `0`: All 5 parity checks (`NX-P8`, `Phase A flow_core`, `NX-P9`, `UNX-INV-05`, `N3 speculative`) passed.
  - `1`: One or more required routes, invariants, or structural checks failed (prints `FAIL: <reason>` to stderr).

### `nexus-ollama compile-nxm` (`UNX-CON-13`)

```bash
nexus-ollama compile-nxm <SOURCE> --output <MODEL.nxm> [--policy <POLICY>] [--group-size <N>] [--max-bytes <BYTES>] [--fit-card <CARD.json>]
```

| Flag | Default | Description |
|---|---|---|
| `<SOURCE>` | required | Source `.gguf` file or `.safetensors` file/directory. |
| `-o, --output <PATH>` | required | Output `.nxm` v2 path (must end in `.nxm`). |
| `--policy <POLICY>` | `q8_0` | Quantization policy (`q8_0`, `q4_0`, `ternary-hybrid`, `ternary-all`). The ternary policies suit only models that were trained for ternary weights. |
| `--group-size <N>` | `128` | Column group size for 1.58-bit grouped ternary Absmean scaling. |
| `--max-bytes <BYTES>` | `67108864` (`64 MiB`) | Maximum output container size budget enforced before completion (`CWE-400`). |
| `--fit-card <PATH>` | none | RTM-4: a `nexus-fit --card model` JSON file to embed in SEG 0 as `fit_card`. Refused if larger than 64 KiB or not a `nexus-fit-card-v1` object (`CWE-20`, `CWE-400`); signature checked by readers, not here. See [fit cards](../files/fit-cards.md). |

### `nexus-ollama composite-verify` (`UNX-P2`)

```bash
nexus-ollama composite-verify <BUNDLE.nxm> [--verify-linked]
```

| Flag | Default | Description |
|---|---|---|
| `<BUNDLE.nxm>` | required | Path to a `.nxm` v2.1 composite container carrying an `NXM21LOC` Page 0 locator. |
| `--verify-linked` | `true` | Re-hashes external linked payloads under the container directory and verifies SHA-256 digests (`CWE-345`). |
| `--store <DIR>` | the container's folder | Component store holding the blobs and `high_water_marks.json`. Pass the `--store` used by `composite-create/add/remove`, otherwise an older copy of the composite is not refused as a rollback (`CWE-345`). |

Exit codes: `0` valid, `1` invalid container, rollback refused or other error (the JSON report is printed first).

---

## 3. Security Controls

- `scripts/p2p-runtime-parity-gate.py` runs strictly read-only (`python3 -I` isolated mode), imports only the Python standard library (`pathlib`, `sys`), spawns zero subprocesses, and opens zero sockets (`CWE-427`).
- `nexus-ollama` validates output extensions, caps metadata allocations (`CWE-400`), rejects path traversal (`CWE-22`), and emits concise structured errors without stack traces (`CWE-209`).
