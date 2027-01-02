# `nexus-ollama compile`

Converts an Ollama model, a `.gguf` file or a `.safetensors` checkpoint into a `.nexus` v1 or `.nxm` v2 container.
Feature pages: [`features/drive-safeguards.md`](../features/drive-safeguards.md) (the write safeguards, DRV-15) and
[`features/direct-model-loading.md`](../features/direct-model-loading.md).

**Privileges:** none. It runs as a normal user, reads the source and writes only the output path (plus two staging
files beside it, removed when it ends). It refuses an output that is the same file as the source.

## Synopsis

```
nexus-ollama compile <SOURCE> -o <OUTPUT> [--models-dir DIR] [--policy P] [--format F] [--group-size N]
    [--verify-digest] [--mmproj FILE] [--min-free-gib N] [--write-slowdown-pause] [--auto-throttle]
    [--throttle-high-pct P] [--throttle-low-pct P]
```

## Flags

| Flag | Type | Default | Allowed | What it does | Security note |
|---|---|---|---|---|---|
| `SOURCE` | string | required | path to `.gguf`, `.safetensors` file or folder, Ollama store folder, or Ollama tag | What to convert | Read only |
| `-o`, `--output` | path | required | ends `.nexus` or `.nxm` | Output file | Created with exclusive staging files and an atomic rename; never overwrites the source |
| `--models-dir` | path | Ollama default | folder | Ollama models root for a tag | — |
| `--policy` | string | `q8_0` | `q8_0`, `q4_0`, `f16`, `ternary-hybrid`, `ternary-all` | Target quantisation. The two ternary policies suit only models that were trained for ternary weights; in our [measurement](../research/nxllm-n1-fidelity-report.md) an ordinary model became unusable with them | — |
| `--format` | string | `auto` | `auto`, `nexus-v1`, `nxm-v2` | Container; `auto` follows the output extension | — |
| `--group-size` | integer | `128` | 1 and up | Column group for grouped ternary scales | 0 is refused (CWE-20) |
| `--verify-digest` | flag | off | — | Checks the Ollama blob's SHA-256 before reading it | Recommended for store models (CWE-345) |
| `--mmproj` | path | none | a `clip` GGUF | Vision projector converted with a `.gguf` source (`.nexus` output only) | Read only |
| `--min-free-gib` | integer | off | 0..=65536 | DRV-15: stops before the output drive would keep less than N GiB free; checked at the start, before the final copy (which needs the payload again) and every 4 GiB | Fail closed before the disk fills; no partial file is left (CWE-400, CWE-459) |
| `--write-slowdown-pause` | flag | off | — | DRV-15: pauses writes 5 s when the write speed falls under half its early speed, at most 20 times | Waits capped at 30 s (CWE-400) |
| `--auto-throttle` | flag | off | — | DRV-15: automatic throttle for long constant writes (80 % stepping toward 50 % of the learned top speed, with full-speed bursts) | Only lowers a rate; never changes bytes |
| `--throttle-high-pct` | integer | `80` | 10..=95 | Highest throttled level | Out of range is refused |
| `--throttle-low-pct` | integer | `50` | 10..=95, ≤ high | Lowest throttled level | Out of range is refused |
| `--resource-guard` | flag | off | — | DRV-14: pauses 2 s at a time while the machine's free RAM stays under the floor or its CPU stays over 95 % busy | Only delays work; pauses bounded (CWE-400) |
| `--min-free-ram-pct` | integer | `10` | 1..=50 | Free-RAM floor for `--resource-guard`, percent of installed RAM | Out of range is refused |

Without any of the last five flags the conversion behaves exactly as before. From NEXUS Desktop and the runtime's
`/v1/nexus/convert` routes, the same safeguards come from the Safeguards page switches instead (free-space floor
16 GiB and slowdown pause on, automatic throttle off by default).

## Environment, exit codes and output

`NEXUS_LOAD_THREADS` (1 to 256; unset or anything else: one thread for each logical processor) sets how many threads rewrite the
weights (`BML-10`, since 2026-12-26). The file is the same for every number; a small one leaves processor time for other
programs. The two ternary policies use one thread. Exit code 0 on success, 1 on any error (the message names the cause;
`disk-floor:` means the free-space floor stopped it). Standard output is a JSON summary (container format,
architecture, tensor counts, conversion report); with any write-safeguard flag it also holds `storage_write`
(bytes written, write speeds, cool-downs, events and the throttle report).

**Time and memory** (Qwen2.5-Coder-1.5B `Q3_K_M` to `q8_0`, cloud, 4 vCPU): 10.6 and 10.8 s and 1.6 GiB, against 24.9 and 25.9 s
and 2.2 GiB before `BML-10` ([run](../../HistoryTest/runs/2026-12-26_130000Z_runtime-bml_bc1aca8/RUN.md)). The payload is the same, byte for byte. In the manifest the error figures (`cosine_similarity`, `mse`) of tensors with
more than 16,384 weights differ from the tenth digit on, because their sums are now added in pieces.

## Examples

Basic:

```
nexus-ollama compile qwen2.5:0.5b -o ~/models/qwen2.5-0.5b.nexus
```

Common (store model with digest check, `.nxm` output):

```
nexus-ollama compile llama3.2:3b -o ~/models/llama3.2-3b.nxm --verify-digest --policy q8_0
```

Advanced (owner's PC, a large conversion on A: that keeps 50 GiB free and spares the drive):

```
nexus-ollama compile A:\models\qwen3-30b.gguf -o A:\nexus-tests\drv15\qwen3-30b.nexus ^
    --min-free-gib 50 --write-slowdown-pause --auto-throttle --throttle-low-pct 60
```
