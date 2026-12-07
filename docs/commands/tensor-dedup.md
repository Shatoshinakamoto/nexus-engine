# tensor_dedup (example tool, RTM-12)

Measures how many tensor bytes are byte-identical across GGUF model files, to decide whether the loader should
map identical tensors once ([runtime methods plan](../roadmap/RUNTIME-METHODS-PLAN.md) `RTM-12`).

## Synopsis

```sh
cargo build --release -p nexus-runtime --example tensor_dedup
target/release/examples/tensor_dedup [--json] FILE.gguf|DIR ...
```

No privileges needed (read-only). Directories are searched to depth 4 for `*.gguf` and for extension-less files that start with the GGUF magic (Ollama `sha256-...` blobs); symlinked directories are not
followed; at most 4,096 files.

| Flag | Default | Meaning |
|---|---|---|
| `--json` | off | JSON report: per-file tensor bytes, `total_bytes`, `unique_bytes`, `dedup_saved_pct`, `cross_file_saved_bytes`, `within_file_saved_bytes`, and `pairs` (files sharing tensors, bytes, count, share of the smaller file) |

Exit codes: 0 done, 2 no files given. Unreadable files are skipped with a note on stderr.

## Security

Read-only; tensors are read through `nexus_ollama::gguf::GgufFile`, which checks every slice against the mapped
file (CWE-125); memory is the OS-paged mapping plus one hash state (CWE-400); reports name files by base name only
(CWE-200). Hashes are SHA-256.

## Example and first result

```sh
target/release/examples/tensor_dedup --json /path/to/models > dedup.json
```

Cloud, 9 files, 10.0 GiB of tensors (2026-12-07, [run](../../HistoryTest/runs/2026-12-07_214541Z_runtime-dedup_a9de22c/RUN.md)): **3.0 %** identical
(170 MiB across files, 138 MiB repeated inside files). Shared bytes are only between quantisations of the same model
(Qwen2.5 0.5B Q4_K_M and Q8_0 share 134 tensors, 140 MiB; SmolLM2 Q4_K_M and Q8_0 share 30 MiB). Below the 5 % bar,
so the loader change is not built; the owner's PC catalog decides (PC check in the plan).

Reading every byte is disk-bound: about 5 minutes for 10 GiB on the cloud disk.
