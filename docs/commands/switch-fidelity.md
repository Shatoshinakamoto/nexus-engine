# `switch_fidelity` (test tooling): how much does a switch change the answers of a model?

Part of the [big-model lessons](../research/tpu-big-model-lessons.md) (`BML-13`, `BML-14`). A Cargo example in
`crates/nexus-runtime/examples/switch_fidelity.rs`; nothing in the runtime, server or desktop calls it, and deleting that one
file removes it.

Many switches of the runtime (`NEXUS_CPU_KERNELS`, `NEXUS_PANEL_KERNELS`, `NEXUS_MLA_BLOCK`, `NEXUS_LOWBIT_NATIVE` and
others) are read once per process, so one process cannot compare two settings. This tool runs twice. `save` writes the
scores that the model gives to every possible next token, for every place in a text. `compare` does the same with the other
setting and reports how far its scores are from the saved ones.

## Synopsis

```text
[SWITCH=VALUE ...] cargo run --release -p nexus-runtime --example switch_fidelity -- MODEL TEXT POSITIONS save|compare FILE
```

**Privileges:** an ordinary user. It reads the model and the text, writes or reads `FILE`, and prints one JSON line. No
network, no GPU.

## Arguments

| Argument | Type, default | Allowed | What it does |
|---|---|---|---|
| `MODEL` | path, required | any file the engine loads (`.gguf`, `.nexus`, `.nxm`) | The model. Parsed by the engine's own bounded loaders. |
| `TEXT` | path, required | any file; the first 256 KiB are read, bytes that are not UTF-8 are replaced | The text the model reads. Use real text: prose for a chat model, code for a coding model. |
| `POSITIONS` | integer, required | clamped to 2..1024 | How many tokens of the text are read. An error when the text has fewer. |
| `save` or `compare` | word, required | these two | Write the scores, or compare with them. |
| `FILE` | path, required | `save` overwrites it; `compare` only reads it | The saved scores: 4 bytes per position and vocabulary entry, so 256 positions of a model with 102,400 tokens take 100 MB. Delete it afterwards. |

`save` overwrites `FILE` without asking. `compare` refuses a file that belongs to another text, another vocabulary or
another number of positions (CWE-20).

## Environment variables

Every switch of the runtime works as usual ([environment variables](../configuration/environment-variables.md)). Set the ones
to test for one of the two runs. The text goes through the model in chains of 64 tokens. `NEXUS_BATCHED_FORWARD=0` reads it
one token at a time instead.

## Output

One JSON object on stdout, exit code 0. On an error a message on stderr and exit code 1.

| Field | Meaning |
|---|---|
| `model`, `positions` | File name (without its folder, CWE-200) and number of places compared. |
| `vocabulary` | Scores per place (`save` only). |
| `read_s` | Seconds the model took to read the text. The first run after a build or a restart includes reading the file from the disk. |
| `same_bits` | Places where all scores are equal bit for bit. |
| `same_top_token` | Places where the most likely next token is the same. |
| `mean_kl`, `p99_kl`, `max_kl` | Kullback-Leibler divergence of the new next-token probabilities from the saved ones, in nats: mean, 99th percentile and largest. 0 = equal. |
| `worst_score_difference_of_range` | Largest difference of one score, as a share of the range of the scores at that place. |
| `perplexity_saved`, `perplexity_now` | Perplexity of the text under the two settings. Lower is better; the difference says whether the setting makes the model worse on real text or only different. |

## Examples

```bash
# Basic: do the panel kernels give the same bits? (same_bits must equal positions)
M=~/models/deepseek-coder-v2-lite-q4_k_m.gguf
cargo run --release -p nexus-runtime --example switch_fidelity -- "$M" README.md 256 save /tmp/plain.bin
NEXUS_PANEL_KERNELS=1 cargo run --release -p nexus-runtime --example switch_fidelity -- "$M" README.md 256 compare /tmp/plain.bin
# Common: how far are the whole-number kernels from the default ones?
NEXUS_CPU_KERNELS=int16 cargo run --release -p nexus-runtime --example switch_fidelity -- "$M" README.md 256 compare /tmp/plain.bin
# Advanced: another text, more places, then remove the saved scores.
cargo run --release -p nexus-runtime --example switch_fidelity -- "$M" crates/nexus-runtime/src/engine.rs 768 save /tmp/code.bin
NEXUS_KQUANT_MULTI=0 cargo run --release -p nexus-runtime --example switch_fidelity -- "$M" crates/nexus-runtime/src/engine.rs 768 compare /tmp/code.bin
rm /tmp/plain.bin /tmp/code.bin
```

## What the numbers mean

- A switch that claims the same results must show `same_bits` equal to `positions`.
- For a switch that rounds, look at `same_top_token` and the two perplexities first. Measured on 2026-12-26
  ([results](../research/tpu-big-model-lessons.md)): the `int16` kernels keep the top token at 767 of 768 places on
  Qwen3-0.6B, the older `int8` mode at 746 of 768.
- It says nothing about whole answers. The accuracy method of this project is LiveCodeBench
  ([`nexus_lcb.py`](nexus-lcb.md)); use this tool to find out quickly whether a change is worth such a run.

## Security notes

- The saved file is checked before use, and it is read in pieces of known size (CWE-20, CWE-400). Its fingerprint guards
  against mixed-up files, not against forgery, so compare only files you made.
- The scores of a text let a reader reconstruct the text. Do not save scores of private text in shared places (CWE-200).
