# `scripts/real/fetch_wikitext_eval.py` — evaluation text for Neuro-Synaptic tests

Test tooling, not a product feature. Writes a held-out English text (WikiText-2 raw **test** split, CC BY-SA 4.0,
from Wikipedia; Merity et al. 2016) for the longer perplexity measurements in
[`NEURO-SYNAPTIC-PLAN.md`](../roadmap/NEURO-SYNAPTIC-PLAN.md). The text is never committed.

## Synopsis

```bash
python -I scripts/real/fetch_wikitext_eval.py OUT.txt
```

- Privileges: none (normal user). Network: `https://datasets-server.huggingface.co` only.
- Arguments: `OUT.txt` (required): output path; the script refuses to overwrite an existing file. No flags.
- Environment: standard `HTTPS_PROXY` / `SSL_CERT_FILE` are honoured by Python; nothing else is read.
- Output: one paragraph per line (UTF-8, LF). Prints `<n> paragraphs <bytes> bytes sha256 <hex>`.
- Exit codes: 0 written; 1 response too large or network error; 2 usage error or the output exists.

Expected result (2026-12-01): 248 paragraphs, 178,058 bytes, SHA-256
`477569f249f28ed3da949792e7e38e0bf627541ec8ed8e186d9061bc33db37ef`. A different hash means the dataset rows changed:
record the new hash with the run.

## Security

TLS verification stays on; the host and query are fixed; responses are capped at 8 MiB each and parsed as JSON data
only; text is never executed. Opening the output with `x` mode prevents overwriting a file created in between (CWE-367).

## Examples

```bash
# Basic
python -I scripts/real/fetch_wikitext_eval.py /tmp/wt2test.txt
# Use it for a 1,024-token MoE table with only the expert-mass rows
NEXUS_NNS_MOE_MODEL=model.gguf NEXUS_NNS_EVAL_FILE=/tmp/wt2test.txt NEXUS_NNS_MOE_ROWS=mass \
  cargo test --release -p nexus-runtime --test nns_moe real_moe -- --nocapture
# Longer evaluation (up to 8,192 tokens)
NEXUS_NNS_EVAL_TOKENS=4096 NEXUS_NNS_MOE_MODEL=model.gguf NEXUS_NNS_EVAL_FILE=/tmp/wt2test.txt \
  cargo test --release -p nexus-runtime --test nns_moe real_moe -- --nocapture
```
