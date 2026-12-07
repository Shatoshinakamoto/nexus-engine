# NXLLM N1 fidelity report: one GGUF converted four ways (2026-12-07)

This is the committed report the NXLLM-ROADMAP N1 exit gate asks for ("one GGUF -> ternary conversion with a
committed report"). It measures what each conversion policy of `nexus-ollama compile` does to a real model:
weight cosine and MSE from the compiler, end-to-end perplexity against the source file, and decode speed.

## Setup

- Source: `qwen2.5-0.5b-instruct-q8_0.gguf` (Qwen/Qwen2.5-0.5B-Instruct-GGUF, Apache-2.0), 676 MB.
- Conversions: `nexus-ollama compile --policy q8_0 | q4_0 | ternary-hybrid | ternary-all` (group size 128).
- Perplexity: `nexus-runtime nxn perplexity` over the first 512 tokens of
  `tests/fixtures/nxllm/eval-ljspeech-lj001.txt` (LJSpeech-1.1 chapter LJ001 transcripts, public domain; SHA-256
  `fb51d0e7da620eb7de51fbe397f748aefb2a4cf237dfead19acdbdf7c1a965d7`), token by token, activation gate off.
- Decode: `nexus-runtime run --temp 0 --json`, 128 new tokens, median of 3 runs, time to first token excluded.
- Machine: cloud box, 4 vCPU (AVX2), Linux; release build.
- Tool: [`scripts/real/nxllm_fidelity_report.py`](../commands/real-measurement-scripts.md).
- Evidence: `HistoryTest/runs/2026-12-07_222303Z_nxllm-n1-fidelity_a8cfb94` (report JSON and Markdown in `results/`).

## Results

| Variant | Size (MB) | Mean weight cosine | Mean MSE | Perplexity | Delta vs source | Decode tok/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| source GGUF | 676 | - | - | 22.43 | +0.00% | 33.9 |
| q8_0 | 674 | 1.0000 | 0 | 22.43 | +0.00% | 34.9 |
| q4_0 | 750 | 0.9972 | 2.76e-06 | 25.03 | +11.62% | 32.2 |
| ternary-hybrid | 649 | 0.9128 | 9.29e-05 | 1,085,088 | (unusable) | 35.8 |
| ternary-all | 181 | 0.9120 | 9.33e-05 | 22,567 | (unusable) | 40.3 |

## What it shows

- **Q8_0 is lossless here:** re-packing the Q8_0 source as Q8_0 keeps every weight (cosine 1, MSE 0) and the
  perplexity is identical to the GGUF read in place.
- **Q4_0 costs 11.6% perplexity** on this small model. The file is larger than the Q8_0 source because the policy
  keeps the tensors it treats as sensitive at full precision, which the source already stored at Q8_0.
- **Post-training ternary does not meet any useful budget on a 0.5B model.** A mean weight cosine of 0.91 sounds
  close, but the end-to-end perplexity rises by three to five orders of magnitude: the model no longer writes
  text. This is the honest outcome the N5 rule anticipates: ternary weights need training (BitNet-style
  quantization-aware training or distillation), not file rewriting. At this level of damage the relative order
  of the two ternary variants is not meaningful.
- **Weight cosine is a diagnostic, not a quality measure** (`UNX-QA-12`): 0.997 (Q4_0) vs 0.913 (ternary) looks
  like a small gap and is the difference between a usable and an unusable model.
- **Speed:** decode is about the same for every variant (32 to 40 tok/s on 4 vCPU), so on this machine the
  runtime is not bound by weight bytes at 0.5B; the 3.7x smaller ternary-all file is only about 19% faster.

## Limits

One small model, one passage of 512 tokens, one machine. The numbers are a fidelity report, not a quality
benchmark of the model. The NXLLM N3 comparison with llama.cpp is separate
(`HistoryTest/runs/2026-12-07_214318Z_nxllm-n3-decode_b15044d`).

## Reproduce

```bash
cargo build --release -p nexus-runtime -p nexus-ollama
python3 -I scripts/real/fetch_models.py fetch qwen2.5-0.5b-instruct-gguf
python3 -I scripts/real/nxllm_fidelity_report.py ~/.cache/nexus-real-models/qwen2.5-0.5b-instruct-gguf/qwen2.5-0.5b-instruct-q8_0.gguf \
  --runtime target/release/nexus-runtime --compiler target/release/nexus-ollama \
  --text tests/fixtures/nxllm/eval-ljspeech-lj001.txt --out-json fid.json --out-md fid.md
```
