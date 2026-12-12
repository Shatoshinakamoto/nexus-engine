# Notes for 2026-12-12_194609Z_runtime-gemma3n_1a6f9e2

## 2026-12-12 19:52 UTC

Results: chat ids equal the Hugging Face tokenizer, 31/31 same argmax (top-16 4.7e-5); 691-token text ids equal tokenizer.encode, 691/691 same argmax (top-16 9.6e-4); greedy chat 'The capital of France is Paris.'. Identical numbers to run 180611Z: the tokenizer fix does not change these prompts. Verdict pass.
