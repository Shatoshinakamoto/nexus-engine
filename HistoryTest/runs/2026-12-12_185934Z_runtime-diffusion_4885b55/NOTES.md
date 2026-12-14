# Notes for 2026-12-12_185934Z_runtime-diffusion_4885b55

## 2026-12-12 19:02 UTC

The one failure (test_licences_allowed: gemma-3-4b-it-vision-gguf had no licence_note) came from lock entries added by other threads (PRC-13, PRC-21b), not from the sdxl-base entry. Cause: cmd_pin applied the recorded terms note only when the Hub card had no licence; the Gemma cards say 'gemma', so the note stayed empty. Fixed in the next commit (pin keeps the override note when the card names the same licence; the three Gemma lock entries got their notes); re-run recorded as a new run.
