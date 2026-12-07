# Notes for 2026-12-07_222731Z_qa03-conformance_a8cfb94

## 2026-12-07 22:27 UTC

Verdict: 12 pass, 1 fail, 2 declared. fill-in-middle fails for a real reason: /v1/completions tokenizes FIM control tokens (<|fim_prefix|> etc.) as plain text (prompt_tokens 35 instead of ~20) and has no 'suffix' parameter, so the model rewrites the whole snippet instead of infilling. Open work: a FIM path that maps a 'suffix' field to the model's FIM token ids. text-to-image/text-to-speech suites still check only the declared catalog although native backends exist; live checks for them are covered by tests/real/production/live_image_jobs.py and live_speech_measure.py.
