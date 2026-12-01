# Notes for 2026-12-01_191527Z_runtime-ogec_efb6a81

## 2026-12-01 19:24 UTC

Reading: the person's voice (Parler, different description, 16 kHz plus low noise) starts at onset_ms; the live VAD (min_speech 60 ms) confirms it 95-104 ms later (median 100); barge_in() empties the playback queue in under 1 microsecond, so the next 20 ms tick is silent: speech start to silence median 100 ms, max 104 ms over 20 trials. Engine freed after the detection: median 486 ms, p95 959 ms (step cancel), against 1103 / 1629 ms with chunk-only cancel (run 191646Z). The remainder is the DAC codec decode of a chunk already in progress (it cannot be interrupted). dropped_samples is mostly 0 because generation is slower than real time on 4 vCPU, so the queue is usually empty. The microphone does not hear the speaker in this harness (headphones / echo cancellation assumed).
