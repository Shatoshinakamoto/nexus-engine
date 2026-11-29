# 2026-11-29_020712Z_runtime-voiceclone_c7a5ae9 — nexus-runtime full suite with the real voice-cloning test (Piper + kNN-VC on torch 2.15, consent-gated)

- **Date (UTC) / duration:** 2026-11-29T02:07:12Z / 384.5 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** c7a5ae917c622617ab452541160fa3be20ce50bc (plus uncommitted changes) / claude/project-thread-3bcjl8
- **Area / components under test:** runtime-voiceclone (integration test)
- **Machine:** cloud container

## What was tested and why

Voice cloning (UNX-RUN-06): POST /v1/nexus/audio/voice-clone speaks a text with Piper and re-voices it with the isolated kNN-VC worker in the voice of a consented reference. Checks the consent gate, the locked child-safety rule, revocation quarantine of every clone, the provenance mark and scratch cleanup, and measures pitch transfer and Whisper-tiny WER on four sentences against real recorded speech. Full nexus-runtime suite for regressions. Supersedes the voice-clone measurement of run 2026-11-29_015827Z (worker changed during that run).

## How it was run

Linux cloud container, debug build. Piper voice en_US-ljspeech-medium (piper-tts 1.3.0 venv); kNN-VC (github.com/bshall/knn-vc c616845, MIT) v0.1 weights converted once to safetensors with pinned SHA-256 by convert_knnvc.py; worker scripts/workers/voice_clone/knnvc_worker.py in its own venv (torch 2.15.0 CPU, safetensors 0.7.0, no torchaudio) started through a wrapper named in NEXUS_VOICE_CLONE_BIN under the GpuHelper isolation profile; whisper-tiny for WER. Reference: a 29.4 s LibriSpeech dev-clean utterance (male, CC-BY-4.0, hf-internal-testing/librispeech_asr_dummy).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 714, failed 0, skipped 6 (tests); exit code 0; duration 384.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Install the workers as in docs/features/real-media-production.md section 6b, set the five variables, then: cargo test -p nexus-runtime -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_020712Z_runtime-voiceclone_c7a5ae9`
