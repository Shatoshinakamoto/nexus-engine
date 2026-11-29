# 2026-11-29_015827Z_runtime-voiceclone_56bffc2 — nexus-runtime full suite with the real voice-cloning test (Piper + kNN-VC, consent-gated)

- **Date (UTC) / duration:** 2026-11-29T01:58:27Z / 164.3 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 56bffc2a7997a012f12dca5cffa1b01cf6014b7d (plus uncommitted changes) / claude/project-thread-3bcjl8
- **Area / components under test:** runtime-voiceclone (integration test)
- **Machine:** cloud container

## What was tested and why

Voice cloning (UNX-RUN-06): POST /v1/nexus/audio/voice-clone speaks a text with Piper and re-voices it with the isolated kNN-VC worker in the voice of a consented reference. Checks the consent gate, the locked child-safety rule, revocation quarantine, provenance mark, and measures pitch transfer and intelligibility on real recorded speech. Full nexus-runtime suite for regressions.

## How it was run

Linux cloud container, debug build. Piper 1.3.0 en_US-ljspeech-medium voice; kNN-VC (github.com/bshall/knn-vc c616845, MIT) weights v0.1 converted once to safetensors (pinned SHA-256) and run by scripts/workers/voice_clone/knnvc_worker.py in its own venv (torch 2.9.1 CPU) via a wrapper named in NEXUS_VOICE_CLONE_BIN under the GpuHelper isolation profile; whisper-tiny for WER. Reference: LibriSpeech dev-clean utterance (29.4 s, male, CC-BY-4.0) from hf-internal-testing/librispeech_asr_dummy.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 714, failed 0, skipped 6 (tests); exit code 0; duration 164.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_015827Z_runtime-voiceclone_56bffc2`
