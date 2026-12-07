# 2026-12-07_220622Z_nexus-cli-agent_ce38533-2 — CLI-5 real: nexus image/voice/music/video on the native runtime with provenance verification

- **Date (UTC) / duration:** 2026-12-07T22:06:22Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI (CLI-5)
- **Commit / branch / PR:** ce385332699763532fe865b5433175df55550fc0 / not recorded
- **Area / components under test:** nexus-cli-agent (e2e test)
- **Machine:** cloud container

## What was tested and why

Acceptance of CLI-5 'Each makes a file from a prompt on the native runtime', with media provenance: the file carries the runtime's signed AI-generated mark, verified by verify-file on the exact received bytes.

## How it was run

nexus-runtime (release, this tree) serve --models-dir with sd21-base, vits-ljs, safety/vit-nsfw-image and safety/distilbert-nsfw-text (fetch_models.py, pinned); then nexus voice/image/music/video against it. Image 256x256, 12 steps (SD 2.1 path), seed 42; voice seed 3. Outputs not archived (no images/audio in HistoryTest): SHA-256 in digests.txt, sidecars archived.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

voice: 131,846-byte WAV in 2.0 s, signature valid, made by this installation, output id from x-nexus-output-id. image: 197,642-byte PNG in 76.1 s, signature valid; picture checked by eye (a red apple on a wooden table). Before the image classifier was installed the runtime refused the picture (content-blocked:ms-child-safety-block:no-image-classifier-installed), as designed. music: refused by the runtime (no MusicGen installed; licence CC-BY-NC needs the owner). video: refused by the runtime (no video backend, UNX-D6). Existing --out: refused in 3 ms before generation.

passed 4, failed 0, skipped 2.

## Failures and analysis

none in what was built; music and video have no backend in this cloud runtime (expected refusals). The first voice and image runs used a build without the early overwrite check and header id; the voice/image/overwrite runs here used the final build.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `ce3853326997` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/media-apple.png.provenance.json`: log of the run
- `logs/media-digests.txt`: log of the run
- `logs/media-image.out`: log of the run
- `logs/media-music.out`: log of the run
- `logs/media-overwrite.out`: log of the run
- `logs/media-video.out`: log of the run
- `logs/media-voice.out`: log of the run
- `logs/media-voice.wav.provenance.json`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_220622Z_nexus-cli-agent_ce38533-2`
