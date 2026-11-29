# Voice-cloning worker scripts (`scripts/workers/voice_clone/`)

Two Python scripts install and run the voice-cloning backend of
`POST /v1/nexus/audio/voice-clone` (see
[`features/real-media-production.md`](../features/real-media-production.md),
section 6b). They are an **optional, user-installed worker**. They are not
shipped in a package, image or installer, and the runtime never imports them.
The runtime only starts the wrapper named in `NEXUS_VOICE_CLONE_BIN`, as an
isolated child process.

Required privileges: an ordinary user account. Never run either script as root.
The worker gets no network: the runtime's `GpuHelper` seccomp profile blocks
network syscalls.

## `convert_knnvc.py`: one-time conversion

**Synopsis:**

```bash
<venv>/bin/python -I scripts/workers/voice_clone/convert_knnvc.py --src DIR --code DIR --out DIR
```

**Arguments:**

| Option | Type | Default | Meaning |
|---|---|---|---|
| `--src` | folder | required | Holds `WavLM-Large.pt` and `prematch_g_02500000.pt` from the kNN-VC v0.1 release. |
| `--code` | folder | required | A checkout of `github.com/bshall/knn-vc` at commit `c616845c4e309e24d5927f15adbdf277a3d65358`. Only its HiFi-GAN config is copied. |
| `--out` | folder | required | The runtime's `<models>/voice-clone-knnvc/`. |

**Output:** `wavlm-large.safetensors`, `wavlm-large.config.json`,
`hifigan-prematched.safetensors`, `hifigan.config.json` and `MANIFEST.json`.
The manifest holds the SHA-256 of every file. On success the script prints
`{"ok": true, ...}` and exits 0. Exit code 2 means a digest mismatch or a
torch that is too old; the message is on stderr.

**Security:**

- It checks the two pinned SHA-256 values before it loads anything.
- It opens the checkpoints only with the restricted unpickler (`weights_only=True`).
- It refuses torch older than 2.10. Those releases have CVE-2026-24747 (GHSA-63cw-57p8-fm3p) in that unpickler.
- After the conversion, nothing reads a pickle (CWE-502).
- Running the conversion twice gives byte-identical safetensors. This was checked with torch 2.9.1 and 2.15.0.

## `knnvc_worker.py`: the worker

**Synopsis** (the runtime adds every argument except `--code`, which the wrapper fixes):

```bash
<venv>/bin/python -I knnvc_worker.py --code DIR --models DIR --source WAV --reference WAV --output WAV [--topk N]
```

**Arguments:**

| Option | Type | Default | Meaning |
|---|---|---|---|
| `--models` | folder | required | `<models>/voice-clone-knnvc/`. Every file is checked against `MANIFEST.json` before loading. |
| `--code` | folder | `knn-vc` next to the script | The kNN-VC checkout. Only the `wavlm/` and `hifigan/` model classes are imported. |
| `--source` | WAV | required | The speech to re-voice (the Piper output): PCM16, 1 or 2 channels, 8-48 kHz, at most 120 s. |
| `--reference` | WAV | required | The consented voice: PCM16, 3 to 60 s. The runtime re-encodes it to 16 kHz before the worker sees it. |
| `--output` | WAV | required | Where the result is written: mono PCM16, 16 kHz, RMS about -20 dBFS. |
| `--topk` | int 1-16 | 4 | How many nearest reference frames are averaged per source frame. |

**Output:** one JSON line on stdout, such as `{"ok": true, "seconds": 4.2, "reference_frames": 1469}`.

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | Success. |
| 2 | Bad `--topk`. |
| 3 | `model-digest-mismatch`. |
| 4 | `wav-invalid` or `reference-too-short`. |
| Other | A Python error. |

The runtime reports any non-zero exit as `clone-failed:worker-failed`.

**Environment:** the runtime clears the environment. It sets `PATH`, `HOME` (the scratch folder), `LANG`, `DO_NOT_TRACK=1`, `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1`, and sets the Hub tokens to empty strings.

## The wrapper (`NEXUS_VOICE_CLONE_BIN`)

The runtime starts one absolute executable with no shell. A two-line wrapper fixes the interpreter, `-I` (isolated mode, so no `PYTHON*` variables and no script-folder imports) and the code checkout:

```sh
#!/bin/sh
exec /home/me/vc-venv/bin/python -I /opt/nexus/scripts/workers/voice_clone/knnvc_worker.py --code /home/me/knn-vc "$@"
```

Make it `chmod 755`, owned by you, and not writable by group or others.

## Examples

```bash
# Basic: convert once.
~/vc-venv/bin/python -I scripts/workers/voice_clone/convert_knnvc.py --src ~/vc-src --code ~/knn-vc --out ~/models/voice-clone-knnvc
# Common: run the worker by hand to see an error the runtime reports as worker-failed.
~/vc-worker.sh --models ~/models/voice-clone-knnvc --source speech.wav --reference speaker16k.wav --output out.wav
# Advanced: a smoother voice with more neighbours.
~/vc-worker.sh --models ~/models/voice-clone-knnvc --source speech.wav --reference speaker16k.wav --output out.wav --topk 8
```

## Dependencies

The pins and the CVE check status are in the feature page, section 5:

- torch 2.15.0 CPU
- safetensors 0.7.0
- packaging 26.4
- numpy 2.5.5
- the kNN-VC code and weights (MIT)

torchaudio is not needed.
