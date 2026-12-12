# NTI-25 and NTI-50: media model candidates and the diffusers oracle

Rows `NTI-25` (media model candidates after a licence check, gate: handed to NRT/OGEC) and `NTI-50` (diffusers as
the correctness oracle for native diffusion; Audio8 TTS noted for the voice path, gate: oracle comparison in native
runtime tests) of [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md).

## 1. Licence check (NTI-25), read 2026-12-12

Licences were read from each project's model card or LICENSE file, not assumed. "Commercial" means the weights may be
used in a product NEXUS ships to people; NEXUS's accepted-licence selector (LIC plan) still has the last word per user.

| Candidate | What | Code licence | Weights licence | Commercial | Fit for NEXUS | Hand-off |
|---|---|---|---|---|---|---|
| Qwen-Image-2.1 | 7B DiT text-to-image (released 2026-09-20) | — | **Qwen Research License**, non-commercial | **no** | research only; behind the licence selector, never a default | OGEC (image generation), opt-in research pool |
| Bernini (ByteDance) | image/video generation built on Wan2.2 base weights | Apache-2.0 | Apache-2.0 (+ Wan2.2 base, Apache-2.0) | yes | needs CUDA, H100 recommended, 8 GPUs for video: PC/GPU-only and under the GPU display-safety rule | OGEC, after MDC GPU rows |
| Wan2.1 | text/image-to-video, 1.3B T2V and 14B T2V/I2V | Apache-2.0 | Apache-2.0 | yes | 1.3B T2V is the realistic native target (CPU-slow, GPU later) | NRT (native video), OGEC |
| WhisperX | Whisper ASR + word alignment + diarisation | BSD-2-Clause | depends on parts: Whisper MIT; alignment wav2vec2 models vary per language; pyannote `speaker-diarization-community-1` CC-BY-4.0 and **gated** (needs a Hugging Face token) | yes with care | port the method (VAD → batched ASR → forced alignment), not the package; diarisation weights only after the person accepts the gate | NRT (native ASR already exists; add alignment + diarisation) |
| Fish Speech (S2 Pro) | TTS with voice cloning | Apache-2.0 code | **Fish Audio Research License**: non-commercial, no training of foundation models, "Built with Fish Audio" notice | **no** | research only | NRT voice path: use Audio8 instead |
| Audio8-TTS-Preview-0.6B | 601M TTS, DualAR (inspired by Fish S2 Pro), 11 languages, zero-shot cloning | Apache-2.0 | Apache-2.0 | yes | best licence/size fit for the native voice path; preview quality | NRT voice path (`NTI-50` note) |
| Unlimited-OCR (Baidu) | 3B BF16 OCR model | MIT | MIT | yes | CUDA examples: CPU path needs native kernels; GPU use under the display-safety rule | NRT with `NTI-47` (OCR) |

Voice cloning (Audio8, Fish) needs the consent and labelling controls the native voice plan already requires (a
person's voice only with their recorded yes; generated audio marked as synthetic).

Sources: Qwen-Image-2.1 licence (eesel.ai and AI Weekly write-ups of the release); Wan2.1 card
`Wan-AI/Wan2.1-I2V-14B-480P`; WhisperX repository LICENSE and pyannote card; Fish Audio `fishaudio/s2-pro`
LICENSE.md; Bernini repository README; Audio8 model card; Baidu Unlimited-OCR repository LICENSE (all read
2026-12-12).

## 2. diffusers as the oracle (NTI-50)

The rule: for native diffusion, Hugging Face **diffusers in float32** plays the part llama.cpp plays for text: every
native diffusion pipeline is compared against it on the same weights, seed and scheduler, and a change that moves the
output away from it is a bug until shown otherwise.

This is already how the native runtime tests are built; this row records it as the rule:

| Native pipeline | Oracle script | Result | Evidence |
|---|---|---|---|
| SDXL (`PRC-20`, own U-Net with text-time embedding) | `tests/real/runtime/run_sdxl_parity.sh` + `sdxl_ref.py`, diffusers 0.43.0 | pixels within 1/255, PSNR 74 dB | `HistoryTest/runs/2026-12-12_211513Z_*`, `2026-12-12_211533Z_*`, [native-sdxl](../features/native-sdxl.md) |
| SD 2.1 multi-step | `scripts/real/sd_reference_compare.py` | compared per step | native runtime notes |
| img2img, InstructPix2Pix | `scripts/real/img2img_reference.py`, `pix2pix_reference.py` | compared against diffusers | native runtime notes |

New diffusion families (Wan2.1, Qwen-Image under the research pool) must ship with the same kind of oracle script
before they count as done. **Audio8 TTS 0.6B** is noted for the native voice path (above); its oracle is the
project's own PyTorch reference.

## 3. What this study does not do

It builds nothing: each candidate is handed to the thread that owns it (native runtime "NRT" for ASR/TTS/OCR/video,
OGEC for generation). Non-commercial weights stay out of defaults.
