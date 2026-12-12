# Native Gemma 3n (text + audio) — PRC-21b

## 1. Overview

`nexus-runtime` runs Google's Gemma 3n (E2B, E4B) natively: the text model straight from a GGUF file, and the
audio tower (the Universal Speech Model "USM" Conformer encoder plus the `embed_audio` embedder) straight from the
model's original Hugging Face safetensors checkpoint. No Ollama, no llama.cpp, no conversion step.

Why the checkpoint: public GGUF builds of Gemma 3n hold the text model only, and llama.cpp has no Gemma 3n audio
graph (only a projector type name). The bf16 audio weights are read in place from the checkpoint files.

Roadmap row: PRC-21b in [PARTIAL-ROW-CLOSURE-2026-12-12.md](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md).

## 2. How it works

```mermaid
flowchart LR
  WAV[16 kHz mono clip, <= 30 s] --> MEL[USM log-mel 128 bins<br/>audio_gemma3n.rs]
  MEL --> SSCP[2 x conv 3x3 stride 2<br/>+ cumulative group norm]
  SSCP --> CONF[12 Conformer blocks<br/>local attention 13 keys,<br/>relative positions, light conv]
  CONF --> RED[every 4th frame]
  RED --> EMB[embed_audio soft path<br/>RMSNorm, 1536 -> 2048, RMSNorm]
  EMB --> SLOTS[188 slots + end-of-audio vector]
  SLOTS --> TXT[Gemma 3n text graph<br/>gemma3n.rs, AltUp x4]
  GGUF[GGUF text weights] --> TXT
  HF[HF safetensors, bf16] --> CONF
```

**Text graph** (`crates/nexus-runtime/src/gemma3n.rs`, `crates/nexus-ollama/src/arch.rs` arm `gemma3n`):
four AltUp residual copies (predict / correct with a router), Laurel low-rank blocks, Gaussian top-k activation
sparsity on the FFN gate of layers 0-9 (population standard deviation, as Hugging Face), per-layer embeddings added
to copies 1..3, KV sharing from layer 20 (sliding layers read layer 18, global ones layer 19), sliding window 512
(4 sliding + 1 global), final logit soft cap 30. It runs on the token path (no batched prefill).

**Audio tower** (`crates/nexus-runtime/src/audio_gemma3n.rs`), following Hugging Face `Gemma3nAudioFeatureExtractor`,
`Gemma3nAudioEncoder` and `Gemma3nMultimodalEmbedder`:

1. The clip is padded with silence to a multiple of 128 samples. Frames of 513 samples every 160; HTK pre-emphasis
   0.97; periodic Hann window of 512 built in float32 (as the reference); 1024-point FFT magnitude; 128 HTK mel
   filters 125-7600 Hz; natural log floored at 1e-5.
2. Two 3x3 stride-2 convolutions (frequency padded by 1, time padded by 2 at the end), each with a cumulative group
   norm over time and ReLU; a linear map of the 32 x 32 features to 1536.
3. Twelve Conformer blocks: half feed-forward, local self-attention (each frame sees itself and the 12 frames
   before it; logits `q.k + q.rel[distance]` soft-capped at 50; per-dimension query scale), light convolution
   (GLU, causal depthwise kernel 5), half feed-forward, RMSNorm.
4. Every 4th frame is kept, passed through the embedder's soft path, and padding frames (and the fixed tail up to 188
   slots) get the padding embedding (audio vocabulary row 127). A 189th vector, the `<end_of_audio>` embedding
   (row 0), follows: the GGUF vocabulary stops before that id, so its embedding travels with the clip.

**Loading** (`crates/nexus-ollama/src/gemma3n_audio.rs`, `direct.rs`): when a Gemma 3n GGUF is opened directly, the
loader looks in the GGUF's folder for `model.safetensors.index.json` / `model.safetensors` (the GGUF placed inside
the Hugging Face checkpoint folder) or, failing that, exactly one `mmproj*.safetensors`. When it holds
`audio_tower.*` and `embed_audio.*` with the exact Gemma 3n shapes, the tensors are attached as zero-copy bf16 views
(`a3n.*` names) and the manifest gets an `AudioSpec` with projector `gemma3na`. Anything else leaves the model
text-only with a note.

**Prompt** (`tokenizer.rs`): user turns with a clip are written as the Hugging Face processor writes them:
`<start_of_turn>user\n` + `\n\n<start_of_audio>` + 189 placeholder positions + `\n\n` + message text. The soft vectors
run causally through the AltUp loop; their per-layer inputs use row 0 of the per-layer table (Hugging Face maps ids
past the table there).

**Tokenizer fix found on the way:** SentencePiece GGUFs that store `add_space_prefix = false` (Gemma 3, Gemma 3n)
were tokenized by greedy longest match instead of SentencePiece's score-ordered merges, so some words split
differently ("Transcribe" became `Transc` + `ribe` instead of `Trans` + `cribe`). They now use the score-ordered
merges, like every other SentencePiece GGUF (llama.cpp does the same).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Oversized or endless audio (CPU / memory exhaustion) | One clip is at most 30 s (480,000 samples, the reference extractor's own limit); at most 4 clips per request; local attention keeps work linear in the clip length | CWE-400, NIST SC-5 |
| Crafted checkpoint (wrong shapes, odd dtypes) | Exact name + shape allow-list for every attached tensor, dtypes BF16/F16/F32 only; checked before any tensor is attached; geometry re-checked by `AudioSpec::validate` at engine load | CWE-20, CWE-754 |
| Out-of-range reads from mapped files | Borrowed ranges bounds-checked by the direct-load sink; safetensors headers parsed by the bounded `SafetensorsModel` reader | CWE-125, CWE-190 |
| Path tricks in the checkpoint index | Shard names resolved by `SafetensorsModel::resolve_shards` (CWE-22 checks) | CWE-22 |
| NaN / inf injected through audio | Non-finite samples refused; non-finite encoder output refused | CWE-754 |
| Forged audio markers in user text | `<start_of_audio>` and the placeholder run are control ids emitted by the formatter only; message text cannot create them | CWE-74, OWASP LLM01 |
| Deserialisation | Weights are raw tensors in safetensors (no pickle); the reference script reads them with `safe_open` | CWE-502 |

No `unsafe` code was added. The checkpoint files are mapped read-only; the operator must not change them while loaded.

## 4. How to use it

1. Fetch the GGUF and the Hugging Face checkpoint (Gemma terms; accepted for testing on 2026-11-29):

   ```bash
   python3 scripts/real/fetch_models.py fetch --allow-large \
     --accept-licence gemma-3n-e2b-it-gguf --accept-licence gemma-3n-e2b-it-hf \
     gemma-3n-e2b-it-gguf gemma-3n-e2b-it-hf
   ```

2. Put the GGUF inside the checkpoint folder (a hard link avoids a second copy):

   ```bash
   mkdir -p models/gemma3n && cd models/gemma3n
   ln ~/.cache/nexus-real-models/gemma-3n-e2b-it-gguf/gemma-3n-E2B-it-Q8_0.gguf .
   for f in model.safetensors.index.json model-0000{1,2,3}-of-00003.safetensors; do
     ln ~/.cache/nexus-real-models/gemma-3n-e2b-it-hf/$f .
   done
   ```

3. Chat with audio through `nexus-runtime serve` (`input_audio` parts in `/v1/chat/completions`: WAV, or FLAC/MP3/OGG/MP4 through `audio_decode.rs`) or
   `nexus-runtime run --audio clip.wav "Transcribe this audio clip exactly."`. Text-only use needs only the GGUF.

## 5. Dependencies

No new dependencies. candle-core / candle-nn (workspace pins) run the matrix products and convolutions; the FFT is a
small radix-2 routine in `audio_gemma3n.rs`. Reference tools (not shipped): transformers 5.27.1 and torch 2.15 CPU in
a scratch virtualenv, safetensors 0.8.0.

## 6. Limitations & known risks

- One clip is at most 30 s (the model's own window); longer clips are refused rather than cut.
- Gemma 3n runs on the token path only: no batched prefill, no Rubik's Cube layer slicing of soft-token blocks.
- The audio tower needs about 2.7 GB of RAM once loaded (f32 copy of ~685 M parameters); it loads on the first clip.
- The vision tower (MobileNet-V5) is not implemented; pictures are refused for Gemma 3n.
- The log-mel features differ from the reference by up to 3.8e-4 (of a range of 11.5) because the float32 cosine of
  the window differs by one unit in the last place on some entries.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| "this model has no audio encoder" | The checkpoint is not in the GGUF's folder, or its audio tensors do not match; the load prints a `note:` with the reason. |
| "Gemma 3n listens to at most 30 seconds of audio per clip" | Split the clip. |
| "the audio clip is too short" | Clips must be at least 33 ms. |

## 8. Test evidence

- Text graph vs float64 Hugging Face decoder layers: [`2026-12-12_180611Z_runtime-gemma3n_a206420`](../../HistoryTest/runs/2026-12-12_180611Z_runtime-gemma3n_a206420/RUN.md) (31/31 and 691/691 same argmax).
- Same text check after the tokenizer fix (identical numbers): [`2026-12-12_194609Z_runtime-gemma3n_1a6f9e2`](../../HistoryTest/runs/2026-12-12_194609Z_runtime-gemma3n_1a6f9e2/RUN.md).
- Audio vs float64 Hugging Face (`Gemma3nAudioEncoder` + `Gemma3nMultimodalEmbedder` on the same bf16 weights) and the
  JFK clip: [`2026-12-12_192628Z_runtime-gemma3n-audio_1a6f9e2`](../../HistoryTest/runs/2026-12-12_192628Z_runtime-gemma3n-audio_1a6f9e2/RUN.md).
  Prompt ids equal `Gemma3nProcessor`'s; log-mel 3.8e-4 of a range of 11.5; soft vectors 9.5e-6 of a range of 16,
  worst cosine 1.00000000; logits over the 207-position prompt: same argmax at all 19 checked positions, worst top-16
  4.0e-3 (bar 2e-2); answer "And so, my fellow Americans, ask not what your country can do for you. Ask what you can
  do for your country." The encoder takes about 2.5 s for an 11 s clip on 4 cloud cores.
- LiveCodeBench smoke (v6 easy 20) before the tokenizer fix: [`2026-12-12_181500Z_lcb_a206420`](../../HistoryTest/runs/2026-12-12_181500Z_lcb_a206420/RUN.md) (12/20).
- LiveCodeBench smoke after the tokenizer fix: [`2026-12-12_192000Z_lcb_1a6f9e2`](../../HistoryTest/runs/2026-12-12_192000Z_lcb_1a6f9e2/RUN.md) (12/20; two problems swapped places, within the noise of one sample at temperature 0.2).
