# Notes for 2026-12-01_103738Z_runtime-ogec_6496fdb

## 2026-12-01 10:41 UTC

Result: with Q8_0 decoder layers and f32 output heads the model stops correctly and the whole-clip real-time factor is 4.99-5.08 (f32 with cached cross-attention: 9.8-10.2; original: 11.2-12.0), about 2.3x faster overall. Whisper tiny WER on the whole clips 0.0 / 0.5 / 0.0 (mean 0.17; f32 mean 0.19); the tokens differ from f32, so this is a different but equally intelligible rendition. Streaming: 20:10:3 gives first audio after 1.14-1.21 s at +17-22% total time and 30.8-34.0 dB vs the whole clip; 43:20:3 2.35-2.56 s, +12-19%, 40.8-48.5 dB; 43:86:3 costs +77-87% for the same SNR as 43:20:3 (the DAC decoder's left receptive field is under 20 frames, so more context only adds work). Chosen for the HTTP route: Q8 + 20:10:3.
