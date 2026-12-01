# Notes for 2026-12-01_041128Z_runtime-ogec_90cd6b9

## 2026-12-01 04:13 UTC

19 of 19 checks. First chunk 8.9 s for a 2.6 s sentence on the first request (includes loading Parler-TTS tiny, about 3 s). Disconnect after the first chunk of a long sentence: the next request had its first chunk 13.1 s later and the abandoned sentence stored nothing. /v1/audio/speech served by the in-process engine (no Piper worker installed), 44.1 kHz marked WAV.
