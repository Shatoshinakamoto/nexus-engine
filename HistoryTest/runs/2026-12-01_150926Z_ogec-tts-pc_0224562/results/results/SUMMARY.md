| Sentence | Engine / precision | Run | First audio ms | Total ms | Audio s | RTF | WER | Transcript |
|---|---|---|---:|---:|---:|---:|---:|---|
| 1 | NEXUS Parler-tiny f32 | whole | 14709.7 | 14709.8 | 2.95 | 4.99 | 0 | The quick brown fox jumps over the lazy dog. |
| 1 | NEXUS Parler-tiny f32 | c20x10l3 | 1709.3 | 19192.1 | 2.95 | 6.51 | 0 | The quick brown fox jumps over the lazy dog. |
| 1 | NEXUS Parler-tiny f32 | c43x20l3 | 3472.4 | 20640.4 | 2.95 | 7 | 0 | The quick brown fox jumps over the lazy dog. |
| 2 | NEXUS Parler-tiny f32 | whole | 17111.3 | 17111.3 | 2.94 | 5.83 | 0 | Please turn off the kitchen lights before you go to bed. |
| 2 | NEXUS Parler-tiny f32 | c20x10l3 | 1919.7 | 17565.6 | 2.94 | 5.98 | 0 | Please turn off the kitchen lights before you go to bed. |
| 2 | NEXUS Parler-tiny f32 | c43x20l3 | 2530 | 15398.3 | 2.94 | 5.24 | 0 | Please turn off the kitchen lights before you go to bed. |
| 3 | NEXUS Parler-tiny f32 | whole | 12181.5 | 12181.5 | 3 | 4.07 | 0.375 | or meeting starts at 9.30 tomorrow morning. |
| 3 | NEXUS Parler-tiny f32 | c20x10l3 | 1459.7 | 16249.1 | 3 | 5.42 | 0.375 | or meeting starts at 9.30 tomorrow morning. |
| 3 | NEXUS Parler-tiny f32 | c43x20l3 | 2546.1 | 14877.9 | 3 | 4.97 | 0.375 | or meeting starts at 9.30 tomorrow morning. |
| 1 | NEXUS Parler-tiny q8 | whole | 11684.7 | 11684.7 | 2.73 | 4.28 | 0 | The quick Brown-Fox jumps over the lazy dog. |
| 1 | NEXUS Parler-tiny q8 | c20x10l3 | 1002.6 | 21684.7 | 2.73 | 7.95 | 0 | The quick, brown, fox, jumps over the lazy dog. |
| 1 | NEXUS Parler-tiny q8 | c43x20l3 | 1906.2 | 10309.5 | 2.73 | 3.78 | 0 | The quick Brown Fox jumps over the lazy dog. |
| 2 | NEXUS Parler-tiny q8 | whole | 7441.7 | 7441.8 | 2.8 | 2.66 | 0.091 | These turn off the kitchen lights before you go to bed. |
| 2 | NEXUS Parler-tiny q8 | c20x10l3 | 925.1 | 11350 | 2.8 | 4.06 | 0 | Please turn off the kitchen lights before you go to bed. |
| 2 | NEXUS Parler-tiny q8 | c43x20l3 | 1585.4 | 9645.1 | 2.8 | 3.45 | 0.091 | These turn off the kitchen lights before you go to bed. |
| 3 | NEXUS Parler-tiny q8 | whole | 6525.1 | 6525.1 | 2.62 | 2.49 | 0.25 | Our meeting starts at 9.30 tomorrow morning. |
| 3 | NEXUS Parler-tiny q8 | c20x10l3 | 961.9 | 11162.3 | 2.62 | 4.25 | 0.25 | Our meeting starts at 9.30 tomorrow morning. |
| 3 | NEXUS Parler-tiny q8 | c43x20l3 | 1954.5 | 9868.9 | 2.62 | 3.76 | 0.25 | Our meeting starts at 9.30 tomorrow morning. |
| 1 | Piper 1.8.0 ljspeech-medium (CLI, incl. process start + load) | cold | 2767.9 | 2767.9 | 2.856 | 0.9692 | - | (WAV overwritten by warm run) |
| 1 | Piper 1.8.0 ljspeech-medium (CLI, incl. process start + load) | warm | 1849.6 | 1849.6 | 3.042 | 0.608 | 0 | The quick brown fox jumps over the lazy dog. |
| 2 | Piper 1.8.0 ljspeech-medium (CLI, incl. process start + load) | cold | 2635.4 | 2635.4 | 2.879 | 0.9154 | - | (WAV overwritten by warm run) |
| 2 | Piper 1.8.0 ljspeech-medium (CLI, incl. process start + load) | warm | 1607.9 | 1607.9 | 3.146 | 0.5111 | 0 | Please turn off the kitchen lights before you go to bed. |
| 3 | Piper 1.8.0 ljspeech-medium (CLI, incl. process start + load) | cold | 1168.6 | 1168.6 | 3.17 | 0.3686 | - | (WAV overwritten by warm run) |
| 3 | Piper 1.8.0 ljspeech-medium (CLI, incl. process start + load) | warm | 1715.6 | 1715.6 | 3.239 | 0.5297 | 0.25 | Our meeting starts at 9.30 tomorrow morning. |
| 1 | Piper 1.8.0 in-process (load once, 677 ms) | rep1 | 141.9 | 142 | 3.239 | 0.0438 | n/a (not saved) | - |
| 1 | Piper 1.8.0 in-process (load once, 677 ms) | rep2 | 72 | 72.1 | 2.879 | 0.025 | n/a (not saved) | - |
| 1 | Piper 1.8.0 in-process (load once, 677 ms) | rep3 | 66.7 | 66.8 | 3.146 | 0.0212 | n/a (not saved) | - |
| 2 | Piper 1.8.0 in-process (load once, 677 ms) | rep1 | 83 | 83.1 | 3.053 | 0.0272 | n/a (not saved) | - |
| 2 | Piper 1.8.0 in-process (load once, 677 ms) | rep2 | 80.3 | 80.4 | 3.065 | 0.0262 | n/a (not saved) | - |
| 2 | Piper 1.8.0 in-process (load once, 677 ms) | rep3 | 79.1 | 79.2 | 3.019 | 0.0262 | n/a (not saved) | - |
| 3 | Piper 1.8.0 in-process (load once, 677 ms) | rep1 | 88.6 | 88.8 | 3.332 | 0.0266 | n/a (not saved) | - |
| 3 | Piper 1.8.0 in-process (load once, 677 ms) | rep2 | 89.5 | 89.6 | 3.216 | 0.0279 | n/a (not saved) | - |
| 3 | Piper 1.8.0 in-process (load once, 677 ms) | rep3 | 82.2 | 82.3 | 3.204 | 0.0257 | n/a (not saved) | - |
