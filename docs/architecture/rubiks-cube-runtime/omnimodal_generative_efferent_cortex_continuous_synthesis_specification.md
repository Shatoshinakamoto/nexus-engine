# 05: Omnimodal Generative Efferent Cortex (OGEC) & Unified Media Synthesis Specification

**Target Repository:** `Shatoshinakamoto/nexus-engine`  
**Recommended Location:** `docs/architecture/rubiks-cube-runtime/05_OMNIMODAL_GENERATIVE_EFFERENT_CORTEX_AND_SYNTHESIS.md`  
**Foundation Layers:** Rubik's Cube Dynamic Tensor Slicing (`01`–`03`) + **NNSR** (Nexus Neuro-Synaptic Runtime) + **NNSC** (`.nxn` Nexus Neuro-Synaptic Container) (`04`)  
**Core Thesis:** Enabling a single resident model inside `nexus-engine` to natively synthesize **high-fidelity Video, Images, Audio/Voice, and Text/Actions** concurrently from the same shared cortical workspace—using **Sparse Predictive Flow-Matching, Spiking Neural Codecs, and Zero-Copy Slice Recycling** rather than bloated separate diffusion/vocoder pipelines.

---

## 1. Architectural Shift: From Discrete Token Decoders to Continuous Efferent Synthesis

### 1.1 Why Traditional Multimodal Generation Fails on Consumer & Edge Hardware
In current AI systems, generating text, images, audio, and video requires chaining disconnected heavy models:
- **Text:** Autoregressive Transformer (`7B–70B` params)
- **Images:** Separate Latent Diffusion / DiT Transformer (`2B–12B` params) + Heavy VAE Decoder
- **Video:** Massive 3D Spatio-Temporal Diffusion Model (`5B–30B` params) re-denoising every pixel across every frame
- **Audio/Voice:** Separate AR Acoustic Token Model + Neural Vocoder (`HiFi-GAN` / `EnCodec`)

Running these simultaneously multiplies RAM/VRAM by $4\times–6\times$ and introduces massive serialization latency between modalities.

### 1.2 The Nexus Efferent Cortex Solution
In the biological brain, the **Association Cortex** forms a unified semantic/spatio-temporal representation (an intent, scene, melody, or spoken thought) and projects efferent action potentials down to specialized **Motor & Sensory Synthesis Cortices** (Broca's area / vocal tract motor control, visual imagery pathways, motor execution) in real time.

Scaffolding directly onto the **NNSR** and **NNSC (`.nxn`)**, `nexus-engine` introduces the **Omnimodal Generative Efferent Cortex (OGEC)**:
1. **Unified Latent-Spike Workspace:** The shared Rubik's Cube weight lattice generates compact **Intent & Spatio-Temporal State Vectors ($Z_{\text{assoc}}$)** once.
2. **Modality-Specific Efferent Motor Columns:** Lightweight, memory-mapped `.nxn` synthesis columns project $Z_{\text{assoc}}$ directly into **Image Latents**, **Temporal Video Deltas**, **Acoustic Waveform Spikes**, or **Text Tokens** on demand.
3. **Zero-Waste Predictive Synthesis:** Instead of running 50 dense diffusion steps over an entire image or video frame, OGEC uses **Rectified Flow-Matching (1–4 steps)** combined with **Predictive Coding Delta Masks**—computing **0 FLOPs** on static backgrounds, silent audio intervals, and unchanged spatial patches.

---

## 2. End-to-End Omnimodal Generation Flow Diagram

```
====================================================================================================
       NEXUS OMNIMODAL GENERATIVE EFFERENT CORTEX (OGEC) — BUILT ON NNSR & NNSC (.nxn)
====================================================================================================

  [ ASSOCIATION CORTEX (Shared Rubik's Cube Stationary Weight Lattice) ]
   * Unified Semantic, Spatial, Temporal & Causal Reasoning State (Z_assoc)
   * Emits Efferent Spike Triggers + Modality Routing Headers to Thalamus
                                         │
                                         ▼
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│  EFFERENT THALAMIC DISPATCHER (Zero-Copy Slice Binder & Salience Arbiter)                        │
│   * Reads Efferent Modality Flags: [ TEXT | IMAGE | VIDEO | AUDIO | TOOL ]                       │
│   * Binds active Rubik's Cube X/Z Slices ONLY to triggered Efferent Motor Columns                │
│   * Unselected Modalities stay cold in mmap (0 RAM/VRAM overhead, 0 Compute Cycles)              │
└───────┬────────────────────┬────────────────────┬────────────────────┬───────────────────────────┘
        │                    │                    │                    │
        ▼                    ▼                    ▼                    ▼
┌───────────────┐  ┌───────────────────┐  ┌───────────────────┐  ┌───────────────────────┐
│ LINGUISTIC    │  │ VISUAL / SPATIAL  │  │ TEMPORAL VIDEO    │  │ ACOUSTIC / VOCAL      │
│ MOTOR COLUMN  │  │ EFFERENT COLUMN   │  │ DELTA COLUMN      │  │ EFFERENT COLUMN       │
├───────────────┤  ├───────────────────┤  ├───────────────────┤  ├───────────────────────┤
│ * Discrete    │  │ * Sparse Rectified│  │ * Predictive Flow │  │ * Streaming Spike-    │
│   Vocabulary  │  │   Flow-Matching   │  │   Warping + Delta │  │   Codec Synthesis     │
│   Projection  │  │   (1–4 Steps)     │  │   Inpainting      │  │   (24kHz/48kHz PCM)   │
│ * Direct      │  │ * Salience-Gated  │  │ * Skips Static BG │  │ * Real-Time Prosody & │
│   Token Out   │  │   Patch Refinement│  │   Patches (0 FLOP)│  │   Full-Duplex Barge-In│
└───────┬───────┘  └─────────┬─────────┘  └─────────┬─────────┘  └───────────┬───────────┘
        │                    │                      │                        │
        ▼                    ▼                      ▼                        ▼
  [Text Stream]      [Zero-Copy Image]     [Streaming Video]        [Low-Latency Audio]
                     [Tile Ring Buffer]    [Frame Delta Bus]        [Ring Output Buffer]
```

---

## 3. Modality-Specific Synthesis Mechanics (Zero-Waste Algorithms)

### 3.1 Image Synthesis: Salience-Gated Sparse Flow-Matching
Instead of heavy 30–50 step DDPM diffusion across all latent patches:
- **1–4 Step Rectified Flow:** The Visual Efferent Column learns straight-line velocity trajectories $v_\theta(x_t, t, Z_{\text{assoc}})$ from Gaussian noise $x_0$ to clean image latents $x_1$ in $1$ to $4$ Rubik's Cube slice sweeps.
- **Lateral Inhibition Patch Pruning:** During steps $t_2 \dots t_4$, patches whose velocity norm $\Vert v_\theta(x_t) - v_\theta(x_{t-1}) \Vert_2 < \tau_{\text{vis}}$ (e.g., flat skies, smooth walls) lock early and freeze—concentrating $100\%$ of compute on high-frequency edges, faces, text, and fine details.
- **Tiled Micro-VAE Decoding:** Decodes image latents in cache-resident $64 \times 64$ spatial tiles directly into the output framebuffer without allocating massive full-resolution intermediate activation tensors.

### 3.2 Video Synthesis: Predictive Spatio-Temporal Delta Synthesis
Generating video by running full image synthesis 24–60 times per second is computationally wasteful because $>85\%$ of pixels remain predictable between consecutive frames $F_t$ and $F_{t+1}$.
- **Keyframes vs. Predictive Delta Frames (`I-Slice` / `P-Slice`):**
  1. **Anchor Frame ($F_0$):** Synthesized via full Visual Efferent Column sweep.
  2. **Predictive Motion & Surprise Mask ($F_{t+1}$):** The Temporal Video Column predicts optical flow / latent shift $\hat{F}_{t+1} = \mathcal{W}(F_t, \Delta m_t)$ using ultra-lightweight motion vectors.
  3. **Spike-Triggered Residual Refinement:** Only latent patches where semantic change or occlusion creates a prediction error $\epsilon_{\text{spatial}} > \tau_{\text{vid}}$ trigger full cortical slice refinement.
- **Result:** Real-time video generation using roughly the same compute budget as static image generation, synchronized natively with audio and text streams.

### 3.3 Audio & Voice Synthesis: Streaming Spike-Codec & Prosody Control
- **Continuous Neural Audio Latents:** Rather than generating thousands of slow discrete audio tokens per second, the Acoustic Efferent Column emits compact **25Hz–50Hz Prosody & Spectral Spike Frames** conditioned directly on $Z_{\text{assoc}}$ (capturing emotion, pacing, breath, and speaker identity).
- **Myelinated Streaming Vocoder:** A fused, cache-resident causal conv/state-space vocoder converts each 20ms frame directly into PCM waveform samples in $<0.8\text{ms}$ on CPU or GPU.
- **Instant Barge-In / Interrupt:** Because audio is synthesized in 20ms slice increments, if the user speaks mid-sentence, the **Thalamic Router** triggers a Safe Mutation Window on the very next 20ms tick—halting speech generation immediately without flushing giant audio buffers.

### 3.4 Synchronized Cross-Modal Binding (Audio-Visual-Text Lockstep)
Because all Efferent Columns pull from the exact same **Temporal Clock Tick** inside the Rubik's Cube scheduler:
- Spoken phonemes in the **Acoustic Column** and lip/facial motion vectors in the **Temporal Video Column** share the exact same $Z_{\text{assoc}}(t)$ latent slice—guaranteeing **native lip-sync, sound-effect alignment, and narrated visual storytelling** with zero post-hoc alignment models.

---

## 4. Extending the NNSC (`.nxn`) File Format for Generative Media

To store generative visual, video, and acoustic synthesis weights alongside spiking thresholds and STDP plasticity without bloating base text models, `.nxn` introduces **Section 7: Efferent Motor & Synthesis Columns** and **Modular External Shard Mounting**.

### 4.1 Updated `.nxn` Binary Layout (`v1.1` Omnimodal Generative Extension)

```
+-----------------------------------------------------------------------------------+
| OFFSET   | SIZE    | FIELD NAME              | DESCRIPTION                        |
+-----------------------------------------------------------------------------------+
| 0x0000   | 8 B     | magic                   | ASCII "NXN\x01\x01\x00\x00\x00"     |
| 0x0008   | 8 B     | capability_flags        | TEXT | VISION | AUDIO | VIDEO | GEN|
| ...      | ...     | (Sections 1–6 Header)   | (See 04_NEXUS_NEURO_SYNAPTIC...)   |
| 0x0050   | 8 B     | efferent_table_offset   | Ptr to Efferent Motor Column Table |
| 0x0058   | 8 B     | codec_arena_offset      | Ptr to Lightweight Tile/Audio Codecs|
| 0x0060   | 32 B    | reserved_padding        | 64-byte alignment padding          |
+-----------------------------------------------------------------------------------+
| SECTIONS 1–6: Cortical Map, Thresholds, Predictors, Myelin, STDP, Base Weights    |
+-----------------------------------------------------------------------------------+
| SECTION 7: EFFERENT MOTOR COLUMNS (Flow-Matching Velocity, Video Delta, Acoustic) |
| SECTION 8: MICRO-CODEC ARENA (Tiled Visual Decoder & Causal Streaming Audio Synth)|
+-----------------------------------------------------------------------------------+
```

### 4.2 Modular `.nxn` Shard Mounting (Zero-Bloat Deployment)
Users who only need text do not pay the RAM/disk cost of video synthesis, while omnimodal users mount `.nxn` shards dynamically into the same runtime:
- `base-core.nxn`: Shared Association Cortex + Linguistic Column + STDP Plasticity (`100%` resident).
- `efferent-vision.nxn`: Visual Flow-Matching Column + Tiled Micro-Decoder (`mmap` mounted on demand when image/video generation triggers).
- `efferent-audio.nxn`: Streaming Acoustic Column + Causal Vocoder (`mmap` mounted on demand when voice/audio generation triggers).

---

## 5. Memory & Compute Efficiency Guarantees (OGEC vs. Traditional Pipelines)

| Metric | Traditional Multimodal Stack (LLM + DiT + Video + TTS) | `nexus-engine` (NNSR + NNSC `.nxn` + OGEC) | Engineering Mechanism |
| :--- | :--- | :--- | :--- |
| **Idle Modality Memory Cost** | All models resident in VRAM/RAM simultaneously | **0 Bytes Active RAM** (`mmap` cold pages) | On-demand Efferent Column mounting + `MADV_DONTNEED`. |
| **Image Generation Steps** | 25–50 dense full-resolution steps | **1–4 sparse flow steps** + patch locking | Rectified Flow-Matching + Lateral Inhibition pruning. |
| **Video Generation Compute** | $O(N_{\text{frames}} \times \text{FullFrame})$ | $O(1 \text{ Anchor} + \sum \text{DeltaPatches})$ | Predictive Coding motion warping + surprise-only refinement. |
| **Audio First-Byte Latency** | $250\text{ms}–1200\text{ms}$ (full sentence/chunk buffering) | **$< 15\text{ms}$** (single 20ms spike frame) | Causal myelinated streaming vocoder tied to Rubik's slice tick. |
| **Cross-Modal Sync** | Separate post-processing alignment models | **Native single-clock lockstep** | Shared $Z_{\text{assoc}}(t)$ state vector across all efferent slices. |

---

## 6. Developer Implementation Roadmap for OGEC (`nexus-engine`)

- [x] **Phase A — Unified Efferent Ring Buffers:** Add lock-free zero-copy output rings (`ImageTileRing`, `VideoDeltaRing`, `AudioPcmRing`) alongside `TokenOutRing` in the `nexus-engine` runtime I/O layer. *(Completed via `OGEC-0`–`OGEC-2` in `docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md`.)*
- [x] **Phase B — `.nxn` v1.1 Efferent Header & Dynamic Shard Mounter:** Extend the `.nxn` parser to load Sections 7 & 8 and support hot-mounting modular `efferent-*.nxn` shards without interrupting active text sessions. *(Completed / superseded by modular efferent sidecar mounter in `OGEC-1b` / `OGEC-3` / `OGEC-D1`.)*
- [x] **Phase C — Streaming Acoustic Efferent Column:** Implement the 25Hz–50Hz latent spike-to-PCM causal vocoder path with Safe Mutation Window barge-in cancellation. *(Completed & measured in `OGEC-4`–`OGEC-6b` and `2026-12-01_233336Z_runtime-ogec_4cbc22a`; additional codec work tracked in open `OGEC-6c` / `OGEC-8`.)*
- [x] **Phase D — Salience-Gated Visual Flow-Matching Kernel:** Implement 1–4 step rectified flow slice execution with early patch freezing ($\Vert \Delta v \Vert_2 < \tau_{\text{vis}}$) and tiled spatial decoding. *(Completed in `OGEC-7` and `NRT-7` visual backends; advanced diffusion/video follow-ups tracked in `OGEC-8`–`OGEC-14`.)*
- [x] **Phase E — Predictive Video Delta Synthesis:** Add optical-flow latent warping and surprise-masked cortical slice refinement for real-time streaming video generation. *(Closed 2026-12-12 as `OGEC-9` and `OGEC-9b` in `docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md`.)*