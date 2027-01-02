# NEXUS Desktop: peer swarm, big models, GPU offload, `.nxu` signing and Studio (tools that were command-line only)

*Added 2026-12-01 (owner request "move forward with what else needs to be picked up", thread "Desktop parity part 2").
Code: `crates/nexus-runtime/src/desktop_tasks.rs`, `crates/nexus-runtime/src/server/desktop_task_routes.rs`,
`crates/nexus-ollama/src/big_model.rs` (`RunControl`), `claude-rust/core/src/{methods,endpoints,describe,bridge}.rs`,
`claude-ui/src/shared/endpoints.ts`, `claude-ui/src/lib/desktopTasks.ts`, `claude-ui/src/components/{TaskStatus,PeerSwarm,BigModelTools,UpdatePackaging}.tsx`,
`claude-ui/src/views/{RuntimeGpu,Studio}.tsx`.*

## 1. Overview

Several runtime features could only be used from a terminal. They are now in NEXUS Desktop:

| Command line | Desktop screen |
|---|---|
| `nexus-runtime swarm status / settings / kill`, `POST /v1/nexus/swarm/fetch` | **Swarm & Graph › Peer swarm**: status (including the relay row), opt-in consent, the switches and peer scopes, the kill switch, download a model from peers, the swarm ids this computer is in and the known peers (`GET /v1/nexus/swarm/peers`, `SWM-10`), and **Run a model split across peers** (`POST /v1/nexus/swarm/generate`, `SWM-11`) |
| `nexus-ollama slice-plan`, `slice-run`, `slice-fuse` | **Models › Model Workshop › Big models**: slice plan, load every slice (with read checks), merge two big GGUF models slice by slice |
| `nexus-runtime uncensor` | **Models › Model Workshop › Variant (Abliterate)**: measure a listed model and write an [uncensored variant](uncensored-variants.md) |
| `nexus-runtime gpu-test`, `bench --gpu-q8-tensor` | **Runtime › GPU**: list adapters with the strict parity test, benchmark one Q8_0 matrix on the GPU against the CPU |
| `nexus-runtime update sign`, `update pack`, `update unpack` | **Model Workshop › Updates (.nxu) › Sign and send updates** |
| `POST /v1/audio/music` and `/v1/audio/speech` streamed (OGEC-4, OGEC-6) | **Studio**: music (MusicGen small) and speech (Parler-TTS tiny), played while they are generated |

Already in the desktop before this change (checked, nothing to add): mid-prompt injection (Chat), direct loading
(Runtime › Model formats), Neuro-Synaptic settings (Runtime › Speed). Per-session adapters over HTTP (RCR-5 part 2) do
not exist in the runtime yet; that work belongs to the Rubik's Cube runtime thread.

Still command-line only on purpose: STUN servers, rendezvous points and the trusted-peer list (`nexus-runtime swarm`),
because a wrong entry exposes the computer to other networks.

## 2. How it works

Long work (minutes to hours) and streamed audio cannot go through the desktop's request bridge as they are: the bridge
waits at most 30 s (120 s for a few listed actions), caps a reply at 8 MiB and parses one JSON reply. So the runtime
runs them as **desktop tasks** that the page polls.

```mermaid
sequenceDiagram
  participant UI as claude-ui page
  participant Shell as Desktop shell (Rust core)
  participant RT as nexus-runtime
  UI->>Shell: runtime.call("sliceFuseStart", body)
  Shell->>Shell: allow-listed action, keys picked, native confirmation (sensitive actions), audit
  Shell->>RT: POST /v1/nexus/tasks/slice-fuse
  RT-->>Shell: 202 {task_id}
  loop every second
    UI->>Shell: runtime.call("taskGet", {task_id, from})
    Shell->>RT: GET /v1/nexus/tasks/{id}?from=N
    RT-->>UI: state, progress, new chunks, result or error
  end
  UI->>Shell: taskCancel (optional)
```

- **Task registry** (`desktop_tasks.rs`): at most 4 running tasks, one per kind, 32 kept; ids are `task_` plus 24
  random hex characters; a task's chunks are capped at 96 MiB and one poll returns at most 4 MiB. A task that panics
  ends with a fixed message.
- **Stop and progress** for slice runs and fuses: `RunControl` in `big_model.rs` carries a stop flag (checked after each
  slice or tensor) and a progress counter.
- **Routes** (`desktop_task_routes.rs`, all behind the runtime's management guard, see section 3): `POST /v1/nexus/slices/plan`,
  `POST /v1/nexus/tasks/{slice-run, slice-fuse, uncensor, gpu-check, gpu-bench, nxu-sign, music, speech}`,
  `POST /v1/nexus/gpu/tensors`, `POST /v1/nexus/updates/{pack, unpack}`, `GET /v1/nexus/tasks`,
  `GET /v1/nexus/tasks/{id}?from=N`, `POST /v1/nexus/tasks/{id}/cancel`.
- **Shell actions** (20 new): `swarmStatus`, `swarmSettingsGet`, `swarmSettingsSet`, `swarmKill`, `swarmFetch`,
  `slicesPlan`, `sliceRunStart`, `sliceFuseStart`, `gpuAdapters`, `gpuCheckStart`, `gpuTensors`, `gpuBenchStart`, `nxuSignStart`,
  `nxuPack`, `nxuUnpack`, `musicStart`, `speechStart`, `tasksList`, `taskGet`, `taskCancel`.
- **Studio playback**: each streamed 16-bit PCM chunk is turned into a Web Audio buffer and scheduled at its clip time
  (`t_ms`); Play replays the whole clip. No `blob:` or `media-src` is needed, so the page's Content-Security-Policy is
  unchanged.
- **Studio speech controls (OGEC-14, 2026-12-07)**: a voice engine choice, **Fast voice (VITS)** (default, speed
  0.5..=2) or **Describe a voice (Parler)**; `speechStart` sends `engine` and `speed` (VITS) or `description`
  (Parler). **Stop** cancels the task and stops every playing or queued buffer at once. **Stop when I start talking**
  (off by default) opens the microphone through the shell's `voice.arm` window while speech plays; `lib/bargeIn.ts`
  turns each 20 ms frame into one level, learns the room's noise floor, and stops the speech when the level stays
  4x above it (and above 0.02 RMS) for about 120 ms. Listening ends when the speech has played, on Stop, or on
  barge-in, and every microphone track is stopped.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A page or another local program starts heavy or risky work | Every route refuses a foreign `Origin` or `Host`, and needs the management token when the runtime has one. A runtime that the desktop starts has none, so another program on the same computer can call these routes (residual risk). The shell forwards only allow-listed actions and keys | NIST AC-3, CWE-306, CWE-346, CWE-915 |
| Work that writes files, uses the network or signs runs without the person knowing | `swarmSettingsSet`, `swarmFetch`, `sliceRunStart`, `sliceFuseStart`, `gpuCheckStart`, `gpuBenchStart`, `nxuSignStart` are sensitive actions (GPU ones warn that the GPU may draw the screen, see [GPU safety](./gpu-safety.md)): a native confirmation describes them and the decision is audited | NIST AC-3, AU-2 |
| Paths that escape or follow links | Absolute paths only, no `..`, final symlinks refused, the updates folder must be a plain folder; outputs are plain names written as new files (409 when the output exists) | CWE-22, CWE-59, CWE-73 |
| Resource exhaustion | Task count and per-kind limits, chunk and poll caps, slice/GPU/budget ranges checked in the page and again in the runtime, `.nxz` declared size capped before decoding | CWE-400, CWE-409, CWE-770 |
| Tampered updates | Packing refuses an update whose signature fails; unpacking checks the exact length, SHA-256, structure and signature before writing | CWE-345, NIST SI-7 |
| Key misuse | Signing always uses this computer's own update key (`NEXUS_UPDATE_KEY` or the default key path); the page cannot name a key | NIST SC-12 |
| Synthetic media misuse | Music and speech run the public routes' checks (limits, consent, prompt content gate) before any audio, label the stream AI-generated, store a signed, marked WAV | EU AI Act Art. 50, OGEC-SR-5 |
| The peer list leaks where peers are | `GET /v1/nexus/swarm/peers` sends no addresses and is behind the same management guard; `peerRows` shows only 64-hex ids and capability-shaped names, at most 200 rows | CWE-200, CWE-20, CWE-400 |
| A split run sends a prompt's residuals to peers without the person knowing | `swarmGenerate` is a sensitive action (native confirmation, audited); the form says what peers see; model name allow-listed in the page and again in the runtime (no folders); answer rendered as text; layer plan shows no addresses | CWE-22, CWE-79, CWE-200; `SWM-D7` |
| Peer swarm turned on silently | Off by default; turning it on needs the current consent version; the kill switch stops it at once and saves it off | NIST CM-7, `SWM-D3` |
| Task id injection | Ids match `^task_[0-9a-f]{24}$` in the page, the shell and the runtime before any lookup | CWE-20 |
| Script injection | Runtime text is rendered as React text; base64 audio is decoded as data only | CWE-79, CWE-94 |
| Microphone used without the person knowing (barge-in) | Off by default; the microphone opens only inside the shell's `voice.arm` window, which needs the person's native consent and is audited; samples become one level number per frame and are dropped (nothing recorded or sent); every track stops when listening ends, so the OS indicator turns off | NIST AC-3, AU-2, CWE-359 |
| Out-of-range speech settings | `engine` is chosen from two values and `speed` is checked 0.5..=2 in the page; the shell passes only documented keys; the runtime checks both again (`engine-unknown`, `speed-out-of-range`) | CWE-20, CWE-915 |
| Leaking internals | Task errors are short fixed or truncated texts; a panic shows a fixed message | CWE-209 |

Writing code this way does not make the app certified against any of these standards; that needs a formal assessment.

## 4. How to use it

1. Start the NEXUS runtime (Home, or Settings › Services).
2. **Peer swarm**: open Swarm & Graph. Read the consent text, press **Turn on peer swarm** and confirm. Change switches
   and scopes as needed. With the swarm on, **Known peers** lists the peers heard on this network or at a rendezvous
   (node id, where, swarms, what they offer, when their advert ends; never their address). **Kill switch** stops
   everything and saves the swarm off. **Run a model split across peers** (swarm on): type the shared `.gguf` file
   name, a message, how many peer stages (1 to 4), the longest answer, temperature (0 = most likely word) and seed,
   then **Run split across peers** and confirm. The answer shows as plain text with which layers ran here and which on
   a peer (never where the peer is). Peers that run stages see what the message does inside the model.
3. **Big models**: Models › Model Workshop › Big models. Pick a `.gguf` (or type its path; for split models the
   `-00001-of-0000N.gguf` shard). **Plan slices** shows the plan. **Load every slice** reads every slice within the RAM
   budget (two sweeps check that reads are identical). To merge, pick models A and B, the method (Linear or SLERP),
   the weight toward B, the output type and a new folder name, then **Merge models**.
4. **GPU**: Runtime › GPU › **List GPUs** (reads names only), then **Test GPUs** and confirm (see [GPU safety](./gpu-safety.md)). Type a `.nexus` model converted with the q8_0 policy, **List matrices**,
   pick a matrix and an adapter, then **Run benchmark**. The page shows whether the answers match and both speeds.
5. **Sign and send updates**: Model Workshop › Updates (.nxu). Give the adapter and its base `.safetensors`, the
   family id (for example `llama`), alpha and an output name, then **Sign update**. Use **Pack** to make a `.nxz` for
   sending (optionally as a delta against the previous round) and **Unpack** to turn a received `.nxz` back into the
   exact `.nxu`.
6. **Studio**: put `musicgen-small/` and `vits-ljs/` (fast voice) or `parler-tts-tiny/` (described voice) in the
   runtime's models folder (`python3 -I scripts/real/fetch_models.py fetch --accept-licence musicgen-small musicgen-small parler-tts-tiny`
   and `... fetch vits-ljs` fetch them; read MusicGen's CC-BY-NC-4.0 licence first). Type a prompt, press **Make music**
   or **Speak**. For speech pick **Fast voice** or **Describe a voice**; turn on **Stop when I start talking** to
   interrupt it by speaking (allow the microphone when the window asks), or press **Stop**.

## 5. Dependencies

No new third-party dependency. The runtime already used `axum`, `tokio`, `getrandom` and `serde_json`; the page uses
the browser's Web Audio API. MusicGen small (CC-BY-NC-4.0) and Parler-TTS tiny (Apache-2.0) are user-installed models,
never bundled.

## 6. Limitations and known risks

- Tasks live in memory: a runtime restart forgets them (the files they wrote stay).
- GPU offload moves one Q8_0 matrix only; it checks parity and measures, it does not speed up whole models yet.
- A cancelled slice fuse leaves a partial output folder; delete it before using the same name again.
- The audio of a task stays in the runtime's memory (up to 96 MiB) until 32 newer tasks push it out.
- Studio's live playback depends on the system's audio output; without one the clip is still stored.
- Barge-in uses a simple level detector: loud speakers without headphones can trigger it with the speech itself if
  the system's echo cancellation does not remove it, and very quiet speech may not trigger it. Use headphones, or
  the Stop button. Not yet tried on the owner's PC (listed for the full PC pass).

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `backend-unavailable: install musicgen-small …` | Put the model folder in the runtime's models folder (see 4.6). |
| `a <kind> task is already running; wait for it or cancel it` | Wait for it or cancel it from its status line. |
| `that output name already exists in the models folder` (409) | Choose a new output name. |
| `This model has no Q8_0 matrices` | Convert the model again with the q8_0 policy. |
| Swarm stays off after confirming | The consent text changed; refresh and confirm again, or check `NEXUS_SWARM_NETWORK` is not `0`. |

## 8. Test evidence

See the HistoryTest runs listed in the 2026-12-01 "Desktop parity part 2" entries of [`CHANGELOG.md`](../CHANGELOG.md)
The known-peers list (`SWM-10`): [`2026-12-02_010911Z_swarm_add8379`](../../HistoryTest/runs/2026-12-02_010911Z_swarm_add8379/RUN.md).
The split-generation form (`SWM-11`): [`2026-12-07_075503Z_swarm_35e957e`](../../HistoryTest/runs/2026-12-07_075503Z_swarm_35e957e/RUN.md) (real window, 3 of 3).
and [`SECURITY-LOG.md`](../SECURITY-LOG.md).
