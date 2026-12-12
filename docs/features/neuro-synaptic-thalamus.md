# ThalamusMux: wake-on-packet intake for live sessions (NNS-8)

## 1. Overview

`ThalamusMux` (`crates/nexus-runtime/src/neuro_thalamus.rs`) is one intake for the typed packets of a live session:
text, picture, audio, video frame, tool result and control. Each back end (a "receptor") attaches for the packet
kinds it handles. A packet wakes only the receptors of its kind; an idle receptor sleeps in the kernel and uses no
CPU. A control `Interrupt` raises the session's interrupt flag at once, which is what lets a session **listen while
it speaks** (full duplex) and stop speaking when the person talks over it (barge-in).

It is a library building block (plan task `NNS-8`, mechanism `NNS-M4`). It only routes and wakes; it never changes
what a model computes and holds no model state. No HTTP route uses it yet (see Limitations).

## 2. How it works

```mermaid
flowchart LR
  C[caller: route or test] -- "send(session, Packet)" --> M[ThalamusMux]
  M -- text --> Mouth["receptor 'mouth' (TTS)"]
  M -- audio --> Ears["receptor 'ears' (VAD)"]
  M -- "Control::Interrupt" --> F((session interrupt flag))
  Ears -- "speech started" --> F
  F -- cancel flag --> Mouth
  Ears -- utterance --> ASR[Whisper thread]
```

- `ThalamusMux::new(ThalamusConfig)`, `attach(name, kinds, handler)`: one worker thread `nexus-thal-<name>` per
  receptor, blocked in a bounded channel's `recv` until a packet arrives.
- `open(id)` / `close(id)`: sessions are ids the caller generates. Closing drops that session's queued packets unrun
  and raises its interrupt flag.
- `send(id, Packet)`: never blocks; returns the packet's per-session sequence number or a refusal.
- The handler gets the `Envelope` (session, sequence, send time, packet) and a `Delivery` with the session's
  interrupt flag (`interrupt_flag()` plugs straight into `ParlerTts::set_cancel_flag`), `interrupted()`,
  `clear_interrupt()` and `open()`.
- `stats()`: counts only (accepted, busy, refused, delivered, dropped, panics, interrupts).

Packets of one session reach one receptor in send order. Large payloads are `Arc`-shared, so routing copies no
picture or audio.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A client floods packets or sessions | Bounded sessions, queue per receptor, packets in flight per session, payload bytes per packet; a full queue returns `Busy` (back-pressure) instead of blocking or growing | CWE-400, NIST SP 800-53 SC-5 |
| Bad configuration or names | Every limit checked against a fixed range; receptor names allow-listed (they become thread names) | CWE-20, SI-10 |
| A handler panics | Caught per packet and counted; the worker keeps serving | CWE-248 |
| Leaked slots or races | In-flight slots released by a drop guard; one mutex for session state, atomics for flags; workers joined on drop | CWE-664, CWE-362 |
| Payload leaks in logs | Nothing is logged; errors are fixed strings that never echo the payload | CWE-200, CWE-532 |

## 4. How to use it

```rust
use nexus_runtime::neuro_thalamus::{Packet, PacketKind, ThalamusConfig, ThalamusMux};
let mux = ThalamusMux::new(ThalamusConfig::default())?;
mux.attach("ears", &[PacketKind::Audio], |env, d| { /* VAD; on speech start: d.interrupt_flag().store(true, ..) */ })?;
mux.open(1)?;
mux.send(1, Packet::Audio(std::sync::Arc::new(samples)))?;
```

Defaults: 64 sessions, 256 packets per receptor queue, 128 in flight per session, 32 MiB per packet.

Real-model check (full duplex):

```bash
NEXUS_REAL_WHISPER_DIR=<whisper-tiny> NEXUS_REAL_PARLER_DIR=<parler-tts-tiny> NEXUS_REAL_AUDIO=<speech.wav> \
  cargo test --release -p nexus-runtime --test nns_duplex_voice_real -- --nocapture
```

`NEXUS_NNS_DUPLEX_LEAD_S` (0 to 20, default 3) puts that much silence before the clip. Models:
`python3 scripts/real/fetch_models.py fetch whisper-tiny parler-tts-tiny`.

## 5. Dependencies

Standard library only (bounded `mpsc` channels, threads, atomics). No new crate. The test uses the existing native
Parler-TTS (`ogec_tts.rs`), streaming VAD (`speech_vad.rs`) and Whisper (`speech_asr_candle.rs`).

## 6. Limitations and known risks

- Route wiring (2026-12-12, opt-in `NEXUS_REALTIME_THALAMUS=1`, `realtime_thalamus.rs`): each realtime voice socket
  (`GET /v1/nexus/realtime/ws`) opens one mux session; its decoded audio chunks and its barge-in / `response.cancel`
  signals travel through the mux (a metering receptor), sessions are capped at the realtime channel limit and closed
  when the socket ends; `session.created` says `"thalamus": true`. VAD and Whisper still run in the socket task (the
  duplex test measured them fast enough there). Unit tests [run](../../HistoryTest/runs/2026-12-12_123747Z_runtime-nns8_58407e1/RUN.md); a live voice run with the switch
  on is a PC pass item (PRC-25b).
- One queue per receptor, shared by all sessions: per-session caps stop one session from filling it, but there is no
  weighted fairness between sessions.
- A handler that blocks forever holds its receptor; long work (Whisper) belongs on its own thread, as in the test.
- The `interrupts` counter counts only interrupts raised through the mux, not flags a handler raises itself.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `thalamus: busy, try again` | Queue or per-session cap reached; drop the packet (live audio) or retry later. |
| `no receptor for X packets` | No receptor attached for that kind. |
| Speech does not stop on barge-in | The back end does not read the flag; pass `d.interrupt_flag()` to it. |

## 8. Test evidence

- Unit: `neuro_thalamus::tests` (6: limits, routing and order, back-pressure, interrupt and close, panic, idle CPU),
  in [`2026-12-02_045300Z_runtime-nns_7e2eed8`](../../HistoryTest/runs/2026-12-02_045300Z_runtime-nns_7e2eed8/RUN.md) (886 passed).
- Full duplex on real models: [`2026-12-02_044650Z_runtime-nns-duplex-real_7e2eed8`](../../HistoryTest/runs/2026-12-02_044650Z_runtime-nns-duplex-real_7e2eed8/RUN.md),
  [`2026-12-02_044724Z_runtime-nns-duplex-real_7e2eed8`](../../HistoryTest/runs/2026-12-02_044724Z_runtime-nns-duplex-real_7e2eed8/RUN.md); first attempt
  [`2026-12-02_044559Z_runtime-nns-duplex-real_7e2eed8`](../../HistoryTest/runs/2026-12-02_044559Z_runtime-nns-duplex-real_7e2eed8/RUN.md) (fail, test design).
- Idle server: [`2026-12-02_044930Z_runtime-nns-idle_7e2eed8`](../../HistoryTest/runs/2026-12-02_044930Z_runtime-nns-idle_7e2eed8/RUN.md).
