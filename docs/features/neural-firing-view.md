# Live neural firing view (fourth mode CAP-114)

## 1. Overview

The runtime can show which parts of a loaded model fire while it writes an answer. While capture is on, every dense
FFN block of a real forward pass reports its strongest groups of neurons as small `(layer, cell, activation norm,
surprise)` events. The desktop app draws them as a live, slowly turning 3D picture (**Runtime > Neural firing**).
This closes fourth mode CAP-114 ("Sparse Activation Topology Visualization Stream / Live 3D Neural Firing
Telemetry").

Capture is **off by default**. When off, the engine pays one atomic load per FFN block.

## 2. How it works

```mermaid
flowchart LR
  E["engine.rs run_dense_mlp_block<br/>after the gate/up activation"] -->|"observe(layer, acts)"| R["firing_capture ring<br/>65,536 events, ids"]
  R -->|"GET /v1/nexus/telemetry/firing?after=N"| P["page: NXFT frame, base64"]
  R -->|"GET /v1/nexus/telemetry/firing/stream"| S["SSE: one firing frame per 60 Hz tick"]
  P --> D["Desktop Runtime > Neural firing<br/>lib/firing.ts decode + check, canvas 3D"]
  C["POST /v1/nexus/telemetry/firing/capture"] -->|"enabled"| R
```

- **Cells.** The FFN intermediate vector (after SwiGLU / GeGLU, before the down projection) is cut into cells of
  `CELL_SIZE` = 64 values. Each cell's L2 norm is its activation norm.
- **Sparse firing.** Per layer and token only the `TOP_CELLS` = 16 strongest cells are kept.
- **Surprise.** `(norm - mean) / (mean + 1e-6)`, where `mean` is that cell's running average norm (EMA, weight 0.1).
  0 means the cell fires as usual; positive means harder than usual. The encyclopedia calls this a "surprise
  gradient"; the runtime does not compute gradients during inference, so this is a forward-only stand-in.
- **Ring.** 65,536 events with increasing ids. A full ring overwrites its oldest events and counts them; a reader whose
  cursor fell behind is told how many it missed (`missed`, and `dropped` inside the frame).
- **Frame** (shared with CAP-114's contract test, `fourth_mode_iii_v_closure.rs`): `NXFT`, version 1, seq u64,
  dropped u64, count u32, then 14 bytes per event (layer u16, cell u32, norm f32, surprise f32), then the first 8
  bytes of SHA-256 over everything before it. Little-endian.
- **Stream.** The SSE route checks a fixed 60 Hz grid (`FramePacer`) and sends one `firing` event per tick that has new
  events. The desktop polls the page route about 10 times a second and redraws the canvas on every display frame
  (normally 60 per second); points fade over 1.2 s.
- **3D layout.** Layers run from the back to the front, a layer's cells sit on a ring, the model turns once every
  24 s. Size and brightness follow the norm, colour follows surprise (blue usual, red surprising).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Someone on the machine or a web page reads what the model is working on | All three routes are management routes: token required, cross-origin refused (`server.rs` prefixes) | NIST AC-3, CWE-306, CWE-200 |
| Content leaks through telemetry | Events hold layer/cell numbers and two floats; no text, token ids or weights | CWE-200 |
| Memory growth from a busy model or a slow reader | Ring, per-layer top-k, surprise table (1 Mi cells), page (4,096 events) and desktop scene (4,096 points) are all bounded | CWE-400, CWE-770 |
| Tampered or truncated frames | Exact length, magic, version, count cap and SHA-256 tag checked in Rust and in the desktop decoder; bad frames dropped whole | CWE-20, CWE-345 |
| Bad input | `after` must be a u64 and unknown query keys are refused (fixed `invalid query`); capture body must be exactly `{"enabled": bool}` (unknown keys refused); both shells drop anything else before a request | CWE-20, CWE-915, CWE-209 |
| Non-finite values | Non-finite activations are refused and counted | CWE-20 |
| Inference changed by observation | The hook only reads the activation vector; the test checks logits are bit-identical with capture on | NIST SI-7 |
| Unlogged switch | Turning capture on or off is logged with a timestamp through tracing | NIST AU-2 |

The tag is an integrity check against corruption, not a signature: anyone holding the management token could build
frames. The token is the access control.

## 4. How to use it

1. Start the runtime with a management token (as for every management route).
2. Desktop: **Runtime > Neural firing > Start capture**, then chat with a model loaded in the runtime.
3. API:

```bash
# switch on (token from the environment, never on the command line history)
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"enabled":true}' http://127.0.0.1:11436/v1/nexus/telemetry/firing/capture
# one page after cursor 0
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" 'http://127.0.0.1:11436/v1/nexus/telemetry/firing?after=0'
# live 60 Hz stream
curl -sN -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" 'http://127.0.0.1:11436/v1/nexus/telemetry/firing/stream'
```

Page answer: `enabled`, `frame` (base64), `events`, `last_id` (next cursor), `oldest_id`, `missed`, `cell_size`,
`top_cells`, `ring_cap`, `stats` (`next_id`, `kept`, `overwritten`, `refused`, `layers_seen`).

## 5. Dependencies

No new dependencies. Runtime: `sha2`, `base64` (=0.22.1), `axum`, `tokio`, `futures-util`, all already used.
Desktop: none (WebCrypto `crypto.subtle`, canvas 2D). No 3D library was added.

## 6. Limitations and known risks

- Only dense FFN blocks report. Mixture-of-experts layers, the predicted-neuron (`pred`) fast path and models without
  a dense FFN show nothing yet.
- Capture is process-wide: with several models loaded, their events share one ring (layer numbers can collide).
- Surprise is forward-only (see section 2).
- The desktop view polls; it does not use the SSE route (the bridge has no streaming call). The stream is for CLI and
  other clients.
- The live look on a real model and a real GPU display is a PC check: FM-PC-III-3 in
  `docs/qa/single-pc-pass-2026-12.md`.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| 401 | No or wrong management token. |
| 400 `invalid query` | `after` is not a whole number, or there is an unknown query key. |
| 400 `invalid body` | The capture body must be exactly `{"enabled": true}` or `{"enabled": false}`. |
| Nothing draws | Capture is off, no model is answering, or the model has only MoE layers. |
| "Missed" grows | The reader fell more than 65,536 events behind; it catches up from the oldest kept event. |

## 8. Test evidence

- Rust: `crates/nexus-runtime/tests/fourth_mode_iii_v_caps.rs` `cap114_live_neural_firing_view` (real compiled
  model, routes, frames, SSE, logits unchanged, wiring of the desktop tab) and `cap114_firing_telemetry_ring`
  (frame and pacer contract). In FM-V TEST_FILES; passing run
  [`2026-12-08_052244Z_fourth-mode-caps_7686534`](../../HistoryTest/runs/2026-12-08_052244Z_fourth-mode-caps_7686534/RUN.md).
- Desktop: `claude-ui/tests/firing.test.ts` (decoder against the runtime's golden frame, tampering, page shape,
  scene bounds, projection, endpoint rules).
