# Live telemetry stream (fourth mode "telemetry" quality)

Added 2026-12-08. Code: `crates/nexus-runtime/src/telemetry_bus.rs`, route in `crates/nexus-runtime/src/server.rs`.
Shared by every fourth mode domain's "Real-Time Telemetry & Progress Streaming" profile rows.

## 1. Overview
Long fourth mode operations (cognitive git fork/revert/merge, latent packet exchange, speculative self-draft
verification, and more as domain threads wire them) publish small progress and metric events. The desktop and
CLI subscribe to one Server-Sent Events stream instead of polling each subsystem.

## 2. How it works
```mermaid
flowchart LR
  op[topic operation] -->|publish(topic,id,kind,value,total,done)| bus[(telemetry bus)]
  bus --> ring[recent ring, 4096]
  bus --> bc[broadcast, 1024 per subscriber]
  bc --> sse[GET /v1/nexus/telemetry/stream?topics=a,b]
```
- `publish` validates names, drops NaN/inf, and limits each `(topic, id)` to 60 events per second. Updates inside
  one 1/60 s frame are coalesced (counted, and the count rides on the next delivered event as `coalesced`). An
  event with `done = true` is always delivered.
- Kinds: `progress`, `coverage`, `epistemic`.
- `recent(topic, n)`, `stats()` and `subscribe()` serve in-process readers.
- The SSE route sends `event: telemetry` frames (JSON `TelemetryEvent`) filtered by `topics`. A subscriber that
  falls behind gets one `event: lagged` frame with the number skipped; it is never buffered without bound.

Topics wired today: `cognitive_git.fork`, `cognitive_git.revert`, `cognitive_git.merge`,
`latent_bus.exchange`, `self_draft.verify`, and (2026-12-08, fourth-mode sweeps, CAP-901..908)
`sweep.cursor` (`step_turn`, visited / slices), `sweep.audit` (`run_exhaustive_full_sweep`, coverage),
`sweep.heatmap` (`fourth_mode_api::heatmap_frame`, also used by the per-sweep heatmap SSE), `sweep.fast_skip`
(`fourth_mode_sweep_finish::route_cells_with_telemetry`, skipped / cells), `sweep.quorum` (`AdversarialQuorum::run`),
`sweep.coalesce` (`coalesce_batch_prompts_across_slices`), `sweep.migrate` (export, then `done` only after a
verified import) and `sweep.resweep` (`cells_to_resweep`). They publish counts and sanitised sweep ids only, never
findings text, file names, bitmaps or activations.

## 3. How it is secure
| Threat | Control |
|---|---|
| Reading what the machine works on (CWE-200) | Management read route: token required when configured, cross-origin and DNS-rebinding refusals (CWE-306/CWE-346) |
| Leaking content (CWE-200, CWE-532) | Events carry topic, id and numbers only: no prompts, weights or paths |
| Flooding (CWE-400) | 60 Hz per (topic, id); bounded ring and channel; at most 32 filter topics |
| Log/terminal injection (CWE-117, CWE-20) | topic and id must match `[a-z0-9_.:-]{1,64}`; `id_of` sanitizes free text; bad filter = HTTP 400 |

## 4. How to use it
```bash
curl -N -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" \
  "http://127.0.0.1:PORT/v1/nexus/telemetry/stream?topics=cognitive_git.merge,latent_bus.exchange"
```
```rust
use nexus_runtime::telemetry_bus::{publish, TelemetryKind};
publish("my_topic.step", "task-7", TelemetryKind::Progress, 3.0, Some(10.0), false);
```

## 5. Dependencies
tokio broadcast, serde, axum SSE (all already in the workspace; no new crates).

## 6. Limitations and known risks
- Desktop panel wiring (a live telemetry strip) is not built yet; PC check FM-PC-XI-12 covers the desktop view.
- The bus is per process: the proxy's own subsystems do not publish into the runtime stream.
- Events are best effort: a lagged subscriber misses events (it is told how many).

## 7. Troubleshooting
- 401: pass the management token. 400: a topic name has upper case, spaces or is over 64 characters.
- No events: the topic only publishes when its operation runs; check `stats()` counters.

## 8. Test evidence
Domain XI rows CAP-1594..1597 and CAP-1599 (`grid_xi_telemetry_*` in
`crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`): real operations publish over a real HTTP server;
401 without token, 400 for a bad filter; a 300-update burst delivers at most frames+1 events and the coalesced
count plus delivered equals 301. Run folder listed in [fourth-mode-verification.md](fourth-mode-verification.md).
