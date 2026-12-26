# Live telemetry stream (fourth mode "telemetry" quality)

Added 2026-12-08. Code: `crates/nexus-runtime/src/telemetry_bus.rs`, routes in `crates/nexus-runtime/src/server.rs`,
CLI `crates/nexus-runtime/src/telemetry_tail.rs`, desktop tab `claude-ui/src/views/RuntimeTelemetry.tsx`.
Shared by every fourth mode domain's "Real-Time Telemetry & Progress Streaming" profile rows.

## 1. Overview
Long fourth mode operations (cognitive git fork/revert/merge, latent packet exchange, speculative self-draft
verification, and more as domain threads wire them) publish small progress and metric events. The desktop and
CLI subscribe to one Server-Sent Events stream instead of polling each subsystem.

The SQLite-NX database engine (nexus-proxy, Domain VII) has its own bus with the same event schema, 60 Hz rule
and page shape, because nexus-store (Track 1) cannot depend on the runtime: `GET /v1/nexus/db/telemetry/stream`
and `GET /v1/nexus/db/telemetry/recent?after=N`. The desktop tab reads it as the "Database" source
(`dbTelemetryRecent`), the CLI with `--source db`. Topics and details: [`sqlite-nx.md`](./sqlite-nx.md).

## 2. How it works
```mermaid
flowchart LR
  op["topic operation"] -->|"publish(topic,id,kind,value,total,done)"| bus[("telemetry bus")]
  bus --> ring["recent ring, 4096"]
  bus --> bc["broadcast, 1024 per subscriber"]
  bc --> sse["GET /v1/nexus/telemetry/stream?topics=a,b"]
  ring --> poll["GET /v1/nexus/telemetry/recent?topics=a,b&after=N"]
  poll --> desk["Desktop: Runtime > Live telemetry"]
  poll --> cli["nexus-runtime telemetry tail"]
```
- `publish` validates names, drops NaN/inf, and limits each `(topic, id)` to 60 events per second. Updates inside
  one 1/60 s frame are coalesced (counted, and the count rides on the next delivered event as `coalesced`). An
  event with `done = true` is always delivered.
- Kinds: `progress`, `coverage`, `epistemic`.
- `recent(topic, n)`, `stats()` and `subscribe()` serve in-process readers.
- The SSE route sends `event: telemetry` frames (JSON `TelemetryEvent`) filtered by `topics`. A subscriber that
  falls behind gets one `event: lagged` frame with the number skipped; it is never buffered without bound.
- `GET /v1/nexus/telemetry/recent?topics=a,b&after=N` (added 2026-12-08) is the polling twin for clients that
  cannot hold an SSE stream (the desktop bridge makes one request per call). It returns
  `{events, stats, last_seq, ring_cap, oldest_seq}`: events with `seq > after` matching the filter, oldest first, at
  most 500 (the newest win). A client whose `after + 1` is below `oldest_seq` fell more than the ring behind; the
  difference is the number of events it lost (the polling form of the `lagged` frame).
- Desktop: **Runtime > Live telemetry** polls `/recent` every 500 ms through the bridge action `telemetryRecent`
  (a runtime that the desktop starts has no management token), keeps the newest 500 events, and shows the bus counters (published,
  delivered, coalesced, dropped), the `coalesced` count per event, a "skipped" warning when the ring wrapped, a
  topic filter with quick filters per area, Pause and Clear.
- CLI: `nexus-runtime telemetry tail --topics a,b` polls the same route; see
  [docs/commands/telemetry-tail.md](../commands/telemetry-tail.md).

Topics wired today: `cognitive_git.fork`, `cognitive_git.revert`, `cognitive_git.merge`,
`latent_bus.exchange`, `self_draft.verify`, and (2026-12-08, fourth-mode sweeps, CAP-901..908)
`sweep.cursor` (`step_turn`, visited / slices), `sweep.audit` (`run_exhaustive_full_sweep`, coverage),
`sweep.heatmap` (`fourth_mode_api::heatmap_frame`, also used by the per-sweep heatmap SSE), `sweep.fast_skip`
(`fourth_mode_sweep_finish::route_cells_with_telemetry`, skipped / cells), `sweep.quorum` (`AdversarialQuorum::run`),
`sweep.coalesce` (`coalesce_batch_prompts_across_slices`), `sweep.migrate` (export, then `done` only after a
verified import) and `sweep.resweep` (`cells_to_resweep`). They publish counts and sanitised sweep ids only, never
findings text, file names, bitmaps or activations. Also
the private knowledge mesh topics (2026-12-08) `mesh.noise`,
`mesh.acl`, `mesh.sync`, `mesh.skill`, `mesh.scrub`, `mesh.quarantine`, `mesh.diloco`, `mesh.tombstone`. The mesh
publishes through `nexus_mesh::telemetry` (a sink hook, so nexus-mesh does not depend on the runtime);
`build_router` installs the forwarding sink once (`mesh_routes::install_mesh_telemetry`). Mesh ids are at most
16 chars: namespace names, peer-key and capsule-id prefixes, `text`/`code`, cell ids.

## 3. How it is secure
| Threat | Control |
|---|---|
| Reading what the machine works on (CWE-200) | Management read route: token required when configured, cross-origin and DNS-rebinding refusals (CWE-306/CWE-346) |
| Leaking content (CWE-200, CWE-532) | Events carry topic, id and numbers only: no prompts, weights or paths |
| Flooding (CWE-400) | 60 Hz per (topic, id); bounded ring and channel; at most 32 filter topics |
| Log/terminal injection (CWE-117, CWE-20) | topic and id must match `[a-z0-9_.:-]{1,64}`; `id_of` sanitizes free text; bad filter = HTTP 400 |
| Hostile or broken `/recent` input (CWE-20, CWE-209) | `after` must be an unsigned integer and `topics` pass the allow-list, else a fixed 400 text; the desktop bridge (TypeScript and Rust) re-checks both before a request |
| Large pages (CWE-400) | `/recent` returns at most 500 events; the desktop keeps at most 500; the CLI reads at most 1 MiB per page |
| Token exposure (CWE-214, CWE-522, NIST SC-8) | CLI token from `NEXUS_MANAGEMENT_TOKEN` only (not a flag, not the URL), sent as a Bearer header; plain http only to loopback; redirects off |
| Rendering hostile data (CWE-79, CWE-150) | desktop drops events whose topic/id fail the allow-list and renders text through React (no HTML); the CLI prints `?` for a name that fails the allow-list |

## 4. How to use it
```bash
curl -N -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" \
  "http://127.0.0.1:PORT/v1/nexus/telemetry/stream?topics=cognitive_git.merge,latent_bus.exchange"
```
```bash
# Same events, polled (what the desktop and the CLI use)
curl -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" \
  "http://127.0.0.1:11436/v1/nexus/telemetry/recent?topics=mesh.acl&after=0"
# Terminal view
NEXUS_MANAGEMENT_TOKEN=... nexus-runtime telemetry tail --topics mesh.noise,mesh.acl --stats
```
Desktop: open **Runtime**, choose the **Live telemetry** tab, type topics (comma or space separated) or pick a quick
filter, and run the operation you want to watch.
```rust
use nexus_runtime::telemetry_bus::{publish, TelemetryKind};
publish("my_topic.step", "task-7", TelemetryKind::Progress, 3.0, Some(10.0), false);
```

## 5. Dependencies
tokio broadcast, serde, axum SSE (all already in the workspace; no new crates).

## 6. Limitations and known risks
- The desktop tab polls (500 ms) instead of holding the SSE stream, so it shows at most two refreshes a second;
  the window check on a real desktop is PC check FM-PC-XI-12.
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
The `/recent` route and the tail loop: `crates/nexus-runtime/tests/telemetry_recent_tail.rs` (401 without token,
400 for a bad filter and a negative cursor, filter, cursor, 500-event cap, tail output, token refusal, plain-http
refusal) and unit tests in `telemetry_bus.rs` / `telemetry_tail.rs`. Desktop side: `claude-ui/tests/telemetry.test.ts`
(filter parsing, page parsing, merge cap, exact skipped count) and the bridge parity fixtures for `telemetryRecent`.
Run: [`HistoryTest/runs/2026-12-08_035735Z_runtime-telemetry-panel_6002c5e`](../../HistoryTest/runs/2026-12-08_035735Z_runtime-telemetry-panel_6002c5e/RUN.md).
