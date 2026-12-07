# Priority QoS lanes (fourth mode CAP-424)

Added 2026-12-07. Code: `crates/nexus-runtime/src/qos.rs`; hooks in `NexusEngine::forward_token_layers`
(`engine.rs`), the sweep worker `run_prepared` and the chat middleware (`server.rs`), and the parallel
sweep shards (`sweep_plus.rs`).

## 1. Overview
A long background sweep used to compete with chat for the CPU, so a user's chat answer waited behind it.
Now chat and completion requests hold the interactive lane; background sweeps run in the `Sweep` lane and
pause at their next transformer layer boundary while any interactive request is in flight.

## 2. How it works
```mermaid
sequenceDiagram
  participant S as sweep thread (Sweep lane)
  participant Q as qos gate
  participant C as chat request
  C->>Q: interactive_begin() (middleware)
  S->>Q: layer_boundary() -> park
  C->>C: generate answer (full CPU)
  C->>Q: guard dropped at end of streamed body
  Q-->>S: notify -> continue same layer
```
- Lanes are per thread (`enter_lane`); every thread is interactive unless code puts it in a background
  lane. Requests cannot choose their lane.
- `layer_boundary()` is one relaxed atomic load when no chat is running.
- The middleware wraps `/v1/chat/completions`, `/v1/completions`, `/api/chat`, `/api/generate`; the guard
  lives in the response body, so a streamed answer keeps sweeps parked until its last byte.
- Parking does not touch model state, so a preempted sweep yields the same tokens as an unpreempted one.
- `qos::stats()` reports yields, last and max yield latency, and park timeouts.

## 3. How it is secure
| Threat | Control | Reference |
|---|---|---|
| Chat starved by background work | interactive lane preempts background lanes | CWE-400, NIST SC-5 |
| Leaked guard freezes sweeps | at most `MAX_PARK` (10 s) per boundary, counted in `park_timeouts` | CWE-833 |
| Lost wake-up / races | counters are atomics; wait re-checks the condition under the mutex | CWE-362 |
| Caller promoting a sweep to interactive | lanes are set by server code only, never by request data | CWE-269 |

## 4. How to use it
Nothing to configure. Code that starts background model work wraps it in
`let _lane = qos::enter_lane(qos::Lane::Sweep);` (or `Lane::Dream`) on the thread that runs the model.

## 5. Dependencies
None new (`futures-util` 0.3 was already a dependency of `nexus-runtime`).

## 6. Limitations & known risks
- Preemption is at layer boundaries: the latency is one layer plus the work between tokens (LM head,
  sampling). Measured with `--nocapture` in six development runs of the contract test (debug build): 30 to 870 us; the archived run asserts < 2 ms (target < 2 ms).
- The fourth-mode `/v1/nexus/sweeps/*` cursor routes and the swarm routes do not enter a background lane yet.
- If a background thread holds a lock the chat path needs while it parks, chat waits up to `MAX_PARK`; no
  such lock exists in the generation path today (the contract test runs both on one engine).

## 7. Troubleshooting
- `park_timeouts` rising: an interactive guard is held for more than 10 s at a time (long streams) or leaked.

## 8. Test evidence
`cap424_interactive_chat_preempts_background_sweep` in
`crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`; run [`2026-12-07_230545Z_fourth-mode-caps_dcb6566`](../../HistoryTest/runs/2026-12-07_230545Z_fourth-mode-caps_dcb6566/RUN.md).
