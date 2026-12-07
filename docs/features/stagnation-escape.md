# Loop and stagnation escape for tool agents (fourth mode CAP-430)

Added 2026-12-07. Code: `crates/nexus-proxy/src/stagnation.rs`, wired into
`execute_tool_pipeline_tuned` in `crates/nexus-proxy/src/executor.rs`. Opt-in.

## 1. Overview
Agents that are stuck tend to repeat the same search or tool call until their step budget runs out.
With the stagnation escape on, the proxy measures how much new state each successful tool step adds to
the session. When two steps in a row add nothing, it forces a pivot: the call that stagnated is refused
until the agent makes progress some other way, and, when specialist slices are registered, the session's
active slice moves to the registered slice most orthogonal to the current one.

## 2. How it works
- Session state H is an indicator vector over distinct content units the session has seen: each
  non-empty, whitespace-normalised line of a step's summary, each extracted fact, each archived artifact
  id. Units are identified by SHA-256, so a step's progress ||dH|| is `sqrt(new units)`. A cache hit or a
  repeated answer is exactly 0; there is no threshold to tune.
- After `ZERO_STEPS_TO_PIVOT` (2) zero-progress steps the escape issues a `Pivot`: the calls in the
  streak are blocked for that session, the response gets `pivot:blocked:<tool>` (and
  `pivot:slice:<id>` when slices are registered) in `next_capabilities`, and a one-line note in
  `summary`.
- The next call that adds new state lifts every block for the session.
- Slices: `register_slices(vec![(id, centroid)])`, `set_active_slice(session, id)`. The pivot target
  is the registered slice with the smallest |cosine| to the active slice's centroid.

```mermaid
flowchart LR
  A[tool call] --> B{blocked by pivot?}
  B -- yes --> R[refused: change strategy]
  B -- no --> C[pipeline core] --> D[hash units, count new]
  D -- new > 0 --> E[reset streak, lift blocks]
  D -- new = 0 --> F{streak = 2?}
  F -- yes --> G[pivot: block calls, rotate slice]
```

## 3. How it is secure
- Fails closed for the stagnant call only; it never grants anything (CWE-835 loop control, NIST AC-3
  spirit). Other sessions are unaffected.
- Bounded memory (CWE-400): 1,024 sessions (least recently used evicted), 8,192 units per session,
  512 units per step, 4 KiB hashed per unit, 256 slices, 4,096-float centroids.
- Tool output is only hashed, never logged or echoed (CWE-532); refusal text is fixed plus the caller's
  own tool name capped at 64 characters (CWE-209, CWE-117).
- Toggle and slice ids are allow-listed (NIST SI-10).

## 4. How to use it
- Turn on: `NEXUS_STAGNATION_ESCAPE=1` (also `true`/`on`) in the proxy's environment, or
  `nexus_proxy::stagnation::set_enabled(true)` when embedding.
- Optional slices: `register_slices(...)` then `set_active_slice(session, "slice:parse")`.
- Agent side: on `pivot:blocked:<tool>`, choose a different tool or different arguments; on
  `pivot:slice:<id>`, route the next model step to that slice.

## 5. Dependencies
`sha2` (workspace version, already used by nexus-proxy). No new crates.

## 6. Limitations and known risks
- Progress means "new distinct content", not "closer to the goal": an agent can produce new but useless
  output and never trigger the escape.
- Slice rotation is a recommendation carried in the response; the proxy does not itself run a model
  slice. The desktop/CLI agent loop does not yet read `pivot:*` (PC check FM-PC-XI-9).
- State is in memory only; a proxy restart forgets streaks and blocks.

## 7. Troubleshooting
- "Stagnation escape: ... made no progress twice in a row": change the tool or its arguments, or make
  any call that returns new content; the block lifts at once.
- No pivots ever: check `NEXUS_STAGNATION_ESCAPE` is set before the proxy starts (read once).

## 8. Test evidence
`cap430_stagnation_escape_pivots_after_two_zero_progress_steps` in
`crates/nexus-proxy/tests/fourth_mode_cap_contracts.rs`; run [`HistoryTest/runs/2026-12-07_233939Z_fourth-mode-caps_6a3cbb4`](../../HistoryTest/runs/2026-12-07_233939Z_fourth-mode-caps_6a3cbb4/RUN.md) (all 908 ids pass; earlier run before the Domain XII-XIII merge: `2026-12-07_233657Z_fourth-mode-caps_2d3e64b`).
