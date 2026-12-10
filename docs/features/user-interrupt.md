# User interrupt that keeps the model state (fourth mode CAP-411)

Added 2026-12-07. Code: `crates/nexus-runtime/src/interrupt.rs` (library API on top of `GenSession`).

## 1. Overview
Stopping a running answer usually throws away everything computed so far, and a tool call that was half
done can leave partial writes behind. With this API a stop request takes effect before the next token, a
half-done tool write is rolled back, the session is snapshotted, and the user can add a correction and let
the same session continue, or resume the snapshot as if it was never stopped.

## 2. How it works
- `InterruptHandle::request()` sets an atomic flag (safe to call from a UI thread or a Ctrl+C handler).
- `run_until_interrupt(session, handle, tool, on_token)` checks the flag before every prefill chunk and every
  token. On an interrupt it rolls back the open `ToolSavepoint`, takes `session.checkpoint()` (KV pages
  copy-on-write plus recurrent/SSM state, RCR-6) and returns `RunOutcome::Interrupted` with the snapshot.
- `ToolSavepoint::begin(conn, id)` wraps a tool's SQLite work in `SAVEPOINT nexus_tool_<id>`; `commit()`
  releases it; dropping it open rolls it back.
- `resume_with_correction(session, text)` injects the correction as a user turn (or plain text) through the
  session's injection mailbox (RCR-4); the session continues without re-reading its prompt.

## 3. How it is secure
| Threat | Control | Reference |
|---|---|---|
| Half-executed tool call leaves partial writes | open savepoint rolled back on interrupt and on drop | CWE-460, CWE-662 |
| SQL injection through savepoint names | names built from a `u32` only | CWE-89, NIST SP 800-53 SI-10 |
| Oversized correction | injection mailbox cap `MAX_INJECT_TOKENS`, `MAX_PROMPT_BYTES` | CWE-400 |
| Control markup in the correction | tokenized as ordinary text, never as control tokens | CWE-74 |
| Races on the flag | one atomic, cleared only by the generating side after acting | CWE-362 |

## 4. How to use it
```rust
let handle = InterruptHandle::new();          // give a clone to the UI / Ctrl+C handler
let mut tool = ToolSavepoint::begin(&conn, 1)?;
match run_until_interrupt(&mut session, &handle, Some(&mut tool), &mut on_token)? {
    RunOutcome::Interrupted(point) => {
        resume_with_correction(&mut session, "focus on the tokenizer")?;
        // or: session.rollback(point.checkpoint)? to continue exactly where it stopped
    }
    RunOutcome::Finished => { tool.commit()?; }
}
```

## 5. Dependencies
None new (`rusqlite` is already a dependency of `nexus-runtime`).

## 6. Limitations & known risks
- This is the runtime API; the desktop Stop button and the CLI's Ctrl+C are not wired to it yet
  (PC check FM-PC-XI-8 covers the wiring once done).
- Tool side effects outside SQLite (files, network) are not covered by the savepoint.

## 7. Troubleshooting
- `correction must not be empty`: send some text, or roll back to the snapshot instead.
- `injection would pass the model's context length`: the correction does not fit in the remaining context.

## 8. Test evidence
`cap411_user_interrupt_keeps_state_and_accepts_correction` in
`crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`; run [`2026-12-07_232152Z_fourth-mode-caps_ba08e39`](../../HistoryTest/runs/2026-12-07_232152Z_fourth-mode-caps_ba08e39/RUN.md).
