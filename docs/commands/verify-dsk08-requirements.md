# `verify-dsk08-requirements`

Contract check for the `UNX-DSK-08` desktop requirements: the `DR-48`..`DR-52`
rows on page 07 of the universal `.nxm` plan and the contract-test-per-group
handover.

## Usage

```bash
python3 scripts/verify-dsk08-requirements.py
```

Exit `0` when the contract holds; `1` with the failing test names otherwise.
Stdlib only; no network, no build step.

## Inputs

- `docs/roadmap/universal-nxm/07-nexus-parity-map.md` - section 5, the
  requirement rows.
- `docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md` - the `UNX-DSK-08`
  row and its source-done marker.
- `claude-rust/core/src/describe.rs` - the actions that already construct an
  `ApprovalRequest` today.
- `claude-rust/core/src/approvals.rs` - the approvals inbox surface
  (`pending`/`decline`/`PendingApproval`).

## Checks (11 stdlib tests)

1. `DR-48`..`DR-52` exist with five well-formed cells (requirement, section,
   from-rows, phase).
2. `DR-48` names all six approval groups (`UNX-DSK-08`'s list: a model
   download, a conversion, a backend install, a capability probe, a microphone
   recording, exposure of the local API beyond loopback) and the honesty
   properties (allow-once, timeout declines, audit log).
3. `DR-49` storage view: per-store sizes, linked versus packed, delete
   warnings.
4. `DR-50` link handler: optional, read-only proposal before anything runs,
   off in Settings until enabled.
5. `DR-51` first-run hardware check: read-only, names the machine facts, never
   a benchmark without consent.
6. `DR-52`: a contract test named per group, one per gated approval action.
7. No requirement row claims implementation (requirements are requirements).
8. Cross-check of the code: `models.pull`, `setup.checkProgram` and
   `config.set` already construct `ApprovalRequest`s in the desktop core, so
   the first implementations have a base.
9. The approvals inbox exists (`claude-rust/core/src/approvals.rs`).
10. The page 09 `UNX-DSK-08` row carries its `Source done on 2026-11-26`
    marker and names this script.
11. The page 07 preamble hands the rows over with `UNX-DSK-01`..`UNX-DSK-09`.

## Security notes

Read-only over repository files; nothing is executed from the parsed content.
The test that cross-checks the desktop core reads source text only, so a
refactor of `describe.rs` cannot silently invalidate the handover - the check
fails and points at the drift instead.
