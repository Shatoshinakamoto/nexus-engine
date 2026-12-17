# `nexus --challenge`: a frozen challenge and independent checkers for agent runs

Plan row: `NTI-52` in [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), done
2026-12-12. Background: [item 03](../research/nti-items/03-math-results.md) (the "challenge + comparator" method of
the 2026 Lean results). Command reference: [commands/nexus.md](../commands/nexus.md#options).

## 1. Overview

An agent that can edit the tests can make any test pass. A **challenge** fixes what "done" means before the run:
the files that state the job are frozen, and several checkers, each an independent command, must all pass before
the agent may finish. Each checker's verdict is recorded in the session.

## 2. How it works

Challenge file (JSON, 64 KiB cap):

```json
{"version": 1,
 "frozen": ["spec.md", "tests/test_api.py"],
 "checkers": [{"name": "unit", "argv": ["pytest", "-q", "tests"]},
              {"name": "lint", "argv": ["ruff", "check", "."]}],
 "note": "optional text for the person"}
```

1. `nexus --challenge FILE [--challenge-sha256 HEX]` loads the file; with a pin it must hash to HEX or the run is
   refused before it starts.
2. Frozen files (and the challenge file itself when it sits inside the project) are hashed at the start.
3. The agent is told the checker names and the frozen files. Any edit to a frozen file is refused
   ("this file is frozen by the person's challenge").
4. When the agent says DONE (and `--check` passes, if given), every checker runs in the sandbox. All must pass;
   otherwise the agent is told which failed and keeps working (within its step budget).
5. Before checkers run, the frozen files are re-hashed: if any changed (for example through a command the person
   allowed), the run is **refused**, not just failed.
6. The session report holds `challenge`: its hash, frozen files, checker names, rounds, `tampered`, and the last
   verdict of each checker (`name`, `passed`, `exit`).

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Agent edits the spec or tests | frozen files refused at edit time and re-hashed before checking | SI-7, CWE-345 |
| Challenge swapped | `--challenge-sha256` pin | SI-7, CWE-494 |
| Checker favours its author (knows which model wrote the work) | checkers run with a cleared environment (only PATH, HOME, LANG, TEMP/TMP/SYSTEMROOT): no `NEXUS_*`, keys or model name; argv naming the run's model is refused | AC-6, CWE-200 |
| Checker escapes | runs through the `nexus` jail like any command, no network unless `--allow-net` | SC-39, CWE-78 |
| Malformed challenge | strict JSON schema: unknown keys refused, 1..8 checkers, argv 1..64 strings ≤ 4096 bytes, names `[A-Za-z0-9._-]` ≤ 32, ≤ 256 frozen safe relative paths to existing regular files | CWE-20, CWE-22 |

## 4. How to use it

```bash
sha=$(sha256sum challenge.json | cut -d' ' -f1)
nexus --endpoint http://127.0.0.1:11434/v1 --model qwen2.5-coder --mode auto-edit \
  --challenge challenge.json --challenge-sha256 "$sha" "make the API tests pass"
```

## 5. Dependencies

None new (serde_json, sha2 and the `nexus` jail already in `claude-rust-core`).

## 6. Limitations and known risks

- Checkers run on the same machine as the agent; a checker program the agent can edit is not independent: freeze
  the checker's own files too.
- The model name check is a string match (≥ 3 characters); it stops accidental leaks, not a determined person.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `the challenge changed: it hashes to X, not the pinned Y` | the file differs from the one you froze |
| `a frozen file is missing` / `a frozen path is not a regular file` | frozen paths are relative to `--root` and must name existing files (no links) |
| `run refused: the frozen file F changed during the run` | something changed a frozen file during the run; inspect the session log |

## 8. Test evidence

- `HistoryTest/runs/2026-12-12_215942Z_claude-rust_8967f79`: end-to-end (both checkers pass and are recorded, record
  does not name the model, pinned challenge swap refused, frozen file survives a command).
- `HistoryTest/runs/2026-12-12_215959Z_claude-rust_8967f79`: unit tests (`challenge::tests`, `agent_cli` nti52 tests),
  432 passed.


- **Security Standards:** Enforces input/resource bounds (CWE-20, CWE-400) and least-privilege loopback execution (NIST SP 800-53 SI-10, OWASP ASVS L2).
