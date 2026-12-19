# `nexus usage`: token and cost ledger view

Plan row: `NTI-20` in [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), done
2026-12-12 (CLI view); desktop panel `NTI-88` done the same day (Develop › Agents & swarm › Usage). Command reference:
[commands/nexus.md](../commands/nexus.md#nexus-usage-nti-20).

## 1. Overview

How many tokens did my agent runs use, per model and per day, and what did they cost? `nexus usage` answers from the
saved `nexus` sessions (manual and scheduled runs).

## 2. How it works

The row said "check telemetry first". What exists (2026-12-12):

| Source | What it holds | Used? |
|---|---|---|
| proxy token ledger (`nexus-proxy` `ledger.rs`, `GET /nexus/metrics/tokens`) | **estimated** prompt tokens before/after packing, per model/session; no answer tokens; no UI reads it | no: it measures packing savings, not usage |
| `nexus` CLI sessions (`<data>/cli/sessions`) | the **endpoint-reported** prompt and completion tokens of each run | **yes** |

So the view sums the sessions: total, per model, per UTC day. Cost appears only for models that have a price in
`--prices FILE` (per million input/output tokens), or as 0 with `--local-free` for local models. Unknown prices stay
unknown rather than guessed.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Usage view leaks work content | output has model names, counts and dates only; no task text, folder or endpoint | CWE-200 |
| Bad price file | strict JSON: ≤ 256 models, prices finite and 0..1,000,000 | CWE-20 |
| Large session folder | sessions read with the existing size caps | CWE-400 |

## 4. How to use it

```bash
nexus usage                         # last 30 days
nexus usage --days 7 --local-free
echo '{"currency":"USD","models":{"claude-sonnet":{"input_per_mtok":3,"output_per_mtok":15}}}' > prices.json
nexus usage --prices prices.json --days 0
```

### In NEXUS Desktop (`NTI-88`)

Develop › Agents & swarm › **Usage** shows the same summary (7 days, 30 days, all) through the read-only bridge
method `usage.summary {days}` (`claude-rust/core/src/usage_run_bridge.rs`). It reads only
`<data>/cli/sessions` and the optional `<data>/cli/prices.json` (same format as `--prices`); the window cannot name
a path. Local models count as free unless the prices file names them.

## 5. Dependencies

None new.

## 6. Limitations and known risks

- Only counts runs whose endpoint reports token usage; desktop chats are not in CLI sessions.
- Prices are whatever you put in the file; NEXUS does not fetch price lists.

## 7. Troubleshooting

| Output | Meaning |
|---|---|
| `cost` missing for a model | no price for it and no `--local-free` |
| total 0 | no saved sessions in the window (runs with `--no-save` are not kept) |

## 8. Test evidence

- `HistoryTest/runs/2026-12-12_215942Z_claude-rust_8967f79`: scheduled run counted (200 prompt / 40 answer tokens,
  local = free), no task text in the view.
- `HistoryTest/runs/2026-12-12_215959Z_claude-rust_8967f79`: `usage::tests` (3).
- `HistoryTest/runs/2026-12-12_222942Z_claude-rust_4844f5e`: `usage_summary_reads_fixed_files_and_refuses_bad_input`; `..._223047Z_claude-ui_4844f5e`: UI tests 483 passed.


- **Security Standards:** Enforces input/resource bounds (CWE-20, CWE-400) and least-privilege loopback execution (NIST SP 800-53 SI-10, OWASP ASVS L2).
