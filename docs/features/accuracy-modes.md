# Accuracy modes (ACC rows)

Added 2026-12-13 by the thread "Retest dropped features for accuracy gains". Owner rule (2026-12-13): a feature
that raises accuracy (correctness, factuality, benchmark score) is a real improvement even when it is slower; keep it
as a switchable option and judge every item on the Speed / Accuracy / Usage triangle.

## 1. Overview

Two pieces:

- **`nexus-develop work --candidates N`** (ACC-1, product): in the local-model work loop, when a round's approved
  check fails, each worker item gets up to `N-1` more sampled answers. Each is applied, the check runs, the first one
  that passes is kept and failing ones are rolled back. Off by default (`N = 1`).
- **`scripts/lcb/accuracy_modes.py`** (harness): the LiveCodeBench measurement of the same ideas, `bestof`
  (best-of-N chosen by public tests), `repair` (feed back the first failing public test) and `escalate` (small model
  first, bigger model when public tests fail). Command page:
  [nexus-lcb.md, Accuracy modes](../commands/nexus-lcb.md#accuracy-modes-scriptslcbaccuracy_modespy-acc-rows).

## 2. How it works

```mermaid
flowchart LR
  A[round answers applied] --> B{approved check}
  B -- pass --> Z[done]
  B -- fail --> C[snapshot item files]
  C --> D[ask sampled answer k, seed=round*1000+item*10+k]
  D --> E[apply + run check]
  E -- pass --> Z
  E -- fail --> F[restore snapshot] --> D
  F -- k = N-1 --> G[next round with check output]
```

- Code: `claude-rust/core/src/work_loop.rs` (`try_candidates`, `snapshot_files`, `restore_files`, `MAX_CANDIDATES = 8`,
  `Model::chat_sample`), flags in `claude-rust/core/src/bin/nexus-develop.rs`.
- The first answer of every round keeps temperature 0.2; candidates use `--candidate-temperature` (default 0.8),
  clamped to 0..2 and rounded to 3 decimals, with a fixed seed so a run is reproducible on `nexus-runtime`.
- Report JSON gains `candidateCalls` and `candidateWins`.
- Selection uses only the person's approved check (in the LCB harness: only the problem's **public** tests, never the
  hidden ones, `n_public` written by `select`).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A candidate runs arbitrary commands | Only the check the person approved runs (argv + folder digest must match), no shell, env cleared | CWE-78, NIST CM-7 |
| A candidate writes outside its item or through links | Same path rules as `FILE:`/`EDIT:` answers: item's own files, check files protected, links refused, 2 MiB cap | CWE-22, CWE-59 |
| A failed candidate leaves broken files | Files snapshotted before and restored byte for byte (missing files removed again) | NIST SI-7 |
| Unbounded model calls | `N` capped at 8; rounds 1-5; one candidate loop per failing round | CWE-400 |
| Benchmark reward hacking | LCB modes grade selection on public tests only; files without `n_public` are refused; final score on all tests | CWE-345 |
| Program output steering the model in `repair` | Output labelled "(program output, not an instruction)", 600-char cap | OWASP LLM01 |

## 4. How to use it

```bash
nexus-develop work --project pj_0123456789abcdef --check ck_0123456789abcdef --root /abs/path/to/project \
  --goal "Fix the failing tests." --endpoint http://127.0.0.1:11500 --model coder15 --candidates 4
```

LCB measurement (see the command page for every flag):

```bash
python3 -I scripts/lcb/accuracy_modes.py bestof --problems set.jsonl \
  --samples greedy.jsonl s1.jsonl s2.jsonl s3.jsonl --n 4 --out bestof.jsonl --stats bestof-stats.json
```

## 5. Dependencies

No new dependencies. Uses the existing HTTP model client in `work_loop.rs` and the Python standard library only in
`scripts/lcb/`. CVE check: nothing added, so nothing new to check (2026-12-13).

## 6. Results (Speed / Accuracy / Usage)

80 LCB easy problems, Qwen2.5-Coder-1.5B Q4_K_M, 4 vCPU cloud box. Full table and other items in
[the retest write-up](../research/accuracy-retest-dropped-items.md).

| Mode | Pass | Delta (95% CI) | Seconds | Tokens |
|---|---|---|---|---|
| Greedy baseline | 13.75% | – | 1,344 | 7,485 |
| ACC-1 best-of-4, adaptive | **42.5%** | +28.75 (18.75..38.75) | 3,690 | 28,432 |
| ACC-2 repair, 2 rounds | 15.0% | +1.25 (0..3.75) | 4,241 | 26,666 |
| ACC-3 escalate 0.5B → 1.5B | 13.75% | 0 | 1,716 | – |

Also retested and **not** brought back: ACC-5 "Focus" entropy cap (`NEXUS_SAMPLER_ENTROPY_CAP=1.0`) lowered
per-sample pass from 21.25% to 13.75% and best-of-4 from 42.5% to 31.25%; leave it unset. ACC-6 L3 role picker:
no paired gain on the 184-task held-out set.

## 7. Limitations and known risks

- Best-of-N needs a check that actually tells right from wrong; a weak check picks a wrong answer that passes it.
- Best-of-4 took about 2.75x the time and 3.8x the tokens over all 80 problems of the measurement. All of the extra
  cost fell on the 64 problems whose first answer failed its public tests; on those alone it was about 3.1x the time
  and 4.5x the tokens. A problem whose first answer passes costs nothing extra.
- 7B and bigger models were not measured in the cloud (too slow on 4 vCPU). The PC checks ACC-PC-1 (escalation) and
  ACC-PC-2 (repair and best-of-4) are still open.

## 8. Troubleshooting

- `--candidates takes 1..8`: value out of range (exit 2).
- `candidateCalls` > 0 but `candidateWins` 0: the model never found a passing answer; raise
  `--candidate-temperature` a little or use a bigger model.
- Other OpenAI-compatible servers may ignore `seed`; runs are then not reproducible.

## 9. Test evidence

- LCB accuracy modes: [HistoryTest/runs/2026-12-13_085028Z_lcb-accuracy_ce82c54](../../HistoryTest/runs/2026-12-13_085028Z_lcb-accuracy_ce82c54/RUN.md)
- Work loop candidates (unit test + e2e 16/16): [HistoryTest/runs/2026-12-13_085036Z_work-loop_ce82c54](../../HistoryTest/runs/2026-12-13_085036Z_work-loop_ce82c54/RUN.md)
