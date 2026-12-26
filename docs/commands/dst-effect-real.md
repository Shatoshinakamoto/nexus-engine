# `scripts/real/dst_effect_real.sh`

> Feature: [autonomous-distillation](../features/autonomous-distillation.md) (plan row DST-8). Commands under test:
> [`nexus-distil effect | audit --effect`](nexus-distil.md#before-and-after). Security: checks CWE-345 (runs with an adapter
> never count for the plain model; the server's own word that it uses the adapter), CWE-347 (signed packs and results).

The gate for benchmark scores before and after a real lesson. It signs plan and result of a finished `nexus-runtime distil`
run, serves the student without and with the adapter, asks the questions of two public benchmarks each time, signs the scores
and the comparison, and audits the record. Runs as an ordinary user. The model server listens on 127.0.0.1 only and is
stopped at the end; no other network use, no GPU.

```text
DST_MODEL=FILE DST_ADAPTER=FILE DST_RUN=FILE DST_RESULTS=DIR DST_MODELS=FILE DST_PACKS=DIR bash scripts/real/dst_effect_real.sh
```

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `DST_MODEL`, `DST_ADAPTER` | yes | - | The student's GGUF file and the adapter of the lesson. Read only |
| `DST_RUN` | yes | - | The `--report` of that lesson |
| `DST_RESULTS`, `DST_MODELS` | yes | - | Signed results that prove the teacher better, and the [model list](nexus-distil.md#model-list) |
| `DST_PACKS` | yes | - | Folder with one signed benchmark pack per name, as [`nbs_adapters.py`](nbs-adapters.md) `items` and `nexus-bench pack` make them |
| `DST_BENCHMARKS` | no | `gsm8k bbh` | The first one measures the taught skill, the others something else |
| `DST_LIMIT` | no | 100 | Questions of each benchmark; `effect` needs at least 100 before it calls anything better or worse |
| `DST_SAMPLES` | no | a temp folder | Keeps the answers, so that a stopped run goes on where it was. Use a new folder for another adapter |
| `DST_OUT` | no | - | Receives the signed results and `effect.json` |
| `DST_PORT` | no | 11533 | Port on 127.0.0.1 |
| `NEXUS_RUNTIME_BIN` | no | `target/release/nexus-runtime` | |
| `NEXUS_DISTIL_BIN`, `NEXUS_BENCH_BIN`, `NEXUS_SHARE_BIN` | no | `target/debug/...` | |

**What it checks**

| Check | Passes when |
|---|---|
| Lesson | The plan follows from the signed scores and the result passes the gate |
| Adapter in use | The server says that it applied the adapter for the runs after, and none for the runs before |
| Record | Base, adapter and taught skill in the record are the ones of the lesson |
| Audit | The counts follow from the signed runs |
| Plain score | `nexus-bench score` gives the plain model the same score with and without the adapter's runs beside it |

Whether the student got better is a finding, not a condition: the gate passes either way and prints the counts. Output: one
line per check, then `PASS: dst_effect_real`; exit code 0 only then. About 8 seconds per answer on 4 processor cores.
