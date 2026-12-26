# `scripts/real/lts_service_real.sh`

> Feature: [lora-training-service](../features/lora-training-service.md) (plan rows LTS-3, LTS-4). Commands under test:
> [`lora-provider`](lora-provider.md), [`lora-accept`](lora-accept.md),
> [`nexus-distil claims | release`](nexus-distil.md#choosing-a-provider). Security: checks CWE-862 (off by default, unnamed
> requester, no data without a yes), CWE-311 (no plain row in the package), CWE-459 (no plain data after a kill), CWE-345
> (changed files refused), CWE-532 (no row in any output).

The gate for LoRA training on another machine, with the real programs and a real model. One requester and two provider
machines live in one temp folder; the script carries the files between them. Runs as an ordinary user, makes no network
connection and uses no GPU.

```text
LTS_MODEL=FILE LTS_DATA=FILE LTS_HELDOUT=FILE [options below] bash scripts/real/lts_service_real.sh
```

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `LTS_MODEL` | yes | - | The base model, a GGUF file. Read only |
| `LTS_DATA` | yes | - | JSONL rows `{"prompt", "answer"}`; the first `LTS_ROWS` are the job's data. Never printed |
| `LTS_HELDOUT` | yes | - | Rows that are not in `LTS_DATA`; the first `LTS_ROWS_CHECK` are the requester's own check |
| `LTS_ROWS` | no | 160 | Rows sent to the provider |
| `LTS_ROWS_HELD` | no | 24 | The last so many of them, on which the provider measures |
| `LTS_ROWS_CHECK` | no | 24 | Rows of the requester's check |
| `LTS_ANSWERS` | no | 8 | Of these, rows the model answers without and with the adapter. Too few to prove a gain; it shows that the check runs |
| `LTS_STEPS`, `LTS_LR_NANO` | no | 40, 200000 | Training steps, and the learning rate in billionths |
| `LTS_OUT` | no | - | Folder that receives the signed records and the report of the check |
| `NEXUS_BIN_DIR` | no | `target/release` | Folder with `nexus-runtime`, `nexus-distil` and `nexus-share` |

The script takes no flags. Keys are throwaway and live, like the data, in a `mktemp` folder that is removed when the script
ends, also after a failure.

**What it checks**

| Check | Passes when |
|---|---|
| Switch | Without a `level` the provider creates nothing; a requester it does not name is refused |
| Claim and choice | Both machines claim the job; `claims` names one; `release` seals to exactly that one, and not at all without `--release-yes` |
| Kill | The provider is killed while it trains, with plain data on the disk; the next step removes the data although the switch is off |
| Training | The second start trains, keeps the adapter, signs `data_wiped`, and leaves neither plain data nor the package. The other machine does not start |
| Own check | The requester's own loss on unseen rows falls by at least 1 %: accepted. A changed adapter, a held-out row that was sent and a second verdict are refused |
| Use | The accepted adapter runs with the base model |
| Selection by proof | Four further jobs are claimed by both machines, and the machine with the accepted work is chosen each time |
| Records | A third machine imports and verifies every record |
| Silence | No row of the data appears in any output of the programs |

Output: one line per check, then `PASS: lts_service_real`. Exit code 0 only then.

```bash
python3 -I scripts/real/dst_rows_gsm8k.py --out rows --heldout 1100 --train 3000
cargo build --release -p nexus-runtime -p nexus-distil -p nexus-share
LTS_MODEL=models/qwen2.5-0.5b-instruct-q4_k_m.gguf LTS_DATA=rows/train.jsonl LTS_HELDOUT=rows/heldout.jsonl \
  bash scripts/real/lts_service_real.sh

# Recorded in the test history, with the signed records kept
python3 -I scripts/history_test.py run --area lora-service --title "LTS-3/LTS-4 gate" -- env LTS_MODEL=... LTS_DATA=... \
  LTS_HELDOUT=... LTS_OUT=out bash scripts/real/lts_service_real.sh
```
