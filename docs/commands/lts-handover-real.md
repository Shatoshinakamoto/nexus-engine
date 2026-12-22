# `scripts/real/lts_handover_real.sh`

> Feature: [lora-data-handover](../features/lora-data-handover.md) (plan row LTS-2). Commands under test:
> [`nexus-distil data-key | data-seal | data-open | data-wipe`](nexus-distil.md#data-hand-over). Security: checks CWE-311
> (no plain row in the package), CWE-345 / CWE-353 (every change refused, nothing left behind), CWE-862 (only the named
> provider opens it; private data never leaves), CWE-732 (owner-only key and plain file).

The gate for the encrypted hand-over of training data. It runs the real `nexus-distil` program as three machines (a
requester, the named provider and a stranger) on a real training file: the requester signs a LoRA job and seals its data,
the provider opens it and wipes its copy. Then it attacks the package and the rules. Runs as an ordinary user, makes no
network connection and uses no GPU.

```text
LTS_DATA=FILE [LTS_BIG_MB=N] [NEXUS_DISTIL_BIN=PATH] bash scripts/real/lts_handover_real.sh
```

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `LTS_DATA` | yes | - | The training file to hand over, for example `train.jsonl` from [`dst_rows_gsm8k.py`](dst-rows-gsm8k.md). Read only; never printed, never changed |
| `LTS_BIG_MB` | no | `0` (off) | Also seals and opens a file of that many MiB of random bytes, to time large data. Needs about three times that much free space in the temp folder |
| `NEXUS_DISTIL_BIN` | no | `target/release/nexus-distil` | The program under test |

The script takes no flags. Keys are throwaway: they live in a `mktemp` folder that is removed when the script ends, also
after a failure. The plain copy that the "provider" writes is in the same folder.

**What it checks**

| Check | Passes when |
|---|---|
| Data key | The private key file is owner-only; the statement is valid now |
| Round trip | The opened file has the SHA-256 of the original and of the signed job, and is owner-only |
| No plain text | None of the first 200 row starts of the data appears in the package |
| Changed package | A flipped bit in a chunk, in a tag and in the header, one byte cut, one byte added and a header length of 4 GiB are each refused, and leave neither a plain file nor a part file |
| Who may open | Another machine with its own data key: `not_for_this_key`. A machine without a data key: `no_data_key`. A provider's too small cap: `data_too_big` |
| Who may seal | No `--release-yes`: `release_needs_yes`. A provider the job does not name: `not_named`. Private data: `data_may_not_leave` |
| Key replaced | After `data-key --new` the old package is refused |
| Wipe | A file that is not the job's data is left alone; the provider's copy is removed; the requester's original is untouched |

Output: one line per check, then `PASS`. Exit code 0 only then; any failed check stops the script with a Python error that
names the command and its fixed error code, never the data.

```bash
# Basic: the GSM8K training rows of the long lesson.
python3 -I scripts/real/dst_rows_gsm8k.py --out rows --heldout 1100 --train 3000
cargo build --release -p nexus-distil
LTS_DATA=rows/train.jsonl bash scripts/real/lts_handover_real.sh

# With a timing of 256 MiB.
LTS_DATA=rows/train.jsonl LTS_BIG_MB=256 bash scripts/real/lts_handover_real.sh

# Recorded in the test history.
python3 -I scripts/history_test.py run --area distil --title "LTS-2 hand-over gate" \
  -- env LTS_DATA=rows/train.jsonl LTS_BIG_MB=256 bash scripts/real/lts_handover_real.sh
```
