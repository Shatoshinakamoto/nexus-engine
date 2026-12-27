# `nexus-runtime train-lora` and `run --adapter`

Train a LoRA adapter natively on a `.nexus` model and apply it at inference (`NRT-9`). Feature page:
[`features/native-training.md`](../features/native-training.md).

## Synopsis

```text
nexus-runtime train-lora MODEL --data FILE.jsonl --out UPDATE.nxu [--eval FILE.jsonl] [--rank N] [--alpha A]
                         [--lr LR|auto] [--tune-profile FILE] [--steps N] [--batch N] [--role ROLE]... [--seed N] [--key FILE]
                         [--lifetime-hours H] [--sweep] [--max-resident-mb MB]
                         [--export-dtype bf16|f16|f32] [--dp-noise SIGMA [--dp-clip C] [--dp-delta D] [--dp-max-epsilon E] [--dp-ledger DIR]] [--receipt X.nxr]
nexus-runtime run MODEL --prompt TEXT [--chat] --adapter UPDATE.nxu [other run flags]
```

Privileges: an ordinary user. Reads the model and data files, writes one new `.nxu` file and (if missing) the
signing key. No network.

## `train-lora` arguments

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `MODEL` | path | required | supported `.nexus` (dense Llama / Mistral / Qwen 2 / Qwen 3 / Granite, DeepSeek-V2 / V3) | Frozen base model. |
| `--data` | path | required | JSONL, <= 16 MiB, <= 10,000 rows | Training rows `{"prompt": "...", "answer": "..."}`, optionally with one `"image": "pic.png"` (<= 32 MiB) or `"audio": "clip.wav"` (<= 64 MiB) on vision / audio models (NT-17). Media names are plain relative paths inside the data file's folder: no `..`, no absolute path, no links (CWE-22, CWE-59). The frozen encoder runs once per row; only decoder projections are trained. At most 1 GiB of encoder output per file. Refused: Qwen2-VL pictures (M-RoPE) and Gemma 3 pictures (two-way attention). |
| `--eval` | path | none | same format | Held-out rows; their mean loss is reported before and after. |
| `--out` | path | required | must not exist | Signed `.nxu` update written here. |
| `--rank` | integer | 8, or the tuner's choice with `--lr auto` | 1..=64 | LoRA rank `r`. A value given here is kept even with `--lr auto`. |
| `--alpha` | float | 16, or the tuner's choice with `--lr auto` | (0, 1024] | Scale: the update is `alpha / r * B A`. A value given here is kept even with `--lr auto`. |
| `--lr` | float or `auto` | 0.001 | (0, 1], or `auto` | AdamW learning rate (5e-4 was used in the archived run). `auto`: the per-model tuner ([auto-tuning](../features/auto-tuning.md)) picks the rate, and the rank and alpha unless given; each run is scored on the held-out set (`--eval`, else the first 8 training rows) and recorded in the model's profile, so the next run on the same model starts better. |
| `--tune-profile` | path | `<config>/nexus/lora-tune/<base sha256>.json` | regular file, <= 256 KiB | Tuning profile for `--lr auto` (refused without it). Symlinks are refused; a profile for another base starts fresh. |
| `--steps` | integer | 100 | 1..=100,000 | Optimiser steps. |
| `--batch` | integer | 4 | 1..=64 | Examples per step, taken in file order with wrap-around. |
| `--role` | string, repeatable | all the model has | `q_proj k_proj v_proj o_proj gate_proj up_proj down_proj`; DeepSeek also `q_a_proj q_b_proj kv_a_proj_with_mqa kv_b_proj shared.gate_proj shared.up_proj shared.down_proj` | Projections to adapt. A role a layer lacks is skipped there; if no layer has any requested role the command fails. Routed experts and routers are never adapted. |
| `--seed` | integer | 1 | any | Seed of the adapter initialisation (runs are reproducible). |
| `--key` | path | `NEXUS_UPDATE_KEY`, else the per-user update key | PKCS#8 Ed25519 | Signing key; created 0600 if missing. A bare file name means the current folder. A folder the command creates for it is made owner-only; an existing folder's permissions are left alone (since 2026-12-07). |
| `--lifetime-hours` | integer | 168 | 1..=720 | Validity of the signed update. |
| `--sweep` | flag | off | | Slice-swept training (NRT-10): one layer of the base in memory at a time; same result, slower. |
| `--export-dtype` | string | `bf16` | `bf16`, `f16`, `f32` | Number format of the signed adapter. BF16 halves the update (80.8 MB -> about 40 MB for Qwen 2.5 7B at rank 8) and compresses better with `update pack`; F16 is refused if a value exceeds its range. |
| `--max-resident-mb` | integer | none | MiB | Base-weight memory budget: sweeps automatically when the resident base would not fit; refuses before loading anything when one layer plus the LM head would not. Without it (since 2026-12-07) the trainer still sweeps when the resident estimate is above 3/4 of the memory available now, instead of running out of memory. |
| `--dp-noise` | float | none (no DP) | 0.3..=20 | Train with differential privacy (DP-SGD, [feature](../features/differential-privacy.md)): each step samples every row with probability `batch / rows` (so `--batch` becomes an average), clips each row's adapter gradient to `--dp-clip`, adds Gaussian noise `sigma x clip` from the OS CSPRNG, and signs the accountant's ε into the update (`stats.dp_epsilon_milli`, rounded up). Not combinable with `--lr auto`. |
| `--dp-clip` | float | 1.0 | (0, 100] | Per-example L2 clip norm over all adapter matrices. Used only with `--dp-noise`. |
| `--dp-delta` | float | 1e-5 | (0, 0.001] | δ of the (ε, δ) guarantee; keep it below `1 / rows`. Used only with `--dp-noise`. |
| `--dp-max-epsilon` | float | 8.0 | 0.1..=100 | Privacy budget of the training data: ε of every DP run on the same data file (matched by its SHA-256, so renaming or copying it does not help) together, computed by the RDP accountant. A run that would pass it is refused before training. The planned run is booked before its first step, so a run that the norm cap refuses counts too; a cancelled run counts with the steps it started. Used only with `--dp-noise`. |
| `--dp-ledger` | path | `dp-ledger` next to the growth limits file | folder | Where the per-data privacy ledgers (`<data sha256>.json`) are kept. A linked, oversized or malformed ledger refuses the run (fail closed). |
| `--receipt` | path | none | new file | Also write a signed replay receipt (data SHA-256 and every training setting, signed with the update key; [format](../files/replay-receipt.md)) so `update replay --receipt` needs only the data. Refused with `--dp-noise` (DP runs cannot be replayed) and when the file exists (never overwritten, CWE-59). |

Security notes: `--dp-noise` gives a measurable privacy bound for the training rows (see the feature page for what ε
does and does not cover); `--dp-clip` and `--dp-delta` have no effect without it. A high `--lr` can diverge (refused with `training loss is not finite`) or exceed the verifier's 5 %
norm cap (refused before writing). Keep the signing key private: anyone holding it can sign updates as this node.

## `run --adapter`

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--adapter` | path | none | A `.nxu` update; verified against the exact `MODEL` file (signature, validity, base SHA-256, targets, shapes, values, norm cap) and then added to every adapted projection. |

## Environment

| Variable | Effect |
|---|---|
| `NEXUS_UPDATE_KEY` | Default signing key file for `train-lora`. |

## Output and exit codes

Before the training and again before the write, `train-lora` keeps the free-space floor of
[`growth-limits`](growth-limits.md) (10 GiB unless you change it) on the drive of `--out`, and refuses with
`disk-floor:` without writing.

`train-lora` prints progress to stderr (`step N loss X (T s)`) and one JSON report to stdout: `update_id`, `targets`,
`rank`, `steps`, `first_loss`, `last_loss`, `eval_loss_before`, `eval_loss_after`, `max_rel_norm`, `bytes`,
`seconds`, `lr`, `alpha`, `export_dtype`, `mode` (`resident` / `swept`), `resident_estimate_mb`, `swept_estimate_mb`, `peak_heap_mb` (sampled heap,
without the memory-mapped model file) and `peak_rss_mb` (includes mapped file pages). With `--lr auto` it adds `auto_tune`: `phase` (`probe` / `refine` / `exploit`), `earlier_runs`, `score_before`, `score_after`. With `--dp-noise` it adds `dp`: `noise_multiplier`, `clip_norm`, `delta`, `sample_rate`,
`epsilon` (this run), `epsilon_total` (all DP runs on this data, this one included), `max_epsilon`, `loss_note` (the loss values carry no noise and are not covered by ε; do not share them); progress lines read `step N dp loss X` (or `dp (empty sample)` when Poisson sampling drew no row). Exit code 0 on success, 1 on any refusal or error (fixed messages, no data echoed).

A learning rate that is too high ends the run early: after 1, 2, 4, 8, ... steps the size of the update is compared with
the limit of the update check, and the message names the step and the reason (`norm_too_large`). `--lr auto` tries the
highest rate that the limit allows when it lies between two of its probe rates. The memory line printed at the start counts
the base weights only.

## Examples

```bash
# Basic
nexus-runtime train-lora qwen.nexus --data rows.jsonl --out a.nxu

# Attention only, small rank, held-out loss
nexus-runtime train-lora qwen.nexus --data rows.jsonl --eval held.jsonl --out b.nxu \
  --rank 4 --role q_proj --role v_proj --steps 50 --lr 5e-4

# A model bigger than RAM: keep the base weights under 6 GB (sweeps one layer at a time)
nexus-runtime train-lora qwen2.5-7b.nexus --data rows.jsonl --out c.nxu --max-resident-mb 6000 --steps 10

# Let the tuner choose the settings; run it again on the same model and it learns from the first run
nexus-runtime train-lora qwen.nexus --data rows.jsonl --eval held.jsonl --out d.nxu --lr auto --steps 16

# With differential privacy: noise 1.0, clip 1.0, delta 1e-5; the report and the signed update carry epsilon
nexus-runtime train-lora qwen.nexus --data rows.jsonl --eval held.jsonl --out e.nxu --batch 8 --steps 50 \
  --dp-noise 1.0 --dp-clip 1.0 --dp-delta 1e-5

# Picture rows (vision model), with a replay receipt
#   rows.jsonl: {"prompt":"What is the code word for this picture?","answer":"The code word is ALPHA.","image":"red0.png"}
nexus-runtime train-lora SmolVLM-256M-Instruct-Q8_0.gguf --data rows.jsonl --out pics.nxu --receipt pics.nxr --steps 20 --batch 2 --lr 5e-4
# Use the adapter
nexus-runtime run qwen.nexus --chat --prompt "Name the mascot of NEXUS." --adapter b.nxu
```
