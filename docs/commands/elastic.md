# `nexus-runtime elastic`

Builds or checks the on-disk 2-bit expert sidecar (`.q2a`) that elastic precision (NNS-9) reads cold routed
experts from. Feature page: [neuro-synaptic-elastic.md](../features/neuro-synaptic-elastic.md).

## Synopsis

```text
nexus-runtime elastic sidecar --model <MODEL> [--out <FILE>]
nexus-runtime elastic verify  --model <MODEL> [--file <FILE>]
```

Privileges: an ordinary user. The commands read the model and write one new file next to it (or where `--out`
says); nothing needs root.

## `elastic sidecar`

Writes the `Q2A` copy (3 bits per weight) of every routed expert whose gate, up and down projections are 2-D
`Q8_0` or `Q4_0` tensors with a column count divisible by 32. Other experts are left out and keep running from
the model file.

| Flag | Type | Default | Description |
|---|---|---|---|
| `--model` | path | required | Any model the runtime loads: `.nexus`, GGUF, split GGUF, LM Studio / Ollama model file. |
| `--out` | path | `<model>.q2a` | Output path. Must not exist. |

Behaviour:

- Writes `<out>.partial` with `create_new` (refuses an existing file or a symbolic link), converts experts in
  parallel batches, then writes the index and its SHA-256 and renames the file to `<out>`. A failed build removes
  only its own `.partial` file.
- Hands each batch's source pages back to the OS (Linux and macOS `madvise`, Windows `VirtualUnlock` into the
  standby cache), so a model larger than RAM does not fill the working set.
- Prints progress to stderr every 10 s and one JSON line to stdout:
  `{"experts":..,"source_bytes":..,"sidecar_bytes":..,"seconds":..}`.
- Needs free disk of about two thirds of the model's `Q4_0` expert bytes (or 0.35 of its `Q8_0` expert bytes).

## `elastic verify`

Opens the sidecar exactly as the runtime does (magic, index digest, model identity, every range and length), then
hashes every expert and compares with the digests in the index. Reads the whole file.

| Flag | Type | Default | Description |
|---|---|---|---|
| `--model` | path | required | The model the sidecar was built for. |
| `--file` | path | `<model>.q2a` | The sidecar. |

Prints `{"ok":true|false,"experts":N,"damaged":K,"first_damaged":[[layer,expert],...]}` or
`{"ok":false,"error":"..."}`.

## Environment variables

| Variable | Read by | Effect |
|---|---|---|
| `NEXUS_NNS_ELASTIC` | runtime, at model load | `budget=<GiB>[,bits=2|3|4]` turns elastic precision on (`bits=3`: `CQ3` copies for every expert; default `bits=4`: `CQ3` for `Q4_0`/K-quant experts since 2026-12-21, see the feature page). Without it the sidecar is never opened. |
| `NEXUS_NNS_ELASTIC_SIDECAR` | runtime, at the first cold expert | Path of the sidecar. A refused file prints one warning; copies are then built in RAM as before. |
| `NEXUS_NNS_ELASTIC_COLD_START` | runtime, at the first cold expert | `1` makes sidecar experts start cold until the first rebalance (skips first full-precision reads; costs quality). Off by default. |

## Counters printed by `nexus-runtime run`

With `NEXUS_NNS_ELASTIC` on, `run` prints one extra stderr line after a reply (numbers only):
`[nexus-runtime] elastic hot_runs=.. cold_runs=.. sidecar_runs=.. copies_built=.. copies_evicted=.. hot_experts=.. released_bytes=.. bits=..`.
`sidecar_runs` equal to `cold_runs` means every cold expert ran from the sidecar.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Built, or verified intact. |
| 1 | Refused (wrong model, damaged index, bad ranges), damaged experts, an existing output, or an I/O error. |

## Security notes

- The sidecar is untrusted input at runtime: every range is checked against the file size and the exact `Q2A`
  size of its projection before use (CWE-125); the index carries a SHA-256 (CWE-345); a link is refused (CWE-59).
- Weight bytes are hashed only by `verify`; a sidecar edited by someone with write access to it can change answers
  but cannot make the runtime read outside its mapping. Keep it in the same protected folder as the model.

## Examples

```bash
# Basic: build next to the model, then verify.
nexus-runtime elastic sidecar --model ./models/granite4-tiny-q8.nexus
nexus-runtime elastic verify --model ./models/granite4-tiny-q8.nexus

# Common: run with a 2 GiB expert budget, cold experts from the sidecar.
NEXUS_NNS_ELASTIC=budget=2 NEXUS_NNS_ELASTIC_SIDECAR=./models/granite4-tiny-q8.nexus.q2a \
  nexus-runtime serve --models-dir ./models

# Advanced: a split GGUF far larger than RAM, sidecar on another drive (Windows).
nexus-runtime elastic sidecar --model A:\models\big-00001-of-00009.gguf --out A:\sidecars\big.q2a
```
