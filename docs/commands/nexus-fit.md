# `nexus-fit` (experimental)

Predicts whether GGUF models fit in this machine's RAM and how fast the NEXUS engine can decode them, from a
memory-bandwidth probe and the files' headers. Part of the [runtime methods plan](../roadmap/RUNTIME-METHODS-PLAN.md)
(`RTM-1`..`RTM-3`); feature page: [fit predictor](../features/fit-predictor.md).

**Synopsis:** `nexus-fit [--layout nexus|as-stored] [--ctx N] [--probe-mib N] [--threads N] [--bw-gbs X] [--eta X] [--floor-tps X] [--json] MODEL.gguf...`

**Privileges:** none. Runs as a normal user; reads model files read-only; writes nothing.

## Options

| Flag | Type | Default | Allowed | What it does | Security notes |
|---|---|---|---|---|---|
| `--layout` | word | `nexus` | `nexus`, `as-stored` | Which in-memory layout to model. `nexus`: as this computer loads the file today (K-quants as Q8_0, except in a `Q2_K` file on a CPU with AVX2 and in a file whose copy does not fit in this computer's memory; follows `NEXUS_LOWBIT_NATIVE` and `NEXUS_KQUANT_NATIVE`), f32 KV. `as-stored`: every type as stored, f16 KV. | none |
| `--ctx` | integer | 2048 | 0 to 4,194,304 | Context length for KV size and KV read per token. | range-checked (CWE-20) |
| `--probe-mib` | integer | 256 | clamped to 16..1024 and to 1/8 of available RAM | Probe buffer size. | capped (CWE-400) |
| `--threads` | integer | sweep 1, 2, 4, ... cores | 1 to 64 | Probe with one fixed thread count instead of the sweep. | capped (CWE-770) |
| `--bw-gbs` | number | probe | > 0 and < 100,000 | Use this read bandwidth (GB/s) and skip the probe. | none |
| `--eta` | number | none | > 0 and <= 1 | Measured efficiency of this machine (actual / roofline); turns rooflines into predictions. | none |
| `--floor-tps` | number | 8 | > 0 | Speed below which a fitting model is "fits-but-slow". | none |
| `--kernel-pick` | flag | off | | No model needed: times the three `exact` decode kernel variants (`0`, `1`, `rows`) on a 64 MiB synthetic Q8_0 matrix and prints the `NEXUS_EXACT_TRANSPOSED_HSUM` value to set (RTM-2). With `--threads N` (1-64) it uses N threads instead of min(cores, 8). JSON keys: `pick`, `ms_0`, `ms_1`, `ms_rows`, `threads`, `mib`, `features_ok`. | allocates 64 MiB once; threads capped (CWE-400, CWE-770) |
| `--hardware` | flag | off | | No model needed: prints the `HardwareProfile` JSON with `cpu_topology` (sockets, cores, caches, NUMA) and `mem_bandwidth` (read sweep, peak, knee) (MDC-1 / RTM-1). | allocates 64 MiB once; read-only OS queries (CWE-400) |
| `--card KIND` | `machine`, `model`, `measured` | | | Writes a fit card ([format](../files/fit-cards.md)). `model` and `measured` need `--model FILE`; `measured` needs 1-64 `--bench REPORT.json` from `nexus-runtime bench --json` (same prompt in all). | cards hold no paths or names; bench files capped at 16 MiB (CWE-200, CWE-400) |
| `--model FILE` | path | | | Model for `--card model` or `measured`. | read-only |
| `--bench FILE` | path, repeatable | | | One bench report per run. | 16 MiB cap |
| `--hash` | `file` or `header` | `file` | | `header` hashes size + first 16 MiB (fast for huge files). | |
| `--setting K=V` | repeatable | from env | allow-listed `NEXUS_*` names | Records a speed setting in a measured card (overrides the environment). Unknown names make the card invalid. | allow-list (CWE-20) |
| `--commit SHA` | id | none | | Engine commit recorded in a measured card. | |
| `--sign` | flag | off | | Signs with the per-user `.nxu` key (`NEXUS_UPDATE_KEY` or `<config>/nexus/update-signing/ed25519.pk8`; created on first use). | Ed25519 (NIST SC-13) |
| `--no-bandwidth` | flag | off | | Machine card without the ~1 s bandwidth sweep. | |
| `--out FILE` | path | stdout | | Where to write the card. | |
| `--measure-widths` | flag | off | | With `--card measured`: loads the model and stores c(W) for W=1..8 (`width_cost_us`) and the batch width (`batch_width`) in the card (PRC-45b). Seconds to minutes. | CPU only; bounded widths (CWE-400) |
| `--batch-width` | flag | | | Loads `--model` and prints c(W) and the best batch width for parallel chats from a Fibonacci search on measured throughput, as `NEXUS_BATCH_MAX_RUNNING=B`. | CPU only; bounded (CWE-400) |
| `--max-batch N` | integer | 16 | 1..64 | Upper end of the batch-width search. | range-checked (CWE-20) |
| `--exhaustive` | flag | off | | With `--batch-width`: also measures every width 1..N and reports how close the search pick is. | |
| `--verify-card FILE` | path | | | Checks structure and signature; prints kind, signer key id and (measured) median decode speed. Exit 0 valid, 1 invalid. | 64 KiB cap |
| `--recommend` | flag | | | Predict-then-confirm recommender (`RTM-3`): needs `--with-card` files (one machine card, model cards = candidates, measured cards = evidence); prints JSON predictions with 80 % intervals and a shortlist of 3. | cards verified; a bad card stops the command (CWE-345) |
| `--with-card FILE` | path, repeatable | | at most 1,281 | A fit card for `--recommend`. | 64 KiB cap per card |
| `--quality`, `--speed`, `--memory` | float | 0.5 | 0..1 | How much the user wants each knob. | range-checked (CWE-20) |
| `--floor-tps X` | float | 5 (`--recommend`) | > 0 | Slowest acceptable decode speed; eligible needs P(speed >= X) >= 0.9. | |
| `--ram-gb G` | float | half the machine card's RAM | 0..65536 | RAM the models may use. | range-checked |
| `--plan-baseline SHA` | 64 hex | | | With `--recommend`: freeze a confirmation plan (`AR-19`) with this model as baseline and the best other shortlisted model as nominee; prints `plan` and `plan_sha256`. | plan hash fixed before runs (NIST SI-7) |
| `--pairs N` | integer | 5 | 1..64 | Paired confirmation runs the plan requires. | |
| `--auto` | flag | | | Auto settings (`RTM-16`): measures topology, bandwidth knee and the kernel pick, then prints settings with a reason each from the three knobs; with `--with-card` cards also the recommender's result and measured efficiency (drafting only when eta >= 0.65). About 2 s, 64 MiB. | knobs range-checked |
| `--emit FORMAT` | `json`, `env` | `json` | | With `--auto`: JSON, or `# reason` + `NAME=value` lines for allow-listed names only. | env lines shell-safe (CWE-78) |
| `--no-kernel-pick` | flag | | | With `--auto`: skip timing the exact kernels. | |
| `--confirm PLAN.json` | path | | | Decide a frozen plan. Exit 0 promote, 3 keep baseline, 1/2 error. | refuses changed plans, reused cards, wrong counts |
| `--plan-sha HEX` | 64 hex | | | The `plan_sha256` printed when the plan was frozen (required with `--confirm`). | |
| `--pair B.json,N.json` | two paths, repeatable | | at most 64 | One baseline and one nominee measured card from fresh runs. | |
| `--json` | flag | off | | JSON report instead of a table. | output names files by base name only |
| `-h`, `--help` | flag | | | Usage. | |

Environment variables: none. Exit codes: 0 success (unreadable models are reported as `skip:` on stderr and
left out), 2 bad usage. `--confirm`: 0 promote, 3 keep baseline, 1 unreadable plan or card, 2 bad usage.

**Split GGUF sets** (`NTI-102`, 2026-12-12): pass shard 1 (`<stem>-00001-of-0000N.gguf`) and the facts cover the
whole set. Every shard must sit in the same folder (a shard linked from elsewhere is refused, CWE-59) and carry
matching `split.no` / `split.count` keys, as the loader requires; a missing shard is reported as
`<file>: shard i of N missing`. Passing a later shard reads that shard alone.

## Output

Table (default): probe bandwidth per thread count and the knee, then one line per model: parameters, resident MiB,
active MiB per token, KV bytes per token, roofline tok/s, predicted tok/s (with `--eta`), verdict. JSON: the same
fields (`read_bandwidth_gbs`, `bandwidth_by_threads_gbs`, `thread_knee`, `models[]`, `recommended`).

## Examples

```sh
nexus-fit qwen2.5-0.5b-instruct-q8_0.gguf                       # basic
nexus-fit --ctx 8192 --eta 0.21 --floor-tps 10 models/*.gguf    # common: calibrated recommendation
nexus-fit --json --bw-gbs 60 --layout as-stored big.gguf        # advanced: what native K-quants would give
nexus-fit --kernel-pick                                          # which exact decode kernel is fastest here
nexus-fit --hardware                                             # topology + measured bandwidth as JSON
nexus-fit --card machine --sign --out machine.json               # signed machine fit card
nexus-fit --verify-card machine.json                             # check a card from another machine
nexus-fit --batch-width --model qwen.nexus --max-batch 32         # parallel chats to run at once on this machine
nexus-fit --verify-card model.nxm                                # model card embedded in a .nxm (RTM-4)
nexus-fit --recommend --with-card machine.json --with-card model_a.json --with-card measured_a.json --speed 0.8
nexus-fit --confirm plan.json --plan-sha HEX --pair b1.json,n1.json --pair b2.json,n2.json
nexus-fit --auto --speed 0.9 --memory 0.3 --emit env > auto.env   # review, then load the lines into the server's environment
```
