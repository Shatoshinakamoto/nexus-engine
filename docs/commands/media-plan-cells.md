# `scripts/real/media_plan_cells.py` and `media_plan_probe` - measure real picture jobs and fit the planner's law

**Purpose.** The media job planner ([`features/media-job-planner.md`](../features/media-job-planner.md)) answers "will this picture run on this machine, and how long will it take?". Its numbers must come from measured runs, never from a guess. These two developer tools make the measurements:

- `media_plan_probe` (a Rust example in `crates/nexus-runtime/examples/`) runs **one** real SD-Turbo picture on the CPU and prints one JSON line: the seconds of each stage (load, text encode plus first step, one later step, decode) and the peak memory of each stage.
- `scripts/real/media_plan_cells.py run` starts the probe once per cell of a grid (picture size, steps, decoder), each in its own process so every peak is clean. `fit` turns the cells into the planner's law, tests the law on cells it was not fitted to, and prints the Rust constant for `media_plan.rs`.

Plan rows LTX-E1 to LTX-E5 in [`docs/roadmap/LTX-CONCEPTS-PLAN.md`](../roadmap/LTX-CONCEPTS-PLAN.md). Both are repository tooling: not shipped, read by no crate.

**Synopsis.**

```
cargo build --release -p nexus-runtime --example media_plan_probe
target/release/examples/media_plan_probe SD_TURBO_DIR WIDTH HEIGHT STEPS

python3 scripts/real/media_plan_cells.py run --probe FILE --sd-dir DIR --out FILE [--grid default|quick] [--cell W,H,STEPS,DECODER,ROLE]... [--timeout SECONDS]
python3 scripts/real/media_plan_cells.py fit --cells FILE [--source TEXT] [--rust]
```

**Privileges.** An ordinary user. No root, no network. **CPU only: no GPU device is created**, so the owner's GPU rule ([`security/gpu-safety-rules.md`](../security/gpu-safety-rules.md)) is not touched. The model is SD-Turbo, which a person installs under its own licence opt-in (`python3 -I scripts/real/fetch_models.py fetch sd-turbo --accept-licence sd-turbo`; the tiny decoder for the `tiny` cells is `fetch taesd`, placed next to the `sd-turbo` folder). Nothing is bundled.

A full `default` grid needs about 10 GiB of free memory for its largest cell and about 25 minutes on a 4-core machine (measured 2026-12-22: 26 pictures, 18 minutes of picture time plus 26 loads). Do not run other heavy work at the same time: it changes the times.

## The probe

| Argument | Type | Allowed values | What it is |
|---|---|---|---|
| `SD_TURBO_DIR` | folder | an SD-Turbo folder in diffusers layout | The model. Trusted: fetched and SHA-256-pinned by `fetch_models.py`. |
| `WIDTH`, `HEIGHT` | integer | multiples of 64 inside 64..=768 | Picture size. |
| `STEPS` | integer | 1..=8 | Denoise steps. With 1 step, text encode and the step cannot be told apart (`step_s` is `null`). |

Environment: `NEXUS_SD_DECODE=full` or `tiny` picks the decoder exactly as the engine does; unset means the banded decoder. Exit code 0 with one JSON line, 2 for bad arguments or a bad model folder. A kill by the operating system (out of memory) shows as the usual signal exit; the script records that as a failed cell.

Output fields: `engine`, `width`, `height`, `steps`, `decode`, `load_s`, `first_s` (text encode plus the first step), `step_s`, `decode_s`, `total_s` (without load), `avail_before` (free memory in bytes before the load), and on Linux `resident` (bytes held after the load), `peak_load`, `peak_denoise`, `peak_decode` (peak bytes of each stage; the peak counter is reset between stages through `/proc/self/clear_refs`). On other systems the memory fields are `null`. The prompt is fixed and benign; no picture is written.

## The script

| Command | Option | Argument | Default | What it does | Security note |
|---|---|---|---|---|---|
| `run` | `--probe` | file | required | The built probe. | Started with an argument list, never through a shell. |
| `run` | `--sd-dir` | folder | required | The SD-Turbo folder. | Passed as one argument; never evaluated. |
| `run` | `--out` | file | required | JSON-lines file; cells are **appended**. | Holds numbers only. |
| `run` | `--grid` | `default`, `quick` | `default` | `default`: 26 cells (16 to fit the law, 10 held out to check it). `quick`: 8 small cells for a smoke run. | Every cell is checked against the engine's limits before it runs. |
| `run` | `--cell` | `W,H,STEPS,DECODER,ROLE` (repeatable) | none | Runs these cells instead of a grid, for example `512,512,2,banded,fit`. Use it to measure a cell again that other work disturbed. `ROLE` is `fit` or `check`. | Exactly five parts; numbers parsed as integers, names on a fixed list, the shape checked against the engine's limits before anything runs (CWE-20). |
| `run` | `--timeout` | seconds, 1..=86400 | 1800 | Time limit per cell. | A cell that runs out of time is recorded as failed. |
| `fit` | `--cells` | file | required | Cells file written by `run`. | Read as untrusted data: at most 4 MiB, JSON only, every field type- and range-checked. |
| `fit` | `--source` | text | empty | Text for the law's `source` field (the run id). | |
| `fit` | `--rust` | none | off | Also prints the `SD_TURBO_LAW` constant to paste into `media_plan.rs`. | |

No environment variable is read by the script; it removes an inherited `NEXUS_SD_DECODE` and sets it itself per cell.

Exit codes: 0 done; 1 the probe refused its arguments or the model folder (not a measurement); 2 bad arguments or a bad cells file.

**What `fit` does.** From the cells marked `fit`: the resident size is the median after load, kept per decoder (the three decoders keep different amounts); the load peak is the largest seen; memory above resident is fitted by latent cells for the denoise stage and by pixels for each decoder; seconds per step are fitted by latent cells, decode seconds by pixels. A curve has no negative term, so a larger job never gets a smaller prediction and no size gets a negative one: a quadratic when that fits, else a line, else the same two through the origin, and a constant at the largest value when the data fall with size. Then every cell, including the held-out `check` cells, is predicted and compared. The safety margin is the worst under-prediction that was seen plus 3 points, never below 5 %. Cells that failed are listed, not fitted.

## Examples

```bash
# Basic: one picture, 512 x 512, 2 steps, banded decoder.
target/release/examples/media_plan_probe ~/models/sd-turbo 512 512 2

# The same with the full decoder.
NEXUS_SD_DECODE=full target/release/examples/media_plan_probe ~/models/sd-turbo 512 512 2

# Common: measure the whole grid, then fit and test the law.
python3 scripts/real/media_plan_cells.py run --probe target/release/examples/media_plan_probe \
    --sd-dir ~/models/sd-turbo --out /tmp/cells.jsonl
python3 scripts/real/media_plan_cells.py fit --cells /tmp/cells.jsonl

# One cell again (it replaces nothing: remove the old line of that cell from the file before fitting).
python3 scripts/real/media_plan_cells.py run --probe target/release/examples/media_plan_probe \
    --sd-dir ~/models/sd-turbo --out /tmp/cells-again.jsonl --cell 512,512,2,banded,fit

# Advanced: print the Rust constant and archive the run.
python3 scripts/real/media_plan_cells.py fit --cells /tmp/cells.jsonl --source "run 2026-12-22_..." --rust
python3 scripts/history_test.py add --area runtime-media-plan --kind bench --machine cloud --log /tmp/cells.jsonl ...
```

## Security

| Threat | Control | Reference |
|---|---|---|
| A crafted value reaches a shell | The probe is started with an argument list; the decoder is one of three fixed strings in the environment; sizes and steps are integers checked against the engine's limits. | CWE-78, CWE-20, NIST SP 800-53 SI-10 |
| A measurement run takes the machine down | One cell per process, a time limit per cell, a bounded grid; the largest cell's need is stated above. A cell the system kills is recorded, and the run goes on. | CWE-400 |
| A cells file from elsewhere is trusted | Size cap, JSON only, every field checked before use. | CWE-20, CWE-502 |
| Private data ends up in the archive | Output holds numbers only: no prompt, no path, no user or host name. | CWE-200, CWE-532 |
| GPU work disturbs the display | None is done: CPU only. | owner rule 2026-12-01 |

Dependencies: Python 3.9 or newer, standard library only. The probe uses the crate itself. No new third-party package.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `error: not-an-sd-turbo-folder` | `--sd-dir` is not an SD-Turbo folder in diffusers layout. Fetch it with `fetch_models.py`. |
| A `tiny` cell shows `FAILED (2)` | The tiny decoder is not installed. `fetch_models.py fetch taesd` into the folder that holds `sd-turbo`. |
| A cell shows `FAILED (-9)` or `FAILED (137)` | The operating system killed the probe (out of memory). That is a result: the cell is listed under `failed_cells`. |
| `the cells carry no memory readings` | The cells were measured on a system other than Linux. The times can still be read by hand; the memory law needs Linux cells. |
| `not enough different sizes to fit` | A decoder has cells of fewer than two sizes. Run the `default` grid. |

## Tests

`tests/test_media_plan_cells.py` (13 tests, no model needed): a made-up law is recovered exactly and checked on held-out cells; a fitted curve never falls with size and is never negative; a custom cell is parsed strictly; the margin covers the worst under-prediction; failed cells are reported, not fitted; bad cells and oversized files are refused; a killed probe becomes a failed cell; the decoder reaches the probe only as a fixed environment value.

```bash
python3 -m unittest discover -s tests -p "test_media_plan_cells.py"
```
