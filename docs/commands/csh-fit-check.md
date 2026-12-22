# `csh_fit_check.sh`: adapter fit grades and search filters on a real runtime (CSH-44, CSH-45, CSH-59)

`scripts/real/csh_fit_check.sh` starts a real `nexus-runtime` and checks the routes behind the desktop's "Check
against my models" button and "More filters" (see
[features/community-sharing-hub.md](../features/community-sharing-hub.md), sections 2 and 4c). Security references:
CWE-20, CWE-22, CWE-59, CWE-306, CWE-345, CWE-352, CWE-667, CWE-732.

## Synopsis

```
[CSH_FIT_HUGE_MB=256] bash scripts/real/csh_fit_check.sh NEXUS_RUNTIME_BIN NEXUS_SHARE_BIN [REAL_GGUF [HIDDEN_SIZE]]
```

Privileges: an ordinary user (never root). No GPU. No network beyond loopback port 18437. Everything is written to a
private temporary folder that is removed on exit; `HOME` points into that folder for the run, so your own settings
and listings are not touched. The management token is random, made for the run and never printed.

## Arguments and variables

| Name | Type | Default | Allowed | What it does | Security note |
|---|---|---|---|---|---|
| `NEXUS_RUNTIME_BIN` | path | required | a built `nexus-runtime` (debug is fine) | the runtime under test | it is started with `serve` on loopback only |
| `NEXUS_SHARE_BIN` | path | required | a built `nexus-share` | packs and signs the fixture packages with a throwaway key | none |
| `REAL_GGUF` | path | none | a GGUF model, or only its first megabytes (the header) | adds step 5: two adapters are graded against the real model's layer list | the file is copied into the temporary folder and only read |
| `HIDDEN_SIZE` | number | `896` | digits only | the real model's attention width (896 is Qwen2.5-0.5B) | checked to be digits before use (CWE-20) |
| `CSH_FIT_HUGE_MB` | number (environment) | `256` | digits only | size in MiB of the sparse file used in step 3b | checked to be digits before use (CWE-20) |

The script takes no flags. It needs `bash`, `curl`, `python3` (standard library only) and the usual core utilities
(`mktemp`, `truncate`, `stat`, `find`, `grep`, `seq`).

## What it checks

1. **Fixtures**: two tiny GGUF model headers (64x64 and 128x128 attention layers), one `.nexus` file whose layers
   the reader cannot see, an `.nxu`-shaped adapter that names the first model's SHA-256, a PEFT adapter that names no
   base file, and a prompt package. The weights are made up: this gate checks the routes, not model quality.
2. **Listing**: the three packages are packed, signed and listed through `POST /v1/nexus/swarm/share/list`.
3. **Fit grades**: `GET share/fit` answers best grade first with the reason; looking at grades hashes nothing;
   `POST share/fit` reads one model once and turns "Compatible variant" into "Made for this model"; the hash is
   remembered in an owner-only file; another file's hash does not make it the base; an adapter that names no base
   file never asks for hashing. Refused: a package that is not an adapter, a bad or unlisted CID, `../` as a model
   name, a model that is not installed, unknown body fields, a missing token, another origin.
4. **A client that leaves (step 3b)**: a request is cut off after 0.3 s while a large sparse model file is being
   read. The next request must be told `busy`, hashing must work again once the job ends, and the hash of the big
   file must have been kept. Before the fix of 2026-12-22 the lock stayed taken until the runtime restarted.
5. **Search filters**: `fits=mine`, `licence`, `kind`, `sort=smallest`, `max_bytes`, `min_score`, `publisher`; eight
   malformed values are refused; with no models installed `fits=mine` answers nothing.
6. **Files that are not a whole model (step 4b, CSH-59)**: a model without the adapter's block says which blocks it
   has; a part of a split model whose first file is missing is graded "Unknown" as a part; a picture encoder is named
   as an encoder; a model split into two files is one row with the size of both, and a layer that only its second file
   holds counts; no exact match is offered for it, asking anyway hashes nothing, and nothing is remembered; no reason
   says "fewer layers"; a link in place of a part does not complete the model; `nexus-share profile` reports the same
   roles.
7. **Real model (optional)**: with `REAL_GGUF`, an adapter of the model's own layer size is "Compatible variant" and
   a 64x64 adapter is refused with the real size in the reason.

## Exit codes and output

- `0` and a last line `PASS`: every check passed (60 checks, 64 with `REAL_GGUF`). Each check prints `ok <name>`.
- `1`: the first failed check prints `FAIL <name>: <answer>` and the script stops.
- `FAIL the big file was read in under 0.3 s; ...` is not a product fault: the sparse file was too small for this
  machine, so step 3b was not exercised. Set `CSH_FIT_HUGE_MB` higher.

## Examples

```bash
# Basic: debug builds.
cargo build -p nexus-runtime --bin nexus-runtime -p nexus-share --bin nexus-share
bash scripts/real/csh_fit_check.sh target/debug/nexus-runtime target/debug/nexus-share

# Common: also against a real model header (only the first megabytes of the file are needed).
bash scripts/real/csh_fit_check.sh target/debug/nexus-runtime target/debug/nexus-share /path/to/qwen2.5-0.5b-q4.gguf 896

# Advanced: optimised builds read about 1 GiB a second, so use a bigger sparse file for step 3b.
CSH_FIT_HUGE_MB=8192 bash scripts/real/csh_fit_check.sh target/release/nexus-runtime target/release/nexus-share
```

## Troubleshooting

- Port 18437 is in use: stop the other program, or wait for an earlier run of this script to end.
- `FAIL listed ...` as the first line: the runtime did not start. Run the binary by hand
  (`nexus-runtime serve --models-dir <empty folder> --port 18437`) to see why, then run the script again.
- Step 3b takes long: a debug build reads about 35 MiB a second, so 256 MiB takes about 7 seconds. Do not raise
  `CSH_FIT_HUGE_MB` for debug builds.

Test evidence: see the CSH-44/45 entry in section 8 of the feature page.
