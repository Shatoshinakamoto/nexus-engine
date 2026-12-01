# `scripts/real/ogec_sd_decode_check.sh`

Development check for `OGEC-1b` (not shipped). It generates one SD-Turbo picture with candle's full VAE decode and
with NEXUS's banded decode and checks that the two PNG files are byte-identical.

## Synopsis

```bash
scripts/real/ogec_sd_decode_check.sh <sd-turbo-dir>
```

- **Privileges:** normal user; needs Rust, the SD-Turbo weights (fetched with
  `python3 scripts/real/fetch_models.py fetch sd-turbo --accept-licence --dest ~/models`) and about 4 GB of free
  memory. No network access.
- **Arguments:** `<sd-turbo-dir>` (required): folder with the SD-Turbo weights. No flags.
- **Environment set for the test:** `NEXUS_SD_DECODE` (`full`, then `banded`), `NEXUS_SD_DIR`, `NEXUS_SD_SIZE=512`,
  `NEXUS_SD_OUT` (a file inside a `mktemp -d` folder, removed on exit).
- **Output:** load / generate times per decoder, the two SHA-256 sums, then `IDENTICAL: ...`.
- **Exit codes:** 0 identical; 1 the files differ (`cmp`) or the test failed; 2 wrong usage.

## Security

`set -euo pipefail`, a `mktemp` folder removed by a trap (CWE-377), the folder argument only passed as an
environment value (CWE-78). Takes about 4-5 minutes on 4 vCPU.

## Examples

```bash
# Basic
scripts/real/ogec_sd_decode_check.sh ~/models/sd-turbo
# Archived with the recorder
python3 scripts/history_test.py run --area runtime-ogec -- scripts/real/ogec_sd_decode_check.sh ~/models/sd-turbo
```

Evidence: [`224126Z`](../../HistoryTest/runs/2026-12-01_224126Z_runtime-ogec_f6a7b3b/RUN.md). Feature page:
[`omnimodal-generative-cortex.md`](../features/omnimodal-generative-cortex.md).
