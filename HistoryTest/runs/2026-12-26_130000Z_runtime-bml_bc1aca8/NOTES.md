# Notes for 2026-12-26_130000Z_runtime-bml_bc1aca8

## 2026-12-26 20:19 UTC

Correction to 'Failures': the 7.92 tokens/s stand in the fifth line of decreader.log, not the first. It is the first run with 13 GB, where everything fits into memory. The six later runs with 13 GB gave 5.5 to 6.6 tokens/s without a clear winner; section 4 uses the later alternating series (final-reader-inmem.log, final-rest-inmem.log) instead.
