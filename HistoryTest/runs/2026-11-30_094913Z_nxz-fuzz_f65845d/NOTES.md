# Notes for 2026-11-30_094913Z_nxz-fuzz_f65845d

## 2026-11-30 10:06 UTC

Real finding: the empty input failed the fuzz target's round-trip property (pack accepted 0 bytes, the reader refuses a zero length). Not a memory-safety bug. Fixed in the next commit (packer refuses empty input, zero length is wire_malformed); re-run recorded as a new run.
