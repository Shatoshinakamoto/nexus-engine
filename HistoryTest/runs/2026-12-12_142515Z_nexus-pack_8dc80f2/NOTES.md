# Notes for 2026-12-12_142515Z_nexus-pack_8dc80f2

## 2026-12-12 14:28 UTC

Binary provenance: the nexus release binary used here was built from the same non-test source as commit 8dc80f2 just before that commit; the only later change was inside #[cfg(test)] (fake secrets split with concat! so gitleaks stays quiet). Run 2026-12-12_142801Z_nexus-pack_8dc80f2 rebuilt the binary from 8dc80f2 and its fixture pack SHA-256 is identical to this run's (0c89847962e8...), so the behaviour is the same. Whole-tree note: nexus packs 3,776 files because the 64 MiB total cap leaves out the lowest-value files first (most of HistoryTest/); Repomix has no total cap and packed 16,847 files (156 MB). The chars/4 token estimate is 15.6% low on this tree (many hashes and numbers in HistoryTest/), 6.1% low on crates/nexus-runtime.
