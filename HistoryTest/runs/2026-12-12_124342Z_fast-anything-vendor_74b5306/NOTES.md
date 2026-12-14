# Notes for 2026-12-12_124342Z_fast-anything-vendor_74b5306

## 2026-12-12 12:45 UTC

Analysis: verify 162/162 matched; OSV 0 advisories on the patched lock (was 1 crate/3 advisories at upstream's serde_json 1.0.154); e2e plumbing pass (33/33 replayed calls, refusals as designed). Exit 1 comes only from the 2 upstream Java tests that need Java 22+ (container OpenJDK 21), same as run 2026-12-12_123205Z. Read as partial; nothing NEXUS-side failed.
