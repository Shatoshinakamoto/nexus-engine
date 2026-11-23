# Notes for 2026-11-23_205902Z_claude-electron_ec6d3e1

## 2026-11-23 20:59 UTC

Manifest comparison (2026-11-23T21:00Z): results/manifest.json of this build and of 2026-11-23_204801Z_claude-electron_1a29e77 list the same 26 files with the same SHA-256 each; only the 'generated' time differs (20:48:01.833Z there, 20:59:03.068Z here). The hardening commit changed only how scripts/build.mjs and the bundle script start (refusals, esbuild loaded through a file URL), not what they write, so the smoke test 2026-11-23_204801Z_claude-electron_1a29e77-2 (20 of 20) ran exactly these bytes.
