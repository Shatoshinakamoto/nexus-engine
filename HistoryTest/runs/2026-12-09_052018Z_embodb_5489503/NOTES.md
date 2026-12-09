# Notes for 2026-12-09_052018Z_embodb_5489503

## 2026-12-09 05:24 UTC

What and why: EMB-13 runtime half. Adds opt-in /v1/nexus/embodb routes (config, status, tools, tool) to nexus-runtime over the faculty databases, behind the management token and off by default. This run is the nexus-embodb suite (46) plus runtime tests/embodb_http.rs (2): token required, nothing created while off, 409 while disabled, unknown config keys refused, write tools hidden (404) until allow_write, then an agent flow atlas -> skills -> tasks -> competence -> trails -> vox_check over HTTP, and folder/file modes 0700/0600. Result 48/48.
