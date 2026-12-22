# `nbs_runtime_pick_routes.sh`: the runtime's model pick by minimum score (NBS-47)

`scripts/real/nbs_runtime_pick_routes.sh` starts a built `nexus-runtime serve` and checks
`GET /v1/nexus/bench/pick` (see [network-benchmark-scoring](../features/network-benchmark-scoring.md), "Smallest
installed model that is good enough"):

1. without both `NEXUS_BENCH_PICK_KEY` and `NEXUS_BENCH_PICK_RESULTS` the route answers 409 (`not_configured`,
   `half_configured`); without the management token 401 or 403;
2. with three weight files and results signed by this computer's key, the smallest file that meets `min` is named; a
   better result signed by another key changes nothing; `confident` and `hardware` are respected; content ids are
   remembered between calls (`"hashed":0`);
3. `nan`, out-of-range limits, an unknown query field and an unknown benchmark are refused;
4. a newer, worse result written while the runtime runs decides the next call, without a restart.

With `NBS_REAL_DIR` it also starts the runtime on a real models folder: the real model must be picked at its real
signed GSM8K score, refused one point above, and then answer a chat request under the picked name. When
`claude-ui/node_modules` is installed, the desktop card's own code is used too: its form check and path table build
the request and its answer check reads the reply; the script prints the line the card would show. Without the
packages that step is skipped and the script says so.

| Variable | Required | Meaning |
|---|---|---|
| `NEXUS_RUNTIME_BIN` | yes | built `nexus-runtime` |
| `NEXUS_BENCH_BIN` | yes | built `nexus-bench` (signs the test results) |
| `NEXUS_SHARE_BIN` | yes | built `nexus-share` (gives the content ids the results name) |
| `NBS_REAL_DIR` | no | folder with `rec/gsm8k.json` (a real signed result) and `models/` (the real weight file); also turns on the desktop card step |

Privileges: an ordinary user. Network: loopback HTTP only. No GPU. It uses its own `HOME` in a temporary owner-only
folder that is removed on exit; the token is random and never printed; only the runtimes it started are stopped. Exit
code 0 and a last line `PASS: nbs_runtime_pick_routes`: pass; anything else: the last line names the failed check.
Without the real part it takes a few seconds; with a 0.5 GB real model about three minutes on four CPU cores (debug
build, model load and a short answer).

Third-party commands used: `curl -sS --noproxy '*' -m SECONDS` (quiet, never through a proxy for loopback, time
limit; [manual](https://curl.se/docs/manpage.html)), `openssl rand -hex 24` (the token;
[manual](https://docs.openssl.org/master/man1/openssl-rand/)). TLS checking is not switched off anywhere.

```bash
cargo build -p nexus-runtime -p nexus-bench -p nexus-share
NEXUS_RUNTIME_BIN=target/debug/nexus-runtime NEXUS_BENCH_BIN=target/debug/nexus-bench \
  NEXUS_SHARE_BIN=target/debug/nexus-share bash scripts/real/nbs_runtime_pick_routes.sh
NBS_REAL_DIR=/path/to/real-run NEXUS_RUNTIME_BIN=... NEXUS_BENCH_BIN=... NEXUS_SHARE_BIN=... \
  bash scripts/real/nbs_runtime_pick_routes.sh
```

Test evidence: [`2026-12-22_105147Z_bench_13c75d5`](../../HistoryTest/runs/2026-12-22_105147Z_bench_13c75d5/RUN.md)
(pass, including the real Qwen2.5-0.5B Q4_K_M model answering a chat request).
