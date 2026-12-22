# `nbs_bench_swarm_routes.sh`: benchmark record routes in the real runtime (NBS-34)

`scripts/real/nbs_bench_swarm_routes.sh` starts one built `nexus-runtime serve` with the swarm, `share_community` and
`share_bench` on, and checks the routes of [benchmark-record-swarm](../features/benchmark-record-swarm.md):

1. all four routes refuse a caller without the management token;
2. a job signed with `nexus-bench queue sign-job` is kept once, listed, and returned byte for byte;
3. an altered record, other bytes, a bad `limit` and an unknown id are refused;
4. with the switch off nothing is served or accepted; with it on again the record is still there.

It does not show records moving between computers: the real runtime refuses peers at loopback addresses, so two
runtimes on one machine can't meet. That part is tested with real swarm managers in
`crates/nexus-runtime/tests/bench_swarm_lab.rs`.

| Variable | Required | Meaning |
|---|---|---|
| `NEXUS_RUNTIME_BIN` | yes | built `nexus-runtime` |
| `NEXUS_BENCH_BIN` | yes | built `nexus-bench` |

Privileges: an ordinary user. Network: loopback HTTP only; no STUN or rendezvous server is set and LAN listening is off.
It uses its own `HOME` and `NEXUS_SWARM_SETTINGS` in a temporary owner-only folder, so your real swarm settings are not
read or changed; the folder is removed on exit. The token is random and never printed. Exit code 0: pass; anything
else: the last line names the failed check. It takes about a second.

```bash
cargo build -p nexus-runtime -p nexus-bench
NEXUS_RUNTIME_BIN=target/debug/nexus-runtime NEXUS_BENCH_BIN=target/debug/nexus-bench \
  bash scripts/real/nbs_bench_swarm_routes.sh
```
