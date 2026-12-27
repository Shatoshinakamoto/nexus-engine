# Benchmark records between peers (NBS-34)

Status: built 2026-12-22, off by default (`share_bench` in `swarm.json`, needs `share_community`).
Plan: [NETWORK-BENCHMARK-SCORING-PLAN](../roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md) section 8.7.
Code: `crates/nexus-bench/src/swarm.rs` (store, protocol, sync step), `crates/nexus-runtime/src/bench_swarm.rs`
(peer rounds and local routes), request types 50 and 51 in `crates/nexus-swarm/src/community.rs`.

## 1. Overview

Benchmark jobs, order witnesses, claims, results, part records and score cards are small signed records. Until now they only moved
through a gateway. With this feature NEXUS computers pass them on to each other, so benchmarking keeps working when no
gateway is up (owner rule 2026-12-22: no part may depend on one server). Every computer that collects records also
serves them, and every computer applies the same public rules
([queue order, claim winner](network-benchmark-scoring.md#decentralized-queue-records-and-rules-nbs-32-nbs-33),
[minimum score](network-benchmark-scoring.md#scores-per-hardware-and-the-peer-filter-nbs-4344)) to what it holds.

## 2. How it works

```mermaid
flowchart LR
  U[local program: POST /v1/nexus/swarm/bench/records] --> A[(node A: bench-records)]
  A -- "50 LIST / 51 GET over a community session" --> B[(node B)]
  B -- same --> C[(node C)]
  C --> R[local program: GET .../bench/records]
```

1. A record enters at any node: from a local program through the route, or from a peer.
2. Once a minute a node opens sessions to community peers (the same discovery, encryption and switches as community
   packages) and asks each one: "which record ids arrived at your side since my last visit?" (type 50), then fetches
   the ones it lacks (type 51, at most 32 per request).
3. Each record is checked before it is kept: the bytes must hash to the id asked for, and format, fields and signature
   must verify. Then it is stored as one file named by its id and offered to the next peer.
4. Records leave by age: jobs and witnesses 30 days after their time, claims one hour after they lapse, results and part
   records after 90 days, score cards when they expire. A node that doesn't know a kind yet (part records came with
   NBS-36) skips it and blames nobody.

**Wire format** (integers big-endian): request = version `1`, type, body. Type 50 body: epoch (8 bytes), last arrival
number (8). Answer: status, epoch, next arrival number, more (0/1), count (2 bytes), ids (36 bytes each, at most 1,000).
Type 51 body: count (1 to 32), ids. Answer: status, then per id a length (4 bytes, 0 = not held) and the record; an
answer stops early at 512 KiB and the rest is asked again. Status: 0 ok, 1 bad request, 3 denied, 4 busy. The epoch
changes when a node restarts, which tells the asker to read the list from the start.

## 3. How it is secure

| Threat | Control |
|---|---|
| Forged or altered record | Hash against the id, then the format's own signature check, before anything is stored and again when the folder is opened (CWE-345, CWE-347, NIST SI-7). The sender gets a strike; three strikes and the swarm refuses it |
| Flood of records | Caps: 50,000 records and 512 MiB in all, 5,000 and 64 MiB per signer, and signers you don't list in `bench_known_keys` together get at most half (CWE-770). One round reads at most 5,000 ids per peer; requests have a 30 s limit (CWE-400) |
| Records that never go away | Every kind has an end of life; records dated more than 5 minutes ahead are refused (CWE-613) |
| A peer steering file names | Files are named by the id computed here; links are not followed; writes go through a temporary file (CWE-22, CWE-59, CWE-367) |
| Sharing without consent | Off unless the swarm, `share_community` and `share_bench` are all on; consent, kill switch and upload cap are checked on every request (NIST AC-3). With the switch off a node answers like a node that doesn't know the feature |
| Reading what this node holds | The local routes need the management token (CWE-306) |

Not covered: a stored record proves who signed it, not that its content is true. Use `confirm`, admitted keys and the
verification re-runs for that.

## 4. How to use it

```bash
nexus-runtime swarm set share_community on
nexus-runtime swarm set share_bench on
```

Optional, in `swarm.json`: `"bench_known_keys": ["<64 hex>", ...]` for signers you know (see
[swarm-json](../configuration/swarm-json.md)). The desktop has the switch "Share benchmark results" on the Swarm page.

| Route (management token) | Meaning |
|---|---|
| `GET /v1/nexus/swarm/bench/status` | `running`, `records`, `bytes`, numbers of the last round |
| `GET /v1/nexus/swarm/bench/records?epoch=&after=&kind=&limit=` | Ids in arrival order: `cid`, `kind` (`job`, `witness`, `claim`, `result`, `part`, `host`), `signer`, `keep_until`, `bytes`. Send back `epoch` and `next` to get only newer ones. `limit` 1 to 1000, default 200 |
| `GET /v1/nexus/swarm/bench/record?cid=` | The record, byte for byte |
| `POST /v1/nexus/swarm/bench/records` | Body = one signed record (at most 512 KiB). 200 `{cid, kind, new}`; 422 with a code when it doesn't verify; 507 when a cap is reached; 409 when sharing is off |

```bash
nexus-bench queue sign-job job.json --key-dir keys --out job.signed.json
curl -sS -H "Authorization: Bearer $NEXUS_API_KEY" --data-binary @job.signed.json \
  http://127.0.0.1:11436/v1/nexus/swarm/bench/records
```

## 5. Dependencies

None added. `nexus-runtime` now uses the workspace crate `nexus-bench`. No CVE lookup was needed.

## 6. Limitations and known risks

* Records are public to every peer that shares them: model ids, signer keys, scores and times. Don't turn this on if
  that is a problem.
* A full store refuses new records until old ones expire; it doesn't push older ones out. Many valid records from
  unknown signers can therefore fill their half for weeks. List the signers you rely on in `bench_known_keys`.
* Records move by pulling once a minute from up to a handful of peers, so a record needs about a minute per hop.
* Nothing can be withdrawn; a record lives until its end of life.
* In nexus-p2p-network the Go gateway and `p2pbench` use these records through the local routes (plan rows NBS-35 and
  NBS-36; pull request 841 there, not yet merged on 2026-12-26).
* The desktop switch has not been clicked through on a PC yet.

## 7. Troubleshooting

| Problem | Fix |
|---|---|
| `running: false` | Turn on the swarm, `share_community` and `share_bench`; the node restarts its swarm part within a minute |
| `last_round.peers` is 0 | No community peer was found: check `rendezvous` in `swarm.json`, or wait |
| `quiet` equals `peers` | The peers don't share benchmark records, or were busy |
| 422 `expired` / `from_the_future` | The record's time is outside its life; check the clock |
| 507 `strangers_full` | Add the signer to `bench_known_keys`, or wait for old records to expire |

## 8. Test evidence

* Records between real swarm managers, switch off, altered records (265 tests): [2026-12-22_093827Z_bench_290f34b](../../HistoryTest/runs/2026-12-22_093827Z_bench_290f34b/RUN.md)
* Routes in the built runtime ([nbs-bench-swarm-routes](../commands/nbs-bench-swarm-routes.md)): [2026-12-22_093826Z_bench_290f34b](../../HistoryTest/runs/2026-12-22_093826Z_bench_290f34b/RUN.md)

Open: two computers on different networks sharing records, and the desktop switch, on the owner's PC.
