# Training records between your machines (DST-9)

Status: built 2026-12-26, off by default (`share_distil` in `swarm.json`, needs `share_community`).
Plan: [AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN](../roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md) section 5.
Code: `crates/nexus-distil/src/swarm.rs` (record check, exchange with the ledger folder),
`crates/nexus-runtime/src/distil_swarm.rs` (rounds with peers), request types 52 and 53 in
`crates/nexus-swarm/src/community.rs`. Store and protocol are those of the
[benchmark records](benchmark-record-swarm.md).
Security in short: CWE-345, CWE-347, CWE-770, CWE-200, CWE-636, NIST AC-3, AU-10, SI-7 ([details](#3-how-it-is-secure)).

## 1. Overview

Every lesson between models, every check of one and every LoRA job is a signed record in a ledger folder
([formats](../files/distil-record-formats.md)). Until now a record left its machine only when a person carried the file. With
this switch the machines pass the records on to each other. A lesson that one machine finished counts as done on the others
that believe it, so no machine repeats it. No gateway or other server is needed, and none keeps the history.

## 2. How it works

```mermaid
flowchart LR
  L1[(ledger of machine A)] <--> S1[(store of A)]
  S1 -- "52 LIST / 53 GET over a community session" --> S2[(store of B)]
  S2 <--> L2[(ledger of B)]
  S2 -- same --> S3[(store of C)]
  S3 <--> L3[(ledger of C)]
```

1. Whose records count is in the lessons' configuration: this machine's own key and the signers in `believe`
   ([distil-auto](../commands/distil-auto.md#configuration)). Records of anybody else are neither kept nor passed on.
2. Once a minute the runtime opens sessions to its community peers, the same way as for community packages, and asks each
   one which record ids arrived there since the last visit. It fetches the ones it lacks, at most 32 per request.
3. Each record is verified before it is kept, and once more when the ledger folder takes it.
4. New records of the own ledger go into the store, where peers find them. A minute in which nothing changed costs one look
   at the folder.
5. While a lesson runs it holds the ledger folder. Records of peers wait in the store and follow after the lesson.

Whole chains travel. So a machine that lost its disk but still has its key reads its own chain from a peer and goes on
signing where it stopped, and a signer who writes two different histories is found out by every machine that sees both.

The switch works without lessons: with `"level": "off"` a machine trains nothing and still keeps and passes on the records.

## 3. How it is secure

| Threat | Control |
|---|---|
| Forged or altered record | Hash against the id, then format and signature, before anything is stored; again in the ledger (CWE-345, CWE-347, NIST SI-7). The sender gets a strike; three strikes and the swarm refuses it |
| Rewritten history | Records form one chain per signer. Two records at one place stop that signer from counting (NIST AU-10) |
| Flood of records by strangers | Only the own key and `believe` are kept. Caps on top: 100,000 records and 512 MiB in all, and per signer the ledger's own cap and 128 MiB (CWE-770). Requests have a 30 s limit, a round reads at most 5,000 ids per peer (CWE-400) |
| Sharing without consent | Off unless the swarm, `share_community` and `share_distil` are all on and lessons are set up. Consent, kill switch and upload cap are checked on every request (NIST AC-3). With the switch off a node answers like one that does not know the feature |
| A broken configuration | Ends the sharing (CWE-636) |
| A record dated ahead | Refused beyond 5 minutes, because it would block its signer's next record (CWE-613) |

**What others can read.** Every community peer can ask for the records you share, also a peer you do not believe. A record
holds model ids and names, scores, times, your ledger key, and for LoRA jobs what was ordered. It holds no training text, no
path and no host name (CWE-200).

Signatures are Ed25519, with ML-DSA-65 beside it when the signer has such a key; sessions are QUIC with TLS 1.3. Formal
compliance with a named standard needs an assessment.

## 4. How to use it

1. Set up lessons on each machine ([configuration](../commands/distil-auto.md#configuration)). `level` may stay `off`.
2. Tell each machine whom it believes: copy the ledger key of the others into `believe`. `nexus-distil show` prints it
   beside every record.
3. Turn the switch on, on each machine:

```bash
nexus-runtime swarm set share_community on
nexus-runtime swarm set share_distil on
```

NEXUS Desktop has the switch **Share training records** on the Swarm page, and the card **Lessons between your models** shows
how many records are held and what the last round did. The same numbers are in `sharing` of
`GET /v1/nexus/training/lessons` ([routes](../commands/distil-auto.md#inside-the-server)); `sharing` is `null` while nothing
is shared.

| Field of `sharing` | Meaning |
|---|---|
| `records`, `signers` | Records held for peers; how many signers are believed, the own key included |
| `last.at` | When the last round ended |
| `last.round` | `peers` reached, `quiet` (do not share, or busy), `bad` (sent a wrong record), `added`, `skipped` (for example of strangers), `dropped` |
| `last.moved` | `offered` from the ledger to peers, `taken` from peers into the ledger, `refused` by the ledger |
| `last.waiting` | `ledger_in_use` while a lesson runs, or another code of the ledger |

## 5. Dependencies

None added. The runtime uses the workspace crates `nexus-distil`, `nexus-bench` and `nexus-swarm`. No CVE lookup was needed.

## 6. Limitations and known risks

* **This moves records, not work.** A LoRA job for a machine you do not know still goes over a gateway's training board
  ([lora-training-service](lora-training-service.md)), and training data and adapters are handed over separately.
* Benchmark results have their own switch (`share_bench`). `distil-auto` reads them from the folders in `results`.
* A record proves who signed it, not that it is true. Only believe signers you know; others can repeat a lesson's check.
* Nothing can be withdrawn. A record that left this machine stays with the peers that believe its signer.
* Removing a signer from `believe` stops the sharing of their records. What the ledger already took stays in the folder.
* A record needs about a minute per machine on its way, and only machines that find each other in the swarm exchange.
* Not tried yet between two machines on different networks, and the desktop switch has not been clicked on a PC.

## 7. Troubleshooting

| Problem | Do |
|---|---|
| `sharing` is `null` | Turn on the swarm, `share_community` and `share_distil`, and check that `distil-auto.json` is there and readable; the swarm part restarts within a minute |
| `last.round.peers` is 0 | No community peer was found: check `rendezvous` in `swarm.json`, or wait |
| `skipped` grows, `taken` stays 0 | The records are of signers that are not in `believe` |
| `waiting: ledger_in_use` | A lesson or another program uses the ledger folder; the records follow |
| `refused` is above 0 | The ledger does not take a record, for example because its signer reached the cap. `nexus-distil audit` says more |

## 8. Test evidence

| Run | What | Result |
|---|---|---|
| [`2026-12-26_210544Z_distil_51eb04a`](../../HistoryTest/runs/2026-12-26_210544Z_distil_51eb04a/RUN.md) | `nexus-runtime`, with two servers that exchange records over a community session (`distil_swarm_lab`) | 1,909 passed, 0 failed, 13 need a real model or a PC |
| [`2026-12-26_210844Z_distil_51eb04a`](../../HistoryTest/runs/2026-12-26_210844Z_distil_51eb04a/RUN.md) | `nexus-distil`, `nexus-swarm`, `nexus-bench`: the message, its limits, the ledger's checks | 427 passed, 0 failed |
| [`2026-12-26_211022Z_desktop_51eb04a`](../../HistoryTest/runs/2026-12-26_211022Z_desktop_51eb04a/RUN.md) | NEXUS Desktop with the switch **Share training records** | pass |
