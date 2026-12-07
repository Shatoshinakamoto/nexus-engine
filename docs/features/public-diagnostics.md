# Public diagnostics summaries (DIAG-6)

## 1. Overview

NEXUS can share a small, heavily redacted summary of your local diagnostics log **publicly** on the NEXUS peer swarm,
so anyone (the NEXUS developers, contributors, you) can see how NEXUS runs on real hardware. It is off by default.
There is no central server: each computer that opts in offers its own summary, and anyone can collect summaries with
`nexus-runtime diag-collect`. Design and threat model: [DIAGNOSTICS-UPLOAD-DESIGN.md](../roadmap/DIAGNOSTICS-UPLOAD-DESIGN.md).

## 2. How it works

1. The local log (DIAG-1, [local-diagnostics.md](local-diagnostics.md)) keeps numbers about finished runs on this
   computer.
2. Every 60 s the runtime's publisher checks the switches. With `share_diag` on (swarm settings), the swarm running
   and the local log on, it builds a `nexus-public-diag/1` summary (see the field table in the design), checks it with
   the same validator collectors use, and offers it on the one public diagnostics topic (`share.diag`). It replaces the
   summary it offered before and refreshes at most every 6 hours.
3. A collector joins the swarm with a throw-away identity, asks peers that offer `share.diag`, validates each summary
   and saves the valid ones under hard caps.

Code: `crates/nexus-runtime/src/diagnostics_public.rs` (summary, validator, publisher, collector),
`crates/nexus-swarm/src/topic.rs` (`TopicKind::Diag`), `crates/nexus-swarm/src/manager.rs`
(`publish_diagnostics`, `withdraw_diagnostics`, `subscribe_diagnostics`), `crates/nexus-swarm/src/capability.rs`
(`share.diag`), `claude-ui/src/views/RuntimeDiagnostics.tsx` (notice, switch, preview).

## 3. How it is secure

- Off by default, its own switch and capability (NIST AC-3, CISA Secure by Design); needs the swarm consent.
- Allow-listed fields only; models as labels `m1`.., never names or name hashes; buckets, 2 significant figures, UTC
  day only, random report id, at least 5 runs per model (CWE-359, CWE-200, NIST PT-2).
- Plain notice before turning it on, the exact summary shown on Runtime › Diagnostics, off or delete withdraws within
  60 s (NIST PT-4).
- Collector treats every summary as hostile: 16 KiB cap, typed `deny_unknown_fields` parse, allow-lists and ranges,
  re-serialized from the typed value, files named by SHA-256 and created with `create_new` in one folder, caps on files,
  bytes, per-node files and time (CWE-20, CWE-22, CWE-73, CWE-116, CWE-400).
- 64 KiB swarm cap per summary and one summary per node (CWE-770). Switch changes are audited (NIST AU-2).

Writing code to these controls does not by itself make NEXUS compliant with any standard; that needs an assessment.

## 4. How to use it

Share (desktop): Runtime › Diagnostics → turn on **Keep a local log of run facts**, run a model at least 5 times
(not streamed), read the notice and the preview, then turn on **Share a public summary**. The swarm must be on (Swarm
page). The same switch is on the Swarm page as **Share a public diagnostics summary**.

Share (command line):

```sh
nexus-runtime swarm set share_diag on    # public! read the notice above first
nexus-runtime swarm set share_diag off   # stop sharing (within 60 s)
```

Collect (anyone):

```sh
nexus-runtime diag-collect --out ./diag-2026-12-07                       # 120 s, up to 1,000 files, 64 MiB
nexus-runtime diag-collect --out ./diag --seconds 600 --max-files 5000 --max-bytes 268435456 --max-per-node 2
```

See [diag-collect.md](../commands/diag-collect.md) for the output files.

## 5. Dependencies

None new: serde, serde_json, sha2, hex, getrandom and nexus-swarm, already in the workspace (cargo audit status in
[SECURITY-LOG.md](../SECURITY-LOG.md)).

## 6. Limitations and known risks

- Public is permanent for anyone who already read a summary.
- Readers see the node's swarm id and network address (as with any swarm traffic).
- Summaries can be faked; per-node caps limit, but do not stop, one person running many nodes.
- Collectors only reach nodes they can find (LAN and configured rendezvous servers).
- Models cannot be compared across nodes (labels only).

## 7. Troubleshooting

| What you see | Why | Fix |
|---|---|---|
| "Nothing is shared: the local log above is off." | the summary is built from the local log | turn the log on |
| "Nothing is shared yet: a model needs at least 5 recorded runs." | too little data | run a model 5+ times without streaming |
| "Nothing is shared: the peer swarm is off" | sharing travels on the swarm | turn the swarm on (Swarm page, one-time consent) |
| "Waiting for the swarm to restart with sharing on." | the swarm started before the switch was on | wait a few seconds; it restarts by itself |
| `diag-collect` says "the output folder must be new or empty" | it never mixes with other files | pick a new folder |
| `diag-collect` keeps 0 files | no reachable node shares | check LAN or rendezvous servers in swarm settings |

## 8. Test evidence

- `crates/nexus-runtime/src/diagnostics_public.rs` unit tests (redaction, validator, collector caps, dates).
- `crates/nexus-runtime/tests/diag_public_lab.rs` (real swarm transport: two sharing nodes, a hostile node, a
  collector; switch off refuses).
- `crates/nexus-swarm/src/topic.rs` `diag_topic_has_its_own_switch_cap_and_domain`.
- HistoryTest: `HistoryTest/runs/2026-12-07_110836Z_diagnostics_4b0d80a` (pass).
