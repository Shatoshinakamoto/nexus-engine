# Decentralized public diagnostics: design, threat model and user notice (DIAG-6)

Status: **built 2026-12-07** (rewritten the same day). The first version of this page designed a central upload
service. On 2026-12-07 the owner chose a different direction instead: diagnostics stay on each person's computer, and
anyone who opts in shares a small, heavily redacted summary **publicly** over the NEXUS peer swarm, where anyone can
read it. There is no NEXUS server that holds diagnostics. The central-upload design and its open questions are
withdrawn. Plan row `DIAG-6` in [STORAGE-AND-DIAGNOSTICS-PLAN.md](STORAGE-AND-DIAGNOSTICS-PLAN.md). How to use it is in
[public-diagnostics.md](../features/public-diagnostics.md).

## 1. Overview

The owner and other contributors want real-world speed and reliability numbers across many machines to guide future
builds (DRV-16 is an example: whether wrong reads come from the code or from one computer's memory). Rather than
collect them centrally, each opted-in node offers one public summary, and anyone can collect summaries with the built-in
`nexus-runtime diag-collect` command. That keeps no central store to secure or breach, and makes the data useful to the
whole open-source community, not only to the project.

## 2. How it works

```mermaid
sequenceDiagram
    participant L as Local log (DIAG-1, on this computer)
    participant P as Publisher (diagnostics_public.rs, every 60 s)
    participant S as NEXUS swarm (diagnostics topic, share.diag)
    participant C as Anyone: nexus-runtime diag-collect
    L->>P: typed records (numbers + model pseudonyms)
    P->>P: build redacted summary (labels m1.., buckets, 2 significant figures, random report id)
    P->>P: validate own summary with the collector's validator (fail closed)
    P->>S: hold ONE summary (replaces the last), at most 64 KiB
    C->>S: join with a throw-away identity, ask peers that offer share.diag
    S-->>C: summaries (SHA-256 checked)
    C->>C: validate, re-serialize, name file by SHA-256, enforce caps
```

- **Switch:** the swarm setting `share_diag` (off by default). It needs the swarm's one-time consent and the swarm on,
  and the local log switch `diagnostics_local_log` on (that is where the numbers come from). Turning `share_diag` off,
  or deleting the log, withdraws the summary within 60 s, without restarting the swarm.
- **Topic:** one fixed public topic for all nodes, `SHA-256("NEXUS-SWARM-V1\ndiag-topic\n" || 32 zero bytes)`,
  capability `share.diag`, at most 64 KiB per summary. A node holds only its latest summary.
- **Refresh:** a new summary (with a new random id) at most every 6 hours, and only when the numbers changed.
- **Collector:** `nexus-runtime diag-collect --out DIR` ([command page](../commands/diag-collect.md)).

### Fields that can be shared (allow-list)

Only these fields exist in `nexus-public-diag/1` (`PublicReport` in `crates/nexus-runtime/src/diagnostics_public.rs`).
Adding one is a reviewed change to the struct, the validator and this table.

| Field | Content | Why it is safe enough to be public |
|---|---|---|
| `schema` | `nexus-public-diag/1` | fixed |
| `report_id` | 32 hex, random per summary | not tied to the node or to earlier summaries |
| `day` | UTC day `YYYY-MM-DD` | no time of day |
| `nexus_version` | build version | short, safe characters only |
| `os`, `arch` | `linux` / `windows` / `macos` / `other`; `x86_64` / `aarch64` / `other` | families only |
| `cpu_threads`, `ram_gib` | ranges (`17-32`, `64-128`) | no exact hardware, no model names, no serials |
| `runs` | run-count range (`10-49`) | no exact usage counts |
| `models[]` | per model: label `m1`..`m16`, run-count range, tokens/s and first-token time p10/p50/p90, p50 of generated tokens, prompt tokens, active parameter share and KV cache MiB, share of finish reasons (0.05 steps) | no model name or name hash; numbers rounded to 2 significant figures; models with fewer than 5 runs are left out |
| `slice_load` | last slice run: workers, sweeps, wrong reads, one-off wrong reads, read GiB/s, drive class | no paths or file names |

## 3. How it is secure (threat model, STRIDE)

| Threat | Control | Standard |
|---|---|---|
| **Information disclosure:** a summary reveals who someone is or what they do | allow-list of fields, labels instead of model names (not even a hash: hashes of guessable names can be reversed), buckets and rounding, day only, fresh random id, minimum 5 runs per model | CWE-359, CWE-200, NIST PT-2 |
| **Disclosure by the transport:** a reader sees the node's swarm id and IP address | accepted and told to the person (same as all swarm traffic); the collector uses a throw-away identity | NIST PT-4 (notice) |
| **Spoofing / tampering:** fake or poisoned summaries skew results | each summary is content-addressed (SHA-256); the collector caps summaries per node (default 4) and the swarm's three-strikes rule applies to hash mismatches; results are statistics, never commands | CWE-345 |
| **Malicious content:** a summary with markup, paths or huge numbers | collector validates every summary: size cap, typed `deny_unknown_fields` parse, allow-lists on every string, ranges on every number; files are re-serialized from the typed value, named by our own SHA-256, written with `create_new` in one folder | CWE-20, CWE-22, CWE-73, CWE-116 |
| **Denial of service:** a node serves or a collector stores too much | 64 KiB swarm cap per summary, one summary per node, shared upload cap; collector hard caps on files, bytes, per-node files and time (cannot be switched off) | CWE-400, CWE-770 |
| **Elevation:** turning on diagnostics widens other sharing | `share.diag` is its own capability with its own switch; the collector fixes its swarm switches to `share_diag` only | NIST AC-3 |
| **Repudiation:** someone claims a summary was not shared | switch changes are audited as security events (`share-diag-on` / `-off`) | NIST AU-2 |

Self-check: the publisher runs the collector's validator on its own summary and shares nothing if it fails (fail
closed). Older NEXUS builds do not know the `share.diag` capability and refuse adverts that list it; that only matters
before the first release.

## 4. User notice (shown on Runtime › Diagnostics and the Swarm switch)

> **This summary is public and decentralized.** When on, this computer offers a small summary of the log on the NEXUS
> peer swarm. ANYONE running NEXUS can read it, including the NEXUS developers and you yourself: there is no NEXUS
> server that collects it, and it cannot be taken back from someone who already read it. It holds only rounded speed
> numbers per model (models are called m1, m2, never by name), a run-count range, your operating system family, CPU
> type and ranges of CPU threads and memory, and the last model-loading check. No prompts, answers, model or file
> names, user or computer names, or addresses. Peers that read it can see this computer's swarm id and network
> address, as with any swarm traffic.

## 5. Limitations and known risks

- Public means public: a summary read once can be kept forever by the reader. Turning sharing off only stops new reads.
- Few nodes: with very few sharing nodes, buckets still narrow things down (a rare OS + RAM range + day). Mitigation:
  coarse buckets, minimum runs; people decide with the notice in front of them.
- Fake summaries cannot be told from real ones; results are evidence, not proof. Per-node caps limit one node's weight,
  but one person can run many nodes (Sybil). Future work: proof-of-work or signed per-install keys that rotate.
- The collector only reaches nodes it can find (LAN, the rendezvous servers in its swarm settings); there is no global
  index by design.
- Model labels mean results cannot be compared per model across nodes. A later version could add coarse model facts
  (architecture, size class) after review.

## 6. Dependencies

No new dependencies. Uses `serde`/`serde_json` (typed parsing), `sha2`, `hex`, `getrandom` (report ids from the OS
CSPRNG) and the existing `nexus-swarm` transport (QUIC + TLS 1.3, compressed then encrypted). CVE status: unchanged
from the last workspace `cargo audit` recorded in [SECURITY-LOG.md](../SECURITY-LOG.md).

## 7. Troubleshooting

See [public-diagnostics.md](../features/public-diagnostics.md#7-troubleshooting).
