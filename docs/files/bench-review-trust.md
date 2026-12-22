# Reviewer trust file (`nexus-bench-review-trust-v1`)

Added 2026-12-22 (plan row NBS-37). Code: `crates/nexus-bench/src/review_trust.rs`. Feature:
[network-benchmark-scoring](../features/network-benchmark-scoring.md). Command:
[nexus-bench](../commands/nexus-bench.md).

## What it is

Your own list of the reviewers you trust to judge imported benchmark scores, and how many of them must agree. Benchmarking
is decentralized (plan 8.7): no hub key decides for you. You write the file and keep it wherever you like; only
`nexus-bench ... --reviews-trust FILE` reads it. NEXUS ships no default file and no built-in reviewer key. A hub's key
is one possible entry like any other.

The signed review lists themselves keep their format
([import review list](bench-record-formats.md#import-review-list-nbs-23-written-by-the-nexus-p2p-private-master-read-by---reviews)).

## Format

One JSON object, a plain file of at most 64 KiB. Unknown, missing or repeated fields are refused.

```json
{
  "format": "nexus-bench-review-trust-v1",
  "reviewers": [
    {"key": "<64 lowercase hex, reviewer A's Ed25519 public key>", "name": "reviewer A"},
    {"key": "<64 lowercase hex, reviewer B's Ed25519 public key>", "name": "reviewer B"},
    {"key": "<64 lowercase hex, reviewer C's Ed25519 public key>"}
  ],
  "approve_quorum": 2,
  "reject_quorum": 1
}
```

| Key | Type | Allowed | Required | Meaning | Security effect |
|---|---|---|---|---|---|
| `format` | string | `nexus-bench-review-trust-v1` | yes | Format tag | Another format is refused |
| `reviewers` | list | 1 to 32 entries | yes | The trusted reviewers | Only lists signed by these keys can be used |
| `reviewers[].key` | string | 64 lowercase hex | yes | Ed25519 public key | Get it from the reviewer over a channel you trust, never from the same download as the list. A repeated key is refused: one key, one vote |
| `reviewers[].name` | string | 1 to 64 printable ASCII characters | no | Label in the `reviews` output | Never used to decide anything |
| `approve_quorum` | integer | 1 to the number of reviewers | yes, no default | Reviewers that must approve an import | Matters with `--reviewed-only`. 1 lets a single reviewer approve |
| `reject_quorum` | integer | 1 to the number of reviewers | yes, no default | Reviewers that must reject an import | 1 (strictest) gives every reviewer a veto; 2 or more stops a single reviewer from censoring a score |

A good start with three independent reviewers is 2 and 2: nobody decides alone. Use `reject_quorum` 1 when a wrong score
is worse than a missing one.

## The rule

Each trusted reviewer has one vote: their newest valid list, however many lists you pass. For each import record:

1. at least `reject_quorum` reviewers reject it: **rejected** (`rejected_in_review:<reason>`), whatever the approvals;
2. otherwise at least `approve_quorum` approve it **and** approvals outnumber rejections: **approved**;
3. otherwise **not reviewed**: refused with `--reviewed-only`, counted without it (as with the single-key flags).

Why this rule: checking rejection first and refusing ties means a disagreement never turns into an approval. Two separate
quorums let you choose how easily one reviewer can block a score, and how easily one can admit it.

| Case | Result |
|---|---|
| Several lists by one reviewer | The highest `issued_at` replaces the others completely, in any file order. A decision missing from the newer list is taken back |
| Two different lists by one reviewer with the same `issued_at` | Merged: rejected if either rejects, approved only if both approve |
| Several reject reasons | The one most reviewers gave; on a tie the alphabetically first |
| List signed by an unknown key, or changed after signing | The run stops (`reviews_not_trusted_or_changed:<position>`). A list does not name its signer, so the two look the same, and skipping it could hide a rejection. Remove that file or add the key |
| Quorum larger than the number of trusted keys, or larger than the number of reviewers whose lists you passed | The run stops (`trust_quorum_unreachable`, `reviews_quorum_unreachable`) |
| A trusted reviewer without a list, quorums still reachable | The run goes on with a warning on stderr |

## Changing it

You approve your own changes; nobody else's file affects yours. Before adding a key, check who holds it and that they are
independent of your other reviewers. To remove a reviewer, delete the entry, check the quorums and stop passing their lists.
Protect the file like other configuration: whoever can edit it decides which scores you count (NIST CM-5, CWE-732).

## Risks

- One person can hold several keys. The quorum counts keys, not people.
- A withheld or outdated list cannot be detected from the files alone. `nexus-bench reviews` prints each reviewer's
  `issued_at`, `null` when there is no list; compare it with what the reviewer publishes.
- There is no key expiry or revocation. Remove a stolen key from the file yourself.
