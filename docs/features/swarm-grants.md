# Swarm grants (P2P-AI ADR-038 E10 / E9d)

Status: **built 2026-12-07, NEXUS side** (`crates/nexus-swarm/src/grant.rs`, `crates/nexus-runtime/src/swarm_grants.rs`).
P2P-AI side (node relay, gateway signing) follows in P2P-AI; its spec is `docs/features/nexus-swarm-grants.md` in the
P2P-AI repository (accepted 2026-12-07: "gateway grants, NEXUS swarm carries").

## 1. Overview

A P2P-AI gateway can place one request on several computers that run NEXUS: one keeps the embedding, sampler and
output head (the **head**), the others run layer ranges (**stages**) over NEXUS's own swarm (`SWM-11`). It can also
group computers that train the same base model so they exchange `.nxu` updates (E9d). NEXUS normally trusts only the
peers the user listed (`trusted_peers`) or everyone (`all`). A **swarm grant** is a third, narrow option: a signed,
short-lived list of members for **one** swarm or **one** training topic, issued by a key the user pinned (their P2P-AI
gateway). The gateway never carries activations or `.nxu` bytes; NEXUS does, between grant members only.

## 2. How it works

```mermaid
sequenceDiagram
  participant GW as P2P-AI gateway
  participant N as P2P-AI node (local)
  participant R as nexus-runtime (p2p-ai profile)
  participant S as NEXUS swarm (stage / topic servers)
  N->>R: GET /nexus/p2p/swarm (key, models, switches)
  GW->>N: signed node command with the grant
  N->>R: POST /nexus/p2p/swarm/grant {grant, sig}
  R->>R: verify (pinned issuer, Ed25519, canonical, window, member, model held) and store
  Note over S: every stage / topic request checks the store
  N->>R: POST /nexus/p2p/swarm/generate (head only)
  R->>S: stages opened only on the grant's stage members
```

* **Grant text**: canonical JSON (keys sorted, no spaces); every string is allow-listed so nothing needs escaping.
  Fields `v`, `kind` (`inference` | `training`), `grant_id` (32 hex), `gateway_id`, `issuer_key`, `model_sha256`
  (the swarm model's base digest, manifest `base_sha256`), `swarm_id` (inference only), `members` (2-16 of `key`,
  `role` head | stage | peer, `layers` `[start, end)`), `trust`, `not_before`, `expires`, `nonce`, `single_use`.
* **Signature, version 1**: Ed25519 over `P2P-AI-NEXUS-GRANT-V1\n` + the exact grant text.
* **Signature, version 2 (hybrid)**: the envelope also has `pq_alg` (`ml-dsa-65`), `pq_issuer_key` and `pq_sig`. Both
  signatures cover one message that holds the grant and both public keys (rules in
  [hybrid-signatures.md](hybrid-signatures.md)). Some, but not all, of the three fields is refused as malformed.
  * With `grants.require_pq` on, `NEXUS_REQUIRE_PQ=1` or at least one key id in `grants.pq_issuers`, only a version 2
    grant whose ML-DSA-65 key id is in `grants.pq_issuers` passes. **While that list is empty, every grant is
    refused**, because the envelope brings its own ML-DSA-65 key and an unpinned key proves nothing.
  * With none of the three, version 1 and version 2 grants both pass, and a version 2 grant is worth as much as its
    Ed25519 signature.
* **Rules**: inference has exactly one head, the rest are stages, the layer ranges are contiguous from 0 without
  overlap, the window is at most 1 h and the grant is single use; training members are all `peer` without layers,
  window at most 24 h.
* **Store** (`GrantStore`, one per process): replay list until expiry, at most 64 live grants.
  * `stage_rule(swarm, peer)`: a live grant on that swarm allows only its **head** (the peer that opens stages) and
    refuses everyone else there, even with scope `all`.
  * `topic_rule(topic, peer)`: a live training grant allows its members on that `.nxu` topic and refuses others.
  * `head_peers`: on the head, the swarm dials only the grant's stage members, preferring the one with the exact
    layer range.
  * A single-use grant ends when the head closes its stage; `revoke` ends any grant early.
* **Head-only runs** (P2P-AI ADR-039 M6 option B, off by default): with `grants.own_peering` on (and grants accepted
  with an issuer pinned), `POST /nexus/p2p/swarm/generate` also runs without a grant. This node is the head and the
  stages are found by NEXUS's own peering, exactly as on the management route `POST /v1/nexus/swarm/generate`; the
  stage peers' own scopes decide whether they serve. Each such run is the security event `swarm-own-peering-run`.
  `GET /nexus/p2p/swarm` reports `own_peering` so the gateway knows it may ask.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A forged Ed25519 signature (for example by a future quantum computer) | `grants.require_pq` with a pinned ML-DSA-65 key id in `grants.pq_issuers`: both signatures must be good and the ML-DSA-65 key must be the pinned one; no pin means no grant (fail closed) | CWE-295, CWE-347, CWE-636, NIST FIPS 204 |
| Someone else's gateway (or a forged grant) decides who computes with me | Grants accepted only with `grants.accept` on and from at most 4 issuer keys the user pinned; Ed25519 verify before any field is used | CWE-347, NIST AC-3, IA-9 |
| Replay of an old grant | `grant_id` replay list until expiry; revoked ids stay listed; window ≤ 1 h / 24 h; 60 s skew | CWE-294, CWE-613 |
| Signature reuse across networks | Domain `P2P-AI-NEXUS-GRANT-V1` differs from NEXUS's `NEXUS-SWARM-V1`; the swarm key never signs grants | `SWM-D2`, CWE-347 |
| Parser confusion between issuer and verifier | One canonical form required; strict field allow-list (`deny_unknown_fields`, lowercase hex, `[A-Za-z0-9._:-]` ids) | CWE-20, CWE-347 |
| Grant widening trust | Trust only for one swarm id or topic and one window; switches, consent and kill switch still apply (a grant cannot turn inference or `share.nxu` on) | CWE-269, `SWM-SR-7` |
| Prompt residuals reaching outsiders | While a grant covers a swarm, non-members are refused even with scope `all`; the head dials only stage members; first serve of a peer outside `trusted_peers` is a security event | `SWM-D7`, NIST AC-4, AU-2 |
| Grant about a model this node does not hold | Inference: the swarm id and base digest must be a joined model; training: a joined model with that base | CWE-863 |
| Resource exhaustion | 24 KiB envelope, 8 KiB grant, ≤ 16 members, ≤ 64 live grants, ≤ 4096 remembered ids | CWE-400, CWE-770 |
| A gateway sends prompts to peers it did not name (head-only runs) | Off by default; needs `grants.own_peering` **and** grants accepted with a pinned issuer, so the switch alone opens nothing; the p2p profile token gate still applies; each run is a security event; stage peers serve only within their own scopes | NIST AC-3, AC-4, AU-2, CWE-636 |
| Information leaks | Status lists grant id, kind, member count and expiry only; errors are fixed codes | CWE-200, CWE-209 |

The routes exist only in the p2p-ai profile (loopback, bearer token, body and concurrency caps of the profile gate).

## 4. How to use it

```sh
# On the NEXUS computer (once): swarm on with consent, inference sharing on, pin your gateway's key.
nexus-runtime swarm enable --accept
nexus-runtime swarm set inference on
nexus-runtime swarm grants add <64-hex gateway node-command public key>
nexus-runtime swarm grants on
# Optional, only when your gateway signs version 2 grants: pin its ML-DSA-65 key id first, then require it.
nexus-runtime swarm grants add-pq <16-hex ML-DSA-65 key id>
nexus-runtime swarm grants pq-on
# Run the runtime for the local P2P-AI node.
nexus-runtime serve --models-dir models --port 11436 --profile p2p-ai --p2p-token-file tok
```

The P2P-AI node then reads `GET /nexus/p2p/swarm` and relays grants (P2P-AI build step 2). Route details:
[`commands/swarm.md`](../commands/swarm.md#grants). Keys: [`configuration/swarm-json.md`](../configuration/swarm-json.md).

## 5. Dependencies

No new crates. `ring` (Ed25519 verify, workspace pin), `serde` / `serde_json`, `hex`, all already in `Cargo.lock`.
`cargo audit` was not run for this change (no dependency changed).

## 6. Limitations and known risks

* The issuer is trusted to pick honest members: a pinned gateway can name any authenticated NEXUS key as head, which
  then sees nothing it sends but gets stage compute from this node. Pin only your own gateway.
* `head_peers` prefers the stage member with the exact range; the head computes its plan with the same equal split
  the gateway uses (`stage_plan`), so ranges match when both use the same layer count.
* With `grants.own_peering` on, the prompt's activations reach stage peers found by NEXUS's own peering, not only
  members a gateway named; turn it on only if you accept that for the prompts your gateway sends.
* Grants live in memory: a runtime restart drops them (the gateway issues new ones).
* No gateway that signs version 2 grants has been tested with NEXUS yet. The version 2 checks are covered by unit tests
  that sign with keys made in the test. Turning `pq-on` before your gateway signs version 2 refuses all its grants.
* Members must still find each other through LAN discovery or a rendezvous.

## 7. Troubleshooting

| Answer | Cause |
|---|---|
| 403 `grants-not-accepted` | `grants.accept` off or no issuer pinned |
| 403 `grant-issuer-not-pinned` | the gateway's key is not in `grants.issuers` |
| 422 `grant-pq-required` | post-quantum signatures are required (`grants.require_pq`, a pinned ML-DSA-65 key or `NEXUS_REQUIRE_PQ`) and the grant has only an Ed25519 signature |
| 422 `grant-pq-issuer-not-pinned` | the grant's ML-DSA-65 key id is not in `grants.pq_issuers`, or that list is empty while post-quantum signatures are required; `nexus-runtime swarm grants add-pq KEY_ID` pins it |
| 404 `grant-model-not-here` | the swarm id / base digest is not a model this runtime joined (check `GET /nexus/p2p/swarm`) |
| 409 `grant-replayed` | the same grant id was sent before |
| 422 `grant-not-valid-now` | clocks more than 60 s apart, or the grant expired |
| 502 on `/nexus/p2p/swarm/generate` | no live grant names this node as head for that model, and `own_peering` is off (or grants are off / no issuer pinned) |

## 8. Test evidence

Unit tests: `cargo test -p nexus-swarm` (grant, stage and topic tests) and `cargo test -p nexus-runtime --lib swarm`;
two-node lab `cargo test -p nexus-runtime --test swarm_stage_lab grant_fixes_the_stage_peer_and_refuses_outsiders`.
Runs: [`2026-12-07_105137Z_swarm-grants_1c6b40b`](../../HistoryTest/runs/2026-12-07_105137Z_swarm-grants_1c6b40b/RUN.md),
[`2026-12-07_105216Z_runtime-swarm-grants_1c6b40b`](../../HistoryTest/runs/2026-12-07_105216Z_runtime-swarm-grants_1c6b40b/RUN.md),
[`2026-12-07_105241Z_runtime-swarm-grants-lab_1c6b40b`](../../HistoryTest/runs/2026-12-07_105241Z_runtime-swarm-grants-lab_1c6b40b/RUN.md).
