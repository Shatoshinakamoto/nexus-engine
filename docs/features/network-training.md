# Network training: receiving, checking, merging and sharing updates over the swarm

Roadmap rows **NT-08**, **NT-09** (desktop cards) and **NT-10** (Sybil controls) of [`NETWORK-TRAINING-ROADMAP.md`](../roadmap/NETWORK-TRAINING-ROADMAP.md) (training half; the
transport is the peer swarm's `SWM-14`, see [PEER-SWARM-PLAN.md](../roadmap/PEER-SWARM-PLAN.md)). Design sections 5
to 8 of [`network-training-design.md`](../architecture/network-training-design.md). Code:
`crates/nexus-runtime/src/network_training.rs`, `aggregate_job.rs` (`combine_updates_linked`), `swarm_node.rs`
(`with_manager`). Command: [`commands/network-training.md`](../commands/network-training.md). Config:
[`configuration/network-training.md`](../configuration/network-training.md).

## 1. Overview

Models on different machines can learn from each other by sharing signed LoRA updates (`.nxu`), never data. The peer
swarm moves the bytes. This feature decides what the bytes mean for one local model:

- **Quarantine.** Every received update is unpacked and checked against this machine's own copy of the base before
  anything is kept.
- **Verdicts.** A sender that sends something provably bad (forged, altered, for another base, too large a change)
  gets a strike. Three strikes and the swarm refuses that peer. Honest peers with other settings, other clocks or
  without differential privacy are refused without a strike.
- **Rounds.** When enough checked updates wait, they are combined robustly, signed by this node, and stored as a
  **disabled** adapter generation of the model. The user decides whether to enable it.
- **Sharing (opt-in per model).** The node can publish its merged rounds and its own enabled local generation. Each
  one is checked first, including the differential-privacy rule.

Everything is off by default. It runs only when the model is enabled in `network-training.json` **and** the swarm is
on with its `share_nxu` switch and consent.

## 2. How it works

```mermaid
flowchart LR
  subgraph Swarm [peer swarm, SWM-14]
    T[(topic of the base model's SHA-256)]
  end
  T -- blob + authenticated sender key --> Q{quarantine}
  Q -->|size cap, .nxz decode with bomb caps| V{full .nxu verify<br/>against the local base}
  V -- sender at fault --> S[strike the sender]
  V -- policy / clock --> R[refused, no strike]
  V -- ok --> B{bounds: 1 per signer,<br/>4 per sender, max_pending}
  B --> I[(inbox)]
  I -- min_updates reached,<br/>round interval passed --> A[robust combine:<br/>clip, trimmed mean / median / Multi-Krum]
  A --> G[(disabled generation,<br/>linked to the previous round)]
  G -- publish on --> P[pack .nxz, publish on the topic]
  L[own enabled local generation] -- publish on, passes the network checks --> P
```

Inside `serve`, a loop runs every 30 seconds (`NEXUS_NETWORK_TRAINING_TICK_SECONDS`). For each enabled model it:

1. Hashes the `.nexus` file (cached by size and modification time) and subscribes to that base's topic.
2. Takes up to 16 received blobs and judges each one:
   - Blobs over `max_update_mib` are refused.
   - A `.nxz` is decoded with exact-size and bomb caps. A round delta is decoded only against a generation this node
     stores.
   - Each blob gets the full verifier: signature, validity window, base digest, allowed targets, shapes, finite
     values, the 5 % norm cap, the DP claim when `require_dp` is on, and trusted signers when that list is set.
   - Accepted blobs are bounded: one per signer (the newest is kept), four per sending node, and `max_pending` in all.
   - Signers this node does not know yet ("new") hold at most `2 × max_new_signers` inbox places. A full inbox lets
     an established signer's update in by dropping the newest new-signer update (Sybil controls, NT-10).
   - Blobs already seen are skipped, so replays are not processed again.
3. When at least `min_updates` updates wait and `round_minutes` have passed since the last round:
   - The round takes every established signer's update, plus only the new signers it needs to reach `min_updates`.
     Once that many established signers take part, new ones stay a strict minority, never more than
     `max_new_signers`. The longest-waiting go first; the rest wait for a later round.
   - The chosen updates are combined with the robust aggregator (NT-04).
   - Each signer whose update counted earns standing. A signer is **established** once its first counted round is
     `established_hours` old and it was counted more often than left out. Standing belongs to the key, so a new key
     starts from nothing. Trusted signers are always established.
   - The result is signed with the node's update key, linked to the previous round through the signed `parent`, and
     verified again.
   - It is stored as a disabled generation with source `network`.
   - The merged round carries the largest DP ε of its inputs. Combining is post-processing, so each contributor's own
     guarantee still holds.
4. With `publish` on, merged rounds and the model's own enabled local generation are packed and published. The local
   generation must pass the same network checks first. Without DP it is not shared while `require_dp` is on.

Strike rules (`network_training::strikes`):

| Refusal | Strike |
|---|---|
| bad signature, altered body, malformed or non-canonical, wrong base or family, tensors outside the allow-list or wrong shapes, non-finite or too-large values, norm over 50 % (the largest cap that can be set), oversize, corrupt `.nxz` | yes |
| norm over your own cap (`max_rel_norm_milli`), but not over 50 % | no |
| expired, not yet valid, `dp_required`, untrusted signer, banned signer, newer format version, unreadable local base, round delta against an update we do not hold, inbox limits, `new_signer_limit` | no |

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Malicious code or files from the network | Updates are data only (safetensors tensors); nothing is executed, no pickle or code path exists | CWE-502, NTD-01 |
| Forged or altered updates | Full Ed25519 signature and body-hash verification against the local base before use | CWE-345, CWE-347, NIST SI-7 |
| Decompression bombs and oversize blobs | Size cap before decoding; exact declared size; refusal on any extra or missing byte | CWE-409, CWE-400 |
| Poisoning by a minority | Norm cap per update, clipping to the median norm, trimmed mean / median / Multi-Krum, one vote per signer. Tested with 3 crafted opposite updates against 7 honest ones | design 7.2, NT-04 |
| Flooding and replays | 4 waiting updates per sending node, 1 per signer, `max_pending` per model, 16 blobs per tick, a 4096-entry seen-list | CWE-400, CWE-770, CWE-294 |
| Misbehaving peers | Strikes only for provable faults; three strikes and the swarm refuses the peer | SWM-SR-6 |
| Sybil floods (many fresh keys) | New signers capped in the inbox and in each round. They stay a strict minority once enough established signers take part. Standing comes only from counted rounds over time and never moves to a new key. Established signers displace new ones from a full inbox. Tested with 12 fresh poisoning keys on 3 nodes against 3 established signers. Without the minority rule the same lab's round is dragged, so the control is load-bearing. | design 9, NT-10, CWE-770 |
| Training data leaking through shared updates | `require_dp` (on by default): received and published updates need a signed DP claim within `max_dp_epsilon_milli` | NT-06, CWE-359 |
| A merged round silently changes answers | Rounds are stored disabled; enabling is a user action and reversible; the base is never written | NIST CM-3, CWE-636 |
| Unwanted exposure | Off by default per model and in the swarm (`share_nxu`, consent, kill switch); the toggle route needs the management token and is an audited exposure change | NIST AC-3, CM-7, SC-24, AU-2, CWE-306 |
| Path tricks through names or ids | Model names validated; folders are hashes; files named by content hash; links refused | CWE-22, CWE-59 |
| Logs and status leaking data | Fixed refusal codes, counts and hex ids only; the seen-list is not shown | CWE-117, CWE-200, CWE-532 |

The `.nxu` signer key and the swarm node key are different keys. Strikes go to the node that sent the bytes. The
one-vote rule goes by signer.

## 4. How to use it

1. Turn the swarm on with consent and `share_nxu` (peering thread's command, see
   [`commands/swarm.md`](../commands/swarm.md)).
2. Enable network training for a model:

   ```bash
   nexus-runtime network-training enable tiny              # receive, check and merge only
   nexus-runtime network-training enable tiny --publish    # also share merged rounds and the local generation
   ```

3. Run `nexus-runtime serve --models-dir ./models`. Watch progress with:

   ```bash
   nexus-runtime network-training --models-dir ./models status
   curl -s http://127.0.0.1:11436/v1/nexus/network/training -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN"
   ```

4. When a round has been stored, look at it and enable it if you want it:

   ```bash
   nexus-runtime generations --models-dir ./models list
   nexus-runtime generations --models-dir ./models enable tiny <update id>
   ```

In NEXUS Desktop (NT-09):

- **Swarm & Graph › Network training** (under the Peer swarm card) shows each model's Receive and Share switches,
  why nothing is flowing (swarm off, update sharing off, loop off, not a `.nexus` model), the inbox counters
  (accepted, waiting, duplicates, refusals by code, strikes, rounds, published) and the policy in force. Add a model
  by name. Both switches ask in a native dialog first and are written to Activity.
- **Models › Model Workshop › Passive training › Adapter generations** lists every stored generation (source,
  signer, rank, size, DP claim, dates, lineage). Enable, Turn off and Delete ask in a native dialog first. Adding a
  generation from a file stays in Updates (.nxu) and the `generations` command, so no file path crosses this route.

HTTP toggle (management token):

```bash
curl -s -X POST http://127.0.0.1:11436/v1/nexus/network/training \
  -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"model":"tiny","enabled":true,"publish":false}'
```

## 5. Dependencies

No new crate. Uses `nexus-swarm` (workspace crate, owned by the peering thread), the crate's `nxu`, `nxu_wire`,
`aggregate`, `adapter_generations` and `growth_limits`, and `serde`, `tokio` and `hex`, all already pinned. CVE
status: no new dependency to check.

## 6. Limitations and known risks

- `.nexus` models only. (Adapter generations work on every model the runtime serves since CSH-60; the training loop does
  not yet.)
- Combining a round needs the dense or factored deltas in memory. Very large models are bounded by the aggregator's
  element caps (NT-14).
- The serve loop is tested end to end by `tests/real/runtime/test_network_serve_real.py` (five `serve` processes on
  one machine, LAN discovery). It needs a private LAN address, so it skips on cloud sandboxes; it passed on the
  owner's PC. Processes on two different machines have not been tested yet.
- On Windows the first `serve` with the swarm on raises a firewall prompt. Dismissing it creates inbound Block rules
  for that binary (Public profile): peers on the same machine still work, other LAN machines cannot reach it.
- A DP claim is the signer's word. `require_dp` stops honest peers from sharing non-private updates; it cannot prove a
  malicious peer trained privately. Robust combination and reputation (NT-10) limit the damage.
- **Bootstrap.** While a model has fewer than `min_updates` established signers, rounds fill up with new signers, so
  whoever sends first in a brand-new network shapes the first rounds. Use `trusted_signers` for a closed group, or
  keep `established_hours` high.
- **Patient attackers.** An attacker who keeps sending honest-looking updates for `established_hours` earns standing
  like anyone else. Standing slows Sybil floods down; it does not stop a patient adversary. The robust combination,
  the norm cap and rounds that stay disabled remain the backstop.
- **Proof-of-work on adverts (NT-10, 2026-12-07):** `advert_work_bits` / `min_peer_work_bits` in `swarm.json` (both 0 by
  default). A stamp is bound to the node key (`nexus_swarm::work`), so each new identity costs work while an honest
  node pays once. Lab: [`2026-12-07_205931Z_nt08-nt10-relay-pow_d4791e0`](../../HistoryTest/runs/2026-12-07_205931Z_nt08-nt10-relay-pow_d4791e0/RUN.md). It adds cost, not proof of honesty; the inbox's
  Sybil controls stay in place.
- **Relay (NT-08):** training updates cross a NEXUS relay when peers cannot connect directly (same lab).
- **Not built:** the project directory entry, which needs the project's public rendezvous server to be deployed
  (owner's server); then its pinned entry joins the default list.
- Rounds are never enabled automatically. A held-out quality gate before suggesting a round is future work.

## 7. Troubleshooting

| Status / message | Meaning | Fix |
|---|---|---|
| `live.last_error: swarm_not_running` | The swarm is off | Turn it on with consent (`nexus-runtime swarm`) |
| `swarm_share_nxu_off` | The swarm runs, but sharing training updates is off | Turn on `share_nxu` in the swarm settings |
| `not_a_nexus_model` | The model is not a `.nexus` file | Convert it to `.nexus` |
| `drive_full` | The drive with the models folder has too little free space for another update: less than the free-space floor of the Safeguards page plus one update of the largest size (`max_update_mib`, 256 MiB unless you changed it) | Free space or lower the floor. The updates that already wait are kept and still used for rounds; no further one is taken in until then |
| many `pq_required` refusals | This computer asks for the second (post-quantum) signature (`NEXUS_REQUIRE_PQ=1`, or `require_pq` in the settings file), and these peers send files with one signature | Ask the peers to update NEXUS; they get no penalty for it |
| many `dp_required` refusals | Peers send updates without DP | Expected with `require_dp`; turn it off only if you accept non-private updates |
| `last_round_error: too_few_updates` | Not enough updates counted after re-checking | Wait for more peers |
| many `new_signer_limit` refusals | Many signers this computer does not know yet are sending | Expected during a flood or in a new network; established signers still get in |
| `last_round_error: growth_limit` | The generations store hit the growth storage cap | Delete old generations or change the growth limits |

## 8. Test evidence

- [`2026-12-05_204303Z_network-serve_94700b6`](../../HistoryTest/runs/2026-12-05_204303Z_network-serve_94700b6/RUN.md): owner's PC, five `serve` processes,
  Qwen 2.5 0.5B: three DP updates accepted (ε 2.08 each), the non-DP adapter never sent, one round stored disabled
  with ε 2.076. Pass.
- [`2026-12-01_111907Z_network-training_ad9b3cb`](../../HistoryTest/runs/2026-12-01_111907Z_network-training_ad9b3cb/RUN.md):
  24 passed. The unit tests cover:
  - policy defaults and ranges;
  - quarantine verdicts and strikes (honest raw and packed updates, replay, no DP, expired, wrong base, flipped byte,
    norm over the cap, garbage, cut `.nxz`, one per signer, sender limit);
  - rounds: interval, link to the previous round, stored disabled, DP claim of the merged round;
  - 3 crafted opposite updates that do not drag the round against 7 honest ones.
  
  The run also includes the two-node lab: two real swarm managers on loopback and LAN multicast. Node B accepts A's
  three honest updates, strikes the altered one, refuses the non-DP one without a strike, merges and publishes. Node A
  accepts B's merged round. The lab also passed 5 of 5 repeated runs.
- [`2026-12-01_112130Z_runtime_ad9b3cb`](../../HistoryTest/runs/2026-12-01_112130Z_runtime_ad9b3cb/RUN.md): all
  `nexus-runtime` lib and bin tests, the adapter, desktop-route, generations and network training integration tests,
  and all `nexus-swarm` tests. 986 passed, 6 ignored.
- NT-09 desktop cards: see the 2026-12-02 runs listed in the [CHANGELOG](../CHANGELOG.md) entry "Network training in NEXUS Desktop".
- [`2026-12-01_145202Z_network-training_7857456`](../../HistoryTest/runs/2026-12-01_145202Z_network-training_7857456/RUN.md):
  re-run after publishing moved off the async threads and after merging main; includes the two-node lab,
  generations and desktop-route tests.
