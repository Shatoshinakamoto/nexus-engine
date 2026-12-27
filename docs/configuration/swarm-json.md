# Configuration: `swarm.json`

The peer swarm settings (feature page: [`features/peer-swarm.md`](../features/peer-swarm.md); command:
[`commands/swarm.md`](../commands/swarm.md)). Read by `crates/nexus-swarm/src/settings.rs`; served by
`crates/nexus-runtime/src/swarm_api.rs`. Plan row `SWM-5`.

## Location and load order

| Source | Location | Notes |
|---|---|---|
| Built-in default | everything off | used when the file is missing |
| Settings file | `NEXUS_SWARM_SETTINGS` if set; else `swarm.json` in the folder of the growth limits file (`%APPDATA%\nexus\` on Windows, `$XDG_CONFIG_HOME/nexus/` or `~/.config/nexus/` elsewhere) | `--settings` on the command overrides. **Setting `NEXUS_GROWTH_LIMITS` moves this file and the node key too**, unless `NEXUS_SWARM_SETTINGS` is set ([details](growth-limits.md#files-that-move-with-it)) |
| NEXUS Desktop started with `--nexus-data-dir=<folder>` | `<folder>/peer-swarm/swarm.json` | since 2026-12-22 (`SWM-20`): the app sets `NEXUS_SWARM_SETTINGS` for the runtime it starts, so that copy has its own settings, consent and node key ([`commands/claude-rust.md`](../commands/claude-rust.md#a-copy-with-its-own-data-folder)) |
| Node key | `swarm/identity.pk8` next to the settings file | created by `swarm identity` or when the swarm first starts; private |

The file is read at every command and request, so changes apply without a restart. A file that is not a regular
file, is over 64 KiB, has an unknown key or breaks a rule below is an error, and the swarm is treated as **off**
(fail closed). Writes are atomic (temp file, then rename). Format: JSON (no comments), so the keys are documented
here. No key holds a secret.

**Folder permissions.** The usual folder keeps the permissions of your profile. Any other folder is made readable and
writable by its owner only (0700; on Windows an owner-only access list that everything inside inherits) when the
runtime or the command makes it. A folder that exists keeps the permissions it has, so make sure nobody else can write
there: this file decides whether this computer is in the swarm and which peers it trusts (CWE-732, NIST AC-3).

## Keys

| Key | Type | Default | Allowed | Required | Description | Security impact |
|---|---|---|---|---|---|---|
| `version` | integer | `1` | `1` | no | File format version | Other values are refused |
| `enabled` | bool | `false` | | no | Master switch | Needs `consent_version` = current; off means nothing is sent (CISA Secure by Design, NIST CM-7) |
| `consent_version` | integer | `0` | `0`, `1` | no | Consent version the user accepted | Bumped when the consent text changes, which turns the swarm off until accepted again |
| `lan_listen` | bool | `true` | | no | Listen for NEXUS adverts on the local network (UDP multicast `239.255.78.83:37478`) | Receive only. The runtime listens and announces only while the swarm is on (`enabled` with consent). Off = this node hears no LAN peers |
| `seed` | bool | `false` | | no | Upload verified slices of the GGUF models in the models folder | Off by default since 2026-12-26 (least functionality, NIST CM-7); before that it was on. **A value that is already saved in this file stays as it is**, so a file from an older version usually says `true`: look at it, or run `swarm set seed off`. On, other peers see which of these models you have and download pieces of them, bounded by `max_upload_kbps`; only when `enabled` |
| `share_nxn` | bool | `false` | | no | Share `.nxn` containers | Off by default |
| `share_nxu` | bool | `false` | | no | Share signed `.nxu` updates | Off by default |
| `share_sites` | bool | `false` | | no | Capability `share.sites` (SL-7b): publish signed bundles of sites this node crawled and receive others' on the sites topic (64 MiB per blob). Importing also needs `sitelearn.json` `swarm_import_catdb` + `trusted_bundle_keys`. **Only by editing this file** (see below) | Off by default; publishes your crawled public pages to subscribing peers; outbound bundles pass the wire secret check (refuse). See docs/features/site-learning.md |
| `share_skills` | bool | `false` | | no | Capability `share.skills` (EMB-15): publish this node's signed embodied pack (screen atlas + skills of `embodb.json` `share_apps`) and receive others' on the skills topic (64 MiB per blob). Importing also needs `embodb.json` `swarm_import` + `trusted_pack_keys`. **Only by editing this file** (see below) | Off by default; publishes hashed screen structure and skills of the listed apps only (no labels, no screen or typed text); outbound packs pass the wire secret check (refuse). See docs/features/embodied-databases.md |
| `share_community` | bool | `false` | | no | Capability `share.community` (CSH-12): answer block requests (types 48/49) for community share packages this node seeds (quorums, LoRA adapters, skills...), under the shared upload cap | Off by default (plan decision CSH-D3: ask once). Peers learn only which block CIDs you hold and get block bytes; every block is re-hashed by the receiver. With it on, the runtime keeps seeded blocks in `swarm/share-blocks/` (20 GB cap) and lists the node under the shared community swarm id; changing it restarts the swarm manager (CSH-12b). See docs/features/community-sharing-hub.md |
| `share_ipfs` | bool | `false` | | no | Lets this computer fetch community packages from public IPFS gateways and pin its own (CSH-20/21). Used only when `NEXUS_SHARE_IPFS` is unset | Off by default; refused in Offline Mode. When on, gateways and routers see your address and which packages you ask for; every block is re-hashed. See docs/features/community-sharing-hub.md section 4a |
| `share_bench` | bool | `false` | | no | NBS-34: pass signed benchmark records (jobs, claims, results, score cards) on to community peers and collect theirs (request types 50/51). Works only with `share_community` on. See [benchmark-record-swarm](../features/benchmark-record-swarm.md) | Off by default. Peers that share records can read every record you hold; each record is verified before it is stored |
| `bench_known_keys` | list of 64-hex keys | `[]` | at most 256 | no | NBS-34: benchmark signer keys you know. Records of all other signers together may use at most half of the record store. CSH-28: "What was measured" on community items says for every signed record whether its key is on this list, and how many of the keys that confirm a training run are on it | Keeps a flood of throw-away keys from filling the store (CWE-770), and tells keys you know from keys that anybody could have made (CWE-345). Add a key only when you got it from the person directly. File only, not changeable over HTTP; read again on every request |
| `share_distil` | bool | `false` | | no | DST-9: pass the signed training records of this machine's ledger on to community peers and collect those of the signers in `believe` of `distil-auto.json` (request types 52/53). Works only with `share_community` on and with lessons set up. See [training-record-swarm](../features/training-record-swarm.md) | Off by default. Every community peer can read the records: models, scores, LoRA jobs, no training text. Only the own key and believed signers are kept |
| `share_diag` | bool | `false` | | no | DIAG-6: share a redacted public diagnostics summary on the one public diagnostics topic and collect others' | Off by default; when on, the summary is readable by ANY authenticated peer (decentralized, public by design). Keep off unless you want to publish it |
| `inference.enabled` | bool | `false` | | no | Shared inference stages. The node joins the swarms of the GGUF models in the models folder to offer them, also with `seed` off (it then uploads nothing) | **Peers see prompts**, and which models you offer |
| `inference.peers` | string | `"trusted"` | `"trusted"`, `"all"` | no | Who may share inference | `"all"` trusts any authenticated peer: warning + audit event (`SWM-D7`) |
| `training.enabled` | bool | `false` | | no | Swarm training. Joins the models' swarms like `inference.enabled` | **Peers see training data**, and which models you offer |
| `training.peers` | string | `"trusted"` | `"trusted"`, `"all"` | no | Who may share training | As above |
| `stun_servers` | list of `host:port` | the list in [`nexus-stun-servers.md`](../files/nexus-stun-servers.md) | at most 16 | no | NEXUS STUN servers (separate from P2P-AI) | They see your public IP when the swarm is on |
| `relays` | list of `<node id>@host:port` | `[]` | at most 16; node id = 64 lowercase hex | no | NEXUS relays used only when a direct connection fails (`SWM-12`); the manager stays registered at the first that answers | The node id pins the relay's key (CWE-295). The relay forwards end-to-end encrypted bytes it cannot read, but learns which nodes talk and how much. Empty means direct connections only |
| `rendezvous` | list of `<node id>@host:port` | `[]` | at most 16; node id = 64 lowercase hex | no | Rendezvous servers the manager registers with and asks for peers (`SWM-9`) | The node id pins the rendezvous's key (CWE-295): an entry without it is refused. Empty means LAN only. A rendezvous learns which swarms you are in |
| `trusted_peers` | list of node ids | `[]` | 64 lowercase hex, at most 256 | no | Peers trusted for shared compute | Add only ids you got from the person directly |
| `grants.accept` | bool | `false` | | no | Accept swarm grants (ADR-038 E10 / E9d, [`features/swarm-grants.md`](../features/swarm-grants.md)) relayed by the local P2P-AI node | Off = every grant is refused. On, a grant from a pinned issuer trusts its members for **one** swarm or training topic and one time window, and refuses everyone else there even with scope `all` (NIST AC-3, CWE-269). Read on every grant request |
| `grants.issuers` | list of keys | `[]` | 64 lowercase hex Ed25519 public keys, at most 4 | no | Issuers whose grants are accepted (normally your P2P-AI gateway's node-command key, the key your node already pins) | A pinned issuer can name members of shared compute on this node within your switches: pin only your own gateway's key (CWE-347). Empty = no grant is accepted |
| `grants.own_peering` | bool | `false` | | no | Allow grantless "head only" staged runs through the p2p profile (P2P-AI ADR-039 M6 option B): this node is head and NEXUS's own peering finds the stages | Counts only while `grants.accept` is on and an issuer is pinned, and the p2p profile token still applies (fail closed, CWE-636). On, the prompt's activations reach peers the gateway did not name (their own scopes decide): keep off unless you accept that (NIST AC-4) |
| `grants.require_pq` | bool | `false` | | no | Accept only version 2 grants, which carry an Ed25519 and an ML-DSA-65 signature. `NEXUS_REQUIRE_PQ=1` and any entry in `grants.pq_issuers` have the same effect | On, the ML-DSA-65 key must be in `grants.pq_issuers`; **while that list is empty, every grant is refused** (fail closed, CWE-295, CWE-636). Turn it on once your gateway signs version 2 grants and its key id is pinned |
| `grants.pq_issuers` | list of key ids | `[]` | 16 lowercase hex characters each (first 16 of the SHA-256 of the ML-DSA-65 public key), at most 4 | no | ML-DSA-65 keys whose version 2 grants are accepted; the Ed25519 key must still be in `grants.issuers` | Protects against someone who can forge Ed25519. Get the key id from your gateway over a channel you trust, not from a grant (NIST IA-5) |
| `port` | integer | `0` | 0 to 65535 | no | Swarm UDP port (`0` = pick one) | Used from `SWM-6` |
| `max_disk_mb` | integer | `51200` | 0 to 104857600 | no | Disk the swarm may fill with downloaded models, counted across every download of a run | Bounds storage use (CWE-400); a model larger than the room left is refused before anything is written |
| `max_upload_kbps` | integer | `20000` | 1 or more | no | Upload cap | Bounds bandwidth use (CWE-400) |
| `advert_work_bits` | integer | `0` | 0-28 | no | Proof-of-work bits minted once for this node's key and carried in its adverts (NT-10) | Lets peers that require work see this node. Older NEXUS versions refuse adverts carrying a stamp, so keep 0 unless the swarm asks for it. 20 bits is about a second at start-up |
| `advert_fit` | boolean | `false` | true/false | no | Put this node's fit facts (`<state dir>/fit-summary.json`, RTM-19) into its adverts | Off by default: older NEXUS versions refuse adverts with unknown keys, and the facts describe this machine (bandwidth, RAM, decode speed). A missing or invalid file leaves the key out |
| `min_peer_work_bits` | integer | `0` | 0-28 | no | Least proof-of-work a peer's advert must carry to be kept (NT-10) | Raises the cost of flooding the swarm with throw-away keys (Sybil, CWE-770); peers without a stamp are not seen. Recommended 16-20 for public training swarms |

`share_sites` and `share_skills` have no switch: not on the Swarm page of NEXUS Desktop, not in `nexus-runtime swarm set`
and not in `POST /v1/nexus/swarm/settings`. To turn one on, set it to `true` in this file with a text editor and save. The
runtime reads the file again within a minute. Nobody asks you to confirm an edit of the file, so check first what would be
shared (`share_apps` in [`embodb.json`](embodb-json.md) for skills) and whose packs you import (`trusted_pack_keys` there,
`trusted_bundle_keys` in [`sitelearn.json`](sitelearn-json.md)). The swarm itself must still be on with your consent.

Even with `enabled: true`, OGEC stages are only advertised when the OGEC gate reports ready, and every capability is
also checked against the peer scope at request time (`SWM-SR-7`, `SWM-SR-9`). Consent and switch changes are security events (`SWM-SR-10`).

## Reloading

The runtime server reads the file again every minute and right after every `POST /v1/nexus/swarm/settings`; turning
the swarm on starts the manager, turning it off or the kill switch stops it at once. A changed switch (`seed`,
`share_*`, `inference`, `training`) and a changed `trusted_peers` list restart the manager, so they apply at once after
a change over HTTP and within a minute after a change in the file; open peer connections are closed for that. Before
2026-12-26 most of them applied only at the next start of the manager. Changes to the server lists, the port, the
caps, `lan_listen` and the advert keys still apply when the manager next starts (turn the swarm off and on).

## Kill switch

`nexus-runtime swarm kill` or `POST /v1/nexus/swarm/kill` stops swarm activity in the running process at once and
saves `enabled: false`. Turning the swarm on again with consent releases it.

## Complete example

```json
{
  "version": 1,
  "enabled": true,
  "consent_version": 1,
  "lan_listen": true,
  "seed": false,
  "share_nxn": false,
  "share_nxu": false,
  "share_sites": false,
  "share_skills": false,
  "share_community": false,
  "share_ipfs": false,
  "share_bench": false,
  "bench_known_keys": [],
  "share_distil": false,
  "share_diag": false,
  "inference": { "enabled": true, "peers": "trusted" },
  "training": { "enabled": false, "peers": "trusted" },
  "stun_servers": ["stun.cloudflare.com:3478", "stun.l.google.com:19302", "stun1.l.google.com:19302"],
  "rendezvous": [],
  "relays": [],
  "trusted_peers": ["0000000000000000000000000000000000000000000000000000000000000000"],
  "grants": { "accept": false, "issuers": [], "own_peering": false, "require_pq": false, "pq_issuers": [] },
  "port": 0,
  "max_disk_mb": 51200,
  "max_upload_kbps": 20000
}
```

(The trusted peer above is a placeholder, not a real node.)
