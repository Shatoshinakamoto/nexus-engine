# Community sharing hub: share any NEXUS setup, adapter, pack or model, always available (CSH plan)

Status: **Building** (2026-12-22). CSH-0..9, CSH-11..13 and CSH-15..26 built; CSH-10 built (PC recheck open) and CSH-14 in part (crate `nexus-share`, see [features/community-sharing-hub.md](../features/community-sharing-hub.md)); the rest is planned. **Part 2** (2026-12-22, section 11a): rows CSH-28..60 connect the hub to the newer capabilities (benchmarks, distillation, embodied packs, low-bit kernels) and list what the hub itself still lacks, each with a verdict and one owner. Row ids `CSH-*`; owner decisions `CSH-D*`; rules `CSH-R*`.
Owner ask (2026-12-21, thread "Plan decentralized community sharing hub"), in short:

- Share **LoRA adapters** the way quorums can be shared, and make it easy to see which model an adapter is for and
  which other variants and families it may also work with.
- Go further: a true **LLM community** where people share quorums, skills, MoE router setups, packs and *any*
  configuration, using the existing share-and-redact machinery for full setups.
- Every item gets a **description, a summary and a Markdown preview** when someone clicks it, plus **categories**
  and **search**.
- Also share **model files**, fully **decentralized** so items stay available when the publisher is offline, with
  fallback strategies and **temporary providers** that serve only for a pledged period (the way IPFS pinning works).
- Optionally use **existing free IPFS networks**, but never depend on them: the hub must work without IPFS.
- Applies across repos: nexus-p2p-network (P2P-AI), nexus-engine, nexus-p2p-ide, nexus-p2p-private.

Pointer pages with each repo's own rows: P2P-AI `docs/roadmap/COMMUNITY-SHARING-HUB.md`, IDE
`docs/roadmap/COMMUNITY-SHARING-HUB.md`, Private `docs/roadmap/COMMUNITY-SHARING-HUB.md`.

---

## 1. What exists today (checked on main 2026-12-21)

Honest starting point. Several pieces already do part of the job; the hub should reuse them, not duplicate them.

| Piece | Where | What it already does | Gap for the hub |
|---|---|---|---|
| Quorum import/validate | engine `claude-ui/src/components/QuorumStudio.tsx`, runtime `GET/POST /v1/nexus/quorums` | Validates a `.nxquorum.json` before saving; custom quorums run in the runtime | No public listing in the shipping app. The old "Community Quorums Hub" (GitHub-PR registry, category chips, `#tags`) lives in `deprecated/` and is not shipped |
| Settings export + share codes | engine `settings_bundle.rs`, `settings_share.rs`, `bin/nexus-settings.rs`; P2P-AI `/v1/settings-shares` | Full or **redacted** bundles (rules R01-R10), AES-256-GCM envelope, relay, LAN, QR | Private, single-use codes. Not a public, searchable listing |
| Redaction | engine `crates/nexus-redact` | Secret/PII redaction used by exports | Needs a "publish report" so the publisher sees what was removed |
| Embodied commons | P2P-AI `embodied_commons.go` (`GATEWAY_EMBODIED_COMMONS`) | Signed packs, per-app listing, replay votes (Wilson score), early warnings, owner-only storage, caps | One item kind only; gateway-held, not content-addressed across peers |
| NXDB pack commons | nexus-database `serve_packs.rs`, `serve_votes.rs`, `serve_witness.rs`, `nxdb replica pull-packs` | Signed packs, votes, receipt-log witness, signed revocation lists, replica pull | Same: one kind, server-held |
| Tool shares | P2P-AI `/v1/tool-shares` | Lend live tools to a project's runs | Live calls, not files; stays as is |
| Model catalog | P2P-AI `models_catalog.go` | Model identity = SHA-256 digest, allow-listed sources | Operator list, not community |
| LoRA / `.nxu` updates | engine `adapter_generations.rs`, `docs/files/nxu-format.md`, `train-lora` | Signed LoRA deltas verified against the **exact base model digest** | Exact-digest only; no "also works with" across quants or variants |
| Model sources | engine `core/src/model_sources.rs`, `source_*.rs`, `discover_filters.rs` | Discover from HF, ModelScope, Docker, Ollama, Civitai with host allow-lists, SHA-256, licence filter, Civitai safe-content lock | Downloads from central hosts only |
| Peer swarm | engine `crates/nexus-swarm` | Signed identities, STUN, QUIC + TLS 1.3, LAN mDNS discovery, slice swarms | Moves model slices for inference, not general content |
| Skill import | engine `nexus-catdb skills import` (`nexus-skills-v1`) | Reads Agent Skills folders, SHA-256 per resource | Import only, no publish |
| Signing | engine `crates/nexus-pq-sign`, Ed25519 + hybrid ML-DSA-65 (`.nxu` v2) | Signatures, PQ option | Reuse for listings |
| Contributor accounts | P2P-AI contributor accounts with MFA bound to node keys | Identity for publishers | Reuse as publisher identity |
| Licence routing | engine + P2P-AI `LIC` work, `registry/unx-license-flags.json` | Licence detection and accepted-licence filter | Reuse to block redistribution a licence forbids |

## 2. Design principles

1. **One format for every kind.** Every shared thing is a *share package*: a signed manifest plus content files. A
   quorum, a LoRA, a skill, a router setup and a 70 GB model differ only in `kind`, the files and the kind's checks.
2. **Content addressing first.** Every file and the package itself are named by hash (SHA-256 and an IPFS-compatible
   CIDv1). Anyone can serve the bytes; nobody has to be trusted for them, because the reader checks every block.
3. **The network is the hub, servers are optional.** Listings and content spread peer to peer between NEXUS nodes.
   Gateways, federation hubs and IPFS are extra providers and indexes, never the only one.
4. **IPFS is optional and never trusted.** NEXUS speaks IPFS's open formats natively (CIDv1, raw blocks, CAR files),
   so the same bytes have the same id inside and outside NEXUS. Using public IPFS is a switch; with it off, nothing
   changes except fewer providers.
5. **Redact before publish, show what was removed.** Reuse the settings-share redaction rules; publishing stops on a
   secret finding until the publisher fixes it.
6. **Nothing runs on install.** Packages are data. Kinds that carry scripts (skills, MCP toolkits) are labelled and
   follow the existing approval rules; nothing auto-executes. No pickle or other code-bearing weight formats.
7. **Fail closed, stay switchable.** Everything is off by default behind Offline Mode (which ships ON) and its own
   switch. Safety locks follow the owner's standing rules (child-safety core locked, other content rules switchable).
8. **Accuracy over guesswork.** "Works with" claims are graded by how they were established (proved by shape check,
   reported by users, or only guessed by family), and the grade is shown.

## 3. Item kinds

| Kind id | What | Content files | Kind-specific checks |
|---|---|---|---|
| `quorum` | Quorum / council setup | `.nxquorum.json` | Existing quorum validator; seats reference models by digest or family |
| `lora` | LoRA / adapter | `.nxu`, PEFT `adapter_model.safetensors` + `adapter_config.json`, GGUF LoRA (`general.type=adapter`) | Section 4 compatibility block; tensor names/shapes; norm cap from `.nxu` verifier |
| `skill` | Agent skill | Skill folder (`SKILL.md` + resources) | `nexus-skills-v1` parse; "contains scripts" label |
| `router` | MoE router / routing profile / combo | JSON config | Schema check; models referenced by digest/family |
| `settings` | Full or partial NEXUS setup | `settings_bundle` (redacted) | Redaction R01-R10 + secret scan; never the encrypted private share path |
| `mcp` | MCP toolkit definition | `.nxmcp.json` | Existing importer (CWE-798 secret block); servers listed, never auto-started |
| `prompt` | Persona / system prompt / roster role | Markdown + JSON | Text checks only |
| `runtime` | Sweep, retrieval, quantisation, fit presets | JSON | Schema check; hardware notes |
| `embodied-pack` | Screen atlas + motor skills | `nexus-embodb-pack-v1` | Existing embodied verifier (signature, Merkle, segments) |
| `nxdb-pack` | NXDB body pack | NXDB pack | Existing `body_pack::verify` |
| `model` | Model weights | GGUF, safetensors, `.nxm`/`.nexus`, NXDB partitions | Format allow-list (no pickle), digest, licence redistribution check (section 9) |
| `workflow` | Develop/coordinator workflow, agent recipe | JSON + Markdown | Schema check |
| `dataset` | Training or eval data | JSONL/CSV/TSV (Parquet later) | **Built, off by default** (CSH-26, `NEXUS_SHARE_DATASETS=on`): PII screen + licence |

New kinds are added by registering a validator; the manifest, storage, search and preview are shared.

## 4. LoRA adapters: "what is this for, and what else does it work with"

### 4.1 Compatibility block in the manifest

```jsonc
"compat": {
  "base": {
    "name": "Qwen2.5-7B-Instruct",
    "sha256": "…",                    // exact base weights it was trained on (required if known)
    "family": "qwen2.5",
    "architecture": "Qwen2ForCausalLM",
    "params": 7615616512             // integer parameter count (no floats in canonical JSON)
  },
  "shape_fingerprint": "sha256:…",     // hash of the sorted (target tensor name, in_dim, out_dim) list it touches
  "tokenizer_sha256": "…",             // when the adapter changes embeddings or relies on added tokens
  "targets": ["q_proj","k_proj","v_proj","o_proj"],
  "rank": 16, "alpha": 32,
  "format": "nxu-v2 | peft-safetensors | gguf-lora",
  "tested_on": [ { "sha256": "…", "result": "ok", "score": {"bench": "lcb-mini", "delta": 2.1} } ]
}
```

The publisher's app fills this in automatically from the adapter and the local base model (it can read `.nxu`,
PEFT `adapter_config.json` → `base_model_name_or_path`, and GGUF adapter metadata). The publisher can add
`tested_on` rows; each is signed with the manifest.

### 4.2 Fit grades shown to the user

For each model the user has (or looks at), the app computes a grade, best first:

| Grade | Meaning | How it is decided |
|---|---|---|
| **Exact** | Trained on this exact file | Base SHA-256 matches |
| **Same weights, other format/quant** | Same base, converted or quantised (e.g. Q4_K_M GGUF of the base) | Lineage record links the digests (section 4.3) and the shape fingerprint matches |
| **Compatible variant** | Fine-tune or merge of the same base with identical shapes | Shape fingerprint + tokenizer match; may behave differently, labelled so |
| **Reported working** | Others say it works | Signed "works with" reports (like replay votes), shown with counts and Wilson score |
| **Same family, untested** | Same family, different size or shapes | Family match only; app explains why it probably will **not** load (shapes differ) |
| **Unknown** | No base digest, no lineage and no shape data | Shown as "cannot tell"; never one click |
| **Incompatible** | Shapes or architecture differ | Refused before download is offered as "install" |

Only the first three can be applied in one click. "Reported working" needs one extra confirm. The runtime still runs
the full `.nxu`-style check on load and refuses on any mismatch, whatever the listing says (CSH-R3).

### 4.3 Model family and lineage graph

A small shared graph: `family → base model → variants (fine-tunes, merges) → artefacts (formats, quants)`, each node
a digest with signed edges ("artefact B is a Q4_K_M GGUF of base A", "model C is a fine-tune of A"). Sources: model
cards and config files read at Discover time (HF `base_model` tags, GGUF `general.base_model.*` keys), NEXUS's own
conversions (it knows what it converted), and publisher claims. Edges carry who asserted them; edges from NEXUS's
own conversions are marked "verified by conversion". The same graph powers "show adapters that fit my models" and
"other quants of this model" in search.

## 5. Package manifest (`nexus-share-v1`)

```jsonc
{
  "format": "nexus-share-v1",
  "kind": "lora",
  "name": "qwen25-7b-sql-helper",
  "version": "1.2.0",
  "title": "SQL helper for Qwen2.5 7B",
  "summary": "Short one-paragraph summary, ≤ 500 chars",
  "readme": "README.md",                       // Markdown file inside the package, rendered in the preview
  "categories": ["coding/sql"], "tags": ["sql","postgres"],
  "licence": "Apache-2.0",                     // SPDX id; drives redistribution checks
  "publisher": { "key": "ed25519:…", "pq_key": "mldsa65:…", "account": "optional contributor id" },
  "files": [ { "path": "adapter.nxu", "bytes": 41943040, "sha256": "…", "cid": "bafy…" } ],
  "root_cid": "bafy…",                          // CID of the whole package (UnixFS directory or CAR root)
  "compat": { … },                              // kind-specific block, section 4 for LoRA
  "redaction": { "rules": ["R01",…,"R10"], "removed": 3, "report_sha256": "…" },
  "labels": { "contains_scripts": false, "mature": false },
  "parent": "optional root_cid this was forked from",
  "created_at": "2026-12-21T06:00:00Z",
  "signature": "…", "pq_signature": "…"        // over the canonical (RFC 8785) manifest without these fields
}
```

Updates are new versions with `parent` pointing back; a mutable "latest" pointer per (publisher, name) is a signed
record (our own, IPNS-compatible in shape) so readers can follow updates without trusting a server.

## 6. Previews, categories and search

- **Preview card**: title, kind icon, summary, publisher (with verified badge if bound to an MFA contributor account),
  licence, size, fit grade against the user's own models (LoRA/model/quorum), score and report counts, "contains
  scripts" / mature labels, availability (how many providers, section 7.4).
- **Markdown preview** on click: the package's `README.md`, rendered by a safe renderer: CommonMark + tables, no raw
  HTML, no scripts, remote images off by default (shown as links; switch to load), links open externally with
  `rel=noopener`, strict CSP, 256 KiB cap. Code blocks highlighted. If the publisher gave no README, the app builds a
  plain one from the manifest. An optional "AI summary" made locally is labelled as generated.
- **Categories**: a fixed top level (Models, Adapters, Quorums & councils, Routing, Skills, Tools/MCP, Prompts &
  personas, Runtime presets, Embodied packs, Databases, Workflows, Setups) with free sub-categories and tags.
- **Search**: every node keeps a local index (SQLite FTS5, or catdb when present) of listings it has seen. Indexes
  spread as **signed index snapshots** (themselves content-addressed packages) from gateways, federation hubs and
  peers, merged locally. Filters: kind, category, tag, base model / family / "fits my models", licence, size,
  "fits my hardware" (existing fit predictor), score, verified publisher, availability, mature switch.
  Search runs locally, so it works offline on whatever has been seen.

## 7. Decentralized storage and availability

### 7.1 How IPFS keeps things available (what we borrow)

Checked 2026-12-21: IPFS names content by CID; nodes that hold it announce **provider records** in the Amino DHT,
which expire after about 22 hours and must be re-announced ([Kubo v0.42 changelog](https://raw.githubusercontent.com/ipfs/kubo/master/docs/changelogs/v0.42.md));
**pinning** keeps content from being garbage-collected, and pinning services hold it for you while you are offline;
**Delegated Routing V1** is a plain HTTP API to find providers and IPNS records
(`GET /routing/v1/providers/{cid}`, `/peers/{id}`, `/ipns/{name}`; [spec](https://specs.ipfs.tech/routing/http-routing-v1));
**trustless gateways** return raw blocks or CAR files that the client verifies itself. Free pinning tiers exist but
their limits change often ([Filebase on free tiers](https://filebase.com/blog/upholding-a-free-tier-the-ipfs-challenge/)),
so no specific provider is hard-coded.

### 7.2 Provider tiers (all speak the same CIDs)

| Tier | Who | How long | Default |
|---|---|---|---|
| T1 Publisher | The publisher's node | While online | On when published |
| T2 Users who seed | Nodes that downloaded it | While installed, within the user's disk/bandwidth caps | Ask once (CSH-D3) |
| T3 Temporary providers | Volunteers who pledge a **lease**: "I serve CID X for 14 days" | Lease length, then auto-drop | Opt-in |
| T4 NEXUS gateways / federation hubs / Private master | Operators who mirror popular or requested items | Operator policy | Operator switch |
| T5 IPFS (optional) | Public IPFS network, the user's own Kubo/IPFS node, or a pinning service the user picks | Per that provider | **Off**; switch in Settings |

**Lease records**: a provider signs `{cid, provider_key, from, until, max_bytes_per_day}`. Leases spread with the
index; the app counts *live* leases to show availability. Leases end on their own; an early stop is a signed cancel.

### 7.3 Fetch order and fallbacks

1. Local cache. 2. LAN peers (existing mDNS discovery). 3. Swarm peers with live leases or provider records (QUIC,
parallel by block like slice swarms, resume). 4. NEXUS gateways/hubs. 5. If IPFS is on: delegated routing to find
IPFS providers, then trustless gateway CAR/raw-block fetch, or the user's local Kubo. 6. The original source URL in
the manifest (e.g. the HF file for a model), if any and allowed by the source allow-list.

Every block is hashed on arrival; a bad block bans that provider for the session and the fetch moves on. A gateway is
never trusted for content (trustless only, CSH-R2).

### 7.4 Keeping things alive

- **Availability score** = distinct live providers (by key and network) × uptime; shown on the card.
- **Auto-recruit**: when an item someone follows falls below N providers (default 3), nodes with spare quota and
  seeding on are asked to take a lease; if IPFS pinning is set up, the publisher's chosen pinning service is asked to
  pin (using the standard IPFS Pinning Service API with the user's own token, kept in the secrets store).
- **Publisher-away mode**: before going offline a publisher can request leases ("keep my items up for 30 days").
- Re-announce intervals stay below the 22 h DHT expiry when IPFS is on.

### 7.5 Large model files

Chunked (1 MiB raw blocks, CAR for transport), multi-source parallel download with per-block verification and
resume, disk caps (existing growth and free-space floor rules apply), and the existing drive safeguards. Models are
listed with the original source and licence; redistribution follows section 9.

## 8. Redaction and privacy on publish

- Publish runs the settings-share redaction rules (R01-R10) plus a secret scan (gitleaks-style rules) over every text
  file; any finding blocks until fixed or explicitly removed. The publisher sees a diff of what was removed.
- Absolute paths, user names, host names, private IPs, tokens, connector ids and memory notes are stripped by default.
- Listings never carry IPs; provider addresses are exchanged only between peers that connect.
- Seeding reveals that a node holds a CID (as on IPFS). The app says so before seeding is turned on.

## 9. Trust, safety and licences

| Risk | Control |
|---|---|
| Forged or altered package | Ed25519 (+ optional ML-DSA-65) over canonical manifest; every file and block hashed; re-verified on load (CWE-345/347, NIST SI-7) |
| Malicious content in weights or scripts | Weight formats allow-list: GGUF, safetensors, `.nxm/.nexus`, `.nxu`, NXDB; **no pickle/`.bin` torch, no `.ckpt`**. Scripts never auto-run; existing approval rules apply (CWE-502, CWE-94) |
| XSS in previews | Safe Markdown renderer, no raw HTML, strict CSP (CWE-79) |
| Licence violations (e.g. gated models) | Licence registry decides if a model may be redistributed; gated or no-redistribute licences are listed as **pointer-only** (manifest + source link, no seeding) |
| Spam, Sybil, vote stuffing | Publish rate limits per key; reputation from signed votes one per key per item+version (same design as embodied/NXDB commons); verified badge only for MFA-bound accounts |
| Illegal or abusive content | Child-safety core screen stays locked on all text and labels (owner D10); mature content follows its own switch; signed **revocation lists** (reuse NXDB/Private witness design) that nodes, hubs and gateways honour; report button |
| Resource abuse by seeding | Per-user caps on disk, upload rate and hours; seeding pauses on metered networks and on battery |
| Hub operator as single point of control | Listings and content are signed by publishers, so any node can serve them; hubs can hide items locally but cannot alter them |
| Leaking what a user downloads | Fetch from peers reveals interest in a CID (accepted risk, documented); option to fetch through a gateway only |

## 10. What goes in which repo

| Repo | Builds |
|---|---|
| **nexus-engine** | `crates/nexus-share` (manifest, canonical signing, CID/CAR, package build/verify, kind validators, LoRA compat + fit grades, lineage graph, local index), seeding/fetch over `nexus-swarm`, optional IPFS client (delegated routing, trustless gateway, Pinning Service API, local Kubo RPC), runtime routes `/v1/nexus/share/*`, CLI `nexus share publish|search|show|get|seed|lease`, desktop **Community** tab (cards, Markdown preview, filters, "fits my models", publish wizard with redaction diff) |
| **nexus-p2p-network** | Gateway hub routes (listings, index snapshots, leases, votes, reports, mirrors) built from the embodied-commons pattern; federation hub index exchange; Go node seeding/lease client; reuse contributor accounts for verified publishers |
| **nexus-p2p-ide** | Community panel in the IDE: browse/install skills, MCP toolkits, prompts, workflows, quorums into the workspace; publish from the workspace with the same wizard; LoRA/model items open in NEXUS |
| **nexus-p2p-private** | Master index of federations, signed revocation list authority, receipt-log witness for publish/revoke events, moderation queue, mirror policy for the always-on master |
| **nexus-database** | No new work at first: NXDB packs become kind `nxdb-pack`; `serve_packs` can later serve hub content |

## 11. Rows

Order: build the format and local side first, then peer sharing, then hubs, then IPFS, then models.

| Id | Repo | Task | Depends |
|---|---|---|---|
| CSH-0 | engine | This plan, pointer pages, memory note | - |
| CSH-1 | engine | **Done 2026-12-21.** `nexus-share` crate: `nexus-share-v1` manifest, RFC 8785 canonical form, Ed25519 + ML-DSA signing via `nexus-pq-sign`, file hashing, test vectors | 0 |
| CSH-2 | engine | **Done 2026-12-21.** CIDv1 (raw + dag-pb UnixFS) and CAR v1 read/write, chunker; vectors cross-checked against Kubo output | 1 |
| CSH-3 | engine | **Done 2026-12-21.** Kind registry + validators: quorum, settings (redacted), mcp, prompt, router, runtime, skill | 1 |
| CSH-4 | engine | **Done 2026-12-21.** Publish pipeline: redaction R01-R10 + secret scan, redaction report, README check, package build | 3 |
| CSH-5 | engine | **Done 2026-12-21.** LoRA kind: read `.nxu`, PEFT, GGUF LoRA; fill `compat`; shape fingerprint | 3 |
| CSH-6 | engine | **Done 2026-12-21.** Lineage graph (family/base/variant/artefact edges) from Discover metadata + own conversions | 5 |
| CSH-7 | engine | **Done 2026-12-21.** Fit grades against local models; "adapters that fit my models"; runtime load re-check | 5, 6 |
| CSH-8 | engine | **Done 2026-12-21.** Local index (FTS5) + search filters + signed index snapshots | 1 |
| CSH-9 | engine | **Done 2026-12-21** (preview text + desktop card; the tab is CSH-10). Safe Markdown renderer (desktop) + preview card | 1 |
| CSH-10 | engine | **Done in the cloud 2026-12-22 (PC recheck open):** desktop Community card on the Swarm page (`CommunityShare.tsx`): status, seed, local search with kind filter and README preview, manifest summary, fetch and install, add a listing; runtime routes `share/search`, `share/manifest`, `share/list` over `swarm/share/index.sqlite`. Publish wizard with secret review (`CommunityPublish.tsx`, route `share/pack`) and the community and IPFS switches added 2026-12-22. Hub client added 2026-12-22 (`share_hub.rs`, `CommunityHub.tsx`): listings of a hub, download of its copy, publish with optional upload, the master's revocation list obeyed. CSH-PC-3 ran on the PC 2026-12-22 (seed, search, fetch box, kill switch work; the invisible "Show README" button it found is fixed). Pack listings show the hub commons' replay votes (ENW-21, 2026-12-22). Open: PC recheck of that button and click-through of the wizard and hub card (CSH-PC-3b). Desktop Community tab: browse, search, preview, install, publish wizard | 4, 7, 8, 9 |
| CSH-11 | engine | **Done 2026-12-21:** `nexus-share` covers pack/verify/install/search/snapshot/preview; runtime routes `/v1/nexus/swarm/share/{status,seed,fetch}` (`share_routes.rs`); `nexus share` in the main CLI (`claude-rust/core/src/share_cli.rs`, [command page](../commands/nexus-share-cli.md)). CLI `nexus share …` | 4, 8 |
| CSH-12 | engine | **Done 2026-12-21:** block stores, protocol, multi-peer fetch with bans and resume, `share.community` switch and swarm routing (`nexus-swarm/src/community.rs`), CLI seed/fetch; CSH-12b runtime wiring (`nexus-runtime/src/share_node.rs`: seeding store as the manager's community hook, well-known community swarm id in adverts, `fetch_package` over live sessions, strikes for bad seeders; lab test `tests/share_community_lab.rs`). HTTP route and desktop button are CSH-10/11. Peer fetch/seed over `nexus-swarm` (block requests, parallel, resume, ban on bad block), caps | 2 |
| CSH-13 | engine | **Done 2026-12-22** (engine side): signed leases + availability (`lease.rs`), recruit picks and signed publisher-away requests (`recruit.rs`, CLI `recruit` / `away`); lease exchange through hubs is CSH-14/15; running the picks automatically from the desktop belongs to the Community card (CSH-10). Lease records, availability score, auto-recruit, publisher-away mode | 12 |
| CSH-14 | P2P-AI | **Partial 2026-12-22** (P2P-AI `community_hub.go`): listings, search, signed manifests, node sync, leases, delete, NBS-16 bench hook; Go reader `sharepkg`. Votes and "works with" reports done 2026-12-22 (`hub_votes.go`, `sharepkg/vote.go`); abuse reports go to the master (CSH-19). Package mirrors done 2026-12-22 (`hub_mirror.go`). Open: mirroring popular items automatically. Gateway hub routes `/v1/hub/*` (listings, snapshots, leases, votes, reports, mirror), off by default | 1, 8 |
| CSH-15 | P2P-AI | **Done 2026-12-22** (`hub_federation.go`): listings and leases between trusted members, verified twice, never re-shared. Federation exchange of index snapshots + leases (hello feature `hub_v1`) | 14 |
| CSH-16 | P2P-AI | **Done 2026-12-22** (`sharestore`, `cmd/p2pshare`): same store layout and key file as `nexus-share`, cross-checked. Go node seeding/lease client | 12, 14 |
| CSH-17 | P2P-AI | **Done 2026-12-22** (`hub_publishers.go`, `p2pshare publisher-proof`, `?verified=true`). Verified publisher badge from MFA contributor accounts | 14 |
| CSH-18 | Private | **Done 2026-12-22** (Private `hub_authority.ts`: signed revocation list, federation index, receipt-log witness; P2P-AI gateway reader `hub_revocations.go` polls and enforces it). Desktop runtime reads and obeys the list too (engine `share_hub.rs`, 2026-12-22). Master index, revocation authority, receipt-log witness for publish/revoke | 14 |
| CSH-19 | Private | **Done 2026-12-22** (Private `hub_moderation.ts`: public reports, admin decide with TOTP step-up, revoke rewrites the list; `npm run hub-mirror` mirror plan). Moderation queue + mirror policy on the master | 18 |
| CSH-20 | engine | **Done 2026-12-22** (nexus-share `ipfs.rs` settings + parsers; runtime `share_ipfs.rs` routing lookup, gateway CAR fetch, full install verification; live check found gateways and verified a CAR). Optional IPFS: delegated routing client, trustless gateway CAR fetch with local verification | 2, 12 |
| CSH-21 | engine | **Done 2026-12-22** (runtime `POST /v1/nexus/swarm/share/ipfs/pin`: Pinning Service API with the person's own token, local Kubo `dag/import` + `routing/provide`; lab-tested against mocks). Optional IPFS: Pinning Service API client (user's own service + token), local Kubo RPC provide/pin | 20 |
| CSH-22 | engine | **Done 2026-12-22** (`licence.rs`: registry lookup, notice file for attribution licences, pointer-only for unknown/no-host, seed refuses pointer-only, limits from signed sizes). Model kind: format allow-list, licence redistribution check, pointer-only listings, large-file fetch | 12, 20 |
| CSH-23 | IDE | **Done 2026-12-22** (IDE `core/src/community.rs`, `CommunityPanel.tsx`): search, signed item view, hash-checked text installs into the workspace; LoRA/model/pack kinds open in NEXUS; publish from the workspace (`community_publish.rs`, `PublishPanel.tsx`). Real windows are a PC check. Community panel (skills, MCP, prompts, workflows, quorums) + publish from workspace | 10 |
| CSH-24 | engine | **Done 2026-12-22** (`packs.rs`: nexus-embodb verifier for `embodied-pack`, nxdb `body_pack::verify` for `nxdb-pack`; pack compat block). Embodied-pack and NXDB-pack kinds wired to existing verifiers | 3 |
| CSH-25 | engine | **Done 2026-12-22** (`vote.rs`, `nexus-share vote` and `votes`; format in share-package-format.md 7a). Gateway vote routes are CSH-14. Votes and "works with" reports (signed, one per key/item/version, Wilson score) | 8, 14 |
| CSH-26 | engine | **Done 2026-12-22** (`dataset.rs`: `NEXUS_SHARE_DATASETS` switch, JSONL/CSV/TSV + README datasheet, PII screen, licence rules shared with models). Dataset kind (PII scan + licence), off by default | 4 |
| CSH-27 | all | Docs: feature pages, file formats, commands, security log, HistoryTest runs | each row |

## 11a. Part 2 (2026-12-22): what the newer capabilities make possible here, and what the hub still lacks

Owner ask (2026-12-22 11:44Z, this thread): brainstorm how the capabilities the other threads are adding connect to
the hub and whether each is worth it, brainstorm what else the hub needs, write it down and start building.

"Worth it" follows the owner's triangle (speed, accuracy, usage) plus safety. A row that depends on a measurement is
measured before it is built. Every row has **one owner**: a row that needs another thread's files names that thread
and is agreed with it first. Compared with P2P-AI `docs/roadmap/EMBODIED-NETWORK-PLAN.md` section 5a (ENW-20..34),
[the benchmark plan](NETWORK-BENCHMARK-SCORING-PLAN.md) (NBS) and
[the distillation and LoRA service plan](AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md) (DST, LTS), so that no
idea is listed twice.

### 11a.1 Gaps found on main before brainstorming (checked 2026-12-22)

- **Install stops at a folder.** The desktop fetches a package into `swarm/share/installed/<cid>/` and nothing more.
  No step hands a quorum to the quorum list, an adapter to the adapter library or a skill to the skill importer.
  (Closed the same day by CSH-46, CSH-48 and CSH-60.)
- **Fit grades are CLI only.** `nexus-share fit` and `search --fits-model` exist. The desktop card accepts a grade
  but nothing computes one, so the owner's first ask ("which model is this adapter for, what else does it fit") is
  not answered in the app. (Closed the same day by CSH-44.)
- **Desktop search is thin.** Words, kind, category and tag. Licence, size, publisher, post-quantum only, newest
  version only, score floors and sort are CLI only. (Closed the same day by CSH-45.)
- **Proof cannot travel with an item.** A `lora` package may hold one adapter file, `adapter_config.json` and docs.
  Signed benchmark or training records are refused as "file not allowed". (Closed by CSH-28.)
- **Votes, leases and recruiting are CLI only.**
- **The commons score on pack listings (ENW-21) was tested against a mock hub only.**

### 11a.2 Connections to the newer capabilities

| Id | Idea | Builds on | Worth it | Owner | Status |
|---|---|---|---|---|---|
| CSH-28 | **Proof records inside a package.** A package may carry an `evidence/` folder of signed records: benchmark results (`nexus-bench-result-v1`) and distillation records (`nexus-distil-plan-v1`, `-result-v1`, `-check-v1`). The reader checks every record with its own verifier and checks that the record names exactly this adapter or model file. The card then shows what was measured ("held-out loss 0.84 to 0.72, confirmed by 1 other signer"), never the publisher's own words | NBS records, DST records, the manifest's signed file hashes | **Yes.** Accuracy: people choose by proof they can re-check. Usage: a few small JSON files, checked locally, no network. Safety: a record about another file never counts | CSH (format rule, check, display). Record formats stay with NBS and DST | **Done 2026-12-26** (`nexus-share` `proof.rs`, search filter `with_proof`; runtime `share_proof.rs`, route `GET /v1/nexus/swarm/share/proof`; desktop "What was measured"; `nexus share proof`; format in [share-package-format, section 4d](../files/share-package-format.md); feature page section 4h). Checked with a real lesson between two real models, a second run of it and a real benchmark run ([gate](../commands/csh-proof-check.md)). Known limits: a signature says who reported a number, not that it is true; a benchmark record about an adapter does not say which model answered |
| CSH-29 | **Share a trained or distilled adapter in one step** (the hub half of LTS-5). After a kept distillation or LoRA job the person can say yes to "Share to the community": the `.nxu` is packed with its fit block, its lineage (base, teacher, parent adapter) and its proof records (CSH-28). Publishing stays a separate yes. An adapter trained on `private` data is not offered the step without an extra warning, because an adapter can reveal parts of its training data | LTS-5, DST-8, CSH-28, the publish route `share/pack` | **Yes.** It closes train, prove, share. The hub half is small once CSH-28 exists | DST thread owns the button and the call (LTS-5). CSH owns the pack interface it calls | **Hub half ready 2026-12-22**: put the `.nxu` and the files of `nexus-distil export` (plan, result, checks) into one folder, the records under `evidence/`, and call `POST /v1/nexus/swarm/share/pack` (first with `dry_run`, for the review). The button and the lineage text wait on LTS-5 |
| CSH-30 | **Distillation ledger records over the block exchange** (DST-9). A signer's records are content-addressed blocks, so seeders keep them available when the signer is offline; no new transport | DST-9, the CSH-12 exchange | **Later.** Worth it once two or more machines run distillation. Until then local ledgers are enough | DST thread (it tells this thread before it starts); CSH gives block fetch by content id | Built 2026-12-26 by the DST thread as its own request on the community session ([page](../features/training-record-swarm.md)), not as shared blocks: a signer's records stay available at every peer that believes it |
| CSH-31 | **Scores for hardware like mine.** A model listing shows the measured score and speed on this computer's hardware class, from host cards (NBS-43), and search can ask for "meets score X on hardware like mine" | NBS-43..45, the scores file `nexus-bench-scores-v1` | **Yes for showing.** Usage: nobody downloads 40 GB to learn it crawls here. Only measured numbers are shown | NBS thread owns the rule and the export; CSH stores and shows the rows | **Partial 2026-12-26**: showing is done ("On hardware like yours", `share_hardware.rs`, route `share/hardware`, rows of `nexus-bench-hardware-v1` from the records of the swarm, feature page 4q). Open: the search filter "meets score X on hardware like mine"; it waits until enough computers share results, because one or two hosts must not decide a search |
| CSH-32 | **The smallest listed model that is good enough.** Search sort "smallest first" among listings that meet a score floor: the hub-wide twin of NBS-47's pick among installed models | NBS-26 scores in the index, NBS-47 | **Yes, small.** Usage: less disk and memory for the same floor. Limit said on the card: listing scores are the network's, not this computer's | CSH | **Sort done 2026-12-22** with CSH-45 (`SortBy::Smallest`, `--sort smallest`, "Smallest first" in the desktop next to the score floor). Per-hardware scores on the card wait for CSH-31 |
| CSH-33 | **Scores in the IDE community panel.** The benchmark block (NBS-29) and the commons score of packs (ENW-21 leftover) on the IDE's item view | NBS-25 block, ENW-21 | **Yes, small.** Same facts in both apps | CSH builds it in its own panel file (IDE `CommunityPanel.tsx`), with the NBS thread's block text | **Done 2026-12-26** in the IDE (pull request 75 there: `community_scores.rs`, `CommunityScores.tsx`) |
| CSH-34 | **Quant facts on model listings.** The quant kinds inside a GGUF (Q4_K_M, IQ2_XS, ...) are read at pack time into the signed compat block, so they show and filter without a download. The desktop marks "runs natively here" from the runtime's own list of native low-bit kernels (BML-1), never from the publisher | BML-1 native low-bit kernels, `tensors.rs` header reader | **Label: yes, cheap** (usage: pick a quant this computer runs). **Badge: after the BML PC result.** A new compat field needs the Rust, Go and IDE readers changed together | CSH; the big-model thread owns the list of native kinds | **Label done 2026-12-26** as a tag, so older readers stay compatible (feature page section 4n). The badge waits for the BML PC result |
| CSH-35 | **Tool-call format on model listings** (PRC-19): which tool-call format the model's chat template speaks, read at pack time | PRC-19 formats | **Maybe.** Helps people who need tool calls. Build only if the format can be read from the header without loading the model; otherwise skip | CSH with the native-tools thread's detector | Check first |
| CSH-36 | **Pack intents in search.** A pack listing names the intents of its skills ("export a PDF") from the allow-listed intent tags (ENW-29), and search can ask for an intent. Gap bounties can then point at a hub listing | ENW-29 intent tag in packs, `packs.rs` | **Yes when gap bounties are built.** Cheap: one bounded list in the compat block | CSH (field and search); the NXDB thread owns the tags | **Done 2026-12-26**: as search tags (`can-print`), not a compat field, so older readers keep working (feature page 4p). A gap bounty can name a listing by this tag; the gap board itself belongs to the network |
| CSH-37 | **One score for packs.** The hub refuses its own "works" votes for the two pack kinds and shows only the commons replay score | ENW-21, P2P-AI `hub_votes.go` | **Yes, tiny.** Two scores for one pack would disagree; the replay score is the measured one | CSH | **Done 2026-12-26** in nexus-p2p-network (`hub_votes.go` answers 409 `scored_by_replays`); the desktop offers no vote for packs either |
| CSH-38 | **My other machines seed what I publish.** A person's always-on machine keeps their packages available with no pledge to arrange | Sheprd SHP-N1 signed fleet membership | **Yes, later.** The best availability gain for one publisher. Waits for SHP-N1 | CSH once SHP-N1 is built | Waiting |
| CSH-39 | **The `nexus` agent can search the hub.** An MCP tool finds a skill or adapter when the agent lacks one; installing is always held for the person's yes | MCP gateway, held tool calls (NTI-86) | **Maybe, measure first.** Listing text is untrusted and would enter the model's context (OWASP LLM01 prompt injection). Build only with summaries passed as marked untrusted data and a test set of hostile listings | CSH with the native-tools thread | Study |
| CSH-40 | **Sheets in packages.** `.nxs` sheets (plain text) are allowed as doc files, so a result sheet can sit beside the proof records | OMS-E1, OMS-E2 | **Small yes, after OMS-E2.** No new kind | CSH | Waiting |
| CSH-41 | **Media job plans as `workflow` listings**: one category `workflows/media` | the media job planner | **Yes, tiny,** once the plan file format is stable | CSH | Waiting |
| CSH-42 | **Shared repository memory or agent lessons** (Sheprd SHP-5, LRN) | SHP-5 | **No for now.** Memory holds private context, and redaction is not measured on this kind of text. If asked for later: `dataset` kind with the person's review | none | Not planned |
| CSH-43 | **Real-gateway test of the commons score.** `csh_hub_check.sh` starts the gateway with the embodied commons on, uploads a real pack and checks the score on the desktop route | ENW-21, `scripts/real/csh_hub_check.sh` | **Yes.** Test debt | CSH | **Done 2026-12-26** ([gate](../commands/csh-hub-check.md)): real pack, one measured replay by a second key, score seen in the search of another computer |

### 11a.3 Further features for the hub itself

| Id | Idea | Builds on | Worth it | Owner | Status |
|---|---|---|---|---|---|
| CSH-44 | **Fit grades in the desktop.** A listed adapter is graded against every model installed here (Exact, Same weights, Compatible variant, ...) with the plain reason, and search gets "only what fits my models" | `fit.rs`, `lineage.rs`, the runtime's models folder | **Yes, first.** It is the owner's first ask, and the logic exists | CSH | **Done 2026-12-22** (runtime `share_fit.rs`, routes `GET`/`POST /v1/nexus/swarm/share/fit`, `fits=mine` in search, desktop `ShareFit.tsx`; feature page section 4c). Known limit: `fits=mine` misses PEFT adapters that state neither a family nor a base hash. PC check: "Check against my models" with a real adapter |
| CSH-45 | **Full search in the desktop**: licence, largest size, newest version only, post-quantum only, score floor, sort (newest, score, smallest) | `index.rs` filters | **Yes, cheap.** The index already does it | CSH | **Done 2026-12-22** (search route filters `licence`, `max_bytes`, `latest`, `pq`, `publisher`, `min_score`, `score_type`, `min_type_score`, `bench_verified`, `sort`; "More filters" in the desktop; feature page section 4c) |
| CSH-46 | **Use an installed item.** One step puts a verified package where its kind belongs: an adapter on a model that it was shown to fit, a quorum in the quorum list, a skill in a skills folder that Develop can attach, a model in My Models. Other kinds show where the files are. (Corrected while building: the first text named `/v1/nexus/skills/import`, but that route takes signed mesh capsules, not `SKILL.md` folders; and a PEFT or GGUF adapter has to be fitted to the exact model file before any library can take it) | the quorum list, the adapter generations, `fit.rs`, direct loading | **Yes.** Usage: before, a fetched item sat in a folder. Safety: nothing is used by itself and nothing runs; every use checks signature, withdrawal and file hashes again | CSH | **Done 2026-12-22** (runtime `share_use.rs`, `share_installed.rs`, `adapter_bind.rs`; routes `share/installed`, `share/use`; desktop card "My community items"; `nexus share installed`, `use`; feature page section 4g). Checked with a real model: with a shared adapter in use it answers word for word like the same model with that adapter merged by another program |
| CSH-47 | **Update notices.** An installed item shows "a newer version is listed" (same publisher key and name). For text kinds the change is shown before updating. Never automatic | the index's version order, the `parent` field | **Yes, cheap.** Safety: a person sees what a skill update changes | CSH | **Done 2026-12-26** (`nexus-share` `Index::newer_versions`; runtime `share_update.rs`, route `GET /v1/nexus/swarm/share/changes`, field `update` of the installed list; desktop "What changes"; `nexus share updates` and `changes`; feature page section 4i; [gate](../commands/csh-update-check.md)). Found on the way and fixed: using a newer quorum wrote over changes of the person. Known limit: only versions listed on this computer are announced |
| CSH-48 | **Installed list with stop and remove**: what is installed, what uses it, stop using it, remove it. What the person changed since is kept | `share/status`, CSH-46 | **Yes, small.** Trying a stranger's item is only safe to offer when going back is one click | CSH | **Done 2026-12-22** with CSH-46 (routes `share/stop`, `share/remove`; `nexus share stop`, `remove`). Stopping an adapter brings back what the model used before |
| CSH-49 | **"Works with" both ways.** For a model I have: the listed adapters that fit it. For an adapter: the other listed variants of its base (quants, conversions) from the lineage graph | CSH-44, `lineage.rs` | **Yes.** The second half of the owner's first ask | CSH | **Done 2026-12-26** (`related.rs`, `share/related`, `ShareRelated.tsx`, section 4n) |
| CSH-50 | **Votes from the desktop.** "It worked" or "it did not", offered only after the item was used here | `vote.rs`, hub vote routes | **Yes.** It fills the "Reported working" grade with real reports | CSH | **Done 2026-12-26** (runtime `share_vote.rs`; desktop "Does it work?"; feature page section 4k). Known limits: one person can have several keys; terminal commands `nexus share works` and `broken` |
| CSH-51 | **Keep-available button.** "Keep this available for 14 days" signs a lease; recruit picks run by themselves when a publisher is away | `lease.rs`, `recruit.rs` | **Yes.** Availability is the owner's ask; today it needs the CLI | CSH | **Done 2026-12-26** (`share_keep.rs`, feature page section 4l): the button, "Items that need you" with the hub's list (`needs_keepers=true`, network pull request 830), and an opt-in switch that keeps such items by itself |
| CSH-52 | **Seeding storage budget.** One cap for the seeding store; when full, the least recently requested unpledged items go first. Pledged items stay until their lease ends | `blocks.rs` (a cap exists, removal does not) | **Yes.** A seeder's disk must not fill | CSH | **Done 2026-12-26** (`DiskBlocks::make_room`, `share_keep.rs`, "Space for sharing", section 4l) |
| CSH-53 | **Collections.** A signed list of items ("starter kit for an 8 GB laptop") as a new kind, installed with one review | manifest format | **Yes, medium.** Discovery. A new kind changes the Rust, Go and IDE readers together | CSH | **Engine done 2026-12-26** (`collection.rs`, `share_collection.rs`, `ShareCollection.tsx`, section 4o); one confirmation per item, not one for all. Hub and IDE readers follow in their repositories |
| CSH-54 | **Trusted publishers.** A list of keys the person trusts: a search filter and a notice when they publish | `index.rs` publisher filter, CSH-17 badge | **Yes, cheap** after CSH-45 | CSH | **Done 2026-12-26** (runtime `share_publishers.rs`, filter `trusted`; desktop "Publishers you trust"; feature page section 4j). Terminal: `nexus share trust` |
| CSH-55 | **Report a listing** from the desktop to the master's moderation queue (CSH-19) | Private `hub_moderation.ts` | **Yes, small.** Safety | CSH | **Done 2026-12-26** (`share_report.rs`, `ShareReport.tsx`, section 4m) |
| CSH-56 | **The hub mirrors popular items by itself** (CSH-14 leftover) within its storage cap | P2P-AI `hub_mirror.go` | **Later.** The rule needs real traffic numbers. Build when a public hub runs | CSH | Waiting |
| CSH-57 | **Publisher page**: every item of one key, the verified badge, first seen, conflicts | `index.rs` | **Small yes** | CSH | **Done 2026-12-26** (`GET /v1/nexus/swarm/share/publisher`; feature page section 4j). Known limit: the badge of a hub is not on the page |
| CSH-58 | **Search on the hub's side for very large hubs** | hub search route | **Not now.** Local search does not tell the hub what a person looks for; that privacy is worth more until listings pass roughly 50,000 | none | Not planned |
| CSH-59 | **A split model is one model** (added 2026-12-22 from the PC check). Large GGUF models are stored as several files and a vision model has its encoder in a file of its own. The fit check reads all files of a set as one model, shows one row for it, and names an encoder, an adapter file or a missing part for what it is | `fit.rs`, `split.no` / `split.count` in the GGUF header, the runtime's own split loader rules | **Yes.** True answers for the biggest models, which are the split ones; a wrong reason makes a person distrust the right ones | CSH | **Done 2026-12-22** (`fit.rs` `ModelRole`, `SplitName`; `share_fit.rs`; `nexus-share profile`, `fit`, `pack`, `verify`, `install`). Known limit: a split model has no single SHA-256, so "Check for an exact match" is not offered for it |
| CSH-60 | **Adapters on every model that can be loaded** (added 2026-12-22 while building CSH-46). Adapter generations worked on `.nexus` files only, but most people chat with GGUF, safetensors, Ollama or LM Studio models that load directly. The store now names a model the way it is served, and ties an adapter to the SHA-256 of the file that is really loaded | `adapter_generations.rs`, `direct_load.rs` | **Yes.** Without it "use this adapter" would have said no for most of the owner's models | CSH; used by Model Workshop (NT-05) and native formats (NFL) without a change on their side | **Done 2026-12-22** (`served_model.rs`). It also holds for adapters from the person's own training. Known limit: NXDB model folders cannot take adapters |

### 11a.4 Build order

1. CSH-44 with CSH-45 (fit grades and full search in the desktop). **Done 2026-12-22.**
2. CSH-46 with CSH-48 and CSH-60 (use, stop and remove an installed item). **Done 2026-12-22.**
3. CSH-28 (proof records), then tell the DST thread that CSH-29 is ready for LTS-5. **Done 2026-12-26.**
4. CSH-47 (update notices, **done 2026-12-26**), CSH-43 (real-gateway test), CSH-37 (one score for packs).
5. The rest in table order. Rows marked Waiting start when the row they wait on lands.

## 12. Owner decisions (auto-decided with the recommended option; easy to change later)

The owner prefers the recommended option so work keeps moving. Each is a switch or a default, not a one-way door.

| Id | Question | Decided (recommended) | Alternatives |
|---|---|---|---|
| CSH-D1 | Native IPFS-compatible formats, or embed a full IPFS node? | **Native formats + small client** (CIDs/CAR/delegated routing/trustless gateways/pinning API); use the user's own Kubo if present | Embed a full IPFS implementation (bigger, more attack surface) |
| CSH-D2 | IPFS default | **Off**; one switch in Settings, also off under Offline Mode | On by default |
| CSH-D3 | Seed what you download? | **Ask once**, default caps 20 GB disk, 2 MB/s up, not on metered/battery | Always on / never |
| CSH-D4 | Default lease length for temporary providers | **14 days**, renewable | 7 / 30 days |
| CSH-D5 | Weight formats allowed | **GGUF, safetensors, .nxm/.nexus, .nxu, NXDB only** | Also pickle-based (refused: code execution risk) |
| CSH-D6 | Gated / no-redistribute models | **Pointer-only listing** (no seeding) | Block listing entirely |
| CSH-D7 | Datasets | **Later, off by default** (CSH-26) | Include from start |
| CSH-D8 | Who can publish | **Any signed key; verified badge for MFA contributor accounts** | Accounts only |
| CSH-D9 | Remote images in README previews | **Off by default, switch per user** | On |
| CSH-D10 | First item kinds to ship | **Quorum, LoRA, skill, router, settings** (small files), then packs, then models | Models first |

## 13. Tests and PC checks (planned)

Built so far (CSH-1..7): `cargo test -p nexus-share` (33 unit + Kubo 0.39 vector test) and
`scripts/real/csh_real_lora_fit.sh` (real PEFT adapter vs real Qwen2.5 0.5B / 1.5B headers, hybrid-signed package,
Kubo cross-check). PC checks to list, not queue (owner PC has a memory fault): **CSH-PC-1** run the real-fit script
on Windows (paths, `\\?\` long paths, key file ACL); **CSH-PC-2** grade an adapter against the owner's LM Studio /
Ollama GGUF library on A: (`nexus-share fit` over each file).

**CSH-PC-1 result (2026-12-21, engine c7edc21be, archived as partial):** the Windows half PASSED: `cargo test -p
nexus-share` 53 passed; Ed25519 and ML-DSA key files owner-only; a 273-character folder packs and installs; plain
and `\\?\` paths install; one changed byte in `content.car` gives `bad_block` and an edited `manifest.json` gives
`bad_signature`, with nothing installed. The real-fit script, the Kubo cross-check and CSH-PC-2 were not run (they
wait on the owner's OK for the model download). Fixes from that run: `pack` now removes the unsigned staging
`content/` copy (`--keep-staged` keeps it), and the real-fit script pins the adapter's full SHA-256 and fixed
Hugging Face revisions for every download.

**CSH-PC-1/2 second run (2026-12-21, engine c7edc21be, owner OK'd downloads):** CSH-PC-1 PASSED all 6 checks of the
real-fit script under Git Bash with the full SHA-256 (Kubo not run); `python3` needed a shim on Windows. CSH-PC-2
FAILED on the owner's Ollama store: all 56 GGUF blobs gave `no_weights`, because single files were recognised only by
a `.gguf` name and Ollama names blobs `sha256-<hash>`. Header-only copies graded correctly (control
compatible_variant, slowest 135 ms); 23 said only "no layer blk.0.attn_k". Fixes: a single file is GGUF by its
magic bytes; the reason now names fused q/k/v (`attn_qkv`), latent attention, hybrid/recurrent blocks, missing
blocks or attention-free models (still Incompatible: an adapter for separate q/k/v cannot be applied to them); the
script finds `python3`, `python` or `py -3`. Re-check **CSH-PC-2b**: `nexus-share fit` directly over each Ollama blob
and the LM Studio library on A:, expecting no `no_weights` for GGUF blobs.

**CSH-PC-2b PASSED (2026-12-21, engine 1ffd14d2b):** 56 of 56 Ollama GGUF files graded with a reason and none gave
`no_weights`; the old "no layer" group now reads as fused q/k/v, fewer layers or hybrid blocks; two non-GGUF store
files over 20 MB correctly gave `no_weights`; `csh_real_lora_fit.sh` passed 7/7 on Windows with no Python shim.
Open: the LM Studio library (no LM Studio folder found in the top two levels of A:) and the Kubo cross-check on the PC.

**CSH-PC-3 (to run, 2026-12-22):** desktop click-through of the Community card on Windows: turn on the peer swarm and
`share_community`, pack a small LoRA into `swarm/share/packages/`, Seed it (native confirmation shows), Search finds it,
"Show README" renders, "Get this" fills the fetch box with the summary and labels; on a second node, Fetch and install
lands in `swarm/share/installed/<CID>` and the last-fetch badge reads `done`.

**CSH-PC-3 result (2026-12-22):** seeding, search, the fetch box and the swarm kill switch work. One bug: "Show
README" was invisible (a button with a label but no text). Fixed the same day.

**CSH-PC-3b (to run):** on Windows, both themes: (1) "Show README" is visible and opens the README; (2) publish
wizard: check a folder with a planted fake token, the review names file, line and kind, sign after accepting;
(3) hub card: save a hub address, the key field is a password field and comes back empty, "Get new listings" shows
a count, "Get from the hub" installs, "List on the hub" publishes; (4) the IDE Publish tab.

**CSH-PC-3b result (2026-12-22, engine 5e7e037e5, IDE 8e9cdf3): partial.** Passed in light and dark: "Show README",
the publish wizard, "Get from the hub", "List on the hub", new listings and changing the hub, the replay badge, and
the IDE Publish tab. The Kubo cross-check (Kubo 0.43.2) passed 9 of 9 and the LM Studio library fit passed (26 GGUF
files answered with a reason, none `no_weights`). Not run: listing from the IDE (needs a key typed into a password
field) and fetch on a second node. Five findings:

| # | Finding | Status |
|---|---|---|
| 1 | A `SKILL.md` with Windows line endings (every skill checked out by git on Windows) is refused as `bad_skill`, in the IDE and in `nexus-share pack` | **Fixed 2026-12-22**: the header is read with LF or CRLF and with a byte order mark; no file is rewritten (feature page 4d) |
| 2 | Signing in the desktop test copy (`--nexus-data-dir`) put its key into the person's real `~/.nexus/share-keys` | **Fixed 2026-12-22**: such a copy keeps its keys in `<data folder>/share-keys`; the usual folder is unchanged for everyone else (feature page 4e) |
| 3 | The desktop drops `NEXUS_SHARE_HUB_KEY` from the runtime it starts | **Documented 2026-12-22**, not changed: the desktop drops every inherited `NEXUS_*` variable on purpose (CWE-15, CWE-454), so with the desktop the key is typed into the hub form, and the variable works for a runtime you start yourself (feature page 4b). Also **fixed**: with an empty variable the status said the key came from the environment while the saved key was used; key and status now come from one decision, and an unusable variable never falls back to the saved key |
| 4 | The hub download, folder check and signing confirmations show raw request text | **Fixed 2026-12-22**: every community confirmation is plain sentences and labelled lines that name each value that decides; a listing is named by its address, computed from the text that is sent (`claude-rust/core/src/describe_share.rs`, feature page 4f) |
| 5 | Five vision projectors and the second part of a split model are described as "it has fewer layers" | **Fixed 2026-12-22** with CSH-59: the encoder of a vision model, an adapter file and a missing part are named for what they are, and a split model whose files are together is read and graded as one model (feature page, section 2) |

Found while fixing 2 and **fixed 2026-12-22** as row `SWM-20` of [`PEER-SWARM-PLAN.md`](PEER-SWARM-PLAN.md): a
`--nexus-data-dir` copy also used the person's usual swarm folder (packages, listings, hub settings with the saved key,
and the peer identity). It now has its own in `<data folder>/peer-swarm`, with the swarm off until someone accepts it
there. The usual data folder is unchanged. How to keep the old folder for a copy that is in regular use:
[`commands/claude-rust.md`](../commands/claude-rust.md#a-copy-with-its-own-data-folder).

**CSH-PC-3c (to run, after the fixes above):** on Windows, with the desktop test copy started with
`--nexus-data-dir=A:\nexus-tests\...`: (1) note the files and their change times in
`%USERPROFILE%\.nexus\share-keys`; (2) in the copy, check and sign a skill folder that git checked out (CRLF): the
review opens and signing works; (3) `<data folder>\share-keys\share-ed25519.pk8` now exists and only your account
may read it (`icacls`); (4) `%USERPROFILE%\.nexus\share-keys` has the same files and change times as in step 1;
(5) the publisher key shown for the new package differs from the one a package signed in the normal desktop
shows; (6) `nexus-share pack` on the same CRLF skill works, and `nexus-share install` of that package gives files
equal to the source (`fc /b`); (7) on an adapter listing, "Check against my models" lists the installed models with
a grade and a reason (the PC step of CSH-44): a vision projector (`mmproj`) says it is the picture or sound encoder
that goes with a model, a split model is one row and is graded like a whole model, and no row says "fewer layers";
(8) the swarm of the copy (`SWM-20`): before starting it, note the SHA-256 of `%APPDATA%\nexus\swarm.json` and of
every file in `%APPDATA%\nexus\swarm` (a missing file counts as "none"); in the copy the Swarm page shows the swarm
off and no node id, and the Community page lists none of the usual packages and no hub; `icacls` on
`<data folder>\peer-swarm` names only your account; after the run the noted hashes are the same; then
`nexus-runtime swarm --settings <data folder>\peer-swarm\swarm.json identity` prints another node id than
`nexus-runtime swarm status` prints for the usual folder (only if one exists there: do not create one);
(9) confirmations in plain words: check a folder, sign it, get a package from the hub, offer it to peers and list it on
the hub; each dialog names the folder or package, the address and who is contacted, and none shows program text such
as `{"source":`; (10) hub key: type a key into the hub form, the card says "saved on this computer", the key field
comes back empty, and the desktop's log and the confirmation do not contain the key.

**CSH-PC-3c so far (2026-12-22, engine 267cd3dd):** step 6 PASSED (pack and install of a skill with CRLF files work,
both files are byte for byte those of the source). The steps that need the screen are prepared and wait for the PC.

**CSH-PC-4 (to run, engine main with CSH-46 or later; CPU only, no GPU work):** "My community items" on Windows with a
real adapter, in the desktop test copy (`--nexus-data-dir=A:\nexus-tests\...`), so the usual folders stay as they are.
Material: a small chat model as GGUF, for example `SmolLM2-135M-Instruct-f16.gguf` from
`bartowski/SmolLM2-135M-Instruct-GGUF` (revision `09816acd5d99df7be770d85ea30822623dab342c`, SHA-256
`f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57`), and a public PEFT adapter for it, for example
`picard47at/SmolLM2-135M-Instruct-TaiwanChat` (Apache 2.0, revision `aeea46aabcffd14cb3d7307e9cebcae09db4bb35`,
`adapter_model.safetensors` SHA-256 `3c38931c9c4b804e8fda1bfd6376a3fa6695b28a9f9e94f131ad3122915c4ac3`), packed with
`nexus-share pack --kind lora`; a model from an Ollama or LM Studio folder that the test copy can see, if there is one
(a test copy usually sees empty ones, then test models do). (1) install the package, open Swarm: the card shows it
with size, licence and publisher key and "Use with a model"; (2) the fit list opens, a fitting model has "Use", an encoder
or a model of another size has none; (3) press "Use": the dialog of Windows names the adapter, its address and the model;
"No" changes nothing; (4) "Yes": the badge says "In use" or "Starts at the next load", the strongest change is shown, and
the model's answer to a fixed question at temperature 0 changes; (5) restart the app: still in use, same answer; (6) "Stop
using": the first answer is back; (7) use it again, then "Remove from this computer": the dialog names the item, the first
answer is back, the folder in `swarm\share\installed` is gone; (8) the SHA-256 of the model file is the same before and
after; (9) a quorum shows up in Runtime › Quorums with the key in its author line and is gone after "Stop using"; (10) a
skill: "Add to my skills", "Attach in Develop", type `@` in a Develop chat; change its `SKILL.md`, stop it: the message
names the folder in `skills-kept`; (11) a model package shows up in My Models as `hub--...` and can be loaded; stop it
while an answer is being written: a plain sentence, nothing half done; (12) light and dark, and a narrow window.

- Unit: manifest canonical form and signature vectors; CID/CAR vectors equal Kubo's; every kind validator with
  hostile inputs (oversize, path traversal names, bad UTF-8, secrets, script labels); fit-grade table cases.
- Integration (cloud): two to three NEXUS nodes on loopback publish, index, fetch from each other, kill the publisher,
  fetch from a lease holder; bad-block provider gets banned; lease expiry drops availability.
- Optional IPFS (cloud, if egress allows): fetch a known CID through a trustless gateway and verify locally.
- LoRA: real small adapter on a small base, check Exact / quantised base / variant / incompatible grades and the
  runtime's load refusal on mismatch (LiveCodeBench-style score delta for `tested_on`, owner's main method).
- PC (owner's Windows PC, A: drive): Community tab click-through, seeding caps, firewall prompt, second-machine LAN
  fetch when available.

## 14. Limitations and known risks

- No anonymity: peers see which CIDs you fetch or serve (same as IPFS). Documented; gateway-only fetch is the option.
- Public IPFS availability depends on others; the hub's own tiers (T1-T4) are what NEXUS can count on.
- Free pinning tiers change terms; the app never hard-codes one and shows the user's own quota.
- "Works with" reports can be wrong or gamed; the runtime's load check is the final word.
- Model redistribution licences are complex; when unsure the listing is pointer-only.
