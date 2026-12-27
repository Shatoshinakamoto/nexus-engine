# Community sharing hub: core packages, IPFS-compatible ids, LoRA fit grades, search and previews (CSH-1..CSH-9)

Status: **Experimental, core built 2026-12-21** (crate `crates/nexus-share`, command `nexus-share`). Plan:
[roadmap/COMMUNITY-SHARING-HUB-PLAN.md](../roadmap/COMMUNITY-SHARING-HUB-PLAN.md). Format:
[files/share-package-format.md](../files/share-package-format.md). Command: [commands/nexus-share.md](../commands/nexus-share.md).
Built 2026-12-21 later the same day: the local listing index with full-text search, filters and signed index
snapshots (CSH-8), README previews plus the desktop preview card (CSH-9), and the search/index commands (CSH-11 part).
Also built: block stores, the block request protocol and a resumable multi-peer fetch with per-block checks, the
`share.community` swarm switch and request routing (CSH-12; the runtime wiring followed as CSH-12b), and signed
provider leases with availability counts (CSH-13). Runtime seeding/fetch over live swarm sessions (CSH-12b), the
gateway hub routes (P2P-AI CSH-14..17) and the model-kind licence checks (CSH-22: registry lookup, licence file for
attribution licences, pointer-only for unknown or no-redistribute licences, no seeding of pointer-only items, size
limits from the signed file sizes) are built, and so are datasets (CSH-26: off unless you turn them on, see section 6,
JSONL/CSV/TSV plus a datasheet, personal-data screen, same licence rules as models). The optional public IPFS
client (CSH-20/21) is built too: off unless `NEXUS_SHARE_IPFS=on`, it finds trustless gateways through Delegated
Routing V1, fetches CARs and verifies them locally, and pins on the person's own pinning service or local Kubo
(runtime routes `/v1/nexus/swarm/share/ipfs/*`, section 4a). The desktop Community card (CSH-10) was added
2026-12-22. The nexus-share crate itself has no network code (its `ipfs` module only builds URLs and parses answers).
Also 2026-12-22 (plan part 2): fit grades in the desktop (CSH-44: "Check against my models" on every adapter
listing, runtime route `/v1/nexus/swarm/share/fit`) and the full search filters in the desktop (CSH-45: licence,
size, score, sort, post-quantum only, older versions and "only adapters that fit my models"); see section 4c. And the
card "My community items": use, stop and remove what you installed, with adapters on every model you can load (CSH-46,
CSH-48, CSH-60); see section 4g. And "What was measured": an adapter or a model can carry the signed records of its
training and of benchmark runs, and NEXUS says which of them count (CSH-28); see section 4h.
2026-12-26: report an item (CSH-55, section 4m), what goes with what and the quant of a model before the download (CSH-34,
CSH-49, section 4n), and collections (CSH-53, section 4o).

## 1. Overview

People can share quorums, LoRA adapters, skills, router setups, redacted setups, MCP toolkits, prompts, runtime
presets and (later) packs and model files as one kind of **share package**: a signed manifest plus content files.
This core makes those packages and checks them:

- **One manifest format** (`nexus-share-v1`) with title, summary, README for the preview, categories, tags, licence,
  a hash and IPFS content id for every file, labels (contains scripts, mature) and a hybrid signature.
- **Content ids that equal IPFS's**: the same folder gets the same CID as `ipfs add -r --cid-version=1` (Kubo 0.39),
  and the CAR file is byte-identical to `ipfs dag export`. So any IPFS node or gateway can serve a NEXUS package,
  and NEXUS checks every block itself.
- **Kind checks** for each item kind, so a package that installs is one NEXUS can actually use.
- **Publish step** that removes secrets and personal details, and by default stops and lists them.
- **Signed test records**: an adapter or a model can carry what was measured about it, signed by the person who measured
  it, so that a claim such as "better at sums" can be checked instead of believed.
- **LoRA details and fit grades**: what base model an adapter states, which layers it changes with which sizes,
  and how well it fits each of the person's models (Exact, Same weights, Compatible variant, Reported working,
  Same family untested, Unknown, Incompatible).

## 2. How it works

```mermaid
flowchart LR
  S["person's folder"] -->|"stage: copy, redact, kind check"| T["staging copy"]
  T -->|"hash files, UnixFS DAG"| M["unsigned manifest"]
  M -->|"sign Ed25519 (+ ML-DSA-65)"| SM["manifest.json canonical"]
  T -->|"export"| C["content.car"]
  SM & C --> P[("any provider: peer, hub, IPFS")]
  P -->|"install: verify signature, re-hash blocks, root CID, file hashes, kind check, compat"| I["new folder"]
  A["LoRA compat block"] --> F{"fit grade"}
  MP["model profile: GGUF / safetensors headers"] --> F
  L["lineage graph"] --> F
```

Modules: `canonical.rs` (signed JSON text), `manifest.rs` (fields, checks, sign/verify), `cid.rs` + `unixfs.rs` +
`car.rs` (content ids, DAGs, CAR), `kinds.rs` (per-kind checks), `publish.rs` (stage/redact, export, install),
`tensors.rs` (header readers, HF<->GGUF layer names), `lora.rs` (adapter compat), `lineage.rs` (family/variant
graph), `fit.rs` (model profiles, grades), `proof.rs` (which signed test records a package may hold).

**Fit grades.** Shapes decide first: every layer the adapter changes must exist in the model with the same input
and output size (HF names such as `model.layers.0.self_attn.q_proj` and GGUF names such as `blk.0.attn_q` are mapped
to one naming, so an HF adapter is checked against a GGUF quant and the reverse). Then: the model's hash equals the
adapter's stated base hash → **Exact**; linked by quantised/converted lineage edges from trusted sources →
**Same weights**; otherwise → **Compatible variant** ("may be a different fine-tune"). When the model's layers cannot
be read: at least 3 signed reports with Wilson lower bound ≥ 0.5 → **Reported working**; same family → **Same
family, untested**; else **Unknown**. Only the first three allow one-click apply.

**What counts as one model (CSH-59, 2026-12-22).** A model saved in several files (`<name>-00001-of-00009.gguf`, or
the shards of a safetensors model) is read as one model: the layers of all its files count, and any one of the files
stands for the whole. GGUF files must each state the same number of files and their own place, and no layer may
appear twice; a link, a missing file or a file of another model means the set is not complete, and then the grade is
**Unknown** instead of a wrong "does not fit". The picture or sound encoder that comes with a vision model
(`mmproj-*.gguf`) and an adapter saved as GGUF are recognised by their own header and are named as what they are. In
a package folder, one GGUF model (one file or a complete set) may have its encoder beside it.

**Search (CSH-8).** `index.rs` keeps every verified manifest in one SQLite file (`items`, `item_cats`,
`item_tags`, FTS5 table `items_fts`). Filters: kind, category (a top category also matches its sub-categories),
tag, licence, "fits my models" (base family or exact base digest of the person's models), size, publisher keys,
post-quantum only, mature switch (off by default), newest version only. Results are ranked by BM25 when there is
search text, else newest first. Benchmark scores (NBS-26, 2026-12-22): `nexus-share index-scores` loads a
`nexus-bench export` file and search gains `--min-score`, `--type`/`--min-type-score`, `--bench-verified` and
`--sort score|type|value` (see [network benchmark scoring](network-benchmark-scoring.md)); manifests are unchanged.
One publisher signing two different manifests for the same name and version is a
**conflict**: the first stays and the second is reported. **Index snapshots** (`snapshot.rs`, format
`nexus-share-index-v1`) are signed pages of up to 1,000 manifests (900 KiB budget, 1 MiB cap) that nodes hand each
other; the page signature only says who curated it, and each entry is verified again on its own before it is
stored, so a page with one forged entry adds the others and rejects that one.

**Previews (CSH-9).** `preview.rs` returns the package README (256 KiB cap, UTF-8, control characters removed,
symlinks refused) or a plain README built from the signed manifest with Markdown characters escaped. The desktop
card `claude-ui/src/components/SharePreview.tsx` shows the listing fields, labels and fit grade, and renders the
README with the shared safe renderer `claude-ui/src/lib/markdown.tsx` (React text nodes, no raw HTML, link
allow-list) without a Run button; `src/lib/sharePreview.ts` shape-checks listings and turns Markdown image syntax into a plain
link so no remote image loads.

**Fetch and seeding (CSH-12).** `blocks.rs` keeps verified blocks in memory or on disk (one file per CID, folder
0700, temp file + rename, re-hashed on every read, total cap = the seeding cap of CSH-D3). `exchange.rs` defines two
requests, HAVE (up to 256 CIDs, answer is a bitmap) and GET (one CID, answer is the block, at most 1 MiB), a `serve`
function that answers from a store after the caller's access decision, and `Fetch`, a resumable fetch engine without
I/O: it walks what is already held, hands out missing CIDs per peer (8 in flight each), checks every delivered block
against its CID, bans a peer on its first wrong block and asks someone else, and caps bytes and blocks. `fetch_from`
drives it with one thread per peer. In the swarm (`crates/nexus-swarm/src/community.rs`) request types 48/49 go to a
`CommunityServer` that checks `share.community`, consent, the kill switch and the shared upload cap on every request.
Installing from fetched blocks (`publish::install_from_blocks`) runs every install check again.

**Runtime wiring (CSH-12b).** With `share_community` on in `swarm.json`, `nexus-runtime serve` opens the block store
`swarm/share-blocks/` (owner-only, 20 GB cap) and hands it to the swarm manager as its community hook
(`crates/nexus-runtime/src/share_node.rs`, `DiskAnswer`). The manager then lists the node under one well-known
swarm id, `SHA-256("NEXUS-SHARE-COMMUNITY-V1")` (`community::community_swarm`), with capability `share.community`,
and answers block requests from peers. One shared id keeps adverts small and does not tell the network which
packages a node holds. `share_node::fetch_package` verifies the signed manifest, looks the community id up at the
pinned rendezvous servers (LAN peers are already known), opens sessions to up to 8 seeders
(`SwarmManager::community_sessions`), runs the fetch engine over them and installs with `install_from_blocks`. The
fetched blocks stay in the store, so the node seeds the package from then on: a third node still gets it after the
publisher has left. A seeder that sends a bad block is banned for that fetch and gets a swarm strike; after three
strikes the manager refuses it. Turning the switch on or off restarts the manager, because its switches and advert
are fixed at start.

**Leases (CSH-13).** `lease.rs`: a provider signs `nexus-share-lease-v1` "I serve manifest M / root R from `from` to
`until`" (default 14 days, at most 30, never post-dated). `availability` counts distinct provider keys with a lease
in force (one per key), marks the state healthy (3+), fragile or unavailable, and sets `recruit` when fewer than 3
providers remain or all leases end within 2 days (publisher-away mode).

**Votes and "works with" reports (CSH-25).** `vote.rs`: anyone signs `nexus-share-vote-v1` "item version M works /
is broken", optionally "... with T" (a model, quant or runtime). `tally` keeps one vote per key and target (newest
wins), drops the publisher's own key, and ranks targets by the Wilson lower bound, so 2 of 2 ranks below 90 of 100.
Format: [share-package-format.md section 7a](../files/share-package-format.md).

## 3. How it is secure

| Threat (STRIDE) | Control | Standard |
|---|---|---|
| Forged or altered manifest (S, T) | Ed25519 over the canonical manifest without `sig`, optional ML-DSA-65 (both required when present), domain `nexus-share-v1`; only the canonical text is accepted, so one manifest CID names one text | CWE-347, NIST SC-13, FIPS 204, RFC 8032 |
| Altered content from a provider (T) | every CAR block re-hashed against its CID; root CID, each file's SHA-256, size and CID, and the file list must equal the manifest; kind check and derived `compat` re-run on install | CWE-345, NIST SI-7 |
| Malicious code (E) | pickle formats and native executables refused in every kind (by extension and magic bytes); scripts only in `skill`/`mcp` and always labelled; nothing runs on install | CWE-502, CWE-94, CWE-506 |
| Path tricks (T, E) | path segments allow-listed `[A-Za-z0-9._-]`, no leading dot; links refused; output folders must be new | CWE-22, CWE-59 |
| Leaking secrets when publishing (I) | nexus-redact rules on every text file; publish stops with the list unless the person applies the cleaned copy; original folder never changed; report hash signed | CWE-532, CWE-200, CWE-798, NIST AU-9 |
| Resource exhaustion (D) | manifest 256 KiB, canonical depth 16, safetensors header 64 MiB, GGUF counts capped, CAR section 2 MiB, install bytes/blocks/files capped, DAG depth capped | CWE-400, CWE-409, CWE-674, CWE-789 |
| Over-trusting "works with" claims (OWASP LLM09) | grades graded by evidence; reports need ≥ 3 and Wilson bound; publisher lineage edges excluded from "same weights" by default; runtime load check stays final | OWASP LLM09 |
| Spoofed built-in quorum (S) | `is_builtin: true` refused in shared quorums | CWE-290 |
| Log/terminal injection (R) | titles and summaries plain text without control characters; error codes fixed, file names sanitised | CWE-117, CWE-150 |
| SQL / FTS5 query injection from search text or filters (T, I) | every value bound; run-time SQL joined only from fixed fragments; search words reduced to quoted alphanumerics; categories, tags, digests, keys allow-listed | CWE-89, CWE-74, ASVS V5.3.4 |
| Forged listings inside a snapshot (S, T) | page signature (domain `nexus-share-index-v1`) plus per-entry manifest verification; optional issuer allow-list | CWE-345, CWE-347 |
| Equivocation (same name+version, two contents) (S) | first manifest stays; later one reported as conflict | NIST SI-7 |
| Index flooding (D) | 200,000-row cap, 200 results per search, 16 words of 64 chars | CWE-400 |
| Hostile README (T, I) | no HTML, no scripts, no Run button, images become links (nothing fetched), 256 KiB cap, control/bidi characters removed | CWE-79, CWE-94, CWE-150, NIST SC-7 |
| Browsing history exposure (I) | index file created owner-only (0600) | CWE-276, NIST AC-3 |
| Poisoned blocks from a peer (T) | every block hashed against its CID before it is stored; the sending peer is banned for the fetch; disk blocks re-hashed on read and dropped when changed | CWE-345, CWE-494, NIST SI-7 |
| Block request abuse (D, I) | `share.community` off by default, checked per request with consent and kill switch; denied peers learn nothing; 256 CIDs per HAVE, 1 MiB blocks, 16 KiB requests, shared upload cap | CWE-400, CWE-770, CWE-200, NIST AC-3 |
| Planted links in the block folder (T) | store folder must not be a link; names are the CID text only; temp + rename | CWE-59, CWE-22, CWE-367 |
| Fake availability (S) | leases signed (domain `nexus-share-lease-v1`), bounded lifetime, one per key; availability only steers seeding, content is still checked by CID | CWE-347, CWE-613 |
| Vote stuffing, fake "works with" (S, T) | votes signed (domain `nexus-share-vote-v1`), one per key per item version and target, publisher's own key ignored, Wilson lower bound; votes are a hint, content is checked by CID and the runtime's load check is the final word | CWE-347, OWASP API6, NIST SI-7 |
| Forged or altered embodied / NXDB pack (T) | `embodied-pack` via nexus-embodb `pack` + `pack_v2`, `nxdb-pack` via nxdb `body_pack::verify`: signatures, Merkle root, every segment, v2 items, `NEXUS_REQUIRE_PQ`; re-verified on install and compared with the signed compat block; the pack key is shown, never trusted by the share signature | CWE-345, CWE-347, NIST SI-7, AC-3 |
| Hostile vote text (T) | `with` allow-listed, `note` 280 characters without control characters, 16 KiB cap, canonical bytes only | CWE-20, CWE-117, CWE-400 |
| Hostile search text or listing id from the app (T, I) | search words and filters length-capped and allow-listed before the index binds them; the listing CID parsed by its own parser and the install folder named by its canonical text; route errors are fixed codes | CWE-20, CWE-22, CWE-89, CWE-209 |
| Fetching something unexpected from the desktop (E) | the card shows the signed manifest's kind, licence, size, signature and the scripts/mature labels before the button; seed, fetch and list need the shell's native confirmation; the runtime verifies again | CWE-345, NIST AC-3, AU-2 |
| Publisher key theft (I) | PKCS#8 key file owner-only (0600 / owner-only DACL), checked private on load | CWE-732, NIST SC-12 |
| Reading any file through the fit routes (I, E) | a model is named by a plain file name that must be one of the files the runtime itself listed in its models folder; no path is built from the request; links are not listed and the file is opened without following a link; unknown body fields are refused | CWE-22, CWE-59, CWE-20, NIST SI-10 |
| Wrong "Made for this model" (T) | the adapter's facts come from the signed manifest, verified again on every call; a remembered model hash counts only for the same size and change time; the open file must be the listed one before and after reading; the grade never applies anything | CWE-345, CWE-367, NIST SI-7 |
| Tying up the disk or the hashing lock (D) | hashing only on request, one file at a time (409 `busy`), streamed off the async threads; the lock is held by the job itself, so a client that disconnects cannot leave it taken; at most 200 models graded, 512 hashes remembered | CWE-400, CWE-667, CWE-770 |
| Learning which models are installed (I) | the fit routes and `fits=mine` need the management token; the POST refuses other origins; `model-hashes.json` is owner-only | CWE-200, CWE-306, CWE-352, CWE-732, NIST AC-3 |
| "Fits my models" answering everything (T) | with no installed model, or none with a readable family or hash, the answer is an empty list (an empty filter would mean no filter to the index) | CWE-636 (fail closed) |
| Signing other bytes than the reviewed ones (T) | a skill's header check reads around Windows line endings and a byte order mark; no file is ever rewritten, so the signed SHA-256, size and CID are those of the file on disk that the person reviewed | CWE-345, CWE-353, NIST SI-7 |
| A test or portable copy signing as the person (S, R) | NEXUS Desktop started with `--nexus-data-dir` gives its runtime its own key folder (`<data folder>/share-keys`); the usual key is neither read nor written, there is no fallback to it and no key is copied | CWE-668, NIST SC-12, SP 800-57 (one key, one purpose) |
| A test or portable copy joining the network as the person (S, I) | the same copy gets its own peer swarm folder (`<data folder>/peer-swarm`): its own peer identity, its own packages, listings and hub settings, and the swarm off until someone accepts it in that copy; the folder is made readable by its owner only before anything is written into it, on Windows too, where another drive would let every account in | CWE-668, CWE-732, CWE-276, NIST AC-3, AC-6 |
| A confirmation that hides what will happen (S, R) | the desktop's own dialog names every value that decides what is read, signed, sent or downloaded, in plain sentences; a listing is named by its address, computed in the shell from the exact text that is sent; a field the dialog does not know, or a value of the wrong type, still shows the whole request | CWE-451, CWE-345, CWE-150, CWE-636 |
| A file of another model lending its layers (T) | the files of a split GGUF model are read together only when each states the same count and its own place and no layer repeats; names are built from the file's own name and a number, links are not followed, at most 4,096 files | CWE-345, CWE-22, CWE-59, CWE-400 |
| One stuck pack blocking every later one (D) | the one-pack lock is held by the job itself and freed when it ends or panics, also when the app that asked has gone away | CWE-667, CWE-400 |
| A stranger's item used without your decision (E, T) | nothing is used by itself; the routes need the management token and refuse other origins; the desktop shell asks in its own dialog; the request carries the signed listing that you saw, and only this item is used | CWE-862, CWE-352, CWE-306, NIST CM-11, AC-3 |
| Files changed after the download, or an item withdrawn since (T) | every use checks the signature, the withdrawal list and the hash of each file again; the bytes that are hashed are the bytes that are used, on a private copy | CWE-345, CWE-494, CWE-367, NIST SI-7 |
| A shared adapter that breaks or drowns the model (T, D) | every layer must exist in the model with the same size, unknown training options refuse the whole adapter, only attention and MLP projections may change; at most 50 percent change to one layer (measured), rank 128, 512 MiB; the update verifier runs again at every load, and a refused adapter means the plain model | CWE-20, CWE-754, CWE-400, OWASP LLM03, LLM04 |
| This installation's signature on a stranger's adapter (S, R) | the prepared adapter keeps the address of its item, is shown as "Community adapter", and network training never offers it as this node's own training | CWE-345, NIST AU-10 |
| An item that takes the place of something of yours, or a name that leads elsewhere (T) | quorum ids, skill folders and model names are built from allow-listed words with a prefix of their own; only another version of the same package by the same key may replace what was made before; links are never followed | CWE-22, CWE-59, CWE-73 |
| A shared quorum whose texts show something else than they say (S) | control and direction characters are taken out of its name, author, description, tags and every seat before it is saved, so what you read is what the model gets; the publisher's key stands behind the claimed author | CWE-451, CWE-150, CWE-290 |
| A refused request that ends the running one (D) | the guard that gives the lock back exists only for the request that took it | CWE-362, CWE-667 |
| Good numbers of another model beside this file (S, T) | a test record is accepted only when it names a file of the package by content id; a training result must also name the base model that the adapter states; the rule runs before packing, at every install, and again when the records are shown | CWE-345, NIST SI-7 |
| Made-up or changed measurements (S, T) | every record carries its own signature over one canonical text, and the format is part of it; the readers of nexus-bench and nexus-distil recompute what follows from the numbers; unsigned text cannot lie in that folder at all | CWE-345, CWE-347, NIST AU-10 |
| One person who confirms their own work with several keys (S) | checks by the trainer's and the publisher's key never count, one key has one vote, a disagreement stands, and the card says that keys are free and how many are on the person's own list; a key is never called a person | CWE-345, CWE-451, OWASP LLM09 |
| Private details inside a test record (I) | the search of the publish step covers the records too; a hit refuses the package, because a cleaned record would have a broken signature | CWE-200, CWE-532 |
| Too many or too large records (D) | 32 records, 512 KiB each, 4 MiB together, checked from the signed list before anything is read | CWE-400, CWE-770 |
| Scripts in a shared skill (E) | copied without the executable bit, never started; Develop reads the folder only after you attach it | CWE-829, CWE-732 |
| Losing your own changes when an item is stopped or updated (D) | a quorum or skill folder that changed since is kept, and the answer names it | NIST SI-7, CP-9 |
| A later version that brings something you never agreed to (T, E) | nothing is fetched, used or replaced by itself; new scripts, another licence, another base model and a weaker signature are named first; the changed lines are shown before you choose | CWE-829, CWE-494, NIST CM-3, CM-11 |
| Somebody poses as the publisher with a higher version (S) | only the same key with the same name and kind counts, and a withdrawn version is not offered | CWE-345 |
| Hidden instructions in a changed line (S, T) | characters that nobody can see, or that turn the direction of a text, are written out as `[U+200B]`; whatever is cut, left out or not compared is stated | CWE-451, CWE-150 |
| Two huge texts that keep the runtime busy (D) | files up to 256 KiB, 2,000 changed lines a file, 16 million line pairs and 256 KiB of shown text for one answer; the cost is known before the work starts | CWE-400 |
| Somebody learns what you have installed (I) | the notice comes from the list on this computer; no question is sent to anybody | CWE-200 |
| A damaged record of what is in use (T) | an unknown field or a wrong form makes the whole record count as damaged; then nothing is replaced or deleted until you moved it away | CWE-636, CWE-20 |

## 4. How to use it

```bash
cargo build -p nexus-share
# Describe an adapter and grade it against a model you have.
target/debug/nexus-share inspect-lora ./my-adapter            # PEFT folder, .nxu or GGUF LoRA
target/debug/nexus-share fit --adapter ./my-adapter --model ./qwen2.5-0.5b-instruct-q4_k_m.gguf
# Publish: pack + sign (keys are created owner-only on first use), then verify and install elsewhere.
target/debug/nexus-share pack ./my-adapter --out ./pkg --kind lora --name my-adapter --version 1.0.0 \
  --title "My adapter" --summary "What it does." --licence Apache-2.0 --key-dir ~/.nexus/share-keys --pq
target/debug/nexus-share verify ./pkg --require-pq
target/debug/nexus-share install ./pkg --to ./installed-adapter
```

An adapter from your own lesson or from a [LoRA job](lora-training-service.md#sharing-an-accepted-adapter): let
`nexus-distil share` write the folder first. It adds the README with the signed numbers, the licence text and the records,
and asks again when the training data was not public.

`./pkg` then holds `manifest.json` (signed), `content.car` (what providers serve) and `redaction-report.json`.
The staged `content/` copy is removed after packing unless `--keep-staged` is given (it is unsigned and never
read by `verify` or `install`).

Search and previews:

```bash
nexus-share index-add ./pkg/manifest.json --index ~/.nexus/share-index.sqlite
nexus-share search "sql helper" --index ~/.nexus/share-index.sqlite --kind lora \
  --fits-model ~/models/qwen2.5-0.5b-instruct-q4_k_m.gguf --latest
nexus-share snapshot --index ~/.nexus/share-index.sqlite --key-dir ~/.nexus/share-keys --out ./snap
nexus-share index-merge ./snap/page-0001.json --index ./other-index.sqlite --issuer <issuer-key-hex>
nexus-share preview --manifest ./pkg/manifest.json --content ./installed-adapter
```

Seeding, fetch and leases (local block stores stand in for swarm peers in the CLI):

```bash
nexus-share seed ./pkg --store ~/.nexus/share-blocks            # keep a package available
nexus-share fetch --manifest ./pkg/manifest.json --store ./my-blocks \
  --peer-store /mnt/peer-a/blocks --peer-store /mnt/peer-b/blocks --to ./installed
nexus-share lease --manifest ./pkg/manifest.json --key-dir ~/.nexus/share-keys --out lease.json --days 14
nexus-share availability --manifest ./pkg/manifest.json lease.json other-lease.json
nexus-share vote --manifest ./pkg/manifest.json --key-dir ~/.nexus/share-keys --out vote.json \
  --works --with Qwen/Qwen2.5-0.5B-Instruct --note "loads and answers"
nexus-share votes --manifest ./pkg/manifest.json vote.json other-vote.json
```

Over the swarm through the runtime (CSH-11; `share_community` on in `swarm.json`, management token in
`$NEXUS_TOKEN`). Packages to seed go in `swarm/share/packages/<name>/` next to the swarm settings; fetched packages
land in `swarm/share/installed/<manifest CID>/`:

```bash
nexus-share pack ./my-adapter --out ~/.config/nexus/swarm/share/packages/my-adapter --kind lora ...   # as above
curl -s -H "Authorization: Bearer $NEXUS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"package":"my-adapter"}' http://127.0.0.1:11436/v1/nexus/swarm/share/seed
# On another node: hand over the signed manifest text exactly as published.
jq -Rs '{manifest: .}' manifest.json | curl -s -H "Authorization: Bearer $NEXUS_TOKEN" \
  -H 'Content-Type: application/json' -d @- http://127.0.0.1:11436/v1/nexus/swarm/share/fetch   # 202
curl -s -H "Authorization: Bearer $NEXUS_TOKEN" http://127.0.0.1:11436/v1/nexus/swarm/share/status
```

| Route | Body | Answer |
|---|---|---|
| `GET /v1/nexus/swarm/share/status` | none | `running`, `store_bytes`, `store_cap`, `packages`, `installed`, `last` (fetch state and result) |
| `POST /v1/nexus/swarm/share/seed` | `{"package": "<plain folder name>"}` | `root_cid`, `blocks`; 422 with the refusal code (`not_found`, `is_link`, `no_manifest`, `root_mismatch`, signature codes) |
| `POST /v1/nexus/swarm/share/fetch` | `{"manifest": "<signed manifest text>"}` (at most 256 KiB) | 202 `manifest_cid`; 409 when community sharing is off, 429 while another fetch runs, 422 for a bad manifest |
| `GET /v1/nexus/swarm/share/search` | query `q` (≤ 200 chars), `kind`, `category`, `tag` (`[A-Za-z0-9/._-]`, ≤ 80), `mature` (`true` shows mature listings), `limit` 1..100 (default 50), `offset`, and the CSH-45 filters of section 4c | `running`, `listings` (newest version per publisher and name) from `swarm/share/index.sqlite`; 422 for a bad value |
| `GET /v1/nexus/swarm/share/fit` | query `cid` (a listed `lora` package) | `adapter` (format, rank, changed layers, stated base) and `models`: one row per installed model with its grade and reason, best first (section 4c) |
| `POST /v1/nexus/swarm/share/fit` | `{"cid": "<listed lora package>", "model": "<file name from the GET answer>"}` | `model`: that row again after the file was read once for its SHA-256; 409 `busy` while another file is read |
| `GET /v1/nexus/swarm/share/manifest` | query `cid` | `manifest` (signed text, for the fetch button) and `preview` (`markdown`, `generated`, `truncated`: the installed package's README, else a page made from the signed fields); 404 when not listed |
| `POST /v1/nexus/swarm/share/list` | `{"manifest": "<signed manifest text>"}` | `added` (`new`, `duplicate` or `conflict`); 422 for a bad manifest |

**Desktop Community card (CSH-10, 2026-12-22).** The Swarm page has a Community card
(`claude-ui/src/components/CommunityShare.tsx`, helpers `src/lib/communityShare.ts`). While community sharing runs it
shows the seeding store use, the packages ready to seed and the installed count, the last fetch result, a search box
with a kind filter over the local listing index (each result is the CSH-9 preview card; "Show README" loads the
preview from the runtime), "Get this" (puts the listing's signed manifest in the fetch box), a seed picker, and a
fetch box that summarises a pasted manifest (kind, version, licence, files, size, signature type, labels) before
"Fetch and install" or "Add to my listings". Seed, fetch and list are sensitive bridge actions: the shell asks with a
native confirmation first. Packages this node seeds or installs are listed automatically. Listings from other nodes
arrive by pasted manifests today; signed index pages exchanged between nodes are the hub rows (CSH-14..17).

**Publish wizard (CSH-10, 2026-12-22).** The Community card's "Publish a package" part
(`claude-ui/src/components/CommunityPublish.tsx`, checks in `src/lib/communityPublish.ts`) works in two steps:

1. **Check folder** sends the form to `POST /v1/nexus/swarm/share/pack` with `dry_run: true`. Nothing is written. The
   answer names every finding by file, line and kind (never the secret itself), and the files that could not be
   scanned.
2. **Sign package** stays off until you accept the cleaned copy when something was found. Any edit to the form drops
   the review, so what you sign is what you reviewed. The signed package lands in `swarm/share/packages/<name>-<version>`
   and can then be seeded. Your own folder is never changed.

| Route | Body | Answer |
|---|---|---|
| `POST /v1/nexus/swarm/share/pack` | `source` (absolute folder), `kind`, `name`, `version`, `title`, `summary`, `licence`; optional `categories`, `tags`, `mature`, `pointer_only`, `source_urls`, `apply_redaction`, `dry_run`, `hybrid` (also sign with ML-DSA-65) | `package` and `review` (dry run) or `packed` (`manifest_cid`, redaction count); 422 with a fixed code such as `secrets_found:N:files` or `secrets_in:title` |

Signing keys are made owner-only on first use in `~/.nexus/share-keys`, or in the folder named by
`NEXUS_SHARE_KEY_DIR`. Back that folder up: it is your publisher identity. The route needs the management key, and the
desktop asks with a native confirmation first (CWE-862).

### 4a. Optional public IPFS (CSH-20/21)

The saved switch `share_ipfs` in `swarm.json` (Swarm page, or `nexus-runtime swarm set share_ipfs on`) turns this on
too. The environment variable wins when it is set. The Community card shows the state and offers "get from IPFS" and
"pin" when it is on.

Off by default (decision CSH-D2) and refused while Offline Mode is on. Settings are environment variables of the
runtime:

| Variable | Default | Meaning | Security note |
|---|---|---|---|
| `NEXUS_SHARE_IPFS` | off | `on` / `1` / `true` turns IPFS use on | off = no IPFS request at all |
| `NEXUS_SHARE_IPFS_ROUTERS` | `https://delegated-ipfs.dev` | Comma list of Delegated Routing V1 endpoints, or `none` | https DNS names or loopback http only; invalid = refused |
| `NEXUS_SHARE_IPFS_GATEWAYS` | `https://trustless-gateway.link` | Comma list of trustless gateways tried first, or `none` | same rule; routing-found gateways must be DNS names on 443 with TLS (IP literals dropped) |
| `NEXUS_SHARE_IPFS_KUBO` | none | Your own Kubo RPC, e.g. `http://127.0.0.1:5001` | loopback only (the RPC can change the node) |
| `NEXUS_SHARE_PINNING_URL` | none | IPFS Pinning Service API base of the service you chose | https DNS name or loopback http |
| `NEXUS_SHARE_PINNING_TOKEN` | none | That service's access token | secret: keep it in your secrets store; never logged or returned |

Routes (management token):

```bash
H="Authorization: Bearer $NEXUS_API_KEY"
curl -s -H "$H" http://127.0.0.1:11436/v1/nexus/swarm/share/ipfs/status
# Fetch a package by its signed manifest from IPFS gateways (202; result in status "last").
jq -Rs '{manifest: .}' manifest.json | curl -s -H "$H" -H 'Content-Type: application/json' \
  --data-binary @- http://127.0.0.1:11436/v1/nexus/swarm/share/ipfs/fetch
# Pin a packed package from swarm/share/packages/<name> (pinning service and/or local Kubo import + provide).
curl -s -H "$H" -H 'Content-Type: application/json' -d '{"package":"my-adapter"}' \
  http://127.0.0.1:11436/v1/nexus/swarm/share/ipfs/pin
```

The fetch looks up providers of the package root, tries the configured gateways and then those routing found (at
most 8), downloads `?format=car` into a temporary file capped by the signed sizes, and installs it with the full
checks; a tampered CAR is refused and the next gateway is tried. Pinning applies the licence rules (pointer-only
and no-redistribute packages are never pinned).

### 4b. Optional community hub (CSH-10, CSH-18)

A hub is a P2P-AI gateway run with `GATEWAY_HUB=on`. It keeps signed listings so that people who are not online at
the same time can still find each other's items, and it can hold a copy of the files. A hub is never required:
peers, IPFS and pasted manifests work without one. No hub is set by default.

In the desktop: Swarm page, Community card, "Community hub". Enter the hub's https address and, when the hub asks
for one, your access key. "Get new listings" pulls what is new into the local search. On a search result, "Get from
the hub" downloads the hub's copy and installs it with the full checks. On a package you signed, "List on the hub"
publishes its listing; "Also upload the files" sends the bytes too (the hub allows that for admin keys only).
This works with the peer swarm turned off.

```mermaid
flowchart LR
  D[Desktop card] -->|management routes| R[nexus-runtime]
  R -->|GET /v1/hub/manifests, POST /v1/hub/listings, CAR| H[Hub: P2P-AI gateway]
  R -->|GET /v1/hub/revocations| M[Federation master]
  R --> I[(share/index.sqlite)]
```

Routes (management token; every POST needs a native confirmation in the desktop):

| Method | Path | Body | Answer |
|---|---|---|---|
| `GET` | `/v1/nexus/swarm/share/hub/status` | none | settings without the key, `key` = `none` / `saved` / `environment` / `invalid`, last sync, fetch and publish results, revocation list age and counts, installed items that are now revoked |
| `POST` | `/v1/nexus/swarm/share/hub/settings` | `url`, `access_key`?, `mature`?, `revocations_url`?, `revocations_key`? | 200; an empty `url` removes the hub |
| `POST` | `/v1/nexus/swarm/share/hub/sync` | `{}` | 202; result under `last` in the status |
| `POST` | `/v1/nexus/swarm/share/hub/fetch` | `{"manifest": "<signed manifest text>"}` | 202 |
| `POST` | `/v1/nexus/swarm/share/hub/publish` | `{"package": "<folder name>", "files": false}` | 202 |

| Setting | Type | Default | Allowed | Security note |
|---|---|---|---|---|
| `url` | text | none | an https DNS name, or loopback http for a hub on this computer | no other address is ever asked; redirects are not followed (CWE-918) |
| `access_key` | text | none | 8 to 512 printable characters | a secret: sent only to this hub; a changed address drops the saved key; never returned or logged (CWE-522) |
| `mature` | true/false | false | | off = mature listings are not asked for and are skipped if sent |
| `revocations_url` | text | none | same rule as `url` | the federation master's address |
| `revocations_key` | text | none | 64 hex characters | the master's Ed25519 public key; both revocation fields are set together |

**Giving the key.** With NEXUS Desktop, type the key into the "Access key" field of the hub form: the runtime saves
it in `hub.json`, readable by your account only. For a runtime you start yourself (a service, a server),
`NEXUS_SHARE_HUB_KEY` in its environment gives the key without saving it to disk and wins over a saved one; keep it in
your secrets store. NEXUS Desktop does not pass that variable on: it drops every inherited `NEXUS_*` variable from the
programs it starts, so a variable set by something else on the computer cannot change what they do (CWE-15, CWE-454)
and no key reaches them by accident (CWE-526). `key` in the status says which one is in use; an empty variable counts
as not set. No key is ever logged. The files are described in
[files/share-hub-files.md](../files/share-hub-files.md).

Revocations: with both revocation fields set, the runtime fetches the master's signed list at each sync and again
when the held list is older than 5 minutes before a fetch. Items and publishers on the list are not listed, not
downloaded (from peers, IPFS or the hub) and not seeded. A list signed by another key, or older than the one held,
is ignored. If the master cannot be reached the last good list stays in force. Items already installed are not
deleted: the hub card names them so you can decide.

Embodied and NXDB packs (ENW-21): a hub that also runs the embodied commons says how many people replayed a pack
and whether it worked. Each sync asks the hub's `GET /v1/embodied/hub` and keeps the answer in
`share/hub-commons.json`; search results of kind `embodied-pack` or `nxdb-pack` then carry `commons`
(`score` in thousandths, `ok_votes`, `fail_votes`, `warning`), and the card shows "Hub commons: 9 of 10 replays
worked". The desktop collects no second vote for these kinds. A hub without a commons is not an error.

```bash
H="Authorization: Bearer $NEXUS_API_KEY"; B=http://127.0.0.1:11436/v1/nexus/swarm/share/hub
curl -s -H "$H" -H 'Content-Type: application/json' -d '{"url":"https://hub.example.org"}' "$B/settings"
curl -s -H "$H" -H 'Content-Type: application/json' -d '{}' "$B/sync"
curl -s -H "$H" "$B/status"
```

### 4c. Fit grades and the full search in the desktop (CSH-44, CSH-45)

**Which of my models is this adapter for?** Every search result of kind `lora` has a button "Check against my
models". It asks the runtime to grade the adapter against each model file in the models folder with the same rules
as `nexus-share fit` (section 2) and lists the models best grade first, each with its badge and plain reason, for
example "Compatible variant: every changed layer exists with the same sizes" or "Does not fit this model: layer
blk.0.attn_q is 1536x1536 in the model but 896x896 in the adapter".

- Only the models' headers are read for this (layer names and sizes, family). No weight file is read whole.
- An adapter that names its base file by SHA-256 (`.nxu` adapters do) can only be told "Made for this model" once
  the model's own SHA-256 is known. Such rows get the button "Check for an exact match (reads the whole file
  once)". The runtime then reads that one file, remembers the result in `swarm/share/model-hashes.json` (valid
  while the file's size and change time stay the same) and answers the new grade. One file is read at a time.
- A model saved in several files is one row, under the name of its first file and with the size of all files. When
  a file of the set is missing the row says "Cannot tell" and why, and it changes by itself once the file is there.
  Such a model has no exact-match check: the hash of one file does not name the model.
- A picture or sound encoder (`mmproj-*.gguf`) is listed as "Does not fit this model" with the reason that it goes
  with a model and is not the model itself.
- A model whose layers this reader cannot see (`.nexus`, `.nxm`, `.dbrt`) is listed as "Cannot tell". After its file
  was read, a matching base file gives "Others report it works" with the reason, never one click: the adapter
  library's own verifier decides when the adapter is applied.
- A grade is advice for choosing. Nothing is installed or applied by looking at it.

```mermaid
flowchart LR
  C[Community card: Check against my models] -->|shareFit / shareFitHash| R[nexus-runtime share_fit]
  R -->|signed manifest, verified again| I[(share/index.sqlite)]
  R -->|headers only| M[models folder]
  R -->|one file, on request| H[(share/model-hashes.json)]
  R -->|grades + reasons| C
```

**More filters.** "More filters" on the Community card opens the rest of the search that was command line only:

| Control | Query key | Allowed | What it does |
|---|---|---|---|
| Only adapters that fit my models | `fits=mine` | `mine` | only `lora` listings whose stated base family, or stated base file, is among the models installed here; with no models the answer is empty, never everything |
| Sort | `sort` | `newest` (default), `score`, `type`, `value`, `smallest` | `smallest` orders by the signed package size (CSH-32); `type` needs `score_type` |
| Largest size | `max_bytes` | a byte count | hides larger packages (the signed total of the files) |
| Licence | `licence` | an SPDX expression, `[A-Za-z0-9.+() -]`, at most 64 characters | exact match |
| Smallest score | `min_score` | 0 to 1000 | only listings with a loaded NEXUS Universal Score at least this high (NBS-26) |
| What a pack can do | `tag` | `can-` and an action, such as `can-print` (section 4p) | only packs with a skill for this action |
| Post-quantum signed only | `pq=true` | true/false | only listings that also carry an ML-DSA-65 signature |
| Also show older versions | `latest=false` | true/false | every version, not only the newest per publisher and name |
| (API only) | `publisher` | 64 lowercase hex | one publisher key |
| (API only) | `score_type`, `min_type_score`, `bench_verified` | a type signature such as `t2t`; 0 to 1000; true/false | the per-type benchmark filters of `nexus-share search` |

The closed button says how many filters are set ("More filters (2 set)"), so a narrowed list is not mistaken for
everything.

```bash
H="Authorization: Bearer $NEXUS_API_KEY"; B=http://127.0.0.1:11436/v1/nexus/swarm/share
# Basic: adapters for the models I have, smallest first.
curl -s -H "$H" "$B/search?fits=mine&sort=smallest"
# Common: MIT adapters under 64 MiB.
curl -s -H "$H" "$B/search?kind=lora&licence=MIT&max_bytes=67108864"
# Grades of one listed adapter for my models, then an exact check of one model file.
curl -s -H "$H" "$B/fit?cid=$CID"
curl -s -H "$H" -H 'Content-Type: application/json' -d "{\"cid\":\"$CID\",\"model\":\"qwen2.5-0.5b-q4.gguf\"}" "$B/fit"
```

Answer of the fit routes: `adapter` = `format`, `rank`, `targets` (count of changed layers), `base` (`name`,
`family`, `architecture`, `sha256`, each may be null); each model row = `name`, `file`, `bytes`, `format`, `family`,
`grade` (`exact`, `same_weights`, `compatible_variant`, `reported_working`, `same_family_untested`, `unknown`,
`incompatible`), `label`, `reason`, `one_click`, `hashed`, `hash_helps`; `more` is true when more than 200 models
exist (the 200 smallest are graded). The desktop shows "one click" only when its own grade table agrees.

### 4d. Skill files with Windows line endings

A skill's `SKILL.md` starts with a header between two `---` lines that names the skill (`name:`) and says what it
does (`description:`). The check reads that header whether the file has Unix line endings (LF), Windows line
endings (CRLF, which git on Windows writes when `core.autocrlf` is on) or a byte order mark at the start (which
some Windows editors add). Before 2026-12-22 only LF was accepted, so every skill checked out on Windows was
refused as `bad_skill` in NEXUS Desktop, in the IDE and in `nexus-share pack` (PC finding CSH-PC-3b).

Nothing is converted. The package holds your files byte for byte, and the signature covers those bytes, so what
you reviewed is what is signed. Two things follow:

- The same skill saved once with CRLF and once with LF is two different packages with two addresses. To get one
  address on every computer, pin the line endings in the skill's repository, for example with a `.gitattributes`
  line `*.md text eol=lf`.
- Installing runs the same check again, so a build older than 2026-12-22 refuses a CRLF skill on install
  (`bad_skill`) even though the package is valid. For a skill that everybody should be able to install, publish
  the LF form until the older builds are gone.
- The model card reader (`lineage::card_parents`) accepts the same three forms.

The JSON kinds (`quorum`, `router`, `settings`, `mcp`) accept CRLF as well. A byte order mark in a JSON file is
still refused (`bad_json`), because the programs that later read those files refuse it too: save the file as
"UTF-8" without the mark.

### 4e. Where the publisher key and the community folder are kept

| Who starts the runtime | Publisher keys | Community and peer swarm folder |
|---|---|---|
| You, or NEXUS Desktop with its usual data folder | `~/.nexus/share-keys` (Windows: `%USERPROFILE%\.nexus\share-keys`), the folder `nexus-share` examples and the IDE use, so you have one publisher identity | `swarm/` next to `swarm.json` in `~/.config/nexus` (Windows: `%APPDATA%\nexus`) |
| You, with `NEXUS_SHARE_KEY_DIR` or `NEXUS_SWARM_SETTINGS` set | that folder; an empty value counts as not set | `swarm/` next to that settings file |
| NEXUS Desktop started with `--nexus-data-dir=<folder>` (a portable copy or a test copy) | `<folder>/share-keys` | `<folder>/peer-swarm/swarm/`, next to `<folder>/peer-swarm/swarm.json` |

A copy with its own data folder is a separate publisher: the first time it signs, it makes a new key in its own
folder, and your usual key is neither read nor changed. Before 2026-12-22 such a copy wrote its new key into your
usual folder (PC finding CSH-PC-3b). If you want a portable copy to sign as you, copy `share-ed25519.pk8` (and the
ML-DSA key file beside it, when you sign hybrid) into `<folder>/share-keys` yourself and keep both readable by your
account only; the runtime refuses a key file that others can read.

The same copy is also a separate computer to the community: since 2026-12-22 (plan row SWM-20) it has its own peer
identity, its own signed packages, listings and hub settings, and its swarm is off until someone accepts it there.
Your usual folder is not moved, copied or deleted. If you have been using such a copy regularly, it starts with a new
peer identity after the update; how to keep the old one is in
[commands/claude-rust.md](../commands/claude-rust.md#a-copy-with-its-own-data-folder).

NEXUS Desktop never passes its own environment on to the runtime: every inherited `NEXUS_*` variable is dropped,
and the runtime gets only the values of the launch plan (CWE-15, CWE-454). Setting `NEXUS_SHARE_KEY_DIR` or
`NEXUS_SWARM_SETTINGS` before starting the desktop therefore changes nothing; use `--nexus-data-dir`, or start the
runtime yourself.

```bash
# The gate that checks 4d and 4e on a real runtime (docs/commands/csh-keys-check.md).
bash scripts/real/csh_keys_check.sh target/debug/nexus-runtime target/debug/nexus-share
```

### 4f. What NEXUS Desktop asks before it acts

Every community action that reads a folder, signs, sends or downloads opens a dialog of the operating system, drawn
by the desktop itself and not by the page. Since 2026-12-22 these dialogs are plain sentences and labelled lines;
before, four of them ended with the request as program text (PC finding CSH-PC-3b).

| Action | What the dialog names |
|---|---|
| Check a folder | folder, package kind, name and version, title, summary, licence, categories, tags, adult mark, source; and that nothing is written or sent |
| Sign a folder | the same, plus whether found secrets are removed or stop the signing, and which signatures are made |
| Offer a package to peers | package name, and that peers can then see and download it |
| Download from peers, public IPFS or the hub | what the listing says about itself (package, title, licence, size, publisher key, scripts, adult mark), its address, who sees the request, and that it is installed only when the signature and every file match |
| Add a listing to the search | the same summary; nothing is downloaded |
| List on the hub | package name, and whether only the listing or also the files are sent |
| Publish on public IPFS | package name, and that public copies cannot be taken back |
| Use an installed item | what the use changes for this kind of item, for an adapter the model whose answers change, then what the listing says about itself and its address |
| Remove an installed item | its address, and that every use stops, the installed copy is deleted, and your own models and other items stay as they are |

"Stop using" asks nothing: it only ends a use that you started, and one click brings it back.

The lines under "What the listing says about itself" are claims of the publisher: the signature is checked by the
runtime afterwards, before anything is installed or used. The listing address is computed by the desktop from the text that
is sent, so it always names the listing that will be used.

### 4g. Use, stop and remove what you installed (CSH-46, CSH-48, CSH-60)

The Swarm page has a card "My community items". It lists everything that was installed from the community on this
computer, what uses each item, and one button that puts it to use. Nothing is used until you choose it, and nothing
in a package is ever run by this card.

| Kind | Button | What it does | What "Stop using" does |
|---|---|---|---|
| LoRA adapter | Use with a model | opens the fit list of section 4c; a model with a proven fit has a "Use" button. That model then answers with the adapter | the model answers as it did before the adapter |
| Quorum | Add to my quorums | the quorum appears in Runtime › Quorums, marked as a community quorum, with the first 8 characters of the publisher's key in the author line | takes it out again |
| Skill | Add to my skills | copies the files to your skills folder; "Attach in Develop" then lets your Develop chats read this one folder | deletes the copy |
| Model | Show in My Models | the model appears in My Models as `hub--<package name>` | takes it off the list |
| Router setup, settings, MCP toolkit, prompt and the rest | none | the card shows the folder with the files. A router setup or an MCP toolkit changes how NEXUS itself works or names programs to run, so you look at the files and decide | |

"Remove from this computer" stops every use of the item and deletes its installed copy. "Use" and "Remove" open a
dialog of the operating system first (section 4f). An item that the hub's authority has withdrawn is marked
"Withdrawn" and can only be stopped and removed; a use that exists goes on until you stop it.

**Your own changes are kept.** A community quorum that you edited stays in your list when you stop it, and a skill
folder in which you changed or added a file is moved to `skills-kept` instead of being deleted. The same holds when a
newer version takes the place of the one you changed: your quorum moves to `mine-<package>-1` and gets "(your changes)"
behind its name. The answer names what was kept.

**What happens to an adapter.** Community adapters come in three file formats (PEFT, GGUF and `.nxu`) and are made for
a base model, not for your exact file. When you choose a model, the runtime

1. checks the listing's signature, the list of withdrawn items and the hash of every installed file again;
2. reads the layer sizes of your model and maps every layer of the adapter to it. Every layer has to match in name
   and size, and keeps the strength its author gave it. An adapter that cannot be carried over exactly is refused
   with the reason; no layer is ever left out quietly;
3. writes the result in NEXUS's own update format (`.nxu`), signed with this installation's own key and tied to the
   SHA-256 of your model file, and marks it with the address of the community item it came from;
4. runs the same check on it as on every other NEXUS update, and measures how strongly each layer changes. More than
   50 percent for one layer is refused, because a stronger change usually comes from a damaged or wrongly scaled
   adapter. Above 20 percent the card says that the adapter changes the model strongly;
5. brings a loaded model in line at once. A model that is not loaded uses the adapter from its next load on.

The file of your model is never written. A model uses one adapter at a time: when you use another one, the earlier one
is switched off, and it comes back when you stop the newer one. The same holds for adapters from your own training,
which stay in Model Workshop › Passive training. When the model file is replaced by another version, the adapter is not
used any more, the model answers without it, and the card says why.

**Every model you can load can take an adapter (CSH-60).** That is `.nexus` and `.nxm` files, and also GGUF files,
safetensors folders, Ollama and LM Studio models that NEXUS loads straight from their own file (switch "Direct
loading" under Runtime › Model formats). NXDB model folders cannot take adapters.

```mermaid
flowchart LR
  I[("share/installed/&lt;address&gt;")] -->|"signature, withdrawn?, file hashes"| J{"one job at a time"}
  J -->|lora| B["fit to one model, sign with this installation's key"] --> G[("adapter generations of that model")]
  J -->|quorum| Q["quorum list"]
  J -->|skill| S[("share/skills/&lt;name&gt;")]
  J -->|model| M["served as hub--&lt;package&gt;"]
  J --> U[("share/used.json")]
```

**From the terminal** (all of these talk to the runtime on this computer; `NEXUS_API_KEY` is its management key):

```bash
# Basic: what do I have, and what uses it?
nexus share installed
# Common: use an adapter with one of my models (the file name as in the fit list), and stop it again.
nexus share use bafkrei... --model qwen2.5-0.5b-q4.gguf
nexus share stop bafkrei... --model qwen2.5-0.5b-q4
# Other kinds need no model. Remove deletes the installed copy and leaves what you changed yourself.
nexus share use bafkrei...
nexus share remove bafkrei...
```

**The routes** (management token; the POSTs refuse other origins; they work with community sharing switched off too,
because they only touch this computer):

| Route | Body | Answer |
|---|---|---|
| `GET /v1/nexus/swarm/share/installed` | | `items` (each with `cid`, `kind`, `name`, `version`, `title`, `publisher`, `licence`, `bytes`, `installed_at`, `withdrawn`, `contains_scripts`, `mature`, `use`, `uses`, `folder`), `more`, and `last`: the running or last request with `state` (`running`, `done`, `failed`), `error` and `result` |
| `POST .../share/use` | `{"manifest": "<signed listing text>", "model": "<file name>"}`; `model` only for adapters | 202 `{"ok":true,"started":true,"cid":...}`; the result comes in `last` |
| `POST .../share/stop` | `{"cid": "...", "model": "<served name>"}`; without `model` every use stops | `stopped` and `kept` |
| `POST .../share/remove` | `{"cid": "..."}` | `kept` |

One entry of `uses` has `target` (a served model name, a quorum id or a folder), `label`, `enabled`, `state`
(`applied`: in use now; `next_load`: from the next load on; `refused`: not used, `reason` says why; `off`: switched
off under Model Workshop; `ready`: the other kinds) and, for adapters, `strongest_percent`.

```bash
# The gate that checks this section with real models and a real adapter (docs/commands/csh-use-check.md).
bash scripts/real/csh_use_check.sh target/release/nexus-runtime target/release/nexus-share claude-rust/target/debug/nexus \
  MODEL.gguf ADAPTER_DIR MERGED_DIR
```

### 4h. What was measured: signed test records (CSH-28)

The summary of an item is written by its publisher. A signed test record is another kind of statement: numbers that a
program measured on exactly this file, signed with the key of the person who ran it. An adapter or a model can carry
such records in its folder `evidence/`. They travel with the item, and NEXUS checks them on your computer.

**On the Community card and on "My community items"**, an item with records has the badge "Has 3 signed test records".
"What was measured" opens them:

| Part | What it says |
|---|---|
| Scores | the benchmark, the result with its range, how many questions, how they were asked (worked examples in the prompt, thinking, tools, program), the hardware, the date, and the key that signed it |
| Training | which model taught, on how many examples, and what was measured before and after on examples that were not part of the training: right answers, and the loss (how surprised the model is by the correct text; lower is better) |
| Measured again | how many other keys repeated the same training run, how many of them agree, and how many of these keys are on your own list |
| Training as a job on another machine | what the machine that trained measured before and after, and how many other keys accepted or refused its work (row LTS-5) |
| Records that do not count | each one with the reason; nothing is left out quietly |

"More filters" has the switch "Only items with signed test records". When you publish an adapter or a model, the review
shows how many signed test records go with it.

**What counts.** Every record must have a valid signature and must be about a file of this package; a package that breaks
one of these rules does not install at all. The runtime then reads each record with the program part that owns its
format and counts it only when:

| Record | It counts when |
|---|---|
| Benchmark result | the score lies inside its own range (lowest to highest) and is possible for this benchmark; for example, never more than all answers right |
| Training result | the run passed its own test (the numbers are recomputed), and it used the base model that the adapter says it is for |
| Measured again | it was signed with another key than the trainer's and the publisher's, on the same examples, about a training result that counts. One key has one vote, and a disagreement stands |
| Result of a training job (`nexus-lora-result-v1`) | the run passed its own test (the numbers are recomputed) and made exactly this adapter |
| Verdict on a training job (`nexus-lora-verdict-v1`) | it was signed with another key than the trainer's and the publisher's, about a job result that counts. The person who ordered the job is often the publisher; then the verdict is listed as `own_check`. One key has one vote, and a refusal stands |
| Plan (which model teaches which) | its training result counts. The names and licences in it are what the trainer stated |

The job itself and the claim on it are not allowed in a package, because they name machines and data. So the records of a
job cannot tell which base model or which training text was used, and the card says so.

With `NEXUS_REQUIRE_PQ` set, a record without a post-quantum signature does not count either.

**What a record cannot tell.** The signature says which key reported a number, not that the number is right. Everybody
can make as many keys as they like, so several keys can belong to one person. Put the keys of people you know into
`bench_known_keys` in [`swarm.json`](../configuration/swarm-json.md); the card then says how many of the agreeing keys
are on your list. And a good score is about this benchmark, not about your own questions.

```mermaid
flowchart LR
  B["nexus-bench sign-result"] --> E["evidence/*.json"]
  D["nexus-distil export: plan, result, checks"] --> E
  E -->|"pack: signed? about this file? nothing private?"| P[("signed package")]
  P -->|"install: the same rules again"| I[("share/installed/&lt;address&gt;")]
  I -->|"which ones count?"| R["runtime: share_proof"]
  R --> C["What was measured"]
```

**Share your own records.** Put them into the folder `evidence/` of the adapter, then pack it as always (desktop, or
`nexus-share pack`):

```bash
# The records of the lesson that made the adapter: the plan, the result, and checks by others.
nexus-distil export --ledger ledger --out-dir records && mkdir -p my-adapter/evidence && cp records/*.json my-adapter/evidence/
# A benchmark score of the adapter. Its model id is the id of the ADAPTER file, and the runtime that answers the questions
# has to use this adapter with the model it is for.
nexus-share cid my-adapter/my-adapter.nxu
nexus-bench sign-result result.unsigned.json --key-dir ~/.nexus/bench-keys --out my-adapter/evidence/gsm8k.json
```

A record cannot be cleaned, because its signature would break. If the search for private details finds something in one,
the package is refused and you leave that record out.

**From the terminal and the API** (management token; reads only):

```bash
nexus share proof bafkrei...
curl -s -H "Authorization: Bearer $NEXUS_API_KEY" "http://127.0.0.1:11434/v1/nexus/swarm/share/proof?cid=bafkrei..."
curl -s -H "Authorization: Bearer $NEXUS_API_KEY" "http://127.0.0.1:11434/v1/nexus/swarm/share/search?with_proof=true"
```

| Field of the answer | Meaning |
|---|---|
| `listed` | how many records the signed file list names |
| `read` | `false` when the files are not on this computer yet; then only `listed` is known |
| `scores[]` | `file`, `about` (the measured file), `benchmark`, `title`, `unit`, `lower_is_better`, `value_micro`, `low_micro`, `high_micro` (millionths), `items`, `shots`, `thinking`, `tools`, `harness`, `hardware`, `created_at`, `signer` |
| `trainings[]` | `file`, `about`, `mode`, `teacher`, `student` (`name`, `licence`), `train_rows`, `heldout_rows`, `loss_before_micro`, `loss_after_micro`, `answers` (`n`, `before`, `after`, `verdict`), `overlap_checked` (the training text was searched for benchmark questions), `base_checked`, `hardware`, `created_at`, `signer`, `agree`, `agree_known`, `disagree`, `checks[]` |
| `services[]` | training jobs on another machine: `file`, `about`, `loss_before_micro`, `loss_after_micro`, `hardware`, `created_at`, `signer`, `accepted`, `accepted_known`, `refused`, `verdicts[]` (`file`, `accepted`, `reason`, `heldout_rows`, `loss_before_micro`, `loss_after_micro`, `answers`, `created_at`, `signer`) |
| `signer` | `key`, `publisher` (the same key signed the package), `known` (the key is on your list) |
| `not_counted[]` | `file` and `code`; the codes are in section 7 |

Errors: 422 `bad_cid`, `too_many_proofs`, `proofs_too_big`; 404 `not_listed`; 409 `files_changed`, `no settings folder`;
500 `listing_unavailable`.

The rules of the folder and the records are in
[share-package-format, section 4d](../files/share-package-format.md#4d-signed-test-records-evidence-kinds-lora-and-model-csh-28).
The gate [csh-proof-check](../commands/csh-proof-check.md) checks this section with a real lesson between two real models.

### 4i. Newer versions of what you installed (CSH-47)

When the publisher of an installed item lists a higher version, the item on "My community items" gets the badge
"Version 2.1.0 is out". Nothing is fetched, used or replaced until you choose it.

1. **"What changes"** compares the two signed listings: new scripts, another licence, another base model, a missing
   post-quantum signature, a new title or summary, and which files are new, changed or gone.
2. **"Get version 2.1.0"** puts the listing into "Fetch a package"; you choose there where the files come from. Both
   versions are on your computer then, and the older one stays in use.
3. **The changed lines** are shown now, file by file: a plus for a new line, a minus for one that was taken out. Agents
   read skills, prompts and quorums as instructions, so read them. Characters that nobody can see are written out as
   `[U+200B]`, with a warning.
4. **"Use version 2.1.0 instead"** lets it take the place of the older one. For an adapter you choose the model again,
   because an adapter is fitted to one exact model. The older version can be removed afterwards.

**Whose version.** "Newer" means: signed with the same key, the same name, the same kind and a higher version number. A
package of another key is never offered, whatever its number is. A withdrawn version is passed over.

**Where the notice comes from.** From the listings on this computer: those of your hub, of peers, and those you added.
NEXUS does not ask anybody, so a version that nobody has told your computer about is not announced.

```mermaid
flowchart LR
  L[("listings on this computer")] -->|"same key, name and kind, higher number, not withdrawn"| N["Version X is out"]
  N --> W["What changes: names, sizes, licence, scripts"]
  W -->|"you: Get it"| I[("both versions installed")]
  I --> D["changed lines"]
  D -->|"you: Use it instead"| U["in use; your own changes are kept"]
```

**From the terminal and the API** (management token; reads only):

```bash
nexus share updates                        # which installed items have a newer version, with the commands to copy
nexus share changes bafkrei...             # what the newest listed version changes
curl -s -H "Authorization: Bearer $NEXUS_API_KEY" "http://127.0.0.1:11434/v1/nexus/swarm/share/changes?from=bafkrei...&to=bafkrei..."
```

| Field of the answer | Meaning |
|---|---|
| `from`, `to` | `cid`, `version`, `created_at`, `bytes`, `installed` of the two versions |
| `follows` | the publisher names exactly the version you have as the one before |
| `pointer_only` | only the listing is shared; the files are on the publisher's own page |
| `notes[]` | `code` (`scripts_added`, `mature_added`, `licence`, `base`, `signature_weaker`, `title`, `summary`), `from`, `to` |
| `files[]` | `path`, `state` (`added`, `removed`, `changed`), `bytes_before`, `bytes_after`, `script`, and `text` or `why` |
| `files[].text` | `added`, `removed` (lines), `hunks[]` (`old_line`, `new_line`, `lines[]` with `op`, `text`, `more`), `left_out`, `unseen` |
| `files[].why` | `not_here`, `changed_here`, `not_text`, `too_large`, `too_much`, `record` |
| `same`, `read` | how many files are the same; `false` when the newer files are not on this computer yet |

`GET .../share/installed` has the notice itself: `update` is `null` or `{"cid", "version", "created_at", "installed"}`.

Errors: 400 for an unknown or missing parameter; 422 `bad_cid`, `not_an_update`; 404 `not_listed`; 409 `withdrawn`,
`hub_settings_unreadable`, `revocations_unreadable`, `no settings folder`; 500 `listing_unavailable`.

The gate [csh-update-check](../commands/csh-update-check.md) checks this section with a real runtime.

### 4j. Publishers you trust, and the page of a publisher (CSH-54, CSH-57)

Every listing is signed, so a publisher is a key. Names in listings are only words that the publisher typed.

- **"About the publisher"** under a listing shows what your computer knows about that key: its listed items, how many
  versions, when the first one was seen here, whether the master withdrew the key, and versions that the key signed
  twice with different content (a warning sign).
- **"Trust this publisher"** puts the key on your own list, with a name that you choose. The card "Publishers you trust"
  then says what is new from each of them since you last looked.
- The search switch **"Only publishers I trust"** shows only their items.

**What trusting changes, and what it does not.** You find the items of the key more easily. Nothing is fetched, installed
or used by itself, and every check stays the same: signature, withdrawal, files, fit and your own confirmation. The list
stays on your computer; no hub and no peer learns whom you trust.

| Request (management token) | What it does |
|---|---|
| `GET /v1/nexus/swarm/share/publishers` | `trusted[]`: `key`, `name`, `since`, `items`, `new[]` (at most 5), `new_total`, `withdrawn` (`null` when the list of withdrawals cannot be read) |
| `POST /v1/nexus/swarm/share/publishers` | `{"key", "action": "trust", "forget" or "seen", "name"}`; `name` only with `trust`, at most 60 characters |
| `GET /v1/nexus/swarm/share/publisher?key=` | the page of one key: `facts` (first seen, items, versions, `conflicts[]`), `listings[]` (at most 100), `trusted`, `name`, `withdrawn` |
| `GET /v1/nexus/swarm/share/search?trusted=true` | the search filter; it cannot be combined with `publisher` |

Errors: 422 `bad_key`, `bad_name`; 404 `not_trusted`; 409 `too_many_publishers` (256), `publishers_unreadable`.
The file: [share-people-files](../files/share-people-files.md).

### 4k. "It works here": votes for community items (CSH-50)

**"Does it work?"** at an item on "My community items" shows what others reported ("Ask my hub for votes"). After you used
the item, **"It works here"** or **"It does not work here"** sends one signed vote of your own to your hub.

1. You can vote only for an item that was used on this computer. For an adapter you choose the model you used it
   with, because a vote for an adapter is about that pair.
2. Before it is sent, a confirmation shows the whole vote. **A vote is public.** It holds the address of the item, worked
   or not, for an adapter the SHA-256 of the model file, your optional note (280 characters), the time and your publisher
   key. It holds no file name, no model name and no path.
3. A second vote replaces your first one. You cannot vote for your own item.
4. Packs take no votes. Their one score comes from replays that a program measured (CSH-37); the hub refuses such votes
   too.

The hub is not believed: your computer checks the signature of every vote and counts again, one vote per key. For an
adapter the counts for exactly your model file also feed the fit grade **"Reported working"**: at least three reports,
and the lower end of the 95 percent range at 50 percent or more. This grade only sorts and informs. It never makes "Use"
possible for an adapter whose layers do not fit.

```mermaid
flowchart LR
  U["item used here"] --> V["you: It works here / It does not"]
  V --> C["confirmation shows the whole vote"]
  C -->|signed with your publisher key| H[("hub")]
  H -->|"signed votes"| N["checked and counted on your computer"]
  N --> S["Does it work?"]
  N -->|"adapter + your exact model file"| G["fit grade: Reported working"]
```

| Request (management token) | What it does |
|---|---|
| `GET /v1/nexus/swarm/share/votes?cid=` | what is known here, no network: `tried[]` (`with`, `label`), `given[]` (`works`, `with`, `at`), `counts[]` (`with`, `works`, `broken`), `asked`, `why_not` |
| `POST /v1/nexus/swarm/share/votes` `{"cid"}` | asks the hub, counts here, answers like the GET |
| `POST /v1/nexus/swarm/share/vote` `{"cid", "works", "with", "note"}` | signs one vote and sends it |

`why_not` and the errors use the same codes: `not_used_here`, `own_item`, `scored_by_replays`, `withdrawn`, `bad_with`,
`bad_note`, `no_identity`, `not_listed`, `votes_unreadable`, and the hub codes of section 4b.

The gate [csh-hub-check](../commands/csh-hub-check.md) checks sections 4j and 4k with two real runtimes and a real hub.

### 4l. Keep an item available, and the space for it (CSH-51, CSH-52)

An item stays in the community as long as some computers share it. **"Keep available"** at an item on "My community items"
makes yours one of them.

1. Switch on your community swarm (Swarm page). While it is off, nobody can get anything from you, so no promise is taken.
2. Choose 7, 14 or 30 days and "Keep it available". NEXUS checks the installed files against the publisher's signature and
   puts them into its store of shared data. If a file was changed, nothing is shared (`files_changed`).
3. With **"Tell my hub"** a signed promise (a lease) goes to your hub, after a confirmation that shows all of it.
   **The promise is public**: the address of the item, the period and your publisher key. Your computer's address is not
   in it. A hub that does not answer changes nothing on your computer; you are told that it does not know.
4. "Stop keeping" ends it here at once. A hub cannot take a promise back, so it shows it until the period ends.
   Removing an item ends its promise too.

**"Who else keeps it?"** asks your hub for the promises about this item. Your computer checks every signature and counts,
one per key. A promise is not a measurement: nobody checks that the other computer is running.

**"Space for sharing"** (at the end of the card) is the most that shared data may take: 20 GB unless you change it, 1 to
2,000 GB. When it is full, the items that nobody asked for lately make room. These always stay: items you promised to keep,
the download that is running, and everything you installed, which is a separate copy. When the promised items alone need the
space, the new item is refused (`store_full`). The free space that your growth limits ask for stays free (`disk_floor`).

**"Items that need you"** (at the end of the card) shows which of your installed items fewer than three people keep, or whose
last promise ends within two days. "Ask my hub which ones" gets the hub's whole list, and your computer compares it with
what you have, so the hub does not learn what is installed. The numbers are the hub's own count. "Keep it for 14 days" is
the same promise as above, with your hub told.

**"Keep such items by itself"** lets this computer do that without a click. It is off until you switch it on, and a
confirmation says what it means. Then, while NEXUS runs with the community swarm on, it asks your hub at most every
12 hours and keeps up to 5 more items, for 14 days each. All promises together stay within half of the space for sharing.
A promise that ends within two days is made again if the item still needs it. An item whose promise you ended yourself is
left alone until you keep it again. Items that were withdrawn, changed, or may not be copied are never taken. Switching it
off ends no promise. Keep in mind that your hub then shows, with your publisher key, items that you have installed.

```mermaid
flowchart LR
  I["installed item"] -->|"files give exactly the signed root"| S[("store of shared data")]
  S -->|"community swarm on"| P["other computers"]
  I --> C["confirmation"] -->|"signed promise, optional"| H[("your hub")]
  H -->|"signed promises, counted here"| W["Who else keeps it?"]
  S -->|"full: least recently asked first, never promised ones"| X["removed"]
```

| Request (management token) | What it does |
|---|---|
| `GET /v1/nexus/swarm/share/keep` | no network: `running`, `items[]` (`cid`, `title`, `since`, `until`, `announced`, `auto`, `held`), `used_bytes`, `cap_gb`, `help`, `helped_at` |
| `POST /v1/nexus/swarm/share/keep` `{"cid", "days", "announce"}` | keeps the item for 1 to 30 days; answers like the GET, with `not_told` (why the hub does not know, or `null`) |
| `POST /v1/nexus/swarm/share/keep/stop` `{"cid"}` | ends the promise on this computer |
| `POST /v1/nexus/swarm/share/keepers` `{"cid"}` | asks the hub, counts here: `providers`, `publisher_online`, `covered_until`, `state` |
| `POST /v1/nexus/swarm/share/needed` `{}` | asks the hub for the items in need and answers with the installed ones: `items[]` (`cid`, `title`, `name`, `version`, `bytes`, `providers`, `covered_until`), `listed` (rows of the hub's list, at most 1,000) |
| `POST /v1/nexus/swarm/share/keep/help` `{"on"}` | switches "by itself" on or off; the first round starts within about 20 seconds; answers like the GET |
| `POST /v1/nexus/swarm/share/space` `{"cap_gb"}` | saves the space and clears what no longer fits |

Errors: 422 `bad_cid`, `bad_days`, `bad_cap`; 404 `not_listed`, `not_here`, `not_kept`; 409 `sharing_off`, `withdrawn`,
`files_changed`, `pointer_only`, `licence_pointer_only`, `too_many_kept` (500), `keep_unreadable`; 507 `store_full`,
`disk_floor`; 502 the hub codes of section 4b. The file: [share-people-files](../files/share-people-files.md). The gate:
[csh-hub-check](../commands/csh-hub-check.md).

### 4m. Report an item (CSH-55)

**"Report"** under a listing or an installed item tells the authority of your hub that something is wrong with it. The
authority can withdraw an item for everyone (section 4b).

1. Choose the reason: harmful code, leaked secrets or private data, illegal content, harm to children, spam, shared without
   permission, a false claim about who made it, or something else. A note of up to 500 characters is optional.
2. The confirmation shows the item, the reason, the note and who gets it. Nothing is sent before you agree.
3. The answer says whether the report was counted (one per computer and item) and whether the item is being looked at, was
   withdrawn or stays.

The report holds the address of the item, the reason and the note. Your publisher key and the access key of the hub are not
sent. The authority sees your internet address, like every website does. You need a hub with an authority address
(`no_authority` otherwise), and an item that is listed on your computer.

| Request (management token) | What it does |
|---|---|
| `POST /v1/nexus/swarm/share/report` `{"cid", "reason", "note"}` | sends one report; answers `counted` and `status` (`open`, `revoked`, `dismissed`) |

Errors: 422 `bad_cid`, `bad_reason`, `bad_note`; 404 `not_listed`; 409 `no_authority`; 502 `bad_report_answer`, `hub_*`.

### 4n. What goes with what, and the quant of a model (CSH-34, CSH-49)

- **"Models for it"** under an adapter shows the listed models it was made for. **"Adapters and other versions"** under a
  model shows the listed adapters for it and the same model in another format or quant.
- **"Adapters for one of my models"** in the search card: choose a model of yours, and the listed adapters that fit it are
  shown with their fit grade and the reason, the best fit first. It also says how many need another size of the family.
- **"Stored as"** on a listed model names the quant, for example `Q4_K_M` or `F16`, before anything is downloaded. The search
  finds it as a word too: write `q4-k-m`.

Everything is looked up on this computer. Nobody learns which models you have.

| Relation | Meaning |
|---|---|
| `exact_file` | the adapter names this file as its base, or both listings hold the same weights file |
| `same_weights` | the same weights in another format or quant, by a source this computer trusts |
| `same_layers` | every layer has the same name and size; it may be another fine-tune |
| `same_family` | only the family is the same; at most 10 are shown |

The quant is a tag, `quant-` and the name in small letters with `-`. NEXUS reads the model file when the package is made and
adds the tag. A package whose tag names another quant than its file is refused when it is made and when it is installed
(`wrong_quant_tag`). It is a tag and not a new field, so older versions of NEXUS, the hub and the IDE read these packages.

| Request (management token) | What it does |
|---|---|
| `GET /v1/nexus/swarm/share/related?cid=` | `listings[]`: listings with their `relation`; `mature=true` shows mature items too |
| `GET /v1/nexus/swarm/share/related?model=` | `listings[]`: adapters with `grade` and `reason` for that installed model, and `other_size` |
| `GET /v1/nexus/swarm/share/related` | `models[]`: the installed models to choose from (`file`, `shown`) |

### 4o. Collections (CSH-53)

A collection is a signed list of community items, for example "SQL on an 8 GB laptop": a model, its adapter and a skill, each
with a note. The items are not inside; the list has a few kilobytes.

- **Look at one:** search with the kind `collection` and get it like every item. **"What is in it"** then shows each item with
  its kind, size, licence and note, and marks what is on this computer, what was withdrawn and what is not listed here.
  "Get this" at an item shows its own summary first. There is no button that gets all of them at once.
- **Make one:** choose the kind `collection` in "Publish to the community". Write one item address per line, with a note after
  it, or press "Fill in my community items" and take out what does not belong. Then check and sign it like every package.

A collection vouches for nothing. Every item keeps its own publisher, licence, checks and confirmation. Its address is the hash
of its signed description, so nobody can put another item in its place later. A collection holds 1 to 50 items and no other
collection. Format: [share-package-format, section 4e](../files/share-package-format.md#4e-collections-collection-csh-53).

| Request (management token) | What it does |
|---|---|
| `GET /v1/nexus/swarm/share/collection?cid=` | `items[]`: `cid`, `note`, `installed`, `withdrawn` (`null`: unknown), `item` (facts of the listing, or `null`) |
| `POST /v1/nexus/swarm/share/pack` with `"kind": "collection"` and `"items": ["<address> <note>", ...]` instead of `source` | makes the package |

Errors: 422 `bad_cid`, `not_a_collection`, `bad_collection`, `not_listed` and `collection_in_collection` (while making one); 404
`not_listed`; 409 `not_here` (get it first), `files_changed`.

How sections 4m to 4o are secure: reports and collections only name items with a valid signature on this computer (CWE-20);
nothing is sent, fetched or used without the person's confirmation (CWE-862, NIST AC-3); all reads need the management token
because they show what is installed (CWE-200); answers use fixed error codes (CWE-209); lists are bounded (CWE-400).

### 4p. Search packs by what they can do (CSH-36)

"More filters", **"What a pack can do"**: choose one of 14 actions, for example "Create a file" or "Print". Only packs with a
skill that takes this action stay in the list, and "Skills" on a pack's card names all of its actions before you download it.

NEXUS reads the skills of the pack when the package is made and adds a tag for each action
([share-package-format, section 4g](../files/share-package-format.md#4g-skill-tags-of-packs-csh-36)). A package that claims an
action its skills do not have is refused when it is made and when it is installed (`wrong_can_tag`). The filter is the
ordinary `tag=can-create-file` of the search route. A tag says that a skill for the action is in the pack, not that it works
on your screen: that is what the replay score of a hub is for.

### 4q. Scores for hardware like yours (CSH-31)

**"On hardware like yours"** on a listed model or adapter shows what other computers measured for its files: score, speed and
peak memory by kind of computer (`cpu-avx2-32g`, `gpu-24g`), with computers like yours first. So you can see that a model
crawls on a laptop before you download 40 GB.

The numbers come from the signed benchmark results that your peers passed on
([network-benchmark-scoring](network-benchmark-scoring.md)). Your computer collects them only while the swarm, "Share community
packages" and "Share benchmark results" are on. Nothing is asked of anybody when you open the view.

- **Which results count:** those about a file whose content id the signed listing names, with a valid signature, at most 30 days
  old, with at least 100 items. Each key counts once, with its newest result. The middle computer gives the value; of two
  middle ones the worse.
- **"Like yours":** a processor class whose instruction set your processor has, with two thirds to one and a half times your
  memory. Graphics cards are shown but never marked, because NEXUS does not touch your card to read its memory.
- **"provisional":** fewer than three computers.

A score can be measured again by anyone. Speed and memory are what the computers say. One person can run several computers, or
only pretend to, so these rows open nothing, rank nothing and choose nothing.

| Request (management token) | What it does |
|---|---|
| `GET /v1/nexus/swarm/share/hardware?cid=` | `running` (whether records are collected), `records`, `ram_gib`, `max_age_days`, `min_items`, `files[]`: `path` and `classes[]`, the rows of `nexus-bench-hardware-v1` ([bench-record-formats](../files/bench-record-formats.md)) with `like_yours` |

Errors: 422 `bad_cid`; 404 `not_listed`; 429 `busy` (one reading at a time).

How sections 4p and 4q are secure: a label or a number counts only when signed files of the item carry it (CWE-345, NIST SI-7);
signatures are checked again at each reading (CWE-347); the read needs the management token (CWE-200); one bounded scan at a
time (CWE-400, NIST SC-5); few computers are called few, and claims are called claims (CWE-451).

## 5. Dependencies

The hub client adds no dependency (reqwest, axum and ring were already used here). No new third-party crate: serde/serde_json, sha2, hex, ring =0.17.14, regex, rusqlite 0.43.0 (bundled SQLite with
FTS5; added to this crate for CSH-8, already pinned for nexus-catdb), and the workspace crates
nexus-pq-sign and nexus-redact (all already pinned in Cargo.lock). Kubo 0.39.0 is used only as a test oracle
(release tarball, SHA-512 checked) and is not a dependency. CVE status: no change to the dependency set; the
workspace OSV check of 2026-12-21 applies. Using installed items (section 4g) adds no dependency either, and neither do
sections 4m to 4o, nor do
the signed test records (section 4h): the runtime already contained the readers of nexus-bench and nexus-distil.

## 6. Limitations and known risks

- A hub sees which listings you ask for and your address, like any website. It can hide listings from you; it cannot
  forge one, because every listing is checked against its publisher's signature here. Use a hub you trust, or none.
- The revocation list is only as fresh as your last contact with the master (asked again after 5 minutes). Without the
  two revocation settings no list is used at all, and the hub's own filtering is all there is.
- The commons replay score on a pack is the hub's own statement, not a signed record. It is shown only, labelled
  "Hub commons", only on a listing whose signed kind is a pack kind, and it never decides a download or install. A
  dishonest hub could show a wrong number; the pack itself is still verified when installed.
- Uploading files to a hub needs an admin key of that hub. With a user key only the listing is published; others
  then get the files from peers or IPFS.
- Secret cleaning is pattern matching (rule set `nxred3`). It finds known token shapes, keys, e-mail addresses, home
  paths and private addresses; it can miss a password in plain words. Pictures, weights and other binary files are
  not scanned: the review lists them. Read the review before you sign.
- Seeding, fetching and search work through the runtime routes, `nexus share` and the desktop Community card
  (CSH-10/11). The search only covers this node's own index: listings of others arrive when you sync with a hub you
  set up, or as a pasted manifest. The hub part of the runtime (`share_hub.rs`) does not exchange leases, and
  recruiting is a flag, not an action. The desktop click-through is a PC check (CSH-PC-3).
- Optional IPFS (CSH-20/21): public gateways and routers see which CIDs this node asks for or pins, the same as any
  IPFS client; keep it off if that is too much. Public gateways come and go (the default `trustless-gateway.link`
  answered HTTP 526 on 2026-12-22 while a routing-found gateway served the CAR), so routing is on by default and
  up to 8 gateways are tried. A pinning service only stores what it can fetch from the IPFS network, so pin
  together with a local Kubo import (or another provider) that announces the content. Everything a gateway sends
  is verified by `install`; a gateway can waste bandwidth but not change what is installed.
- Any node with `share_community` on can learn that another node seeds *something* (the shared community id), and
  a HAVE request tells it which of the asked CIDs that node holds. Keep the switch off if that is too much.
- Model packages (CSH-22): only licences the registry marks as allowing hosting are copied; `NOASSERTION`, unknown
  and no-host licences can only be listed pointer-only, and pointer-only items are never seeded. The registry is a
  best-effort reading of each licence, not legal advice: a publisher can still mislabel a licence (reports and
  revocations, CSH-19, handle that). Size limits come from the signed sizes; installing from fetched blocks still
  assembles the CAR before unpacking, so very large models need that much free disk twice.
- "Only adapters that fit my models" (CSH-44) works from what a listing states: its base family or its base file's
  SHA-256. A PEFT adapter that states neither is not found by this filter even when its layer sizes fit one of your
  models. Open such a listing and press "Check against my models": that check reads the layer sizes and is the
  accurate one. The filter also counts a base file only for models you already checked for an exact match.
- Fit grades compare layer names and sizes, family and file hashes. They do not run the adapter. "Compatible
  variant" means it will load; whether it helps on a different fine-tune of the same base is not known.
- Reading a large model for an exact match takes about as long as copying it once (a 40 GB file can take minutes).
  The result is remembered until the file changes.
- PEFT adapters usually state only a base *name*, not a hash, so they grade at most "Compatible variant" until the
  lineage graph (CSH-6) is fed from Discover metadata and NEXUS's own conversions; the graph code exists, the
  feeding is the desktop/runtime wiring row.
- `.nxm` models have no header reader here yet: their profile is `unknown` (shapes not checked).
- The `dataset` kind (CSH-26) is off unless you turn it on: in NEXUS Desktop with **Settings › Services › NEXUS Runtime ›
  Datasets in community sharing** (it adds `--share-datasets` to the runtime's start options and applies at the next
  start), for a runtime you start by hand with `nexus-runtime serve --share-datasets` or `NEXUS_SHARE_DATASETS=on`, and for
  `nexus-share` with the variable. Its personal-data screen catches phone
  numbers, US social security numbers, payment cards and e-mails only; names, postal addresses and free-text
  personal details are not detected, so the publisher still owns the datasheet's privacy statement. Parquet is
  not accepted yet, and the redaction pass reads each text file whole (very large JSONL files need that much RAM).
- `embodied-pack` and `nxdb-pack` (CSH-24) carry one
  signed embodied pack checked by the existing verifiers against the pack's own key; importing it into an embodied
  database or NXDB body still needs that key to be trusted there (the share signature does not make it trusted).
- Redaction is best effort (same rules as logs); the publisher still reviews the staged copy.
- Line endings are part of the signed bytes (section 4d): a skill checked out with CRLF on Windows and with LF
  elsewhere gives two packages with two addresses. Pin the line endings in the repository if that matters. A skill
  packed with CRLF cannot be installed by builds older than 2026-12-22 (they answer `bad_skill`).
- A NEXUS Desktop copy started with `--nexus-data-dir` has its own publisher key and its own community folder
  (section 4e). It still shares three things with your usual NEXUS because they are per account, not per data folder:
  the growth limits and retrieval settings next to the usual `swarm.json`, and the 9router settings in `~/.nexus`.
- A copy with its own data folder that you used before 2026-12-22 no longer sees the packages, listings and hub
  settings it shared with your usual NEXUS, and its peers see a new computer. Nothing is lost: everything is still in
  the usual folder.
- A split model whose files are not all in one folder is graded "Unknown" even when the adapter would fit, and a
  split model cannot be checked for an exact match. `nexus-share` builds older than 2026-12-22 refuse a `model`
  package that holds a split GGUF model or an encoder beside the model (`several_gguf`).
- Using an adapter (section 4g) is exact or refused. These are refused today, with the reason: adapters trained with
  DoRA or another method that changes the model itself first, ranks above 128, adapters that change embeddings,
  normalisation layers, the output layer or other parts outside attention and MLP, and model families whose row order
  NEXUS does not know. Of seven public adapters for SmolLM2 135M looked at on 2026-12-22, two use DoRA and one has rank
  256. The three that were tried work, and so do the twelve that were tried for Qwen2.5 0.5B.
- The checks say who made an adapter and that it is applied exactly, not what it teaches. A weak change can still make a
  model give bad answers. Stop the adapter if the answers get worse.
- A model uses one adapter at a time. Two adapters cannot be added up.
- NXDB model folders cannot take adapters. A model from the opt-in Hugging Face cache whose files are links is graded
  "Cannot tell".
- NEXUS builds before this version do not know the mark of a community adapter. They refuse the whole adapter list of
  such a model and answer with the plain model.
- Router setups, settings, MCP toolkits, prompts and packs have no button yet; the card shows their folder.
- Signed test records (section 4h) say who reported a number, not whether it is true. NEXUS does not repeat the
  measurement. The count in a listing ("Has 3 signed test records") is what the signed file list names; what the records
  say is checked when the package is packed, verified, installed or opened.
- A record names one file. A model saved in several files has no single id, so a benchmark result of such a model names
  one of its files, or it does not fit the package. A single GGUF file and every adapter are fine.
- A benchmark result about an adapter carries the adapter's id, and nothing in it says which model answered. It is
  understood as "this adapter on the model it is for". The program that asks the questions does not look whether an
  adapter is in use, so the person who measures has to give the right id.
- Older NEXUS builds refuse an adapter package that holds test records (`file_not_allowed`). A model package that used a
  folder `evidence/` for other files is refused by this version; name the folder differently.
- A trusted publisher (section 4j) is a key, not a person. A key that was stolen stays on your list until you remove it or
  the master withdraws it. The "verified" badge that a hub can show for a publisher is not part of the publisher page.
- Votes (section 4k) are opinions of keys. Keys are free, so one person can vote with several of them; the counts are a
  hint, not a measurement. A vote also links your publisher key to an item you used. Do not vote if that is too much.
- Trusting publishers, voting, keeping items and reporting also work in the terminal
  ([nexus share](../commands/nexus-share-cli.md)); the space for shared items and the "help" switch only in the desktop.
- A promise to keep an item (section 4l) holds only while your computer is on, NEXUS runs and the community swarm is on.
  A promise on the hub links your publisher key to the item until its period ends.
- NEXUS does not yet look by itself for new keepers when a publisher goes away; the hub has no request for that.
- "Items that need you" believes the hub's count. A hub that lies can make your computer keep installed items that need no
  help, within the bounds of section 4l, and nothing else. A hub from before 2026-12-26 does not know the question and sends
  its newest 1,000 listings; only those that need keepers are used, so older items can be missing.
- When an item is withdrawn later, it cannot be promised again, but data that is already in the store stays until its space
  is needed. Other computers with the same list of withdrawals refuse to install it.
- Keeping a very large item reads and checks all of its files, which can take longer than the window waits. The promise is
  still made; open "Keep available" again to see it. The hub may then not have been told.
- A relation (section 4n) is what publishers signed. The fit of an adapter is checked against the real model file before it is
  used. An adapter that names no base file and no family is not found.
- The layers of the same model can have other names in a GGUF file than in a safetensors file. Such listings are related only
  by family, unless this computer knows that they hold the same weights.
- Model packages made before 2026-12-26 have no quant tag. NEXUS does not say yet whether a quant runs natively here.
- Packs made before CSH-36 have no skill tags, so "What a pack can do" does not find them until they are published again.
- "On hardware like yours" knows only results that reached this computer. The search cannot ask for "score X on hardware like
  mine" yet; the score filter uses the network's score.
- NEXUS, hubs and the IDE from before 2026-12-26 do not know the kind `collection` and refuse such a package.
- A hub without an authority cannot take reports. A report is a hint for people; it withdraws nothing by itself.
- The encoder of a vision model is recognised by the header llama.cpp writes. An encoder saved in another way may
  still be described as a model without the layer.

## 7. Troubleshooting

- `not_your_listing` from `away`: an away request may only name listings signed with the same key.
- `recruit` prints no picks: every followed item is healthy (3+ providers, not ending within 2 days), already
  seeded, not seedable (licence or pointer-only), or larger than the budget (`--free-bytes`, `--max-item-bytes`).

- `bad_hub_url`, `bad_access_key`, `bad_revocations_url`, `bad_revocations_key` (422): the hub settings are out of
  shape (https DNS name or loopback http; key 8 to 512 characters; master key 64 hex characters).
- `hub_refused:401` or `:403`: the hub wants an access key, or the key is wrong. `hub_refused:403` on "Also upload
  the files" means the key is not an admin key: the listing is still published.
- `hub_unreachable` / `hub_timeout`: check the address and that Offline Mode is off.
- `revoked`: the item or its publisher is on the master's revocation list. `revocations_unreadable`: the stored list
  no longer verifies; run "Get new listings" to fetch a fresh one.
- `hub_refused:404` on "Get from the hub": the hub does not hold a copy of the files; use peers or IPFS.

- `not_an_adapter` (422) from the fit routes: the listing's kind is not `lora`. `not_listed` (404): the CID is not in
  this computer's index (search again, or add the listing). `bad_cid`, `bad_model`, `bad_compat` (422): the value is
  out of shape; a model is named by its file name only, as the GET answer gives it in `file`.
- `no_such_model` (404): that file is not in the models folder (any more). `changed_while_reading` (409): the model
  file changed while it was read, or is no longer the listed file; try again when nothing writes to it.
- `busy` (409): another model file is being read for an exact match; wait for it to finish.
- `bad_fits`, `bad_licence`, `bad_sort`, `bad_score`, `bad_publisher`, `score_type_required` (422) from search: a
  filter is out of shape. `fits` only takes `mine` and only with kind `lora` (or no kind).
- "Fits my models" shows nothing: no model in the models folder has a family the reader knows, or the adapters you
  expect state no base (see section 6). Use "Check against my models" on the listing instead.

- The preview says "The README is inside the package": the files are not on this computer yet. Get the package, or
  seed it if it is yours; then the real README shows.
- `ipfs_fetch_failed:gateway_private_address` / `gateway_unresolved`: a gateway that routing named does not resolve
  to a public address and was skipped. Add a gateway you trust to `NEXUS_SHARE_IPFS_GATEWAYS`.
- `ipfs is off` (409): set `NEXUS_SHARE_IPFS=on` and restart the runtime; `offline mode is on`: turn Offline Mode off.
- `bad_ipfs_url:<variable>` (422): that setting is not an https DNS name or a loopback http address.
- `ipfs_fetch_failed:<last error>`: no gateway returned a CAR that verifies (`not_a_car`, `http_status:<n>`,
  `bad_block`, `root_mismatch`, ...). Add a gateway you trust or try later; nothing was installed.
- `pinning_token_missing`, `no_pin_target`, `pin_failed:status_<n>`, `kubo_failed:import_<n>`: set the token,
  configure a target, or check the service / local Kubo.

- `licence_pointer_only:licence_unknown` / `licence_pointer_only:licence_no_host` when packing a model: the licence
  does not allow full copies. Publish with `--pointer-only --source-url https://...` instead.
- `licence_file_missing`: an attribution licence needs `LICENSE` or `NOTICE` at the package root.
- `kind_not_enabled` for a dataset: turn datasets on (section 6), both where you pack and where you install. The desktop
  does not pass on `NEXUS_SHARE_DATASETS` from its own environment.
- `dataset_pii:<file>:<line>:<what>`: remove or mask that personal data and pack again; there is no override.
- `pointer_only` from `seed`: pointer-only listings have no content to seed; the original source serves it.

- `bad_skill` for a skill that looks right: the header must be the first thing in `SKILL.md` (a first line `---`,
  then `name:` and `description:` each with a value, then a line `---`). Windows line endings and a byte order mark
  are accepted since 2026-12-22 (section 4d); with an older build, save the file with Unix line endings (LF).
- `bad_json` for a quorum, router, settings or MCP file saved on Windows: the file starts with a byte order mark.
  Save it as UTF-8 without the mark ("UTF-8", not "UTF-8 with BOM").
- A NEXUS Desktop test or portable copy signs with another key than your usual one: intended since 2026-12-22, see
  section 4e. Its key is in `<data folder>/share-keys`.
- The peer swarm is off, or your packages and hub settings are gone, in a copy started with `--nexus-data-dir`: that
  copy has its own folder since 2026-12-22 (section 4e). Turn the swarm on there, or bring the old folder over as
  described in [commands/claude-rust.md](../commands/claude-rust.md#a-copy-with-its-own-data-folder).
- You set `NEXUS_SHARE_HUB_KEY` and the hub still says it wants a key: NEXUS Desktop does not pass the variable on
  (section 4b). Type the key into the hub form.
- "This model is split into 9 files and they are not all in its folder": a file of the set is missing, was renamed, is
  a link, or belongs to another model. Put all files of the set next to each other under their original names.
- The same skill has two addresses on two computers: the line endings differ (section 4d).
- "My community items" does not show an item that you fetched: its listing is not on this computer (any more), so
  nothing about it can be shown as true. Get the listing again with the same item, or delete the files with
  `nexus share remove <address>`.
- An adapter says "Not used" with "The file of the model has changed since the adapter was fitted to it": the model file
  was replaced or converted again. Stop using the adapter, then use it with this model again.
- "What was measured" lists a record under "Records that do not count". The codes of the API and the terminal:
  `own_check` (signed with the trainer's or the publisher's key), `other_rows` (measured on other examples than the
  training result), `other_base` (the training used another base model than the adapter states), `run_not_counted` (the
  training result it belongs to is missing or does not count), `bad_value` (outside the range of the benchmark),
  `pq_required` (this computer asks for post-quantum signatures), `gate_not_passed` and the other codes of
  [nexus-distil](../commands/nexus-distil.md) and [nexus-bench](../commands/nexus-bench.md) (the numbers do not fit
  together).
- "You can read them when the item is on this computer": the records are inside the package. Get the item first.
- No vote buttons: use the item first (`not_used_here`). Items that were used and stopped before this version have to be
  used once more. For an adapter, only models it was really used with are offered (`bad_with`).
- `no_identity` when voting: this computer has no publisher key yet. It is made when you publish for the first time.
- `hub_refused:429` right after another vote or listing: the hub limits how fast one key may write. Wait a few seconds.
- `publishers_unreadable` or `votes_unreadable`: the file was changed by hand or is damaged. See
  [share-people-files](../files/share-people-files.md#repair).
- `bad_proof:<file>:<why>` or `proof_of_another_file:<file>` when you pack: this record is changed, unsigned, or about
  another file. An adapter that was converted or signed again is another file with another id: measure that one.
- `proof_of_another_base:<file>` when you publish from the desktop: the training result is about another base model than
  the one the adapter states.
- An adapter says "Starts at the next load": the model is not loaded right now. Chat with it once.
- "This model is loaded straight from its own file, and that is switched off": switch on "Direct loading" under
  Runtime › Model formats.
- The other refusals, with their codes: [commands/nexus-share-cli.md](../commands/nexus-share-cli.md#exit-codes-and-output).

| Error | Meaning | Fix |
|---|---|---|
| `secrets_found:N:files` | text files hold keys, tokens, emails, home paths or private IPs | remove them, or pack with `--apply-redaction` to publish the cleaned copy |
| `file_not_allowed:path` | a file type the kind does not take (e.g. a script in a quorum) | move it out, or pick the right kind |
| `pickle_refused` / `executable_refused` | code-bearing weights or a program | convert weights to safetensors or GGUF |
| `bad_quorum` | the quorum would not pass the runtime's own rules | fix ids, members (1-16), weights (0-10], thresholds |
| `not_canonical` | manifest was re-formatted after signing | use the original `manifest.json` bytes |
| `root_mismatch` / `file_mismatch:path` | the CAR or a file is not what was signed | fetch from another provider |
| `key-permissions` | the key file is readable by others | restrict it to your account |
| `bad_category` / `bad_tag` / `bad_digest` / `bad_publisher` | a search filter is out of shape | use `top` or `top/sub` categories, slug tags, 64-hex digests and keys |
| `no_weights` | the model path is neither a GGUF file (by its `GGUF` magic bytes, any name, e.g. an Ollama `sha256-...` blob) nor safetensors | point at the weights file itself, not a manifest or config |
| `several_gguf` | the folder holds more than one GGUF model | share one model per package; the files of one split model and one encoder may be together |
| `split_incomplete` | the folder holds only some files of a split GGUF model | add the missing files under their original names |
| `incompatible` with "fuses q, k and v" / "latent attention" / "hybrid or recurrent block" | the model's attention is built differently from the adapter's base | use an adapter trained for that model family |
| `no_peers` | no community seeder could be reached (none advertised, all banned, or the kill switch is on) | turn `share_community` on, check the rendezvous list, wait for seeders |
| `no_peers_left:N` | no peer could provide N more blocks (missing, banned or busy) | add another peer store / wait for seeders; the fetch resumes from what is held |
| `store_full` | the block store reached its cap, and what is in it was promised | raise the space ("Space for sharing", or `--store-max-bytes` of the tool), or stop keeping an item |
| `disk_floor` | the drive would have less free space than your growth limits ask for | free some space |
| "Items that need you" stays empty | nothing that you installed is short of keepers, or your hub shows mature items only when you allow them | nothing to do |
| Nothing is kept by itself | NEXUS, the community swarm and a hub are needed; the next look is up to 12 hours away; the promises use half of the space already | switch "Keep such items by itself" off and on for a look now, or raise the space |
| `bad_needed` | the hub's list could not be read | try later, or ask the operator of the hub |
| `keep_unreadable` | `share/keep.json` is damaged; nothing is cleared, because a promise could be in it | see [share-people-files](../files/share-people-files.md#repair) |
| `no_authority` | your hub settings name no authority, so nobody can take a report | add the authority address and key in the hub settings |
| `wrong_quant_tag` | a `quant-` tag names another quant than the model file has | remove the tag; NEXUS adds the right one |
| `wrong_can_tag` | a `can-` tag names an action that no skill of the pack takes | remove the tag; NEXUS adds the right ones |
| "On hardware like yours" says that this computer collects no results | the swarm or one of its two switches is off | switch on "Share community packages" and "Share benchmark results" under Swarm |
| `busy` at "On hardware like yours" | the records are being read for another item | try again in a moment |
| `not_here` at a collection | its list was not fetched yet | get the collection first |
| `bad_collection` | a line is no item address, an item is there twice, a note is too long, or there are more than 50 | correct the list |
| `store_is_link` | the block folder is a symbolic link | use a real folder |
| `untrusted_issuer` | the snapshot was signed by a key not in `--issuer` | add the curator's key or drop `--issuer` |
| `index_full` | 200,000 listings stored | remove publishers you do not need (`Index::remove_publisher`) |
| merge report `conflict > 0` | a publisher signed two different packages with the same version | treat that publisher with care; the first one is kept |

## 8. Test evidence

- CSH-31, CSH-36 and the rest of CSH-51, on the code after the merge with #606 (2026-12-26):
  - runtime library and five test programs: 1,852 passed:
    [2026-12-26_185231Z_runtime_31256c5](../../HistoryTest/runs/2026-12-26_185231Z_runtime_31256c5/RUN.md)
  - nexus-share, nexus-embodb, nexus-bench and nexus-distil: 464 passed:
    [2026-12-26_185944Z_share_31256c5](../../HistoryTest/runs/2026-12-26_185944Z_share_31256c5/RUN.md)
  - desktop window: 909 passed:
    [2026-12-26_184631Z_desktop_6816b2b](../../HistoryTest/runs/2026-12-26_184631Z_desktop_6816b2b/RUN.md)
  - the window in a real browser: 443 of 443 checks:
    [2026-12-26_184713Z_desktop_6816b2b](../../HistoryTest/runs/2026-12-26_184713Z_desktop_6816b2b/RUN.md)
  - desktop core: 878 passed:
    [2026-12-26_190110Z_desktop_31256c5](../../HistoryTest/runs/2026-12-26_190110Z_desktop_31256c5/RUN.md)
  - two real runtimes and a real hub: 117 checks:
    [2026-12-26_190329Z_share_31256c5](../../HistoryTest/runs/2026-12-26_190329Z_share_31256c5/RUN.md)
  - signed test records and scores by hardware, real adapter: 43 checks:
    [2026-12-26_190331Z_share_31256c5](../../HistoryTest/runs/2026-12-26_190331Z_share_31256c5/RUN.md)
  - newer versions, keys and publishing on a real runtime: 112 checks:
    [2026-12-26_190333Z_share_31256c5](../../HistoryTest/runs/2026-12-26_190333Z_share_31256c5/RUN.md)
  - after the merge with #592, desktop window: 909 passed:
    [2026-12-26_190946Z_desktop_083ad2e](../../HistoryTest/runs/2026-12-26_190946Z_desktop_083ad2e/RUN.md)
  - after that merge, the window in a real browser: 445 of 445 checks:
    [2026-12-26_191027Z_desktop_083ad2e](../../HistoryTest/runs/2026-12-26_191027Z_desktop_083ad2e/RUN.md)
  - after that merge, the quick checks of the Actions run: pass:
    [2026-12-26_191028Z_ci_083ad2e](../../HistoryTest/runs/2026-12-26_191028Z_ci_083ad2e/RUN.md)
  - end-to-end tiers 1 and 2:
    [2026-12-26_190445Z_ci_31256c5-2](../../HistoryTest/runs/2026-12-26_190445Z_ci_31256c5-2/RUN.md)
  - clippy over the whole workspace, no warnings:
    [2026-12-26_190445Z_ci_31256c5](../../HistoryTest/runs/2026-12-26_190445Z_ci_31256c5/RUN.md)
  - the first build after the merge failed: main had two new record kinds that the proof reader did not name; repaired:
    [2026-12-26_184631Z_runtime_6816b2b](../../HistoryTest/runs/2026-12-26_184631Z_runtime_6816b2b/RUN.md)
- CSH-34, CSH-49, CSH-53 and CSH-55, on the code after the merge with #602 (2026-12-26):
  - runtime library and three test programs: 1,825 passed:
    [2026-12-26_171135Z_runtime_487f893](../../HistoryTest/runs/2026-12-26_171135Z_runtime_487f893/RUN.md)
  - desktop window: 890 passed:
    [2026-12-26_171136Z_desktop_487f893](../../HistoryTest/runs/2026-12-26_171136Z_desktop_487f893/RUN.md)
  - the window in a real browser: 429 of 429 checks:
    [2026-12-26_171229Z_desktop_487f893](../../HistoryTest/runs/2026-12-26_171229Z_desktop_487f893/RUN.md)
  - desktop core: 874 passed, 1 failed (two new actions stood in another order in one list):
    [2026-12-26_171229Z_desktop_487f893-2](../../HistoryTest/runs/2026-12-26_171229Z_desktop_487f893-2/RUN.md)
  - the program with that test again, after the repair: 13 passed:
    [2026-12-26_171848Z_desktop_a42bfc1](../../HistoryTest/runs/2026-12-26_171848Z_desktop_a42bfc1/RUN.md)
  - two real runtimes and a real hub: 105 checks:
    [2026-12-26_172524Z_share_acf54d7](../../HistoryTest/runs/2026-12-26_172524Z_share_acf54d7/RUN.md)
  - newer versions, keys and publishing on a real runtime: 112 checks:
    [2026-12-26_173534Z_share_0941190](../../HistoryTest/runs/2026-12-26_173534Z_share_0941190/RUN.md)
  - nexus-share and its command: 119 passed:
    [2026-12-26_172743Z_share_0941190](../../HistoryTest/runs/2026-12-26_172743Z_share_0941190/RUN.md)
  - nexus-distil and nexus-bench: 238 passed:
    [2026-12-26_173325Z_share_0941190](../../HistoryTest/runs/2026-12-26_173325Z_share_0941190/RUN.md)
  - end-to-end tiers 1 and 2: 200 passed:
    [2026-12-26_172534Z_ci_acf54d7](../../HistoryTest/runs/2026-12-26_172534Z_ci_acf54d7/RUN.md)
  - the quick checks of the Actions run: pass:
    [2026-12-26_173041Z_ci_0941190](../../HistoryTest/runs/2026-12-26_173041Z_ci_0941190/RUN.md)
  - clippy over the whole workspace, no warnings:
    [2026-12-26_173316Z_ci_0941190](../../HistoryTest/runs/2026-12-26_173316Z_ci_0941190/RUN.md)
- The same code after the merge with #599 (2026-12-26):
  - runtime library, nexus-share and nexus-redact: 1,889 passed, 1 failed once (a test folder name was used twice; the helper
    is repaired): [2026-12-26_162242Z_runtime_f607789](../../HistoryTest/runs/2026-12-26_162242Z_runtime_f607789/RUN.md)
  - nexus-share again after that repair: 112 passed: [2026-12-26_162643Z_share_661ff43](../../HistoryTest/runs/2026-12-26_162643Z_share_661ff43/RUN.md)
  - desktop core: 838 passed: [2026-12-26_162242Z_desktop_f607789](../../HistoryTest/runs/2026-12-26_162242Z_desktop_f607789/RUN.md); desktop window: 813 passed:
    [2026-12-26_161909Z_desktop_f607789](../../HistoryTest/runs/2026-12-26_161909Z_desktop_f607789/RUN.md)
  - the window in a real browser: 403 of 403 checks: [2026-12-26_161943Z_desktop_f607789](../../HistoryTest/runs/2026-12-26_161943Z_desktop_f607789/RUN.md)
  - end-to-end tiers 1 and 2: 200 passed: [2026-12-26_163138Z_ci_661ff43](../../HistoryTest/runs/2026-12-26_163138Z_ci_661ff43/RUN.md)
- CSH-51 and CSH-52, on the code after the merge with #598 (2026-12-26):
  - the runtime library and seven test programs: 1,855 passed, 2 failed because less than 16 GiB of disk space was free:
    [2026-12-26_161440Z_runtime_576df40](../../HistoryTest/runs/2026-12-26_161440Z_runtime_576df40/RUN.md)
  - the program with those 2 tests again, with more free space: 65 passed: [2026-12-26_161547Z_runtime_576df40](../../HistoryTest/runs/2026-12-26_161547Z_runtime_576df40/RUN.md)
  - nexus-share, nexus-distil and nexus-bench: 347 passed: [2026-12-26_161013Z_share_576df40](../../HistoryTest/runs/2026-12-26_161013Z_share_576df40/RUN.md)
  - two real runtimes and a real hub: 92 checks: [2026-12-26_161528Z_share_576df40](../../HistoryTest/runs/2026-12-26_161528Z_share_576df40/RUN.md)
  - desktop core: 743 passed: [2026-12-26_160119Z_desktop_a516882](../../HistoryTest/runs/2026-12-26_160119Z_desktop_a516882/RUN.md)
  - desktop window: 797 passed: [2026-12-26_160304Z_desktop_a516882](../../HistoryTest/runs/2026-12-26_160304Z_desktop_a516882/RUN.md)
  - the window in a real browser: 401 of 401 checks: [2026-12-26_160340Z_desktop_a516882](../../HistoryTest/runs/2026-12-26_160340Z_desktop_a516882/RUN.md)
- CSH-28, CSH-37, CSH-43, CSH-47, CSH-50, CSH-54 and CSH-57 (commit `5231bc4`, 2026-12-26):
  - after the merge with the new access check of the server (#594), runtime tests: 1,846 passed:
    [2026-12-26_150806Z_runtime_12526c4](../../HistoryTest/runs/2026-12-26_150806Z_runtime_12526c4/RUN.md)
  - the desktop core on the same code: 742 passed:
    [2026-12-26_150917Z_desktop_12526c4](../../HistoryTest/runs/2026-12-26_150917Z_desktop_12526c4/RUN.md)
  - the real hub test on the same code: 68 checks:
    [2026-12-26_152505Z_share_12526c4](../../HistoryTest/runs/2026-12-26_152505Z_share_12526c4/RUN.md)
  - end-to-end tiers 1 and 2 of the Actions workflow, run locally: 200 passed:
    [2026-12-26_145748Z_ci_0afaa7d](../../HistoryTest/runs/2026-12-26_145748Z_ci_0afaa7d/RUN.md)
  - the whole runtime library, the use routes over HTTP and the audit of outgoing connections: 1,773 passed:
    [2026-12-26_142608Z_runtime_5231bc4](../../HistoryTest/runs/2026-12-26_142608Z_runtime_5231bc4/RUN.md)
  - twenty server and lab test programs: 253 passed, 5 failed because less than 16 GiB of disk space was free:
    [2026-12-26_143913Z_runtime_5231bc4](../../HistoryTest/runs/2026-12-26_143913Z_runtime_5231bc4/RUN.md)
  - the two programs with those 5 tests again, with more free space: 68 passed:
    [2026-12-26_144942Z_runtime_5231bc4](../../HistoryTest/runs/2026-12-26_144942Z_runtime_5231bc4/RUN.md)
  - nexus-share, nexus-bench and nexus-distil: 333 passed:
    [2026-12-26_142641Z_share_5231bc4](../../HistoryTest/runs/2026-12-26_142641Z_share_5231bc4/RUN.md)
  - the desktop core and the terminal program: 741 passed:
    [2026-12-26_142722Z_desktop_5231bc4](../../HistoryTest/runs/2026-12-26_142722Z_desktop_5231bc4/RUN.md)
  - the desktop page, parity, types, build and texts: 789 passed:
    [2026-12-26_141910Z_desktop_5231bc4](../../HistoryTest/runs/2026-12-26_141910Z_desktop_5231bc4/RUN.md)
  - the desktop page in a real browser, light and dark: 389 passed:
    [2026-12-26_141940Z_desktop_5231bc4](../../HistoryTest/runs/2026-12-26_141940Z_desktop_5231bc4/RUN.md)
  - signed test records with two real lessons and a real benchmark (CSH-28): 34 checks:
    [2026-12-26_143353Z_share_5231bc4](../../HistoryTest/runs/2026-12-26_143353Z_share_5231bc4/RUN.md)
  - two computers and a real hub, with packs, publishers and votes (CSH-37, 43, 50, 54, 57): 68 checks:
    [2026-12-26_143405Z_share_5231bc4](../../HistoryTest/runs/2026-12-26_143405Z_share_5231bc4/RUN.md)
  - a newer version of an installed item (CSH-47): 35 checks:
    [2026-12-26_143421Z_share_5231bc4](../../HistoryTest/runs/2026-12-26_143421Z_share_5231bc4/RUN.md)
  - items in use with three real public adapters, on the merged code: 198 checks:
    [2026-12-26_143426Z_share_5231bc4](../../HistoryTest/runs/2026-12-26_143426Z_share_5231bc4/RUN.md)
  - the quick checks of the Actions workflow, run locally:
    [2026-12-26_143748Z_ci_5231bc4](../../HistoryTest/runs/2026-12-26_143748Z_ci_5231bc4/RUN.md)

- CSH-46, CSH-48 and CSH-60, items in use and adapters on every served model (commit `45dc2be5`, 2026-12-22):
  - A real runtime with the final program and three real public adapters, one after another: the model with the adapter
    in use answers word for word like the model that another program merged the adapter into; use, restart, stop,
    refusals and removal of all four kinds:
    [2026-12-22_174522Z_share_45dc2be](../../HistoryTest/runs/2026-12-22_174522Z_share_45dc2be/RUN.md) (pass; 198 checks).
  - Sixteen real adapter files from fifteen public repositories: twelve for Qwen2.5 0.5B, three for SmolLM2 135M on both
    forms of that model. Where a merged copy exists, the scores of the next word differ by at most 0.00001 (0.41 to
    1.19 without the adapter):
    [2026-12-22_180221Z_runtime_45dc2be](../../HistoryTest/runs/2026-12-22_180221Z_runtime_45dc2be/RUN.md)
    (16 of 20 pairs; the script had handed over the folder of the GGUF adapter instead of its file) and those four
    pairs again:
    [2026-12-22_180608Z_runtime_45dc2be](../../HistoryTest/runs/2026-12-22_180608Z_runtime_45dc2be/RUN.md) (pass).
  - The whole runtime library and 29 server and program tests:
    [2026-12-22_175351Z_runtime_45dc2be](../../HistoryTest/runs/2026-12-22_175351Z_runtime_45dc2be/RUN.md)
    (1,848 passed, 8 failed because the cloud drive had less than the 16 GiB that the runtime keeps free) and the five
    programs with those tests again, with more free space:
    [2026-12-22_175732Z_runtime_45dc2be](../../HistoryTest/runs/2026-12-22_175732Z_runtime_45dc2be/RUN.md) (pass).
  - The share, redact, swarm, bench, distil and ollama crates:
    [2026-12-22_175355Z_share_45dc2be](../../HistoryTest/runs/2026-12-22_175355Z_share_45dc2be/RUN.md) (pass; 738 passed, 0 failed).
  - The desktop core:
    [2026-12-22_174522Z_desktop_45dc2be](../../HistoryTest/runs/2026-12-22_174522Z_desktop_45dc2be/RUN.md) (pass; 720 passed, 0 failed).
  - The desktop page with parity fixtures, type check, build, texts and unit tests:
    [2026-12-22_174755Z_desktop_45dc2be](../../HistoryTest/runs/2026-12-22_174755Z_desktop_45dc2be/RUN.md) (pass; 694 passed, 0 failed).
  - Browser check in light and dark:
    [2026-12-22_174832Z_desktop_45dc2be](../../HistoryTest/runs/2026-12-22_174832Z_desktop_45dc2be/RUN.md)
    (333 passed, 2 failed. The 2 are one older step of the Develop page that fails on main too; every step of this
    change passes in both themes).
  - Still to be checked on Windows 11: plan steps CSH-PC-4.

- CSH-PC-3b fixes 3 to 5, CSH-59 and the own swarm folder of a desktop copy, SWM-20 (commit `0ad5296b`, 2026-12-22):
  - Rust unit tests of the share, redact, swarm, runtime and desktop crates:
    [2026-12-22_142259Z_share_0ad5296](../../HistoryTest/runs/2026-12-22_142259Z_share_0ad5296/RUN.md)
    (982 passed, 0 failed; the run is marked **fail** because its last steps did not run: the test script had not
    built the web page that the app embeds, so the compile check stopped).
  - Those last steps again, with the page built: compile check of the desktop app, format check and clippy with the
    pinned compiler:
    [2026-12-22_143219Z_share_0ad5296](../../HistoryTest/runs/2026-12-22_143219Z_share_0ad5296/RUN.md) (pass).
  - The real runtime with a usual data folder, a copy with its own data folder and two hub keys:
    [2026-12-22_143439Z_share_0ad5296](../../HistoryTest/runs/2026-12-22_143439Z_share_0ad5296/RUN.md) (pass; 59 checks).
  - The real runtime with split models, picture encoders and a real Qwen2.5-0.5B model header:
    [2026-12-22_143447Z_share_0ad5296](../../HistoryTest/runs/2026-12-22_143447Z_share_0ad5296/RUN.md) (pass; 64 checks).
  - Desktop parity fixtures, type check, build and unit tests:
    [2026-12-22_143153Z_desktop_0ad5296](../../HistoryTest/runs/2026-12-22_143153Z_desktop_0ad5296/RUN.md) (pass; 663 passed, 0 failed).
  - Still to be repeated on Windows 11: plan steps CSH-PC-3c.

- CSH-PC-3b fixes 1 and 2, Windows line endings and the publisher key folder (commit `8b4645a`, 2026-12-22):
  - Rust unit tests of the share, runtime and desktop crates, a compile check of the desktop app, format check and
    clippy with the compiler version the GitHub checks use:
    [2026-12-22_133712Z_share_8b4645a](../../HistoryTest/runs/2026-12-22_133712Z_share_8b4645a/RUN.md) (pass; 795 passed, 0 failed).
  - The real runtime and the real `nexus-share`, three starts with different key folders:
    [2026-12-22_134540Z_share_8b4645a](../../HistoryTest/runs/2026-12-22_134540Z_share_8b4645a/RUN.md) (pass; 34 checks).
  - Desktop parity fixtures, type check, build and unit tests:
    [2026-12-22_134558Z_desktop_8b4645a](../../HistoryTest/runs/2026-12-22_134558Z_desktop_8b4645a/RUN.md) (pass; 663 passed, 0 failed).
  - Still to be repeated on Windows 11: plan steps CSH-PC-3c.

- CSH-44/45 fit grades and the full search in the desktop (commit `a9c3d75`, 2026-12-22):
  - Rust unit tests, format check and clippy with the compiler version the GitHub checks use:
    [2026-12-22_125202Z_share_a9c3d75](../../HistoryTest/runs/2026-12-22_125202Z_share_a9c3d75/RUN.md) (pass; 781 passed, 0 failed).
  - A real runtime with a real Qwen2.5-0.5B model header, including an app that leaves in the middle of a hashing job:
    [2026-12-22_125827Z_share_a9c3d75](../../HistoryTest/runs/2026-12-22_125827Z_share_a9c3d75/RUN.md) (pass; 50 checks).
  - Desktop parity fixtures, type check, build and unit tests:
    [2026-12-22_125903Z_desktop_a9c3d75](../../HistoryTest/runs/2026-12-22_125903Z_desktop_a9c3d75/RUN.md) (pass; 662 passed, 0 failed).
  - Browser check in light and dark:
    [2026-12-22_130422Z_desktop_a9c3d75](../../HistoryTest/runs/2026-12-22_130422Z_desktop_a9c3d75/RUN.md)
    (partial; 299 passed, 2 failed. The 2 are one older step of the Develop page that fails on main too; every
    step of this change passes in both themes).

- CSH-12b two-node lab over real swarm sessions (fetch, re-seed after the publisher leaves, switch off, bad seeder
  struck out): [2026-12-21_092018Z_share_129f267](../../HistoryTest/runs/2026-12-21_092018Z_share_129f267/RUN.md) (pass).

- CSH-12/13 unit + swarm tests and CLI fetch/lease run: [2026-12-21_065051Z_share_4ca6586](../../HistoryTest/runs/2026-12-21_065051Z_share_4ca6586/RUN.md) (pass).

- CSH-10/18 hub in the desktop and the "Show README" fix: [2026-12-22_095821Z_share_253c1e4](../../HistoryTest/runs/2026-12-22_095821Z_share_253c1e4/RUN.md) (pass; two real runtimes and a real P2P-AI gateway, 36 checks).
- CSH-10 publish wizard, IPFS switch, secret cleaning `nxred2`: [2026-12-22_090906Z_share_feb0ec3](../../HistoryTest/runs/2026-12-22_090906Z_share_feb0ec3/RUN.md) (pass; two older browser-check failures, also on main, are noted there).
- CSH-10 desktop Community card and local search routes: [2026-12-22_042619Z_share_85d4397](../../HistoryTest/runs/2026-12-22_042619Z_share_85d4397/RUN.md) (pass).
- CSH-8/9/11 unit, CLI and desktop tests: [2026-12-21_063624Z_share_47b3e19](../../HistoryTest/runs/2026-12-21_063624Z_share_47b3e19/RUN.md) (pass).

- Unit + Kubo vectors, clippy, fmt: [2026-12-21_061922Z_share_4c4dd10](../../HistoryTest/runs/2026-12-21_061922Z_share_4c4dd10/RUN.md) (34 passed).
- Real files: [2026-12-21_062006Z_share-real_78acd7f](../../HistoryTest/runs/2026-12-21_062006Z_share-real_78acd7f/RUN.md):
  real PEFT LoRA (mavrii-dev/qwen2.5-0.5b-instruct-python-lora) graded Compatible variant against real
  Qwen2.5-0.5B-Instruct Q4_K_M GGUF and safetensors, Incompatible against Qwen2.5-1.5B (layer sizes differ);
  hybrid-signed package verified and installed; Kubo 0.39.0 computed the same package CID and imported the CAR.
