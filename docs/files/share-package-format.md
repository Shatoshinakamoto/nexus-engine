# Share package format (`nexus-share-v1`)

Read and written by `crates/nexus-share` (`manifest.rs`, `unixfs.rs`, `car.rs`). Feature:
[features/community-sharing-hub.md](../features/community-sharing-hub.md). Added 2026-12-21 (plan rows CSH-1, CSH-2).
Peers will depend on these exact bytes: a change needs a new `format` id.

## 1. Files of a package

| File | What | Who reads it |
|---|---|---|
| `manifest.json` | The signed manifest, canonical JSON (below). Its CID (raw codec, sha2-256) is the package's listing id. | Every reader first |
| `content.car` | CAR v1 with one root: the UnixFS folder of the content files | Installers, providers, IPFS |
| `redaction-report.json` | What the publish step removed (`nexus-share-redaction-v1`): per file the count and `findings` (`line`, `rule`; never the removed text, at most 1,000), plus `not_scanned` (binary files). Its SHA-256 is in the manifest | People reviewing a package |

## 2. Manifest fields

| Field | Type | Required | Rule |
|---|---|---|---|
| `format` | string | yes | `nexus-share-v1` |
| `kind` | string | yes | `quorum`, `lora`, `skill`, `router`, `settings`, `mcp`, `prompt`, `runtime`, `embodied-pack`, `nxdb-pack`, `model`, `workflow`, `dataset`, `collection` |
| `name` | string | yes | `[a-z0-9]` words joined by single `-`, at most 64 |
| `version` | string | yes | `MAJOR.MINOR.PATCH`, digits, no leading zeros, each at most 6 digits |
| `title` | string | yes | 1-120 characters, no control characters, no outer spaces |
| `summary` | string | yes | 1-500 characters, same rules |
| `readme` | string | no | path of a listed `.md` file (the Markdown preview) |
| `categories` | array | no (default: kind's) | at most 4; `top` or `top/sub`; top one of `models adapters quorums routing skills tools prompts runtime embodied databases workflows setups datasets` |
| `tags` | array | no | at most 16 slugs of at most 32 |
| `licence` | string | yes | SPDX expression characters `[A-Za-z0-9 .+-()]`, at most 128, or `NOASSERTION` |
| `publisher` | object | no | `display_name` (1-64 plain text), `account` (slug); display only, the key counts |
| `files` | array | yes | 1-1,000 `{path, bytes, sha256, cid}`, sorted by path bytes, unique; path = `/`-joined segments `[A-Za-z0-9._-]`, no leading `.`, at most 8 deep |
| `root_cid` | string | yes | CIDv1 of the content folder |
| `compat` | object | `lora`, `model`, `embodied-pack`, `nxdb-pack` only | `lora`: [LoRA block](#4-lora-compat-block); `model`: `{format, architecture?, family?, layer_fingerprint, layer_count}`; pack kinds: [pack block](#4a-pack-compat-block-embodied-pack-nxdb-pack) |
| `redaction` | object | set by publish | `{rules: ["nxred3"], removed, report_sha256}` (`nxred1` = packages made before 2026-12-22, `nxred2` = before 2026-12-26) |
| `labels` | object | no | `{contains_scripts, mature}` booleans |
| `parent` | string | no | manifest CID this version updates or forks |
| `pointer_only` | bool | no | listed only; then `source_urls` is required |
| `source_urls` | array | no | at most 8 `https://host/...` URLs, no user info, no port |
| `created_at` | string | yes | `YYYY-MM-DDTHH:MM:SSZ` |
| `sig` | object | yes when shared | `{public_key, signature}` (Ed25519 hex) plus `{pq_alg: "ml-dsa-65", pq_public_key, pq_signature}` for hybrid |

Unknown fields anywhere are refused.

**Canonical JSON**: object keys ASCII and sorted by byte, no white space, integers only (no floats), strings escaped as
`serde_json` writes them (the RFC 8785 escaping), at most 16 levels and 1 MiB. `manifest.json` must be exactly the
canonical text of its own value.

**Signature**: nexus-pq-sign hybrid envelope, domain `nexus-share-v1`, payload = canonical manifest without `sig`.
v1 (Ed25519 only) signs the bare payload; v2 signs `NEXUS-HYBRID-SIG-V2\n` + domain + both public keys + payload with
both keys ([features/hybrid-signatures.md](../features/hybrid-signatures.md)). `NEXUS_REQUIRE_PQ=1` refuses v1.

## 3. Content ids and CAR

Same rules as Kubo `ipfs add --cid-version=1` (0.39.0 defaults), so CIDs match the public IPFS network:

- CIDv1, multihash sha2-256 only, text form `b` + base32 lower-case without padding.
- Files: 262,144-byte chunks as **raw** blocks (codec 0x55). A file of one chunk or less is that raw block. Longer
  files: dag-pb (0x70) UnixFS `File` nodes, balanced, at most 174 links per node, links written with an empty Name,
  `Tsize` = cumulative bytes, `blocksizes` per child.
- Folders: basic UnixFS `Directory` nodes, links sorted by name bytes, at most 1,000 entries (far below HAMT sharding).
- CAR v1: header `{"roots":[root],"version":1}` in canonical DAG-CBOR, then `varint(len) CID block` sections.

Vectors (tests `unixfs::files_match_kubo`, `tests/kubo_vectors.rs`) were made on 2026-12-21 with the Kubo 0.39.0
release tarball (SHA-512 `b23d2a7a3a0a4ee4…` checked against the release's `.sha512`):

```bash
export IPFS_PATH="$(mktemp -d)"; ipfs init --profile test
ipfs add --offline -Q --cid-version=1 FILE            # file vectors: byte i = (i*7+3) mod 251
ipfs add --offline -Q --cid-version=1 -r pkg          # folder vector
ipfs dag export ROOT > pkg.car                        # CAR vector (SHA-256 c0df765c…)
```

## 4. LoRA compat block

| Field | Rule |
|---|---|
| `format` | `nxu`, `peft-safetensors` or `gguf-lora` |
| `base` | `{name?, sha256?, family?, architecture?, params?}`; `sha256` 64 lowercase hex |
| `rank` | 1-4,096 |
| `alpha_milli` | alpha x 1000, at most 1e9 |
| `targets` | 1-4,096 `{name, input, output}`; names in the common naming (`blk.N.attn_q`, ...) |
| `shape_fingerprint` | `sha256:` + hex of the sorted `name:input:output\n` lines; must match `targets` |
| `tested_on` | at most 64 `{sha256, result: ok|fail, bench?, score_delta_milli?}` publisher claims |

Install re-derives the block from the adapter file and requires it to equal the signed one (except `tested_on`).

## 4a. Pack compat block (`embodied-pack`, `nxdb-pack`)

The content is exactly one signed embodied pack file (`*.nxemb` or `*.json`, format `nexus-embodb-pack-v1` / `-v2`)
plus docs. `embodied-pack` is checked with nexus-embodb's verifier, `nxdb-pack` with the NXDB body's
`body_pack::verify`: signatures, Merkle root, every segment present and v2 items, against the pack's own key.

| Field | Rule |
|---|---|
| `pack_format` | `nexus-embodb-pack-v1` or `nexus-embodb-pack-v2` |
| `pack_key` | the pack's Ed25519 signing key, 64 lowercase hex (importers still need to trust it) |
| `pack_post_quantum` | true for the hybrid envelope v2 |
| `apps` | 1-64 app ids, each 1-128 characters without control characters |
| `segments` | segments present, from `atlas`, `recipes`, `skills`, `sounds`, `vocal` |
| `merkle_root` | 64 lowercase hex |
| `recipes`, `sounds`, `vocal` | v2 item counts, at most 1,000,000 |

Install verifies the pack again and requires the re-derived block to equal the signed one.

## 4b. Model and dataset licence rules (`model`, `dataset`, CSH-22 / CSH-26)

These rules apply to `model` and `dataset` packages. The `licence` field is looked up in the licence registry `registry/unx-license-flags.json` (the same file the
desktop Discover filters use, built into the binary).

| Licence | Full copy (`content.car` with the weights) | Pointer-only listing (`--pointer-only --source-url`) | Seeding |
|---|---|---|---|
| Listed, without `unknown`, `no-host` or `attribution` | allowed | allowed | allowed |
| Flag `attribution` (MIT, Apache-2.0, BSD, CC-BY ...) | allowed only with a licence or notice file at the package root (`LICENSE`, `LICENSE.md`, `LICENSE.txt`, `LICENCE`, `COPYING`, `NOTICE`, `NOTICE.md`, `NOTICE.txt`); else `licence_file_missing` | allowed | allowed |
| Flag `no-host` | refused: `licence_pointer_only:licence_no_host` | allowed | refused |
| `NOASSERTION`, flag `unknown` or not in the registry | refused: `licence_pointer_only:licence_unknown` | allowed | refused |

Pointer-only packages are never seeded (`pointer_only`): `nexus-share seed` and the runtime's seed route verify the
manifest and apply these rules before any block is stored or offered. Install, verify and fetch size their limits
from the signed file sizes (total + 2 % + 64 MiB, at most 4 TiB) unless `--max-bytes` is given, so large models fetch
without guessing a cap while a package still cannot unpack to more than it signed for.

## 4c. Dataset compat block (`dataset`, CSH-26)

The kind is **off by default**: packing, verifying and installing a dataset fail with `kind_not_enabled` unless
`NEXUS_SHARE_DATASETS=on` (`1`, `true`) is set on that machine or its runtime runs with `--share-datasets`. Content: a `README.md` datasheet (required), data
files `*.jsonl` (one JSON object per non-empty line), `*.csv` or `*.tsv` (strict UTF-8, lines at most 1 MiB), and
docs. Parquet and other binary formats are refused for now. Every line is screened for personal data the shared
redaction does not remove: phone numbers (10 to 15 digits with `+` or North American layout), US social security
numbers (valid ranges), payment card numbers (Luhn valid) and e-mail addresses; any hit refuses the package with
`dataset_pii:<file>:<line>:<what>` (no override). Install runs the same screen.

| Field | Rule |
|---|---|
| `format` | `jsonl`, `csv`, `tsv`, or `mixed` |
| `files` | number of data files, 1 to 100,000 |
| `rows` | non-empty data lines (CSV/TSV header included) |
| `pii_scan` | `nexus-share-pii-v1` (the screen's rule-set id) |

## 4d. Signed test records (`evidence/`, kinds `lora` and `model`, CSH-28)

A `lora` or `model` package may hold records of what was measured about its file. They are ordinary content files: each
one has its line in `files`, so the publisher's signature says which records belong to the package. Each record also
carries its own signature, made by the person who did the measurement. No field was added to the manifest.

| Rule | Value |
|---|---|
| Place and name | `evidence/<name>.json`, one level. `<name>` is 1 to 120 characters `a-z 0-9 . _ -` and starts with a letter or digit |
| Formats | `nexus-bench-result-v1` ([bench-record-formats](bench-record-formats.md)); `nexus-distil-plan-v1`, `nexus-distil-result-v1`, `nexus-distil-check-v1`, `nexus-lora-result-v1`, `nexus-lora-verdict-v1` ([distil-record-formats](distil-record-formats.md)) |
| Size | at most 32 records, 512 KiB each, 4 MiB together |
| Text | canonical JSON (section 2) with a valid `sig`. The format id is part of the signed text and is the domain of a hybrid signature |
| Benchmark result | `model_cid` names a weights file of this package |
| Training result | only in a `lora` package; `body.run.adapter_cid` names the adapter. The result of a dropped lesson names no adapter and is refused |
| Check (measured again) | `body.result_cid` is the id of a training result in this folder |
| Result of a training job (LTS-5) | only in a `lora` package; `body.adapter_cid` names the adapter |
| Verdict on a training job (LTS-5) | `body.result_cid` is the id of a training job's result in this folder |
| Plan (why this teacher) | a training result in this folder names it in `body.plan_cid` |

**How a record names a file.** By the file's `cid` from the manifest, or by the CIDv1 with the raw codec (0x55) over the
file's SHA-256. Benchmark records use the first form, distillation records the second. Both follow from the signed file
list, and for a file of at most 262,144 bytes they are the same text. The id of a record is the raw CIDv1 of its bytes.

**When the rules are checked.** `pack` checks them before anything is signed, and `verify` and `install` check them
again on what arrived. One record that breaks a rule makes the whole package invalid; nothing is left out quietly.

| Code | Meaning |
|---|---|
| `file_not_allowed:<path>` | another file, another name or a deeper folder below `evidence/` |
| `too_many_proofs`, `proofs_too_big` | more than 32 records, or more than 4 MiB together |
| `bad_proof:<path>:<why>` | `too_big`, `bad_json`, `not_canonical`, `unknown_format`, `unsigned`, `names_no_file`, or a signature code (`malformed_signature`, `bad_signature`, `pq_required`) |
| `proof_twice:<path>` | the same record under two names |
| `proof_of_another_file:<path>` | the record is about a file that is not in this package |
| `proof_has_private_text:<path>` (`pack`) | the secret search found something in a record. It cannot be cleaned, because the signature would break. Leave the record out |

These rules say that a record is genuine and about this file. Whether it **counts** is decided by the reader, with the
verifiers of the benchmark and the distillation part (feature page,
[section 4h](../features/community-sharing-hub.md#4h-what-was-measured-signed-test-records-csh-28)).

Builds from before the two `nexus-lora-` formats were added (2026-12-27) refuse a package that holds one
(`bad_proof:<path>:unknown_format`). The records `nexus-lora-job-v1`, `nexus-lora-claim-v1` and `nexus-lora-replay-v1`
stay out on purpose: they name machines and data.

Builds older than this rule refuse a `lora` package with this folder (`file_not_allowed`) and install a `model` package
with it without looking at the records. A `model` package that used a folder `evidence/` for something else is refused
now; name the folder differently.

## 4e. Collections (`collection`, CSH-53)

One file `collection.json` (at most 64 KiB) and, if wanted, documents (`.md`, `.txt`, `LICENSE`, `NOTICE`). No `compat` block.
Read and written by `crates/nexus-share/src/collection.rs`.

```json
{
  "format": "nexus-collection-v1",
  "items": [
    { "cid": "<manifest CID>", "note": "Start with this model." },
    { "cid": "<manifest CID>" }
  ]
}
```

| Field | Type | Required | Rule |
|---|---|---|---|
| `format` | string | yes | `nexus-collection-v1` |
| `items` | array | yes | 1 to 50 objects; other fields are refused |
| `items[].cid` | string | yes | manifest CID (CIDv1, raw, sha2-256, small base32), each only once |
| `items[].note` | string | no | up to 200 characters, no control or direction characters |

Security: a CID names one signed manifest, so an item cannot be exchanged (CWE-345). The list is checked when it is packed,
installed and shown (CWE-20). A wrong list is refused as a whole (`bad_collection`). NEXUS makes no collection that holds another
one, and opens none inside another (CWE-674).

## 4f. Quant tag of models (CSH-34)

A `model` package with one GGUF model gets the tag `quant-<name>`: the weight type that holds the most
weights, made exact with the file type of the GGUF header where both agree (`Q4_K` becomes `Q4_K_M`), in small letters with `-` (`Q4_K_M` becomes `quant-q4-k-m`). The names are in `crates/nexus-share/src/tensors.rs`. A tag of this
form that does not match the file is refused (`wrong_quant_tag`) when packing and installing.

## 4g. Skill tags of packs (CSH-36)

An `embodied-pack` or `nxdb-pack` gets one tag for each kind of action that its skills take: `can-` and the word of the
skill menu with `-` for `_` (`create_file` becomes `can-create-file`). The 14 words are `SKILL_INTENTS` in
`crates/nexus-embodb/src/skills.rs`. Only skills that pass the check of the skill reader count, and only of the apps that the
pack names. The skills lie under the pack's own signature. A `can-` tag of the menu that no skill of the pack has is refused
(`wrong_can_tag`) when packing and installing; another tag that begins with `can-` is the publisher's own word. There is room
for 16 tags: the publisher's own come first, then as many of these as fit. Like the quant, this is a tag and not a new field,
so older readers keep working.

## 5. Index snapshot pages (`nexus-share-index-v1`)

Canonical JSON, at most 1 MiB, signed like a manifest but with domain `nexus-share-index-v1`:

| Field | Type | Rule |
|---|---|---|
| `format` | string | `nexus-share-index-v1` |
| `created_at` | string | `YYYY-MM-DDTHH:MM:SSZ` |
| `page`, `pages` | integers | 1 <= page <= pages <= 10,000 |
| `entries` | array of objects | at most 1,000; each is a complete signed `nexus-share-v1` manifest, byte-identical after canonicalisation |
| `sig` | object | same fields as the manifest `sig` |

Readers verify the page, then every entry with the manifest rules; a bad entry is dropped, not trusted.

## 6. Block requests (types 48 / 49)

`request = 0x01 | type | body`. HAVE (48): `count u16` (1..256) then per CID `len u8 | CID bytes`; answer `0x00 |
bitmap` (bit i = CID i held, least significant bit first). GET (49): `len u8 | CID bytes`; answer `0x00 | block`
(<= 1 MiB). Error answers are one byte: 1 bad request, 2 not held, 3 denied, 4 busy. In the swarm these ride
authenticated sessions and are answered only with `share.community` on.

## 7. Provider leases (`nexus-share-lease-v1`)

Canonical JSON, at most 16 KiB (a hybrid lease is about 11 KB), signed with domain `nexus-share-lease-v1`: `format`, `manifest_cid`, `root_cid`,
optional `node` (64-hex swarm key), `from` and `until` (unix seconds; `until - from` <= 30 days; `from` at most 10
minutes in the future), `sig`.

## 7a. Votes and "works with" reports (`nexus-share-vote-v1`, CSH-25)

Canonical JSON, at most 16 KiB, signed with domain `nexus-share-vote-v1`: `format`, `manifest_cid` (one item
version), `verdict` (`works` or `broken`), optional `with` (1..160 bytes of `A-Z a-z 0-9 . _ - : / @ +`, for
example `Qwen/Qwen2.5-0.5B-Instruct` or `gguf:sha256:<hex>`; absent = the item itself), optional `note` (at most 280
characters, no control characters), `at` (unix seconds, at most 10 minutes in the future), `sig`. Readers count one
vote per voter key and `with` (newest `at` wins; a tie counts as `broken`), leave out the publisher's own key, and
rank by the Wilson lower bound (95 %, z = 1.96), rounded to 3 decimals.

## 7b. Publisher-away requests (`nexus-share-away-v1`, CSH-13)

Canonical JSON, at most 16 KiB, signed with domain `nexus-share-away-v1`: `format`, `items` (1-500 manifest CIDs,
canonical text, sorted, no duplicates), `from` and `until` (unix seconds; at most 30 days; `from` at most 10 minutes in
the future), `sig`. A reader counts an item only when that listing's manifest is signed by the same key; such items are
treated as followed by willing seeders until `until` (recruit picks).

## 8. Safe changes

Changing any rule above changes which packages verify: add a new `format` id instead, keep the old reader, and add
test vectors from a real IPFS node for any CID or CAR change.
