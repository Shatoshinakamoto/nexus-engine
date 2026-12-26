# `nexus-share`

Command-line front of the community sharing hub core (plan rows CSH-1..CSH-7; feature
[features/community-sharing-hub.md](../features/community-sharing-hub.md)). Builds from `crates/nexus-share`
(`cargo build -p nexus-share`). Runs as a normal user; it never needs admin rights and has no network access.

## Synopsis

```text
nexus-share --version
nexus-share cid PATH
nexus-share pack SRC --out DIR --kind KIND --name NAME --version X.Y.Z --title TEXT --summary TEXT
                 --licence SPDX --key-dir DIR [--pq] [--category C]... [--tag T]... [--readme PATH]
                 [--dry-run] [--apply-redaction] [--keep-staged] [--mature] [--parent CID] [--pointer-only --source-url URL]...
nexus-share verify DIR [--require-pq]
nexus-share install DIR --to NEWDIR [--require-pq] [--max-bytes N]
nexus-share inspect-lora PATH
nexus-share profile MODEL_PATH [--hash]
nexus-share fit (--adapter PATH | --manifest FILE) --model PATH [--hash] [--lineage FILE]
                [--reports-ok N --reports-fail N]
nexus-share index-add MANIFEST... --index FILE [--require-pq]
nexus-share index-merge PAGE... --index FILE [--issuer KEY]... [--require-pq]
nexus-share search [TEXT] --index FILE [FILTERS]
nexus-share index-scores SCORES_JSON --index FILE
nexus-share show CID --index FILE
nexus-share snapshot --index FILE --key-dir DIR --out NEWDIR [--pq] [FILTERS]
nexus-share preview --manifest FILE --content DIR [--results BLOCK_MD]
nexus-share seed PKGDIR --store DIR [--store-max-bytes N]
nexus-share fetch --manifest FILE --store DIR --peer-store DIR... --to NEWDIR [--require-pq] [--max-bytes N]
nexus-share lease --manifest FILE --key-dir DIR --out FILE [--days N] [--node HEX] [--pq]
nexus-share availability --manifest FILE LEASE_FILE...
nexus-share vote --manifest FILE --key-dir DIR --out FILE (--works | --broken) [--with LABEL] [--note TEXT] [--pq]
nexus-share votes --manifest FILE VOTE_FILE...
nexus-share away --manifest FILE... --key-dir DIR --out FILE [--days N] [--pq]
nexus-share recruit --manifest FILE... [--lease FILE]... [--away FILE]... [--seeding CID]...
                    [--free-bytes N] [--max-item-bytes N] [--max-items N]
FILTERS: [--kind K] [--category C] [--tag T] [--licence SPDX] [--family F]... [--base SHA256]...
         [--fits-model PATH]... [--max-bytes N] [--publisher KEY]... [--pq-only] [--mature] [--latest]
         [--min-score N] [--type SIG [--min-type-score N]] [--bench-verified] [--with-proof]
         [--sort newest|score|type|value|smallest] [--limit N] [--offset N]
```

## Commands and flags

| Command / flag | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| `cid` | file or folder | - | Prints the IPFS-compatible CID (same as `ipfs add --cid-version=1`) | read only |
| `pack` | source folder | - | Copies to `DIR/content` (staging), redacts, checks the kind, signs `DIR/manifest.json`, writes `DIR/content.car` and `DIR/redaction-report.json`, then removes the staging copy. The package is only `manifest.json` + `content.car` | source folder never changed |
| `--version` | - | - | Prints the program version | |
| `--dry-run` | - | off | With `pack`: checks everything and prints the review (files, findings by line and kind, unscanned files) without writing the package or making a key | **run this first**; the secret itself is never printed |
| `--keep-staged` | - | off | Keep `DIR/content`, the unsigned staged copy, to review what was redacted. `verify`/`install` never read it | **unsigned working data, not the package** |
| `--out` | new folder | required | Output folder; must not exist | no overwrite |
| `--kind` | kind id | required | `quorum lora skill router settings mcp prompt runtime model workflow embodied-pack nxdb-pack dataset collection` (`dataset` only with `NEXUS_SHARE_DATASETS=on`) | per-kind file allow-list |
| `--name` / `--version` / `--title` / `--summary` / `--licence` | text | required | Manifest fields ([format](../files/share-package-format.md)) | validated |
| `--key-dir` | folder | required | Holds `share-ed25519.pk8` (created owner-only on first use) and, with `--pq`, `mldsa65.pk8` | keep private; refused if readable by others |
| `--pq` | - | off | Also sign with ML-DSA-65 (hybrid, both required) | post-quantum ready |
| `--category`, `--tag` | text, repeatable | kind's category | Listing categories and tags | validated |
| `--readme` | path in package | `README.md` if present | The Markdown preview file | |
| `--apply-redaction` | - | off | Publish the cleaned copy when secrets were found; without it, pack stops and lists the files | **review the staged copy first** |
| `--mature` | - | off | Label as adult content | follows the reader's mature switch |
| `--parent` | CID | none | Manifest this version updates or forks | |
| `--pointer-only` + `--source-url` | https URL | off | List only, content comes from the original source | https, no credentials or ports |
| `verify` | package folder | - | Checks signature, CAR blocks, root, every file, kind and compat, and every signed test record in `evidence/` (its own signature, and that it is about a file of this package); unpacks to a temp folder and removes it. `proofs` in the answer is the number of records that passed | fails closed |
| `install` + `--to` | new folder | required | Same checks, keeps the files | folder removed on any failure |
| `--require-pq` | - | from `NEXUS_REQUIRE_PQ` | Refuse Ed25519-only signatures | |
| `--max-bytes` | integer | signed size + 2 % + 64 MiB (max 4 TiB) | Install size cap; the default comes from the verified manifest's file sizes (CSH-22) | zip-bomb guard |
| `inspect-lora` | adapter | - | Prints the LoRA compat block (`.nxu`, PEFT folder or `adapter_model.safetensors`, GGUF LoRA) | header-only read |
| `profile` + `--hash` | model | no hash | Prints format, architecture, family, layer count and the model compat block; `--hash` adds the weights SHA-256 (slow). Since 2026-12-22 also `role` (`whole`, `projector` for the picture or sound encoder that goes with a model, `adapter` for a LoRA file, `{"part": {"number": N, "of": M}}` for one file of a split model whose other files are not beside it) and `split_files` (how many files the model is split into, else `null`). Name any file of a split GGUF model: when all its files are in the same folder they are read as one model | header-only unless `--hash`; links are not followed; at most 4,096 files |
| `fit` | - | - | Grades an adapter (file or verified LoRA manifest) against a model. A projector and an adapter file are never a fit, and one file of an incomplete split model is graded `unknown` with that reason | `--manifest` verifies the signature first |
| `--lineage` | JSON file | empty | Lineage graph (`Lineage` JSON) for "same weights" | publisher-asserted edges are ignored here |
| `--reports-ok` / `--reports-fail` | integers | none | Signed "works with" counts for this model | needs ≥ 3 and Wilson ≥ 0.5 |
| `index-add` | manifest files | - | Verifies each manifest and stores it; prints `new`, `duplicate`, `conflict` or `rejected` per file | only verified manifests are stored |
| `index-merge` | snapshot pages | - | Verifies the page, then each entry on its own; prints added/duplicate/conflict/rejected counts | forged entries are dropped |
| `--issuer` | 64-hex key, repeatable | any | Accept snapshot pages only from these curators | trust is your choice |
| `--index` | file | required | The SQLite index (created owner-only) | holds what you browsed |
| `search` | words | none | Full-text search (words ANDed, last word as prefix) plus filters; JSON list of listings | text is quoted, filters validated |
| `--kind` / `--category` / `--tag` / `--licence` | text | none | Exact filters; a top category also matches its sub-categories | allow-listed |
| `--family` / `--base` / `--fits-model` | text / 64-hex / model path, repeatable | none | "Fits my models": base family or exact base digest; `--fits-model` profiles the model and hashes it (slow for big files) | header read + hash |
| `--max-bytes` | integer | none | Only packages up to this size | |
| `--publisher` | 64-hex key, repeatable | any | Only these publishers | |
| `--pq-only` | - | off | Only hybrid (post-quantum) signed listings | |
| `--mature` | - | off | Include mature listings (also a `pack` flag that labels a package) | follows the person's switch |
| `--latest` | - | off | Only the newest version per publisher and name | |
| `index-scores` | scores file | - | Loads a `nexus-bench-scores-v1` file (from `nexus-bench export`, NBS-26) as the index's benchmark scores; a full snapshot that replaces earlier scores; prints `models`, `listed`, `scoring_version`. A listing matches by its listing CID, else by the CID of its one content file, else by its content root CID. The content file is the only file, or the only one beside documents (`.md`, `.txt`, `LICENSE`, `NOTICE`): a model with its licence text still shows its score, a package with a config or a second weights file does not (CWE-345) | unsigned derived data: load only your own export; strict reader, 256 MiB cap |
| `--min-score` | integer 0..1000 | none | Only listings whose Universal Score is at least N | range-checked, bound |
| `--type` / `--min-type-score` | signature (`t2t`, `t2i`, ...) / integer 0..1000 | none / 0 | Only listings with a score for this model type, at least N; `--min-type-score` needs `--type` | slug allow-list, bound |
| `--bench-verified` | - | off | Only listings with a Universal Score from network-verified results alone (not the publisher MFA badge) | |
| `--with-proof` | - | off | Only listings that carry signed test records (files `evidence/*.json` of a `lora` or `model`, CSH-28). Every listing also has `proofs`, the number of these files. The number comes from the signed file list; what the records say is checked when the package is installed | a count, not a judgement: read the records with `nexus share proof` |
| `--sort` | `newest`, `score`, `type`, `value`, `smallest` | `newest` (best text match first with search text) | Order by Universal Score, by the `--type` score, or by score per GiB of peak memory; unscored listings last. `smallest` orders by the signed package size, smallest first (CSH-32) | `type` needs `--type` |
| `--limit` / `--offset` | integers | 50 / 0 | Paging; limit capped at 200 | |
| `show` | manifest CID | - | Prints the stored manifest | |
| `snapshot` | - | - | Writes signed pages `page-0001.json`... of the matching listings to a new folder | signs with your key |
| `preview` | - | - | Prints the README preview (`markdown`, `generated`, `truncated`) of an installed package. Whatever the publisher put between `<!-- nexus-bench:start -->` and `<!-- nexus-bench:end -->` is replaced by a "pending" note, and a publisher line imitating the network heading is labelled as publisher text (NBS-25) | 256 KiB cap, symlinks refused; publisher cannot fake network results |
| `--results` | Markdown file ≤ 64 KiB | none | The network's block from this node's `nexus-bench block`; fills the section (or is appended) | must start with the network heading |
| `seed` | package folder | - | Verifies `manifest.json` and its licence rules first (pointer-only and no-redistribute models are refused: `pointer_only`, `licence_pointer_only:*`), then reads `content.car`, checks every block, stores the blocks in `--store` | blocks re-hashed; licence gate (CSH-22) |
| `--store` | folder | required | Block store (created 0700; must not be a link) | holds what you seed or fetched |
| `--store-max-bytes` | integer | 20000000000 | Store cap (plan decision CSH-D3) | disk exhaustion guard |
| `fetch` | - | - | Fetches the manifest's content from `--peer-store` folders in parallel (protocol bytes as over the swarm), bans a peer on a wrong block, resumes from `--store`, then installs into `--to` with every install check | fails closed; `--to` removed on failure |
| `--peer-store` | folder, repeatable | required | A block store acting as a peer | read only |
| `lease` | - | - | Signs a provider lease for the manifest (`--days` default 14, 1..30; `--node` your swarm key hex) and writes it to the new file `--out` | signs with your key |
| `availability` | lease files | - | Verifies leases for this exact listing and prints providers, state (`healthy`/`fragile`/`unavailable`) and `recruit` | wrong-package leases are counted as rejected |
| `vote` | - | - | Signs a vote on the verified manifest's item version and writes it to the new file `--out` (CSH-25) | signs with your key; refuses an existing `--out` |
| `--works` / `--broken` | switch | one required | The verdict | - |
| `--with` | label, 1..160 of `A-Za-z0-9._-:/@+` | none (the item itself) | What it was tried with (model, quant, runtime) | allow-listed (`bad_with`) |
| `--note` | text, at most 280 characters | none | Short plain-text note | control characters refused (`bad_note`) |
| `votes` | vote files | - | Verifies votes for this exact item version and prints `tally` (per `with`: works, broken, Wilson `score`) and `rejected` | publisher's own votes and wrong-item votes never count |
| `away` | `--manifest` files (repeatable) | - | Publisher-away mode (CSH-13): signs a `nexus-share-away-v1` request asking seeders to keep these listings up | only your own listings (`not_your_listing`); 1-500 items |
| `--days` (away) | integer | 30 | Length of the away request, clamped to 1..30 | bounded lifetime |
| `recruit` | `--manifest` files (the items you follow) | - | Recruit action (CSH-13): prints `picks`, the items this node should seed now (below 3 providers or ending within 2 days; seedable licence; not yet seeded), fewest providers first | licence rules apply; picks fit the budget |
| `--lease` / `--away` | files, repeatable | none | Leases and away requests to count; unverifiable ones are skipped; an away request counts only for its signer's listings | cannot make you host other people's items |
| `--seeding` | manifest CID, repeatable | none | Items this node already seeds (skipped) | |
| `--free-bytes` / `--max-item-bytes` / `--max-items` | integers | 20000000000 / 4 GiB / 3 (max 100) | Budget for the picks | disk exhaustion guard |

Environment: `NEXUS_REQUIRE_PQ` (on: `1/true/yes/on`; any unknown value counts as on). `NEXUS_SHARE_DATASETS`
(`on/1/true` enables the `dataset` kind for pack, verify, install and fetch; anything else keeps it off, CSH-26). Output: pretty JSON on
stdout. Exit codes: 0 ok, 1 refused or failed (fixed code on stderr, e.g. `error: secrets_found:2:persona.md`),
2 usage.

Line endings: `pack` never changes a file. A skill's `SKILL.md` may have Unix (LF) or Windows (CRLF) line endings
and may start with a byte order mark (accepted since 2026-12-22; before that a CRLF skill was refused as
`bad_skill`). The bytes are signed as they are, so the same skill with other line endings is another package with
another address. JSON kinds accept CRLF; a byte order mark in a JSON file is refused (`bad_json`).

Signed test records (CSH-28): put them into a folder `evidence/` of the source folder, one file per record, for example
`evidence/gsm8k.json`. Only `lora` and `model` take them. They come from `nexus-bench sign-result` and from the folder
that `nexus-distil export` writes. `pack` refuses a record that is unsigned, changed, about another file, or that holds
something the secret search finds; the codes are listed in
[share-package-format, section 4d](../files/share-package-format.md#4d-signed-test-records-evidence-kinds-lora-and-model-csh-28).
The review of `--dry-run` shows their number as `proofs`.

Model folders: `pack --kind model`, `verify` and `install` take one GGUF model per folder. Since 2026-12-22 that model
may be split into several files and its picture or sound encoder may lie beside it. Two different models in one folder
are refused as `several_gguf`, and a split model with a missing file as `split_incomplete`.

The tool reads no key folder variable: the key folder is always `--key-dir`. (`NEXUS_SHARE_KEY_DIR` is read by
`nexus-runtime` only, see [environment variables](../configuration/environment-variables.md).)

## Examples

```bash
# Basic: CID of a file, same as IPFS.
nexus-share cid adapter.safetensors
# Common: does this shared adapter fit my model?
nexus-share fit --manifest pkg/manifest.json --model ~/models/qwen2.5-0.5b-instruct-q4_k_m.gguf
# Common: load benchmark scores, then list text models scoring at least 600 on T->T, best first.
nexus-bench export ./records --out scores.json
nexus-share index-scores scores.json --index ~/.nexus/share/index.sqlite
nexus-share search --index ~/.nexus/share/index.sqlite --kind model --type t2t --min-type-score 600 --sort type
# Common: the smallest listed adapters first (CSH-32).
nexus-share search --index ~/.nexus/share/index.sqlite --kind lora --sort smallest
# Common: share an adapter together with the signed records of its training and of a benchmark run (CSH-28).
mkdir my-adapter/evidence
nexus-distil export --ledger ledger --out-dir records       # plan, result and checks, one file each
cp records/*.json my-adapter/evidence/
nexus-bench sign-result result.unsigned.json --key-dir ~/.nexus/bench-keys --out my-adapter/evidence/gsm8k.json
nexus-share pack ./my-adapter --out ./my-adapter-pkg --kind lora --name my-adapter --version 1.0.0 \
  --title "My adapter" --summary "Better at sums." --licence Apache-2.0 --key-dir ~/.nexus/share-keys
nexus-share search --index idx.sqlite --kind lora --with-proof
# Advanced: publish a quorum with a hybrid signature, then install it on another machine.
nexus-share pack ./council --out ./council-pkg --kind quorum --name review-council --version 1.0.0 \
  --title "Review council" --summary "Four seats that review code changes." --licence MIT \
  --key-dir ~/.nexus/share-keys --pq --tag review
nexus-share install ./council-pkg --to ./council-installed --require-pq
```

Search across what you have seen, then share your index with a friend:

```bash
nexus-share search "review" --index idx.sqlite --kind quorum --latest --limit 20
nexus-share snapshot --index idx.sqlite --key-dir ~/.nexus/share-keys --out ./my-snap
nexus-share index-merge ./my-snap/page-*.json --index friend.sqlite --issuer <your-key-hex>
```

Real-file check: `scripts/real/csh_real_lora_fit.sh target/debug/nexus-share` (set `KUBO` to an `ipfs` binary to
also cross-check with Kubo).
