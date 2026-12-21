# `nexus-share`

Command-line front of the community sharing hub core (plan rows CSH-1..CSH-7; feature
[features/community-sharing-hub.md](../features/community-sharing-hub.md)). Builds from `crates/nexus-share`
(`cargo build -p nexus-share`). Runs as a normal user; it never needs admin rights and has no network access.

## Synopsis

```text
nexus-share cid PATH
nexus-share pack SRC --out DIR --kind KIND --name NAME --version X.Y.Z --title TEXT --summary TEXT
                 --licence SPDX --key-dir DIR [--pq] [--category C]... [--tag T]... [--readme PATH]
                 [--apply-redaction] [--mature] [--parent CID] [--pointer-only --source-url URL]...
nexus-share verify DIR [--require-pq]
nexus-share install DIR --to NEWDIR [--require-pq] [--max-bytes N]
nexus-share inspect-lora PATH
nexus-share profile MODEL_PATH [--hash]
nexus-share fit (--adapter PATH | --manifest FILE) --model PATH [--hash] [--lineage FILE]
                [--reports-ok N --reports-fail N]
```

## Commands and flags

| Command / flag | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| `cid` | file or folder | - | Prints the IPFS-compatible CID (same as `ipfs add --cid-version=1`) | read only |
| `pack` | source folder | - | Copies to `DIR/content`, redacts, checks the kind, signs `DIR/manifest.json`, writes `DIR/content.car` and `DIR/redaction-report.json` | source folder never changed |
| `--out` | new folder | required | Output folder; must not exist | no overwrite |
| `--kind` | kind id | required | `quorum lora skill router settings mcp prompt runtime model workflow` (`embodied-pack nxdb-pack dataset` are refused for now) | per-kind file allow-list |
| `--name` / `--version` / `--title` / `--summary` / `--licence` | text | required | Manifest fields ([format](../files/share-package-format.md)) | validated |
| `--key-dir` | folder | required | Holds `share-ed25519.pk8` (created owner-only on first use) and, with `--pq`, `mldsa65.pk8` | keep private; refused if readable by others |
| `--pq` | - | off | Also sign with ML-DSA-65 (hybrid, both required) | post-quantum ready |
| `--category`, `--tag` | text, repeatable | kind's category | Listing categories and tags | validated |
| `--readme` | path in package | `README.md` if present | The Markdown preview file | |
| `--apply-redaction` | - | off | Publish the cleaned copy when secrets were found; without it, pack stops and lists the files | **review the staged copy first** |
| `--mature` | - | off | Label as adult content | follows the reader's mature switch |
| `--parent` | CID | none | Manifest this version updates or forks | |
| `--pointer-only` + `--source-url` | https URL | off | List only, content comes from the original source | https, no credentials or ports |
| `verify` | package folder | - | Checks signature, CAR blocks, root, every file, kind and compat; unpacks to a temp folder and removes it | fails closed |
| `install` + `--to` | new folder | required | Same checks, keeps the files | folder removed on any failure |
| `--require-pq` | - | from `NEXUS_REQUIRE_PQ` | Refuse Ed25519-only signatures | |
| `--max-bytes` | integer | 1 GiB | Install size cap (raise for models) | zip-bomb guard |
| `inspect-lora` | adapter | - | Prints the LoRA compat block (`.nxu`, PEFT folder or `adapter_model.safetensors`, GGUF LoRA) | header-only read |
| `profile` + `--hash` | model | no hash | Prints format, architecture, family, layer count and the model compat block; `--hash` adds the weights SHA-256 (slow) | header-only unless `--hash` |
| `fit` | - | - | Grades an adapter (file or verified LoRA manifest) against a model | `--manifest` verifies the signature first |
| `--lineage` | JSON file | empty | Lineage graph (`Lineage` JSON) for "same weights" | publisher-asserted edges are ignored here |
| `--reports-ok` / `--reports-fail` | integers | none | Signed "works with" counts for this model | needs ≥ 3 and Wilson ≥ 0.5 |

Environment: `NEXUS_REQUIRE_PQ` (on: `1/true/yes/on`; any unknown value counts as on). Output: pretty JSON on
stdout. Exit codes: 0 ok, 1 refused or failed (fixed code on stderr, e.g. `error: secrets_found:2:persona.md`),
2 usage.

## Examples

```bash
# Basic: CID of a file, same as IPFS.
nexus-share cid adapter.safetensors
# Common: does this shared adapter fit my model?
nexus-share fit --manifest pkg/manifest.json --model ~/models/qwen2.5-0.5b-instruct-q4_k_m.gguf
# Advanced: publish a quorum with a hybrid signature, then install it on another machine.
nexus-share pack ./council --out ./council-pkg --kind quorum --name review-council --version 1.0.0 \
  --title "Review council" --summary "Four seats that review code changes." --licence MIT \
  --key-dir ~/.nexus/share-keys --pq --tag review
nexus-share install ./council-pkg --to ./council-installed --require-pq
```

Real-file check: `scripts/real/csh_real_lora_fit.sh target/debug/nexus-share` (set `KUBO` to an `ipfs` binary to
also cross-check with Kubo).
