# Community sharing hub: core packages, IPFS-compatible ids and LoRA fit grades (CSH-1..CSH-7)

Status: **Experimental, core built 2026-12-21** (crate `crates/nexus-share`, command `nexus-share`). Plan:
[roadmap/COMMUNITY-SHARING-HUB-PLAN.md](../roadmap/COMMUNITY-SHARING-HUB-PLAN.md). Format:
[files/share-package-format.md](../files/share-package-format.md). Command: [commands/nexus-share.md](../commands/nexus-share.md).
Not built yet: peer fetch/seeding and leases (CSH-12/13), gateway hub routes (P2P-AI CSH-14..17), optional IPFS
network client (CSH-20/21), desktop Community tab and Markdown preview (CSH-9/10), model-kind licence checks
(CSH-22). No network code is in this crate.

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
- **LoRA details and fit grades**: what base model an adapter states, which layers it changes with which sizes,
  and how well it fits each of the person's models (Exact, Same weights, Compatible variant, Reported working,
  Same family untested, Unknown, Incompatible).

## 2. How it works

```mermaid
flowchart LR
  S[person's folder] -->|stage: copy, redact, kind check| T[staging copy]
  T -->|hash files, UnixFS DAG| M[unsigned manifest]
  M -->|sign Ed25519 (+ ML-DSA-65)| SM[manifest.json canonical]
  T -->|export| C[content.car]
  SM & C --> P[(any provider: peer, hub, IPFS)]
  P -->|install: verify signature, re-hash blocks, root CID, file hashes, kind check, compat| I[new folder]
  A[LoRA compat block] --> F{fit grade}
  MP[model profile: GGUF / safetensors headers] --> F
  L[lineage graph] --> F
```

Modules: `canonical.rs` (signed JSON text), `manifest.rs` (fields, checks, sign/verify), `cid.rs` + `unixfs.rs` +
`car.rs` (content ids, DAGs, CAR), `kinds.rs` (per-kind checks), `publish.rs` (stage/redact, export, install),
`tensors.rs` (header readers, HF<->GGUF layer names), `lora.rs` (adapter compat), `lineage.rs` (family/variant
graph), `fit.rs` (model profiles, grades).

**Fit grades.** Shapes decide first: every layer the adapter changes must exist in the model with the same input
and output size (HF names such as `model.layers.0.self_attn.q_proj` and GGUF names such as `blk.0.attn_q` are mapped
to one naming, so an HF adapter is checked against a GGUF quant and the reverse). Then: the model's hash equals the
adapter's stated base hash → **Exact**; linked by quantised/converted lineage edges from trusted sources →
**Same weights**; otherwise → **Compatible variant** ("may be a different fine-tune"). When the model's layers cannot
be read: at least 3 signed reports with Wilson lower bound ≥ 0.5 → **Reported working**; same family → **Same
family, untested**; else **Unknown**. Only the first three allow one-click apply.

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
| Publisher key theft (I) | PKCS#8 key file owner-only (0600 / owner-only DACL), checked private on load | CWE-732, NIST SC-12 |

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

`./pkg` then holds `manifest.json` (signed), `content.car` (what providers serve) and `redaction-report.json`.

## 5. Dependencies

No new third-party crate: serde/serde_json, sha2, hex, ring =0.17.14, regex, and the workspace crates
nexus-pq-sign and nexus-redact (all already pinned in Cargo.lock). Kubo 0.39.0 is used only as a test oracle
(release tarball, SHA-512 checked) and is not a dependency. CVE status: no change to the dependency set; the
workspace OSV check of 2026-12-21 applies.

## 6. Limitations and known risks

- No fetching, seeding, leases, hub routes or IPFS network access yet; packages move as files.
- PEFT adapters usually state only a base *name*, not a hash, so they grade at most "Compatible variant" until the
  lineage graph (CSH-6) is fed from Discover metadata and NEXUS's own conversions; the graph code exists, the
  feeding is the desktop/runtime wiring row.
- `.nxm` models have no header reader here yet: their profile is `unknown` (shapes not checked).
- `embodied-pack`, `nxdb-pack` and `dataset` kinds are refused (`kind_not_enabled`) until CSH-24/26.
- Redaction is best effort (same rules as logs); the publisher still reviews the staged copy.

## 7. Troubleshooting

| Error | Meaning | Fix |
|---|---|---|
| `secrets_found:N:files` | text files hold keys, tokens, emails, home paths or private IPs | remove them, or pack with `--apply-redaction` to publish the cleaned copy |
| `file_not_allowed:path` | a file type the kind does not take (e.g. a script in a quorum) | move it out, or pick the right kind |
| `pickle_refused` / `executable_refused` | code-bearing weights or a program | convert weights to safetensors or GGUF |
| `bad_quorum` | the quorum would not pass the runtime's own rules | fix ids, members (1-16), weights (0-10], thresholds |
| `not_canonical` | manifest was re-formatted after signing | use the original `manifest.json` bytes |
| `root_mismatch` / `file_mismatch:path` | the CAR or a file is not what was signed | fetch from another provider |
| `key-permissions` | the key file is readable by others | restrict it to your account |

## 8. Test evidence

- Unit + Kubo vectors, clippy, fmt: [2026-12-21_061922Z_share_4c4dd10](../../HistoryTest/runs/2026-12-21_061922Z_share_4c4dd10/RUN.md) (34 passed).
- Real files: [2026-12-21_062006Z_share-real_78acd7f](../../HistoryTest/runs/2026-12-21_062006Z_share-real_78acd7f/RUN.md):
  real PEFT LoRA (mavrii-dev/qwen2.5-0.5b-instruct-python-lora) graded Compatible variant against real
  Qwen2.5-0.5B-Instruct Q4_K_M GGUF and safetensors, Incompatible against Qwen2.5-1.5B (layer sizes differ);
  hybrid-signed package verified and installed; Kubo 0.39.0 computed the same package CID and imported the CAR.
