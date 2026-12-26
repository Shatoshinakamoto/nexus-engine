# Encrypted hand-over of training data (LTS-2)

> Plan: [AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN](../roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md), section 6
> and row LTS-2. Commands: [`nexus-distil data-key | data-seal | data-open | data-wipe`](../commands/nexus-distil.md#data-hand-over).
> Formats: [distil-record-formats](../files/distil-record-formats.md#nexus-lora-datakey-v1-a-providers-data-key).
> Gate: [`scripts/real/lts_handover_real.sh`](../commands/lts-handover-real.md). Part of
> [autonomous distillation and the LoRA training service](autonomous-distillation.md).
> Code: `crates/nexus-distil/src/handover.rs`.

## 1. Overview

A LoRA training job can run on another machine: one you named (`trusted`), or any admitted provider (`open`). That machine
needs your training data. This feature moves the data there so that:

- only the **one** provider you chose can open it, and only a provider the signed job allows;
- nobody on the way, and no later thief of the package file, can read or change it;
- the provider gets exactly the bytes the job signed, or nothing;
- the provider can remove its copy after the job with one command.

**It does not hide the data from the provider that trains.** The trainer needs the plain text. Encryption protects the
way there and the file at rest. Deleting the copy afterwards is the provider's promise; nobody else can check it. That is why
`private` data is never handed over at all (section 3).

## 2. How it works

```mermaid
sequenceDiagram
    participant P as Provider
    participant R as Requester
    P->>P: data-key: make X25519 + ML-KEM-768 key (private file),<br/>sign statement nexus-lora-datakey-v1
    P-->>R: distil-data-key.json (public)
    R->>R: job: sign nexus-lora-job-v1 (data digest, class, providers)
    R->>R: data-seal --release-yes: check job + statement,<br/>fresh key, encrypt in 64 KiB chunks, sign header
    R-->>P: job record + package (any channel)
    P->>P: data-open: check signatures, job rule, sizes,<br/>decrypt, compare SHA-256 with the job
    P->>P: train (lora-provider)
    P->>P: data-wipe: overwrite and remove the plain copy
```

| Part | What it is |
|---|---|
| Data key | One X25519 key and one ML-KEM-768 key of the provider, separate from its signing keys. Private half: `distil-data-key.bin` in the key folder, owner-only |
| Statement | `distil-data-key.json`: the two public keys, a start and an end date (30 days unless you say otherwise, at most 366), signed with the provider's signing key (Ed25519, with `--pq` also ML-DSA-65). Its content id names the key |
| Package | One file: a signed header (`nexus-lora-data-v1`) and the data, encrypted in 64 KiB chunks. Layout in [distil-record-formats](../files/distil-record-formats.md#nexus-lora-data-v1-a-sealed-data-package) |
| Job record | The signed `nexus-lora-job-v1` of LTS-1. It carries the SHA-256, the size and the class of the data, and who may train. Both sides read their rules from it |

**The key of a package.** The requester makes a one-time X25519 key and one ML-KEM-768 encapsulation for the provider's data
key. Both shared secrets (ML-KEM first, then X25519) go through HKDF-SHA256 together with the SHA-256 of the signed header.
The result is an AES-256-GCM key that exists for this one package. The header names the job, the requester, the provider, the
provider's data key, the one-time key, the ML-KEM ciphertext and the plain size, so a package moved to another job, key or
sender gets a different key and fails.

**The chunks.** Chunk `i` is encrypted with nonce `000000 || i (8 bytes) || last (1 byte)` and the header hash as extra
authenticated data. A swapped, dropped, repeated or added chunk fails its tag. The last-chunk flag catches a package that
was cut at a chunk border.

**Opening.** The provider checks, in this order: header size, signatures, sender and job and recipient, the job's own rule
(`may_train`), the exact package size and its own data cap. Only then does it decrypt, into `<out>.part` (owner-only). A
chunk is written only after its tag verified. The file gets its name only when the whole content has the SHA-256 that the
signed job names. On any refusal the part file is overwritten with zeros and removed.

## 3. How it is secure

### Threats and controls

| Threat | Control | Standard |
|---|---|---|
| Somebody on the way reads the data | AES-256-GCM under a key only the provider's data key can rebuild | NIST SC-8, SC-28; CWE-311, CWE-319 |
| Recorded packages are opened years later with a quantum computer | ML-KEM-768 (FIPS 203) next to X25519: the key is safe while either one holds | FIPS 203; SP 800-56C Rev. 2 section 2 |
| A package is changed, cut, lengthened or reordered | Tag per chunk, counter nonce, last-chunk flag, exact size check, final SHA-256 against the signed job | NIST SI-7; CWE-345, CWE-353 |
| Data goes to a machine that may not have it | The provider's signing key must pass the signed job's rule on both sides; `private` data and `local` jobs never produce a package | NIST AC-3, AC-4; CWE-862, CWE-200 |
| Data leaves without the person noticing | `data-seal` needs `--release-yes` for every package; no configuration file can give it | NIST AC-4 |
| A package is sent to the wrong provider, or replayed for another job | Header signed by the requester; job id, both parties and the data key id are part of the key | CWE-345, CWE-347 |
| A forged data key statement | Signature checked; the signer must be a provider the job names; end date checked | CWE-347 |
| A hostile package fills the disk or memory | Header at most 32 KiB, checked before it is read; package size must equal the size the signed job fixes; `--max-mb` cap (4 GiB unless raised) before any decryption; memory use is one chunk | CWE-400, CWE-770, CWE-789 |
| Plain data or the private key readable by other accounts | New files only, owner-only before the first byte; a private key that others can read is refused | NIST SC-12; CWE-732 |
| A link placed where a file is expected | Links refused for the data file, the package, the key and the file to wipe; nothing is overwritten | CWE-59 |
| A refused package leaves plain data behind | Part file overwritten and removed on every refusal | CWE-459 |
| Key or data left in memory | Buffers that held secrets are wiped (zeroize); aws-lc-rs wipes its own | CWE-316, CWE-226 |
| Errors leak data | Fixed error codes only; no data, no key bytes in output | CWE-209, CWE-532 |
| `data-wipe` removes the wrong file | It only touches a file whose content is exactly the job's data; hash and overwrite use one open handle | CWE-367 |

### What is used, and what is not claimed

- All ciphers, key exchanges and hashes come from **aws-lc-rs**, the workspace's one crypto provider. No such code is written
  in NEXUS (CWE-327). What NEXUS adds is the way they are joined: two key exchanges into one key, and one file into chunks.
  Both follow published designs (the secret order of NIST SP 800-56C Rev. 2 as used by the TLS group X25519MLKEM768, and the
  STREAM chunking of Hoang, Reyhanitabar, Rogaway and Vizár). **This exact file format has had no outside review yet.**
- AES-256-GCM, HKDF-SHA256, SHA-256 and ML-KEM-768 are NIST-approved algorithms. X25519 is not an approved key agreement
  under FIPS 140-3, and the workspace does not build the FIPS-validated module. So this is **not a FIPS 140-3 validated
  configuration**; a deployment that needs one needs a P-256 suite and the FIPS build (open follow-up). Writing code to these
  standards is not a certification; that needs an assessment.
- Signatures are Ed25519, with `--pq` also ML-DSA-65 (FIPS 204). `--require-pq` or `NEXUS_REQUIRE_PQ=1` refuses job records,
  statements and packages without the second signature.

### The rule for who may have the data

| Data class of the job | Placement | Package |
|---|---|---|
| `private` (default) | `local` | **never**: `data_may_not_leave`, also when sealed to your own key |
| `trusted` | `local` | never (a local job has no other machine) |
| `trusted` | `trusted` | only for a provider whose signing key the job names |
| `public` | `trusted` or `open` | named providers, or any provider for an open job |

The same function runs on the requester before sealing and on the provider before opening.

## 4. How to use it

Provider, once (and again to replace the key):

```bash
nexus-distil data-key --key-dir keys            # prints the statement's path; give that file to requesters
nexus-distil data-key --key-dir keys --new      # replace the key: old packages can then never be opened again
```

Requester:

```bash
nexus-distil job job-spec.json --ledger ledger --key-dir keys        # prints job_cid; record: ledger/<job_cid>.json
nexus-distil data-seal ledger/<job_cid>.json --data train.jsonl --to provider/distil-data-key.json \
  --out train.nxl --key-dir keys --release-yes
```

Send `ledger/<job_cid>.json` and `train.nxl` to the provider by any channel. Provider:

```bash
nexus-distil data-open <job_cid>.json --package train.nxl --out work/train.jsonl --key-dir keys
# ... training ...
nexus-distil data-wipe <job_cid>.json --file work/train.jsonl
```

`data-wipe` removes any file whose content is exactly the job's data. Run it on the provider's copy, not on your own
original.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| aws-lc-rs | =1.20.0 (workspace pin; newest stable) | ML-KEM-768, X25519, HKDF-SHA256, AES-256-GCM | OSV.dev query 2026-12-22: no advisory for aws-lc-rs 1.20.0 or aws-lc-sys 0.48.0 |
| zeroize | =1.9.2 (already in the lock through aws-lc-rs; newest stable) | Wipes buffers that held keys or plain data | OSV.dev query 2026-12-22: no advisory |
| sha2, hex, serde, serde_json, ring | workspace pins, unchanged | SHA-256 of the data, hex, records, Ed25519 | unchanged by this feature |

No new crate enters the build. Only OSV.dev was asked; no scanner was run over the whole lock file. Verify with `cargo audit` and
`osv-scanner --lockfile Cargo.lock`.

## 6. Limitations and known risks

| Limit | What to do |
|---|---|
| **The provider can read the data** | Mark data `private` unless you accept that. Use `trusted` only for machines you chose |
| Deleting the copy is a promise. On flash storage, snapshots, backups and compressed or copy-on-write file systems an overwrite may not reach old blocks | Providers: keep the work folder on an encrypted volume and out of backups |
| No outside review of the file format yet | Do not rely on it alone for data whose leak would be serious (open follow-up) |
| Not a FIPS 140-3 validated configuration (X25519, non-FIPS build) | P-256 suite and FIPS build are an open follow-up |
| A `data-open` that is killed half-way (power cut, task manager) leaves `<out>.part` with plain data in it, readable by your account only | The next call for the same `--out` stops with `part_exists`; look at the file and remove it |
| The header shows who works with whom: job id and both signing keys are readable | Send the package over a private channel if that matters |
| No forward secrecy beyond replacing the data key: whoever later steals the private data key can open recorded packages sealed to it | Replace the key often (`--new`); keep `--days` short |
| A provider that replaced its key cannot open packages sealed to the old one | Seal again to the new statement |
| The finished adapter can leak what it learned | Differential privacy (NT-06); a warning before sharing such an adapter is row LTS-5 |
| Claiming a job, training under caps, the signed result and the choice of a provider are on their own page | [lora-training-service](lora-training-service.md), which runs these steps for you |
| The Go node cannot open packages | Providers train with nexus-engine; nothing to do |

## 7. Troubleshooting

| Code | Meaning | Fix |
|---|---|---|
| `release_needs_yes` | `data-seal` without `--release-yes` | Add it once you mean to release the data to that provider |
| `data_may_not_leave` | The job's data is `private`, or the job is `local` | Sign a job with class `trusted` and placement `trusted`, if you accept that the provider reads the data |
| `not_named` | The provider's signing key is not in the job's `providers` | Name it in a new job |
| `not_your_job` | The job was signed by another key than the one in `--key-dir` | Use the requester's key folder |
| `job_expired`, `data_key_expired` | The job's or the statement's end has passed | New job; ask the provider for its current statement |
| `data_differs` | The data file (or what a package contained) is not what the job signed | Seal the file the job was signed for |
| `no_data_key` | `data-open` on a machine that never ran `data-key` | Run `data-key`, send the statement, have the data sealed again |
| `not_for_this_key` | The package is for another machine, or for a data key that was replaced | Have it sealed to your current statement |
| `not_from_requester`, `wrong_job` | Package and job record do not belong together | Use the job record that came with the package |
| `bad_package`, `bad_signature` | The package was changed, cut or lengthened | Fetch it again |
| `data_too_big` | The data is larger than `--max-mb` | Raise `--max-mb` if you want to accept it |
| `data_key_mismatch` | Key file and statement in the key folder do not belong together, or were signed by another machine | `data-key --new` |
| `key-file-not-private` | Other accounts can read the private key | Treat the key as leaked: `data-key --new`, and fix the folder's permissions |
| `out_exists` | The output file exists | Choose another name; an existing file is not overwritten |
| `part_exists` | `<out>.part` is left from a run that was killed | Remove it (it may hold plain data), then try again |
| `not_this_jobs_data` | `data-wipe` on a file that is not this job's data | Point it at the file `data-open` wrote |
| `pq_required` | The policy wants ML-DSA signatures and a file has none | Sign with `--pq`, or drop `--require-pq` |

## Measured

Run [2026-12-22_184755Z_distil_117a282](../../HistoryTest/runs/2026-12-22_184755Z_distil_117a282/RUN.md) (cloud, 4 vCPU, release build,
[gate](../commands/lts-handover-real.md)):

| Data | Sealed | Opened | Package larger by |
|---|---|---|---|
| 1,970,841 bytes: 3,000 GSM8K training rows | 0.07 s | 0.07 s | 3,437 bytes |
| 256 MiB of random bytes | 0.55 s | 0.69 s | 68,479 bytes (0.03 %) |

Six changes to the package (a bit in a chunk, in a tag, in the header; one byte cut; one byte added; a header length of
4 GiB) were refused and left no file behind. Another machine, a machine without a data key, a provider the job does not name,
a missing yes, private data and the old package after a key change were refused.

## Test evidence

| Run | What | Verdict |
|---|---|---|
| [2026-12-22_184755Z_distil_117a282](../../HistoryTest/runs/2026-12-22_184755Z_distil_117a282/RUN.md) | The gate above | pass |
| [2026-12-22_184809Z_distil_117a282](../../HistoryTest/runs/2026-12-22_184809Z_distil_117a282/RUN.md) | Lock, format, lint, 67 unit tests (13 of them for the hand-over) and 7 tests of the real program, roadmap checks | pass |

Windows: 74 of 74 tests passed on the owner's PC on 2026-12-26 (plan check LTS-PC-1, `HistoryTest/runs/2026-12-26_134000Z_distil_fcc3447`).
